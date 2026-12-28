package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

type APIClient struct {
	baseURL         string
	apiBase         string
	token           string
	lang            string
	version         string
	intervalSeconds int64
	http            *http.Client
}

type AgentRegistration struct {
	Hostname        string            `json:"hostname"`
	OS              string            `json:"os"`
	Arch            string            `json:"arch"`
	Version         string            `json:"version"`
	Tags            []string          `json:"tags"`
	Labels          map[string]string `json:"labels,omitempty"`
	DisplayName     string            `json:"display_name,omitempty"`
	IntervalSeconds int64             `json:"interval_seconds"`
}

type AgentIdentity struct {
	ID         string    `json:"agent_id"`
	Name       string    `json:"name"`
	Scope      string    `json:"scope"`
	ServerTime time.Time `json:"server_time"`
}

type AgentHealth struct {
	AgentID        string       `json:"agent_id"`
	Name           string       `json:"name"`
	Status         string       `json:"status"`
	Version        string       `json:"version"`
	OS             string       `json:"os"`
	Arch           string       `json:"arch"`
	Hostname       string       `json:"hostname"`
	StartedAt      time.Time    `json:"started_at"`
	CheckedAt      time.Time    `json:"checked_at"`
	Update         *UpdateState `json:"update_available,omitempty"`
	UpdateRequired bool         `json:"update_required,omitempty"`
	Metrics        AgentMetrics `json:"metrics"`
}

type AgentHeartbeat struct {
	UptimeSeconds   int64  `json:"uptime_seconds"`
	IntervalSeconds int64  `json:"interval_seconds"`
	Version         string `json:"version"`
	UpdateAvailable string `json:"update_available"`
	UpdateRequired  string `json:"update_required"`
}

type AgentReportSample struct {
	RecordedAt      string             `json:"recorded_at"`
	CPUPercent      float64            `json:"cpu_percent"`
	MemoryPercent   float64            `json:"memory_percent"`
	MemoryUsedBytes uint64             `json:"memory_used_bytes"`
	MemoryTotal     uint64             `json:"memory_total_bytes"`
	DiskPercent     float64            `json:"disk_percent"`
	DiskUsedBytes   uint64             `json:"disk_used_bytes"`
	DiskTotal       uint64             `json:"disk_total_bytes"`
	NetworkRXBytes  uint64             `json:"network_rx_bytes"`
	NetworkTXBytes  uint64             `json:"network_tx_bytes"`
	Load1           float64            `json:"load_1"`
	Load5           float64            `json:"load_5"`
	Load15          float64            `json:"load_15"`
	CustomMetrics   map[string]float64 `json:"custom_metrics,omitempty"`
}

type AgentReport struct {
	Samples []AgentReportSample `json:"samples"`
}

type UpdateState struct {
	Version  string `json:"version"`
	Required bool   `json:"required,omitempty"`
}

type AgentMetrics struct {
	CPUPercent       float64            `json:"cpu_percent"`
	CPUCores         int                `json:"cpu_cores"`
	MemoryPercent    float64            `json:"memory_percent"`
	MemoryUsedBytes  uint64             `json:"memory_used_bytes"`
	MemoryTotalBytes uint64             `json:"memory_total_bytes"`
	DiskPercent      float64            `json:"disk_percent"`
	DiskUsedBytes    uint64             `json:"disk_used_bytes"`
	DiskTotalBytes   uint64             `json:"disk_total_bytes"`
	NetworkRXBytes   uint64             `json:"network_rx_bytes"`
	NetworkTXBytes   uint64             `json:"network_tx_bytes"`
	Load1            float64            `json:"load_1"`
	Load5            float64            `json:"load_5"`
	Load15           float64            `json:"load_15"`
	Custom           map[string]float64 `json:"custom_metrics,omitempty"`
	CollectedAt      time.Time          `json:"collected_at"`
}

type APIError struct {
	StatusCode int
	Code       string
	Message    string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("server returned %s: %s", e.Code, e.Message)
	}
	return fmt.Sprintf("server returned HTTP %d: %s", e.StatusCode, e.Message)
}

func newAPIClient(baseURL string, cfg AgentConfig) (*APIClient, error) {
	base, err := normalizeServerURL(baseURL)
	if err != nil {
		return nil, err
	}
	route, err := agentRoute(cfg)
	if err != nil {
		return nil, err
	}
	return &APIClient{
		baseURL: base,
		apiBase: "/api/" + cfg.Server.APIVersion + route,
		token:   cfg.Auth.Token, lang: languageCode(cfg.Language), version: config.Version(),
		intervalSeconds: int64(time.Duration(cfg.Collection.Interval) / time.Second),
		http:            &http.Client{Timeout: time.Duration(cfg.Server.Timeout)},
	}, nil
}

func normalizeServerURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("server URL must be an HTTP(S) URL without credentials, query, or fragment")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(parsed.Hostname()) {
		return "", errors.New("HTTPS is required for non-local servers")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed.String(), nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validateAgentToken(token string) error {
	if len(token) != 36 || token[3:4] != "_" || (token[:3] != "adm" && token[:3] != "usr" && token[:3] != "org") {
		return errors.New("agent token must use an adm_, usr_, or org_ prefix and contain 32 base62 characters")
	}
	for _, char := range token[4:] {
		if !isAgentTokenCharacter(char) {
			return errors.New("agent token contains invalid characters")
		}
	}
	return nil
}

func isAgentTokenCharacter(char rune) bool {
	return char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z' || char >= '0' && char <= '9'
}

func agentRoute(cfg AgentConfig) (string, error) {
	if err := validateAgentToken(cfg.Auth.Token); err != nil {
		return "", err
	}
	switch cfg.Auth.Token[:3] {
	case "adm":
		return "/server/" + url.PathEscape(cfg.Server.AdminPath) + "/agents", nil
	case "usr":
		return "/users/agents", nil
	case "org":
		if cfg.Server.OrgSlug == "" {
			return "", errors.New("server.org_slug is required for an org_ agent token")
		}
		return "/orgs/" + url.PathEscape(cfg.Server.OrgSlug) + "/agents", nil
	default:
		return "", errors.New("unsupported agent token owner")
	}
}

func (c *APIClient) register(ctx context.Context, identity IdentityConfig) (AgentIdentity, error) {
	request := AgentRegistration{
		Hostname: identity.Hostname, OS: runtimeGOOS(), Arch: runtimeGOARCH(), Version: c.version,
		Tags: identity.Tags, Labels: identity.Labels, DisplayName: identity.DisplayName,
		IntervalSeconds: c.intervalSeconds,
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			AgentIdentity
		} `json:"data"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := c.do(ctx, http.MethodPost, c.apiBase+"/register", request, true, &response); err != nil {
		return AgentIdentity{}, err
	}
	if !response.OK || response.Data.ID == "" {
		return AgentIdentity{}, errors.New("agent registration response omitted agent identity")
	}
	if response.Data.Name == "" {
		response.Data.Name = identity.DisplayName
	}
	return response.Data.AgentIdentity, nil
}

func (c *APIClient) heartbeat(ctx context.Context, heartbeat AgentHeartbeat) error {
	return c.do(ctx, http.MethodPost, c.apiBase+"/heartbeat", heartbeat, true, nil)
}

func (c *APIClient) report(ctx context.Context, samples []AgentReportSample) error {
	return c.do(ctx, http.MethodPost, c.apiBase+"/report", AgentReport{Samples: samples}, true, nil)
}

func (c *APIClient) discover(ctx context.Context) (Discovery, error) {
	var response struct {
		OK   bool      `json:"ok"`
		Data Discovery `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/autodiscover", nil, false, &response); err != nil {
		return Discovery{}, err
	}
	if !response.OK {
		return Discovery{}, errors.New("autodiscover response was not successful")
	}
	return response.Data, nil
}

func (c *APIClient) download(ctx context.Context, filename, destination string) error {
	requestURL := c.baseURL + c.apiBase + "/agent/binaries/" + url.PathEscape(filename)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", "tachyonci-agent/"+c.version)
	response, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("download agent update: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return &APIError{StatusCode: response.StatusCode, Message: "agent binary download failed"}
	}
	file, err := os.OpenFile(destination, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
	if err != nil {
		return err
	}
	if _, err := io.Copy(file, io.LimitReader(response.Body, 256<<20)); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

type Discovery struct {
	Name    string `json:"name"`
	Primary string `json:"primary,omitempty"`
	Cluster struct {
		Nodes []string `json:"nodes"`
	} `json:"cluster,omitempty"`
	URLs            any                     `json:"urls"`
	AgentVersions   map[string]AgentRelease `json:"agent_versions"`
	AgentMinVersion string                  `json:"agent_min_version"`
}

type AgentRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

func (c *APIClient) do(ctx context.Context, method, requestPath string, body any, authenticated bool, output any) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode agent request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}
	fullURL := c.baseURL + path.Clean("/"+requestPath)
	req, err := http.NewRequestWithContext(ctx, method, fullURL, reader)
	if err != nil {
		return fmt.Errorf("create agent request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", c.lang)
	req.Header.Set("User-Agent", "tachyonci-agent/"+c.version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authenticated {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("agent request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var envelope struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&envelope)
		return &APIError{StatusCode: resp.StatusCode, Code: envelope.Error, Message: envelope.Message}
	}
	if output == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	if err := decoder.Decode(output); err != nil {
		return fmt.Errorf("decode agent response: %w", err)
	}
	return nil
}
