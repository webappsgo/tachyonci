package urlutil

import (
	"context"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type FetchRemoteImageConfig struct {
	MaxSize        int64
	Timeout        time.Duration
	AllowedTypes   []string
	AllowedSchemes []string
}

func DefaultFetchRemoteImageConfig() FetchRemoteImageConfig {
	return FetchRemoteImageConfig{
		MaxSize: 10 * 1024 * 1024, Timeout: 30 * time.Second,
		AllowedTypes:   []string{"image/png", "image/jpeg", "image/webp", "image/x-icon"},
		AllowedSchemes: []string{"https"},
	}
}

func ValidateRemoteURL(rawURL string, cfg FetchRemoteImageConfig) error {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("invalid remote image URL")
	}
	allowed := false
	for _, scheme := range cfg.AllowedSchemes {
		allowed = allowed || strings.EqualFold(parsed.Scheme, scheme)
	}
	if !allowed {
		return fmt.Errorf("remote image URL scheme is not allowed")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return fmt.Errorf("remote image host is local or internal")
	}
	if ip, err := netip.ParseAddr(host); err == nil && blockedRemoteIP(ip) {
		return fmt.Errorf("remote image host resolves to a local address")
	}
	return nil
}

func FetchRemoteImage(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig) ([]byte, string, error) {
	return fetchRemoteImage(ctx, rawURL, cfg, net.DefaultResolver.LookupNetIP, (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext)
}

type lookupNetIP func(context.Context, string, string) ([]netip.Addr, error)
type dialContext func(context.Context, string, string) (net.Conn, error)

func fetchRemoteImage(ctx context.Context, rawURL string, cfg FetchRemoteImageConfig, lookup lookupNetIP, dial dialContext) (data []byte, mediaType string, resultErr error) {
	if cfg.MaxSize <= 0 || cfg.Timeout <= 0 || len(cfg.AllowedTypes) == 0 {
		return nil, "", fmt.Errorf("invalid remote image fetch limits")
	}
	if err := ValidateRemoteURL(rawURL, cfg); err != nil {
		return nil, "", err
	}
	resolveAndCheck := func(ctx context.Context, host string) ([]netip.Addr, error) {
		if ip, err := netip.ParseAddr(host); err == nil {
			if blockedRemoteIP(ip) {
				return nil, fmt.Errorf("remote image host resolves to a local address")
			}
			return []netip.Addr{ip}, nil
		}
		ips, err := lookup(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("remote image host lookup failed")
		}
		for _, ip := range ips {
			if blockedRemoteIP(ip) {
				return nil, fmt.Errorf("remote image host resolves to a local address")
			}
		}
		return ips, nil
	}
	transport := &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := resolveAndCheck(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			conn, dialErr := dial(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: cfg.Timeout, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many remote image redirects")
		}
		return ValidateRemoteURL(req.URL.String(), cfg)
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", fmt.Errorf("create remote image request: %w", err)
	}
	allowedTypes := strings.Join(cfg.AllowedTypes, ", ")
	req.Header.Set("User-Agent", "TachyonCI/1.0")
	req.Header.Set("Accept", allowedTypes)
	response, err := client.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("fetch remote image: %w", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil && resultErr == nil {
			resultErr = fmt.Errorf("close remote image response: %w", err)
		}
	}()
	if response.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("remote image returned status %d", response.StatusCode)
	}
	mediaType, _, err = mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || !containsFold(cfg.AllowedTypes, mediaType) {
		return nil, "", fmt.Errorf("remote image content type is not allowed")
	}
	data, err = io.ReadAll(io.LimitReader(response.Body, cfg.MaxSize+1))
	if err != nil {
		return nil, "", fmt.Errorf("read remote image: %w", err)
	}
	if int64(len(data)) > cfg.MaxSize {
		return nil, "", fmt.Errorf("remote image exceeds the size limit")
	}
	return data, mediaType, nil
}

func blockedRemoteIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsValid() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

func containsFold(values []string, value string) bool {
	for _, candidate := range values {
		if strings.EqualFold(candidate, value) {
			return true
		}
	}
	return false
}
