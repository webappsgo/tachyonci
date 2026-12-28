package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

type runtimeState struct {
	AgentID       string    `json:"agent_id"`
	Name          string    `json:"name"`
	Server        string    `json:"server"`
	Status        string    `json:"status"`
	StartedAt     time.Time `json:"started_at"`
	LastHeartbeat time.Time `json:"last_heartbeat,omitempty"`
	LastReport    time.Time `json:"last_report,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
}

type Agent struct {
	config                AgentConfig
	configPath            string
	dataDir               string
	state                 runtimeState
	buffer                *healthBuffer
	updateAvailable       *UpdateState
	updateRequired        bool
	updateRequiredVersion string
}

func newAgent(cfg AgentConfig, configPath, dataDir string) (*Agent, error) {
	if dataDir == "" {
		dataDir = paths.DataDir()
	}
	state := runtimeState{Status: "starting", StartedAt: time.Now().UTC()}
	statePath := filepath.Join(dataDir, "agent", "status.json")
	if content, err := os.ReadFile(statePath); err == nil {
		_ = json.Unmarshal(content, &state)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read agent state: %w", err)
	}
	state.Status = "starting"
	if state.StartedAt.IsZero() {
		state.StartedAt = time.Now().UTC()
	}
	return &Agent{config: cfg, configPath: configPath, dataDir: dataDir, state: state,
		buffer: newHealthBuffer(dataDir, cfg.Collection.Buffer)}, nil
}

func (a *Agent) saveState() error {
	content, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(a.dataDir, "agent", "status.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writePrivate(path, append(content, '\n'))
}

func (a *Agent) run(ctx context.Context, registerOnly bool) error {
	var active *APIClient
	var identity AgentIdentity
	servers := a.serverCandidates()
	var connectErr error
	for _, server := range servers {
		client, err := newAPIClient(server, a.config)
		if err == nil {
			var discovery Discovery
			discovery, err = client.discover(ctx)
			if err == nil && discovery.Name != projectName {
				err = fmt.Errorf("autodiscover project name was %q", discovery.Name)
			}
			if err == nil {
				identity, err = client.register(ctx, a.config.Identity)
			}
		}
		if err == nil {
			active, connectErr = client, nil
			a.state.Server = server
			break
		}
		connectErr = err
	}
	if active == nil {
		if connectErr == nil {
			return errors.New("no server URL resolves; set --server, TACHYONCI_AGENT_SERVER_PRIMARY, DOMAIN, server.primary, server.cluster, or a verified OfficialSite")
		}
		return fmt.Errorf("connect to configured servers: %w", connectErr)
	}
	a.state.AgentID, a.state.Name, a.state.Status = identity.ID, identity.Name, "connected"
	a.config.Server.Primary = a.state.Server
	if err := saveAgentConfig(a.configPath, a.config); err != nil {
		return fmt.Errorf("save registered agent configuration: %w", err)
	}
	if err := a.saveState(); err != nil {
		return fmt.Errorf("save agent state: %w", err)
	}
	if registerOnly {
		return nil
	}
	if a.config.Server.Primary != "" {
		if discovery, err := active.discover(ctx); err != nil {
			a.state.LastError = err.Error()
		} else {
			a.applyDiscovery(discovery)
		}
	}
	if err := a.checkUpdate(ctx, active, a.config.Update.Auto, false); err != nil {
		var restart restartRequired
		if errors.As(err, &restart) {
			return err
		}
		a.state.LastError = err.Error()
	}
	return a.monitor(ctx, active)
}

func (a *Agent) runUpdateCommand(ctx context.Context, command string) error {
	if err := a.run(ctx, true); err != nil {
		return err
	}
	client, err := newAPIClient(a.state.Server, a.config)
	if err != nil {
		return err
	}
	install := command == "yes"
	if err := a.checkUpdate(ctx, client, install, false); err != nil {
		return err
	}
	if a.updateAvailable == nil {
		fmt.Println("Agent is up to date")
	} else {
		fmt.Printf("Agent update available: %s\n", a.updateAvailable.Version)
	}
	if a.updateRequired && !install {
		return fmt.Errorf("agent update is required; run --update yes")
	}
	return nil
}

func (a *Agent) applyDiscovery(discovery Discovery) {
	if discovery.Primary != "" {
		if primary, err := normalizeServerURL(discovery.Primary); err == nil {
			a.config.Server.Primary = primary
		}
	}
	if len(discovery.Cluster.Nodes) > 0 {
		servers := make([]string, 0, len(discovery.Cluster.Nodes))
		for _, server := range discovery.Cluster.Nodes {
			if normalized, err := normalizeServerURL(server); err == nil {
				servers = append(servers, normalized)
			}
		}
		a.config.Server.Cluster = servers
	}
	if a.configPath != "" {
		_ = saveAgentConfig(a.configPath, a.config)
	}
}

func (a *Agent) serverCandidates() []string {
	seen := make(map[string]bool)
	servers := make([]string, 0, len(a.config.Server.Cluster)+2)
	candidates := append([]string{a.config.Server.Primary}, a.config.Server.Cluster...)
	candidates = append(candidates, OfficialSite)
	for _, server := range candidates {
		if normalized, err := normalizeServerURL(server); err == nil && !seen[normalized] {
			seen[normalized] = true
			servers = append(servers, normalized)
		}
	}
	return servers
}

func (a *Agent) monitor(ctx context.Context, initial *APIClient) error {
	active := initial
	healthTicker := time.NewTicker(time.Duration(a.config.Health.Interval))
	defer healthTicker.Stop()
	collectTicker := time.NewTicker(time.Duration(a.config.Collection.Interval))
	defer collectTicker.Stop()
	updateTicker := time.NewTicker(time.Duration(a.config.Update.CheckInterval))
	defer updateTicker.Stop()
	reconnectTicker := time.NewTicker(time.Duration(a.config.Server.ReconnectDelay))
	defer reconnectTicker.Stop()
	if err := active.heartbeat(ctx, a.heartbeatPayload()); err != nil {
		if err := a.failover(ctx, &active); err != nil {
			a.state.LastError, a.state.Status = err.Error(), "disconnected"
			_ = a.saveState()
		} else {
			a.state.LastHeartbeat = time.Now().UTC()
		}
	} else {
		a.state.LastHeartbeat = time.Now().UTC()
	}
	_ = a.saveState()
	for {
		select {
		case <-ctx.Done():
			a.state.Status = "stopped"
			_ = a.saveState()
			return nil
		case <-healthTicker.C:
			if active.baseURL != a.config.Server.Primary {
				if err := a.tryPrimary(ctx, &active); err != nil {
					a.state.LastError = err.Error()
				}
			}
			if a.config.Health.Enabled {
				if err := active.heartbeat(ctx, a.heartbeatPayload()); err != nil {
					a.state.LastError = err.Error()
					if failErr := a.failover(ctx, &active); failErr != nil {
						a.state.Status = "disconnected"
					}
				} else {
					a.state.LastHeartbeat = time.Now().UTC()
				}
			}
		case <-collectTicker.C:
			if a.config.Collection.Enabled && !a.updateRequired {
				entry := a.health()
				if err := a.buffer.append(entry); err != nil {
					a.state.LastError = err.Error()
				} else if err := a.flushBuffer(ctx, active); err != nil {
					a.state.LastError = err.Error()
					if failErr := a.failover(ctx, &active); failErr != nil {
						a.state.Status = "disconnected"
					}
				} else {
					a.state.LastReport = time.Now().UTC()
					a.state.Status, a.state.LastError = "connected", ""
				}
			}
		case <-updateTicker.C:
			if err := a.checkUpdate(ctx, active, a.config.Update.Auto, false); err != nil {
				var restart restartRequired
				if errors.As(err, &restart) {
					return err
				}
				a.state.LastError = err.Error()
			}
		case <-reconnectTicker.C:
			if a.state.Status != "connected" {
				if err := a.failover(ctx, &active); err != nil {
					a.state.LastError = err.Error()
				}
			}
		}
		_ = a.saveState()
	}
}

func (a *Agent) flushBuffer(ctx context.Context, client *APIClient) error {
	flushCtx, cancel := context.WithTimeout(ctx, time.Duration(a.config.Server.Timeout))
	defer cancel()
	entries, err := a.buffer.pending()
	if err != nil {
		return err
	}
	limit := a.config.Collection.Batch
	if limit < 1 {
		limit = 1
	}
	for len(entries) > 0 {
		batch := entries
		if len(batch) > limit {
			batch = batch[:limit]
		}
		samples := make([]AgentReportSample, 0, len(batch))
		for _, entry := range batch {
			samples = append(samples, agentReportSample(entry))
		}
		if err := client.report(flushCtx, samples); err != nil {
			return err
		}
		if err := a.buffer.removeFirst(len(batch)); err != nil {
			return err
		}
		last := batch[len(batch)-1]
		a.state.LastReport = last.Metrics.CollectedAt
		if a.state.LastReport.IsZero() {
			a.state.LastReport = last.CheckedAt
		}
		entries = entries[len(batch):]
	}
	return nil
}

func (a *Agent) failover(ctx context.Context, active **APIClient) error {
	var lastErr error
	for attempt := 0; attempt <= a.config.Server.Retry; attempt++ {
		for _, server := range a.serverCandidates() {
			client, err := newAPIClient(server, a.config)
			var identity AgentIdentity
			if err == nil {
				identity, err = client.register(ctx, a.config.Identity)
			}
			if err == nil {
				*active = client
				a.state.AgentID, a.state.Name = identity.ID, identity.Name
				a.state.Server, a.state.Status = server, "connected"
				if discovery, discoverErr := client.discover(ctx); discoverErr == nil {
					a.applyDiscovery(discovery)
				}
				if updateErr := a.checkUpdate(ctx, client, a.config.Update.Auto, false); updateErr != nil {
					var restart restartRequired
					if errors.As(updateErr, &restart) {
						return updateErr
					}
					a.state.LastError = updateErr.Error()
				}
				return nil
			}
			lastErr = err
		}
		if attempt < a.config.Server.Retry {
			timer := time.NewTimer(time.Duration(a.config.Server.RetryDelay))
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no configured servers available")
	}
	return lastErr
}

func (a *Agent) tryPrimary(ctx context.Context, active **APIClient) error {
	primary, err := normalizeServerURL(a.config.Server.Primary)
	if err != nil || primary == (*active).baseURL {
		return err
	}
	client, err := newAPIClient(primary, a.config)
	if err != nil {
		return err
	}
	identity, err := client.register(ctx, a.config.Identity)
	if err != nil {
		return err
	}
	if discovery, err := client.discover(ctx); err == nil {
		a.applyDiscovery(discovery)
	}
	if err := a.checkUpdate(ctx, client, a.config.Update.Auto, false); err != nil {
		var restart restartRequired
		if errors.As(err, &restart) {
			return err
		}
		a.state.LastError = err.Error()
	}
	*active = client
	a.state.AgentID, a.state.Name = identity.ID, identity.Name
	a.state.Server, a.state.Status = primary, "connected"
	return nil
}

func (a *Agent) health() AgentHealth {
	metrics := collectHostMetrics()
	return AgentHealth{
		AgentID: a.state.AgentID, Name: a.config.Identity.DisplayName, Status: a.state.Status,
		Version: config.Version(), OS: runtimeGOOS(), Arch: runtimeGOARCH(), Hostname: a.config.Identity.Hostname,
		StartedAt: a.state.StartedAt, CheckedAt: time.Now().UTC(), Update: a.updateAvailable, UpdateRequired: a.updateRequired,
		Metrics: metrics,
	}
}

func (a *Agent) heartbeatPayload() AgentHeartbeat {
	uptime := int64(time.Since(a.state.StartedAt).Seconds())
	if uptime < 0 {
		uptime = 0
	}
	interval := int64(time.Duration(a.config.Collection.Interval) / time.Second)
	updateAvailable := ""
	if a.updateAvailable != nil {
		updateAvailable = a.updateAvailable.Version
	}
	return AgentHeartbeat{
		UptimeSeconds: uptime, IntervalSeconds: interval, Version: config.Version(),
		UpdateAvailable: updateAvailable, UpdateRequired: a.updateRequiredVersion,
	}
}

func agentReportSample(health AgentHealth) AgentReportSample {
	metrics := health.Metrics
	recordedAt := metrics.CollectedAt
	if recordedAt.IsZero() {
		recordedAt = health.CheckedAt
	}
	return AgentReportSample{
		RecordedAt: recordedAt.UTC().Format(time.RFC3339Nano),
		CPUPercent: metrics.CPUPercent, MemoryPercent: metrics.MemoryPercent,
		MemoryUsedBytes: metrics.MemoryUsedBytes, MemoryTotal: metrics.MemoryTotalBytes,
		DiskPercent: metrics.DiskPercent, DiskUsedBytes: metrics.DiskUsedBytes,
		DiskTotal: metrics.DiskTotalBytes, NetworkRXBytes: metrics.NetworkRXBytes,
		NetworkTXBytes: metrics.NetworkTXBytes, Load1: metrics.Load1, Load5: metrics.Load5,
		Load15: metrics.Load15, CustomMetrics: metrics.Custom,
	}
}
