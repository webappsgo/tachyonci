package server

import (
	"time"

	"github.com/webappsgo/tachyonci/src/graphql"
)

func graphQLHealthResponse(response HealthResponse) *graphql.HealthStatus {
	result := &graphql.HealthStatus{
		Status: response.Status,
		Project: &graphql.HealthProject{
			Name: response.Project.Name, Tagline: response.Project.Tagline, Description: response.Project.Description,
		},
		PendingRestart:  response.PendingRestart,
		RestartReason:   append([]string(nil), response.RestartReason...),
		DegradedReasons: append([]string(nil), response.DegradedReasons...),
		Version:         response.Version,
		PublicIps: &graphql.HealthPublicIPs{
			Ipv4: response.PublicIPs.IPv4, Ipv6: response.PublicIPs.IPv6,
		},
		GoVersion: response.GoVersion,
		Build: &graphql.HealthBuild{
			Commit: response.Build.Commit, Date: response.Build.Date,
		},
		Uptime: response.Uptime, Mode: response.Mode,
		Timestamp: response.Timestamp.Format(time.RFC3339Nano),
		Cluster: &graphql.HealthCluster{
			Enabled:   response.Cluster.Enabled,
			Status:    optionalGraphQLString(response.Cluster.Status),
			Primary:   optionalGraphQLString(response.Cluster.Primary),
			Nodes:     append([]string(nil), response.Cluster.Nodes...),
			NodeCount: optionalGraphQLInt(response.Cluster.NodeCount),
			Role:      optionalGraphQLString(response.Cluster.Role),
		},
		Features: &graphql.HealthFeatures{
			Tor: &graphql.HealthTor{
				Enabled: response.Features.Tor.Enabled, Running: response.Features.Tor.Running,
				State: response.Features.Tor.State, Status: response.Features.Tor.Status,
				Hostname: response.Features.Tor.Hostname,
			},
			I2p: &graphql.HealthI2p{
				Enabled: response.Features.I2P.Enabled, Running: response.Features.I2P.Running,
				State: response.Features.I2P.State, Status: response.Features.I2P.Status,
				Hostname: response.Features.I2P.Hostname, Provider: response.Features.I2P.Provider,
			},
			Geoip:     response.Features.GeoIP,
			Cache:     &graphql.HealthFallback{Fallback: response.Features.Cache.Fallback},
			MultiUser: response.Features.MultiUser, Organizations: response.Features.Orgs,
		},
		Checks: []*graphql.HealthCheckEntry{},
		Stats:  []*graphql.HealthStatEntry{},
	}
	if response.Maintenance != nil {
		maintenance := response.Maintenance
		result.Maintenance = &graphql.HealthMaintenance{
			Reason: maintenance.Reason, Message: maintenance.Message, Since: maintenance.Since.Format(time.RFC3339Nano),
			SelfHealing: &graphql.HealthSelfHealing{
				Enabled: maintenance.SelfHealing.Enabled, Exhausted: maintenance.SelfHealing.Exhausted,
				Attempts:    maintenance.SelfHealing.Attempts,
				LastAttempt: optionalGraphQLTime(maintenance.SelfHealing.LastAttempt),
				NextAttempt: optionalGraphQLTime(maintenance.SelfHealing.NextAttempt),
			},
		}
	}
	if response.PublicIPs.LastChecked != nil {
		lastChecked := response.PublicIPs.LastChecked.Format(time.RFC3339Nano)
		result.PublicIps.LastChecked = &lastChecked
	}
	if response.Features.Database != nil {
		result.Features.Database = &graphql.HealthFallback{Fallback: response.Features.Database.Fallback}
	}
	addCheck := func(name, status, message string) {
		result.Checks = append(result.Checks, &graphql.HealthCheckEntry{Name: name, Status: status, Message: message})
	}
	for _, check := range []struct{ name, status string }{
		{"database", response.Checks.Database}, {"cache", response.Checks.Cache},
		{"disk", response.Checks.Disk}, {"scheduler", response.Checks.Scheduler},
	} {
		addCheck(check.name, check.status, "")
	}
	for _, check := range []struct{ name, status string }{
		{"cluster", response.Checks.Cluster}, {"tor", response.Checks.Tor}, {"i2p", response.Checks.I2P},
	} {
		if check.status != "" {
			addCheck(check.name, check.status, "")
		}
	}
	for _, dataset := range response.Checks.Datasets {
		addCheck(dataset.Key, dataset.Status, dataset.Label)
	}
	result.Stats = append(result.Stats,
		&graphql.HealthStatEntry{Name: "requests_total", Value: response.Stats.RequestsTotal},
		&graphql.HealthStatEntry{Name: "requests_24h", Value: response.Stats.Requests24h},
		&graphql.HealthStatEntry{Name: "active_connections", Value: int64(response.Stats.ActiveConns)},
	)
	return result
}

func optionalGraphQLTime(value *time.Time) *string {
	if value == nil {
		return nil
	}
	formatted := value.UTC().Format(time.RFC3339Nano)
	return &formatted
}

func optionalGraphQLString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func optionalGraphQLInt(value int) *int {
	if value == 0 {
		return nil
	}
	return &value
}
