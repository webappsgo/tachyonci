package server

import (
	overlayi2p "github.com/webappsgo/tachyonci/src/i2p"
	overlaytor "github.com/webappsgo/tachyonci/src/tor"
)

func torHealth(status overlaytor.Status, expose bool) (HealthTor, string) {
	disabled := HealthTor{State: "disabled", Status: "disabled"}
	active := status.BinaryFound || status.State == "starting" || status.State == "connected" || status.State == "running" || status.State == "healthy"
	if !active {
		return disabled, ""
	}
	switch status.State {
	case "starting":
		return HealthTor{Enabled: true, State: "starting", Status: "starting"}, "ok"
	case "connected", "running", "healthy":
		result := HealthTor{Enabled: true, Running: true, State: "running", Status: "healthy"}
		if expose {
			result.Hostname = status.OnionAddress
		}
		return result, "ok"
	case "unavailable", "error":
		return HealthTor{Enabled: true, State: "error", Status: "unavailable"}, "degraded"
	default:
		if status.BinaryFound {
			return HealthTor{Enabled: true, State: "error", Status: "unavailable"}, "degraded"
		}
		return disabled, ""
	}
}

func i2pHealth(status overlayi2p.Status, expose bool) (HealthI2P, string) {
	disabled := HealthI2P{State: "disabled", Status: "disabled", Provider: "none"}
	switch status.State {
	case "disabled":
		return disabled, ""
	case "no_provider":
		return HealthI2P{State: "no_provider", Status: "disabled", Provider: "none"}, ""
	case "starting", "building":
		return HealthI2P{Enabled: true, State: status.State, Status: "starting", Provider: status.Provider}, "ok"
	case "running", "healthy":
		result := HealthI2P{Enabled: true, Running: true, State: "running", Status: "healthy", Provider: status.Provider}
		if expose {
			result.Hostname = status.Address
		}
		return result, "ok"
	case "error", "unavailable":
		provider := status.Provider
		if provider == "" {
			provider = "none"
		}
		return HealthI2P{Enabled: true, State: "error", Status: "unavailable", Provider: provider}, "degraded"
	default:
		return disabled, ""
	}
}
