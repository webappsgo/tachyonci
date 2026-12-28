package server

import (
	"encoding/json"
	"strings"
	"testing"

	overlayi2p "github.com/webappsgo/tachyonci/src/i2p"
	overlaytor "github.com/webappsgo/tachyonci/src/tor"
)

func TestTorHealthContract(t *testing.T) {
	tests := []struct {
		name   string
		status overlaytor.Status
		expose bool
		want   HealthTor
		check  string
	}{
		{name: "binary missing", status: overlaytor.Status{State: "disabled"}, want: HealthTor{State: "disabled", Status: "disabled"}},
		{name: "binary discovery pending", status: overlaytor.Status{State: "unavailable"}, want: HealthTor{State: "disabled", Status: "disabled"}},
		{name: "starting", status: overlaytor.Status{State: "starting", BinaryFound: true}, want: HealthTor{Enabled: true, State: "starting", Status: "starting"}, check: "ok"},
		{name: "healthy address hidden", status: overlaytor.Status{State: "connected", BinaryFound: true, OnionAddress: "example.onion"}, want: HealthTor{Enabled: true, Running: true, State: "running", Status: "healthy"}, check: "ok"},
		{name: "healthy address exposed", status: overlaytor.Status{State: "connected", BinaryFound: true, OnionAddress: "example.onion"}, expose: true, want: HealthTor{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: "example.onion"}, check: "ok"},
		{name: "failure hides detail", status: overlaytor.Status{State: "unavailable", BinaryFound: true, Error: "/secret/path: control failed"}, want: HealthTor{Enabled: true, State: "error", Status: "unavailable"}, check: "degraded"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, check := torHealth(test.status, test.expose)
			if got != test.want || check != test.check {
				t.Fatalf("torHealth() = %#v, %q; want %#v, %q", got, check, test.want, test.check)
			}
			encoded, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(encoded), "secret") || strings.Contains(string(encoded), "path") || strings.Contains(string(encoded), "control failed") {
				t.Fatalf("Tor error detail leaked into health JSON: %s", encoded)
			}
		})
	}
}

func TestI2PHealthContract(t *testing.T) {
	tests := []struct {
		name   string
		status overlayi2p.Status
		expose bool
		want   HealthI2P
		check  string
	}{
		{name: "disabled", status: overlayi2p.Status{State: "disabled"}, want: HealthI2P{State: "disabled", Status: "disabled", Provider: "none"}},
		{name: "no provider", status: overlayi2p.Status{State: "no_provider"}, want: HealthI2P{State: "no_provider", Status: "disabled", Provider: "none"}},
		{name: "starting", status: overlayi2p.Status{State: "starting", Provider: "i2pd"}, want: HealthI2P{Enabled: true, State: "starting", Status: "starting", Provider: "i2pd"}, check: "ok"},
		{name: "building", status: overlayi2p.Status{State: "building", Provider: "sam"}, want: HealthI2P{Enabled: true, State: "building", Status: "starting", Provider: "sam"}, check: "ok"},
		{name: "healthy address hidden", status: overlayi2p.Status{State: "running", Provider: "i2pd", Address: "example.b32.i2p"}, want: HealthI2P{Enabled: true, Running: true, State: "running", Status: "healthy", Provider: "i2pd"}, check: "ok"},
		{name: "healthy address exposed", status: overlayi2p.Status{State: "running", Provider: "sam", Address: "example.b32.i2p"}, expose: true, want: HealthI2P{Enabled: true, Running: true, State: "running", Status: "healthy", Hostname: "example.b32.i2p", Provider: "sam"}, check: "ok"},
		{name: "failure", status: overlayi2p.Status{State: "error", Provider: "sam"}, want: HealthI2P{Enabled: true, State: "error", Status: "unavailable", Provider: "sam"}, check: "degraded"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, check := i2pHealth(test.status, test.expose)
			if got != test.want || check != test.check {
				t.Fatalf("i2pHealth() = %#v, %q; want %#v, %q", got, check, test.want, test.check)
			}
		})
	}
}
