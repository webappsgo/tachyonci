package app

import (
	"net/netip"
	"testing"
)

func TestResolveStartupHostnamePrecedence(t *testing.T) {
	tests := []struct {
		name        string
		domain      string
		system      string
		hostname    string
		addresses   []netip.Addr
		want        string
		wantInvalid bool
	}{
		{
			name:   "DOMAIN precedes system and environment hostnames",
			domain: "ci.example.com,secondary.example.net", system: "system.example.org",
			hostname: "container.example.io", want: "ci.example.com",
		},
		{
			name:   "Unicode DOMAIN is normalized to ASCII",
			domain: "bücher.example.com", want: "xn--bcher-kva.example.com",
		},
		{
			name:   "system hostname precedes HOSTNAME",
			system: "system.example.com", hostname: "container.example.net", want: "system.example.com",
		},
		{
			name:   "invalid HOSTNAME is reported when system hostname wins",
			system: "system.example.com", hostname: "bad.i2p", want: "system.example.com", wantInvalid: true,
		},
		{
			name:   "invalid DOMAIN falls through to HOSTNAME",
			domain: "bad.onion", hostname: "container.example.com", want: "container.example.com", wantInvalid: true,
		},
		{
			name:   "invalid DOMAIN falls through to system hostname",
			domain: "bad.i2p", system: "system.example.com", hostname: "container.example.net",
			want: "system.example.com", wantInvalid: true,
		},
		{
			name:     "invalid HOSTNAME falls through to public address",
			hostname: "bad.exit", addresses: []netip.Addr{netip.MustParseAddr("8.8.8.8")},
			want: "8.8.8.8", wantInvalid: true,
		},
		{
			name:   "invalid environment values with system hostname fall through",
			domain: "bad host", system: "system.example.com", hostname: "bad.i2p",
			want: "system.example.com", wantInvalid: true,
		},
		{
			name: "unresolved host remains empty",
			want: "",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, invalid := resolveStartupHostname(test.domain, test.system, test.hostname, false, test.addresses)
			if got != test.want || invalid != test.wantInvalid {
				t.Fatalf("resolveStartupHostname() = (%q, %t), want (%q, %t)", got, invalid, test.want, test.wantInvalid)
			}
		})
	}
}

func TestResolveStartupHostnameSkipsInvalidDomainEntries(t *testing.T) {
	got, invalid := resolveStartupHostname("bad.onion, ci.example.com", "", "", false, nil)
	if got != "ci.example.com" || !invalid {
		t.Fatalf("resolveStartupHostname() = (%q, %t), want (ci.example.com, true)", got, invalid)
	}
}

func TestStartupHostnameValidationDependsOnMode(t *testing.T) {
	tests := []struct {
		host        string
		development bool
		want        bool
	}{
		{host: "ci.example.com", development: false, want: true},
		{host: "ci.example.com", development: true, want: true},
		{host: "build.local", development: true, want: true},
		{host: "build.local", development: false, want: false},
		{host: "tachyonci", development: true, want: true},
		{host: "tachyonci", development: false, want: false},
		{host: "co.uk", development: true, want: false},
		{host: "ci.example.onion", development: true, want: false},
		{host: "ci.example.i2p", development: false, want: false},
		{host: "ci.example.exit", development: true, want: false},
		{host: "bad host", development: true, want: false},
		{host: "bad_host.example.com", development: false, want: false},
	}
	for _, test := range tests {
		t.Run(test.host+map[bool]string{true: "/development", false: "/production"}[test.development], func(t *testing.T) {
			if got := validStartupHostname(test.host, test.development); got != test.want {
				t.Fatalf("validStartupHostname(%q, %t) = %t, want %t", test.host, test.development, got, test.want)
			}
		})
	}
}

func TestResolveStartupHostnamePrefersPublicIPv6BeforeIPv4(t *testing.T) {
	addresses := []netip.Addr{
		netip.MustParseAddr("8.8.8.8"),
		netip.MustParseAddr("2606:4700:4700::1111"),
		netip.MustParseAddr("2001:4860:4860::8888"),
		netip.MustParseAddr("192.168.1.2"),
		netip.MustParseAddr("fd00::1"),
		netip.MustParseAddr("fe80::1"),
		netip.MustParseAddr("::1"),
	}
	got, invalid := resolveStartupHostname("", "", "", false, addresses)
	if got != "2001:4860:4860::8888" || invalid {
		t.Fatalf("resolveStartupHostname() = (%q, %t), want (2001:4860:4860::8888, false)", got, invalid)
	}
}
