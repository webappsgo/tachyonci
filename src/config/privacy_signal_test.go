package config

import "testing"

func TestPrivacySignalConfigurationDefaultsAndOverrides(t *testing.T) {
	defaults, err := buildServerConfig(fileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if !defaults.HonorSecGPC || defaults.HonorDNT {
		t.Fatalf("privacy signal defaults = Sec-GPC:%t DNT:%t, want true/false", defaults.HonorSecGPC, defaults.HonorDNT)
	}
	configured, err := buildServerConfig(fileConfig{Web: fileWeb{Headers: fileWebHeaders{HonorSecGPC: boolValue(false), HonorDNT: true}}})
	if err != nil {
		t.Fatal(err)
	}
	if configured.HonorSecGPC || !configured.HonorDNT {
		t.Fatalf("privacy signal overrides = Sec-GPC:%t DNT:%t, want false/true", configured.HonorSecGPC, configured.HonorDNT)
	}
}
