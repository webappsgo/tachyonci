package config

import "testing"

func TestBuildServerConfigReadsPublicOriginFromConfiguration(t *testing.T) {
	t.Setenv("PUBLIC_ORIGIN", "https://environment.example")
	settings, err := buildServerConfig(fileConfig{Server: fileServer{PublicOrigin: "https://configured.example"}})
	if err != nil || settings.PublicOrigin != "https://configured.example" {
		t.Fatalf("configured public origin = %q, error = %v", settings.PublicOrigin, err)
	}
}
