package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAgentEnvironmentPrecedenceUsesDocumentedOverrides(t *testing.T) {
	dir := t.TempDir()
	configuredToken := "adm_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	contents := "server:\n  primary: https://configured.example.test\nauth:\n  token: " + configuredToken + "\nidentity:\n  hostname: configured-host\ncollection:\n  interval: 45s\nmode: production\n"
	if err := os.WriteFile(filepath.Join(dir, "agent.yml"), []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TACHYONCI_AGENT_SERVER_PRIMARY", "https://environment.example.test")
	t.Setenv("TACHYONCI_AGENT_TOKEN", "adm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	t.Setenv("CASCI_AGENT_TOKEN", "adm_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC")
	t.Setenv("TACHYONCI_AGENT_HOSTNAME", "environment-host")
	t.Setenv("TACHYONCI_AGENT_COLLECTION_INTERVAL", "5s")
	t.Setenv("TACHYONCI_AGENT_MODE", "development")
	config, _, err := loadAgentConfig(ConfigOverrides{ConfigDir: dir})
	if err != nil {
		t.Fatalf("loadAgentConfig() error = %v", err)
	}
	if config.Server.Primary != "https://environment.example.test" || config.Auth.Token != "adm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" || config.Identity.Hostname != "environment-host" {
		t.Fatalf("agent ignored documented environment values: %+v", config)
	}
	if time.Duration(config.Collection.Interval) != 5*time.Second || config.Mode != "production" {
		t.Fatalf("agent runtime settings did not follow documented environment rules: %+v", config)
	}
}

func TestAgentDomainAndTokenFallbackEnvironment(t *testing.T) {
	t.Setenv("TACHYONCI_AGENT_SERVER_PRIMARY", "")
	t.Setenv("TACHYONCI_AGENT_TOKEN", "")
	t.Setenv("DOMAIN", "agent.example.test")
	t.Setenv("PORT", "8080")
	t.Setenv("TOKEN", "fallback-token")
	cfg := defaultAgentConfig()
	if err := applyAgentEnvironment(&cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Primary != "https://agent.example.test:8080" || cfg.Auth.Token != "fallback-token" {
		t.Fatalf("generic environment fallbacks = server %q, token %q", cfg.Server.Primary, cfg.Auth.Token)
	}
}
