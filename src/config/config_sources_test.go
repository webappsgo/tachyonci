package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveAdminServerSettingsUpdatesEffectiveSourcesAndPIDKey(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("PORT", "")
	t.Setenv("MODE", "")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(mainPath, []byte("server:\n  mode: production\n  address: '[::]'\n  fqdn: example.test\n  pidfile: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(configDir, "server.d", "10-listener.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  port: '64000'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveAdminServerSettings(map[string]any{
		"server.port": "64001", "server.mode": "debug", "server.fqdn": "ci.example.test",
		"server.address": "127.0.0.1", "server.daemonize": true, "server.pid": false,
	}); err != nil {
		t.Fatalf("SaveAdminServerSettings() error = %v", err)
	}
	dropIn, err := os.ReadFile(dropInPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dropIn), "64001") {
		t.Fatalf("effective port source was not updated: %s", dropIn)
	}
	main, err := os.ReadFile(mainPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"mode: debug", "address: 127.0.0.1", "fqdn: ci.example.test", "daemonize: true", "pidfile: false"} {
		if !strings.Contains(string(main), expected) {
			t.Errorf("main config does not contain %q: %s", expected, main)
		}
	}
	if strings.Contains(string(main), "port: '64001'") {
		t.Fatalf("overridden port was written to the wrong source: %s", main)
	}

	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.Server.Port != 64001 || loaded.Server.Mode != "debug" || loaded.Server.Domain != "ci.example.test" || loaded.Server.Host != "127.0.0.1" || loaded.Server.PIDFileEnabled {
		t.Fatalf("loaded server settings = %+v", loaded.Server)
	}
}

func TestSaveAdminServerSettingsRejectsInvalidValues(t *testing.T) {
	for _, values := range []map[string]any{
		{"server.port": "0"},
		{"server.mode": "invalid"},
		{"server.address": ""},
		{"server.fqdn": "bad host"},
		{"server.daemonize": "true"},
		{"server.unknown": true},
	} {
		if err := SaveAdminServerSettings(values); err == nil {
			t.Errorf("SaveAdminServerSettings(%v) succeeded", values)
		}
	}
}
