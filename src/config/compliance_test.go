package config

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestComplianceStandardPersistsAndPreservesPrivacyValues(t *testing.T) {
	directory := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", directory)
	path := filepath.Join(directory, "server.d", "privacy.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "server:\n  privacy:\n    data:\n      sold: true\n  tracking:\n    type: google\n"
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetComplianceStandard("gdpr", true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored fileConfig
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	sold := privacyField(stored.Server.Privacy.Data, "server.privacy.data.sold")
	if stored.Server.Compliance["gdpr"] != true || sold.Tag != "!!bool" || sold.Value != "true" || stored.Server.Tracking.Type != "google" {
		t.Fatalf("persisted settings did not preserve existing values: %+v", stored.Server)
	}
	if err := SetComplianceStandard("unknown", true); err == nil {
		t.Fatal("unsupported standard persisted")
	}
}
