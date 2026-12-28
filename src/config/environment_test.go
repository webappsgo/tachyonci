package config

import (
	"os"
	"testing"
)

func TestEnvironmentPrefersCanonicalNameAndSupportsLegacyProjectPrefix(t *testing.T) {
	canonical := "TACHYONCI_ENVIRONMENT_TEST"
	legacy := "CASCI_ENVIRONMENT_TEST"
	t.Setenv(canonical, "current")
	t.Setenv(legacy, "legacy")
	if got := Environment(canonical); got != "current" {
		t.Fatalf("Environment(%q) = %q, want canonical value", canonical, got)
	}
	t.Setenv(canonical, "")
	if got := Environment(canonical); got != "" {
		t.Fatalf("Environment(%q) = %q, want explicit empty value", canonical, got)
	}

	previous, existed := os.LookupEnv(canonical)
	if err := os.Unsetenv(canonical); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(canonical, previous)
		} else {
			_ = os.Unsetenv(canonical)
		}
	})
	if got := Environment(canonical); got != "legacy" {
		t.Fatalf("Environment(%q) = %q, want legacy value", canonical, got)
	}
}

func TestInitOnlyEnvironmentSeedsOnlyFirstRun(t *testing.T) {
	setInitOnlyTestEnvironment(t)
	firstRun := fileConfig{FirstRun: true}
	if _, err := applyInitOnlyEnv(&firstRun); err != nil {
		t.Fatal(err)
	}
	if firstRun.Server.Branding.Title != "Example TachyonCI" {
		t.Errorf("first-run title = %q", firstRun.Server.Branding.Title)
	}
	if firstRun.Server.Branding.Tagline != "Builds for teams" {
		t.Errorf("first-run tagline = %#v", firstRun.Server.Branding.Tagline)
	}
	// trufflehog:ignore
	if firstRun.Server.Database.URL != "postgres://user:secret@example.test/tachyonci" { // trufflehog:ignore
		t.Errorf("first-run database URL = %q", firstRun.Server.Database.URL)
	}
	if firstRun.Notify.Email.SMTPHost != "mail.example.test" || firstRun.Notify.Email.SMTPPassword != "mail-secret" {
		t.Errorf("first-run SMTP settings = %+v", firstRun.Notify.Email)
	}
	if firstRun.Server.I2P.Enabled == nil || *firstRun.Server.I2P.Enabled {
		t.Errorf("first-run I2P setting = %v, want false", firstRun.Server.I2P.Enabled)
	}

	existing := fileConfig{
		Server: fileServer{
			Branding: fileBranding{Title: "Saved name", Tagline: "Saved tagline"},
			Database: fileDatabase{URL: "sqlite:///saved.db"},
		},
		Notify: fileNotify{Email: fileNotifyEmail{
			SMTPHost: "saved-mail.example.test", SMTPPassword: "saved-secret",
		}},
	}
	if _, err := applyInitOnlyEnv(&existing); err != nil {
		t.Fatal(err)
	}
	if existing.Server.Branding.Title != "Saved name" || existing.Server.Branding.Tagline != "Saved tagline" {
		t.Errorf("existing branding was changed: %+v", existing.Server.Branding)
	}
	if existing.Server.Database.URL != "sqlite:///saved.db" {
		t.Errorf("existing database URL was changed: %q", existing.Server.Database.URL)
	}
	if existing.Notify.Email.SMTPHost != "saved-mail.example.test" || existing.Notify.Email.SMTPPassword != "saved-secret" {
		t.Errorf("existing SMTP settings were changed: %+v", existing.Notify.Email)
	}
	if existing.Server.I2P.Enabled != nil {
		t.Errorf("existing I2P setting was unexpectedly seeded: %v", existing.Server.I2P.Enabled)
	}
}

func setInitOnlyTestEnvironment(t *testing.T) {
	t.Helper()
	t.Setenv("APPLICATION_NAME", "Example TachyonCI")
	t.Setenv("APPLICATION_TAGLINE", "Builds for teams")
	// trufflehog:ignore
	t.Setenv("DATABASE_URL", "postgres://user:secret@example.test/tachyonci") // trufflehog:ignore
	t.Setenv("DATABASE_DRIVER", "postgres")
	t.Setenv("SMTP_HOST", "mail.example.test")
	t.Setenv("SMTP_PASSWORD", "mail-secret")
	t.Setenv("I2P_ENABLED", "false")
}
