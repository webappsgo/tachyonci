package config

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/blocklist"
	"github.com/webappsgo/tachyonci/src/paths"
	"gopkg.in/yaml.v3"
)

func TestBuildInfoAndTLSVersion(t *testing.T) {
	oldVersion, oldCommitID, oldBuildEpoch := Version(), CommitID(), BuildEpoch()
	t.Cleanup(func() { SetBuildInfo(oldVersion, oldCommitID, oldBuildEpoch) })
	SetBuildInfo("test-version", "abc1234", "1700000000")
	if Version() != "test-version" || CommitID() != "abc1234" || BuildEpoch() != "1700000000" {
		t.Fatalf("build info = %q, %q, %q", Version(), CommitID(), BuildEpoch())
	}
	SetBuildInfo("", "", "")
	if Version() != "test-version" || CommitID() != "abc1234" || BuildEpoch() != "1700000000" {
		t.Fatal("empty build info unexpectedly replaced populated values")
	}

	for _, test := range []struct {
		name string
		want uint16
	}{
		{name: "TLS1.3", want: tls.VersionTLS13},
		{name: "tls v1.3", want: tls.VersionTLS13},
		{name: "1.3", want: tls.VersionTLS13},
		{name: "TLS1.2", want: tls.VersionTLS12},
		{name: "invalid", want: tls.VersionTLS12},
	} {
		if got := TLSVersion(test.name); got != test.want {
			t.Errorf("TLSVersion(%q) = %d, want %d", test.name, got, test.want)
		}
	}
}

func TestDefaultI2PConfigDoesNotOptIntoExternalSAM(t *testing.T) {
	if got := DefaultI2PConfig().SAMAddress; got != "" {
		t.Fatalf("default i2p.sam_address = %q, want empty", got)
	}
}

func TestTorEnabledDefaultsTrueAndCanBeDisabled(t *testing.T) {
	if defaults := DefaultTorConfig(); !defaults.Enabled {
		t.Fatal("Tor must be enabled by default")
	}
	disabled := false
	if loaded := buildTorConfig(fileTor{Enabled: &disabled}); loaded.Enabled {
		t.Fatal("explicit tor.enabled=false was ignored")
	}
}

func TestBuildI2PConfigAllowsEmptySAMAddress(t *testing.T) {
	oldOutput := log.Writer()
	var output bytes.Buffer
	log.SetOutput(&output)
	t.Cleanup(func() { log.SetOutput(oldOutput) })

	got := buildI2PConfig(fileI2P{})
	if got.SAMAddress != "" {
		t.Fatalf("default i2p.sam_address = %q, want empty", got.SAMAddress)
	}
	if strings.Contains(output.String(), "invalid server.i2p.sam_address") {
		t.Fatalf("empty SAM address was treated as invalid: %s", output.String())
	}
}

func TestTrivyContainerScanningDefaultsDisabled(t *testing.T) {
	defaults, err := buildDataConfig(fileData{})
	if err != nil {
		t.Fatalf("buildDataConfig() error = %v", err)
	}
	if defaults.Trivy.Enabled {
		t.Fatal("Trivy container scanning is enabled by default")
	}
	enabled := true
	configured, err := buildDataConfig(fileData{Trivy: fileTrivyData{Enabled: &enabled}})
	if err != nil {
		t.Fatalf("buildDataConfig(configured) error = %v", err)
	}
	if !configured.Trivy.Enabled {
		t.Fatal("explicit Trivy container-scanning enablement was ignored")
	}
}

func TestSaveSMTPSettingsUsesCanonicalPathsAndEncryptedSecret(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	if err := SaveSMTPSettings(SMTPSettings{Host: "relay.example.test", Port: 587, Username: "mailer", Password: "private-pass", TLS: "auto", FromName: "TachyonCI", FromEmail: "no-reply@example.test"}, key); err != nil {
		t.Fatal(err)
	}
	configData, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(configData, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Notify.Email.SMTPHost != "relay.example.test" || saved.Notify.Email.SMTPPort != 587 || saved.Notify.Email.SMTPUsername != "mailer" || saved.Notify.Email.SMTPTLS != "auto" || saved.Notify.Email.FromName != "TachyonCI" || saved.Notify.Email.FromEmail != "no-reply@example.test" || saved.Notify.Email.SMTPPassword != "" {
		t.Fatalf("canonical SMTP config = %+v", saved.Notify.Email)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(secretData), "private-pass") || !strings.Contains(string(secretData), "notify:") || !strings.Contains(string(secretData), "enc:v1:") {
		t.Fatalf("SMTP secret was not stored encrypted at canonical path")
	}
	if err := SaveDetectedSMTP("relay.local", 25); err != nil {
		t.Fatal(err)
	}
	afterDetected, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(configData, afterDetected) {
		t.Fatal("detected SMTP endpoint changed persisted configuration")
	}
}

func TestLocalizedBrandingTextUsesEnglishFallbackAndKeepsSupportedTranslations(t *testing.T) {
	text, translations := localizedBrandingText(map[string]any{"en": "Build securely", "fr": "Construire en sécurité"}, "server.branding.tagline")
	if text != "Build securely" || translations["fr"] != "Construire en sécurité" || len(translations) != 2 {
		t.Fatalf("localized branding text = %q, %#v", text, translations)
	}
	text, translations = localizedBrandingText("One tagline", "server.branding.tagline")
	if text != "One tagline" || len(translations) != 0 {
		t.Fatalf("plain branding text = %q, %#v", text, translations)
	}
}

func TestSchedulerDefaultsMigrateLegacyUserDataTask(t *testing.T) {
	enabled := false
	scheduler := fileScheduler{Tasks: map[string]fileSchedulerTask{
		"user_data_requests": {Schedule: "@every 2m", Enabled: &enabled},
	}}
	if !applySchedulerDefaults(&scheduler) {
		t.Fatal("scheduler defaults did not report the legacy task migration")
	}
	worker, ok := scheduler.Tasks["privacy_request_worker"]
	if !ok || worker.Schedule != "@every 2m" || worker.Enabled == nil || *worker.Enabled {
		t.Fatalf("migrated privacy request worker = %+v", worker)
	}
	if _, ok := scheduler.Tasks["user_data_requests"]; ok {
		t.Fatal("legacy user_data_requests task remains after migration")
	}
	cleanup, ok := scheduler.Tasks["privacy_request_cleanup"]
	if !ok || cleanup.Schedule != "45 3 * * *" || cleanup.Enabled == nil || !*cleanup.Enabled {
		t.Fatalf("privacy request cleanup defaults = %+v", cleanup)
	}
	publicIP, ok := scheduler.Tasks["public_ip_refresh"]
	if !ok || publicIP.Schedule != "@every 12h" || publicIP.Enabled == nil || !*publicIP.Enabled {
		t.Fatalf("public IP refresh defaults = %+v", publicIP)
	}
	tempCleanup, ok := scheduler.Tasks["temp_cleanup"]
	if !ok || tempCleanup.Schedule != "0 4 * * 0" || tempCleanup.Enabled == nil || !*tempCleanup.Enabled {
		t.Fatalf("temporary run cleanup defaults = %+v", tempCleanup)
	}
	if tempCleanup.Timeout != "1h" {
		t.Fatalf("temporary run cleanup timeout = %q, want 1h", tempCleanup.Timeout)
	}
	for id, expected := range map[string]string{
		"cookie_key_rotation": "20 3 * * *",
		"saml_cert_rotation":  "30 3 * * *",
		"health_probe":        "@every 30s",
	} {
		task, exists := scheduler.Tasks[id]
		if !exists || task.Schedule != expected || task.Enabled == nil || !*task.Enabled {
			t.Errorf("%s defaults = %+v, want enabled with schedule %q", id, task, expected)
		}
	}
}

func TestBuildSchedulerConfigParsesTaskTimeout(t *testing.T) {
	configured, err := buildSchedulerConfig(fileScheduler{Tasks: map[string]fileSchedulerTask{
		"health_probe": {Timeout: "45s"},
	}})
	if err != nil {
		t.Fatalf("buildSchedulerConfig() error = %v", err)
	}
	if got := configured.Tasks["health_probe"].Timeout; got != 45*time.Second {
		t.Fatalf("health_probe timeout = %s, want 45s", got)
	}
	for _, invalid := range []string{"0s", "-1m", "invalid"} {
		_, err := buildSchedulerConfig(fileScheduler{Tasks: map[string]fileSchedulerTask{
			"health_probe": {Timeout: invalid},
		}})
		if err == nil {
			t.Errorf("buildSchedulerConfig() accepted task timeout %q", invalid)
		}
	}
}

func TestSchedulerConfigReadsCanonicalRootAndLegacyServerSection(t *testing.T) {
	var stored fileConfig
	if err := yaml.Unmarshal([]byte(`scheduler:
  timezone: UTC
  health_probe:
    schedule: "@every 45s"
    timeout: 30s
server:
  scheduler:
    health_probe:
      retry_delay: 2m
`), &stored); err != nil {
		t.Fatalf("unmarshal scheduler configuration: %v", err)
	}
	merged := mergeSchedulerConfig(stored.Server.Scheduler, stored.Scheduler)
	if merged.Timezone != "UTC" || merged.Tasks["health_probe"].Schedule != "@every 45s" || merged.Tasks["health_probe"].Timeout != "30s" || merged.Tasks["health_probe"].RetryDelay != "2m" {
		t.Fatalf("merged scheduler config = %+v", merged)
	}
}

func TestBuildExecutionConfigDefaultsAndValidation(t *testing.T) {
	defaults, err := buildExecutionConfig(fileBuilds{})
	if err != nil {
		t.Fatal(err)
	}
	if defaults.MemoryBytes != 2<<30 || defaults.CPUCount != 1 || defaults.DiskBytes != 4<<30 || defaults.MaxProcesses != 512 || defaults.Timeout != 15*time.Minute || defaults.BuilderImage != DefaultBuildHelperImage {
		t.Fatalf("build defaults = %+v", defaults)
	}
	configured, err := buildExecutionConfig(fileBuilds{Memory: "3g", CPU: 2.5, Disk: "5GiB", Processes: 2048, Timeout: "10m", BuilderImage: "registry.example.test/build@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", EgressProxy: "https://proxy.example.test:8443", EgressProxyToken: "proxy-token"})
	if err != nil {
		t.Fatal(err)
	}
	if configured.MemoryBytes != 3<<30 || configured.CPUCount != 2.5 || configured.DiskBytes != 5<<30 || configured.MaxProcesses != 2048 || configured.Timeout != 10*time.Minute {
		t.Fatalf("configured build limits = %+v", configured)
	}
	for _, input := range []fileBuilds{
		{BuilderImage: "ubuntu:22.04"},
		{CPU: 65},
		{Memory: "0g"},
		{Disk: "-1g"},
		{Processes: 65537},
		{Timeout: "25h"},
		// trufflehog:ignore
		{EgressProxy: "https://user:password@proxy.example.test"}, // trufflehog:ignore
		{EgressProxy: "file:///tmp/proxy"},
	} {
		if _, err := buildExecutionConfig(input); err == nil {
			t.Errorf("buildExecutionConfig(%+v) accepted invalid configuration", input)
		}
	}
}

func TestBuildEgressProxyTokenStoredEncrypted(t *testing.T) {
	t.Setenv("CONFIG_DIR", configTestTempDir(t))
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	if err := SaveBuildEgressProxyToken("proxy-token-value", key); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(os.Getenv("CONFIG_DIR"), "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "proxy-token-value") || !strings.Contains(string(data), "enc:v1:") {
		t.Fatalf("secrets.yml does not contain only encrypted proxy token data")
	}
	got, found, err := LoadBuildEgressProxyToken(key)
	if err != nil || !found || got != "proxy-token-value" {
		t.Fatalf("LoadBuildEgressProxyToken() = %q, %t, %v", got, found, err)
	}
}

func TestRuntimeBackupPasswordIgnoresCommandScopedEnvironment(t *testing.T) {
	t.Setenv("TACHYONCI_BACKUP_PASSWORD", "command-only-secret")
	settings, err := buildServerConfig(fileConfig{Server: fileServer{Backup: fileBackup{
		Encryption: fileBackupEncrypt{Password: "configured-secret"},
	}}})
	if err != nil {
		t.Fatalf("buildServerConfig() error = %v", err)
	}
	if settings.Backup.Password != "configured-secret" {
		t.Fatalf("runtime backup password = %q, want configured value", settings.Backup.Password)
	}
}

func TestConsentPolicyVersionConfig(t *testing.T) {
	var stored fileConfig
	if err := yaml.Unmarshal([]byte("server:\n  privacy:\n    hash_report_ips: false\n    consent:\n      show_until_acknowledged: false\n      message: custom message\n      message_if_sold: sold message\n      policy:\n        version: privacy-2026-01\n        text: Policy\n        url: https://privacy.example.test/policy\n      buttons:\n        decline: No\n        accept: Yes\n      show_preferences: false\n      preferences_text: Settings\n"), &stored); err != nil {
		t.Fatal(err)
	}
	got := buildPrivacyConfig(stored.Server.Privacy)
	if got.HashReportIPs || got.ConsentPolicyVersion != "privacy-2026-01" || got.ConsentShowUntilAcknowledged || got.ConsentShowPreferences || got.ConsentMessage != "custom message" || got.ConsentMessageIfSold != "sold message" || got.ConsentPolicyText != "Policy" || got.ConsentPolicyURL != "https://privacy.example.test/policy" || got.ConsentDeclineText != "No" || got.ConsentAcceptText != "Yes" || got.ConsentPreferencesText != "Settings" {
		t.Fatalf("buildPrivacyConfig() = %+v", got)
	}
	if defaults := buildPrivacyConfig(filePrivacy{}); !defaults.HashReportIPs || defaults.ConsentPolicyVersion != "1" || !defaults.ConsentShowUntilAcknowledged || !defaults.ConsentShowPreferences || defaults.ConsentPolicyURL != "/server/privacy" {
		t.Fatalf("privacy defaults = %+v", defaults)
	}
}

func TestPrivacyInvalidValuesUseDefaultsAndWarnByKey(t *testing.T) {
	var stored fileConfig
	input := "server:\n  privacy:\n    hash_report_ips: maybe\n    data:\n      sold: maybe\n    consent:\n      show_until_acknowledged: maybe\n      show_preferences: maybe\n      message: " + strings.Repeat("x", 2001) + "\n      policy:\n        version: invalid/version\n        url: http://privacy.example.test\n"
	if err := yaml.Unmarshal([]byte(input), &stored); err != nil {
		t.Fatal(err)
	}
	var warnings bytes.Buffer
	previousWriter := log.Writer()
	log.SetOutput(&warnings)
	t.Cleanup(func() { log.SetOutput(previousWriter) })
	got := buildPrivacyConfig(stored.Server.Privacy)
	if !got.HashReportIPs || got.DataSold || !got.ConsentShowUntilAcknowledged || !got.ConsentShowPreferences || got.ConsentMessage != "" || got.ConsentPolicyVersion != "1" || got.ConsentPolicyURL != "/server/privacy" {
		t.Fatalf("invalid privacy values did not reset to defaults: %+v", got)
	}
	for _, key := range []string{"server.privacy.hash_report_ips", "server.privacy.data.sold", "server.privacy.consent.show_until_acknowledged", "server.privacy.consent.show_preferences", "server.privacy.consent.message", "server.privacy.consent.policy.version", "server.privacy.consent.policy.url"} {
		if count := strings.Count(warnings.String(), "invalid "+key+"; using default"); count != 1 {
			t.Errorf("warning count for %s = %d, want 1", key, count)
		}
	}
}

func TestPrivacyPolicyURLValidation(t *testing.T) {
	for _, tc := range []struct {
		value string
		valid bool
	}{
		{value: "/server/privacy", valid: true},
		{value: "/server/privacy?lang=en", valid: true},
		{value: "https://privacy.example.test/policy", valid: true},
		{value: "//privacy.example.test/policy"},
		{value: "http://privacy.example.test/policy"},
		{value: "javascript:alert(1)"},
		{value: "/invalid path"},
	} {
		if got := privacyPolicyURLValid(tc.value); got != tc.valid {
			t.Errorf("privacyPolicyURLValid(%q) = %t, want %t", tc.value, got, tc.valid)
		}
	}
}

func TestPrivacyDropInUsesServerConfigurationScope(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	content := "server:\n  privacy:\n    hash_report_ips: false\n    consent:\n      policy:\n        version: privacy-drop-in-v2\n"
	if err := os.WriteFile(filepath.Join(areaDir, "privacy.yml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	stored, err := loadFileConfig()
	if err != nil {
		t.Fatal(err)
	}
	got := buildPrivacyConfig(stored.Server.Privacy)
	if got.HashReportIPs || got.ConsentPolicyVersion != "privacy-drop-in-v2" {
		t.Fatalf("loaded privacy settings = %+v", got)
	}
}

func TestContactSettingsDefaultsAndYAMLOverrides(t *testing.T) {
	t.Setenv("MODE", "production")
	t.Setenv("DOMAIN", "")
	var stored fileConfig
	if err := yaml.Unmarshal([]byte(`server:
  fqdn: tachyonci.example.test
  contact:
    security:
      email: ""
      webhooks_discord: https://hooks.example.test/security
    abuse:
      email: abuse@example.test
    general:
      email: general@example.test
    dpo:
      name: Privacy Officer
      email: dpo@example.test
  pages:
    contact:
      antispam:
        honeypot: false
        min_fill_seconds: 0
        max_age_seconds: 3600
        per_ip: 4
        per_email: 2
        global: 20
        window: 30m
        max_links: 5
        reject_markup: false
        blocked_words: ["Spam", " spam ", "scam"]
        blocked_email_domains: ["MAIL.TEST", "mail.test"]
        strikes: 0
        ban_hours: 0
        review_min_seconds: 1
        review_max_seconds: 120
        duplicate_window_hours: 12
`), &stored); err != nil {
		t.Fatalf("decode contact config: %v", err)
	}
	cfg, err := buildServerConfig(stored)
	if err != nil {
		t.Fatalf("buildServerConfig: %v", err)
	}
	if cfg.Contact.Security.Email != "" || cfg.Contact.Security.Webhooks["discord"] != "https://hooks.example.test/security" || cfg.Contact.Abuse.Email != "abuse@example.test" || cfg.Contact.General.Email != "general@example.test" || cfg.Contact.DPO.Name != "Privacy Officer" || cfg.Contact.DPO.Email != "dpo@example.test" {
		t.Fatalf("contact role config = %+v", cfg.Contact)
	}
	anti := cfg.ContactPage.Antispam
	if anti.Honeypot || anti.MinFillSeconds != 0 || anti.MaxAgeSeconds != 3600 || anti.PerIP != 4 || anti.PerEmail != 2 || anti.Global != 20 || anti.Window != 30*time.Minute || anti.MaxLinks != 5 || anti.RejectMarkup || anti.Strikes != 0 || anti.BanHours != 0 || anti.ReviewMinSeconds != 1 || anti.ReviewMaxSeconds != 120 || anti.DuplicateWindowHours != 12 {
		t.Fatalf("contact antispam config = %+v", anti)
	}
	if strings.Join(anti.BlockedWords, ",") != "spam,scam" || strings.Join(anti.BlockedEmailDomains, ",") != "mail.test" {
		t.Fatalf("normalized antispam rules = words %v, domains %v", anti.BlockedWords, anti.BlockedEmailDomains)
	}

	defaults, err := buildServerConfig(fileConfig{Server: fileServer{FQDN: "default.example.test"}})
	if err != nil {
		t.Fatalf("build default config: %v", err)
	}
	defaultAnti := defaults.ContactPage.Antispam
	if defaults.Domain != "default.example.test" || len(defaults.URLDomains) != 0 {
		t.Fatalf("server.fqdn leaked into URL domains: reference=%q URLDomains=%v", defaults.Domain, defaults.URLDomains)
	}
	if defaults.Contact.Security.Email != "security@default.example.test" || defaultAnti.MinFillSeconds != 3 || defaultAnti.MaxAgeSeconds != 43200 || defaultAnti.PerIP != 5 || defaultAnti.PerEmail != 3 || defaultAnti.Global != 60 || defaultAnti.Window != time.Hour || defaultAnti.MaxLinks != 10 || defaultAnti.ReviewMinSeconds != 2 || defaultAnti.ReviewMaxSeconds != 900 || defaultAnti.DuplicateWindowHours != 24 {
		t.Fatalf("contact defaults = role %+v, antispam %+v", defaults.Contact, defaultAnti)
	}
	if defaults.Session.Admin.MaxAge != 30*24*time.Hour || defaults.Session.User.MaxAge != 7*24*time.Hour || defaults.Session.Admin.IdleTimeout != 24*time.Hour || defaults.Session.User.IdleTimeout != 24*time.Hour || !defaults.Session.ExtendOnActivity {
		t.Fatalf("session defaults = %+v", defaults.Session)
	}
}

func TestBuildSessionSettingsParsesDurationsAndActivityOption(t *testing.T) {
	disabled := false
	settings, err := buildServerConfig(fileConfig{Session: fileSession{
		Admin:            fileSessionRole{MaxAge: "14d", IdleTimeout: "90m"},
		User:             fileSessionRole{MaxAge: "36h", IdleTimeout: "2h"},
		ExtendOnActivity: &disabled,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if settings.Session.Admin.MaxAge != 14*24*time.Hour || settings.Session.Admin.IdleTimeout != 90*time.Minute || settings.Session.User.MaxAge != 36*time.Hour || settings.Session.User.IdleTimeout != 2*time.Hour || settings.Session.ExtendOnActivity {
		t.Fatalf("configured session settings = %+v", settings.Session)
	}
	for _, invalid := range []fileSession{{Admin: fileSessionRole{MaxAge: "0d"}}, {User: fileSessionRole{IdleTimeout: "not-a-duration"}}} {
		if _, err := buildSessionSettings(invalid); err == nil {
			t.Errorf("accepted invalid session config %+v", invalid)
		}
	}
}

func TestBuildLoggingConfigDefaultsAndValidation(t *testing.T) {
	production, err := buildLoggingConfig(fileLogs{}, "production")
	if err != nil {
		t.Fatal(err)
	}
	if production.Level != "info" || production.Access.Format != "apache" || production.Access.Rotate != "monthly" || !production.Access.Enabled || production.Audit.Format != "json" || !production.Audit.Enabled || production.Debug.Enabled {
		t.Fatalf("production logging defaults = %+v", production)
	}
	development, err := buildLoggingConfig(fileLogs{}, "development")
	if err != nil || development.Level != "debug" {
		t.Fatalf("development logging defaults = %+v, %v", development, err)
	}
	disabled := false
	configured, err := buildLoggingConfig(fileLogs{Level: "error", Access: fileLogKind{Format: "json", Enabled: &disabled}, Security: fileLogKind{Format: "cef"}}, "debug")
	if err != nil || configured.Level != "error" || configured.Access.Format != "json" || configured.Access.Enabled || configured.Security.Format != "cef" {
		t.Fatalf("configured logging = %+v, %v", configured, err)
	}
	fallback, err := buildLoggingConfig(fileLogs{Access: fileLogKind{Format: "custom"}}, "production")
	if err != nil || fallback.Access.Format != "apache" {
		t.Fatalf("empty custom access format = %+v, %v; want apache fallback", fallback.Access, err)
	}
	for _, input := range []fileLogs{
		{Level: "trace"},
		{Access: fileLogKind{Format: "invalid"}},
		{Audit: fileLogKind{Format: "text"}},
		{Defaults: fileLogDefaults{Rotate: "daily,daily"}},
		{Defaults: fileLogDefaults{Keep: "-1"}},
	} {
		if _, err := buildLoggingConfig(input, "production"); err == nil {
			t.Errorf("buildLoggingConfig(%+v) accepted invalid config", input)
		}
	}
}

func configTestTempDir(t *testing.T) string {
	t.Helper()
	root := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(root, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestSafeAdminPath(t *testing.T) {
	for _, test := range []struct {
		input string
		want  string
		bad   bool
	}{
		{input: "", want: defaultAdminPath},
		{input: " /Console/ ", want: "console", bad: true},
		{input: "/console/", want: "console"},
		{input: "users_2", bad: true},
		{input: "../admin", bad: true},
		{input: "admin/path", bad: true},
		{input: "Amin", bad: true},
		{input: "a.b", bad: true},
		{input: "api", bad: true},
	} {
		got, err := SafeAdminPath(test.input)
		if test.bad {
			if err == nil {
				t.Errorf("SafeAdminPath(%q) = %q, want error", test.input, got)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("SafeAdminPath(%q) = (%q, %v), want %q", test.input, got, err, test.want)
		}
	}
}

func TestValidateEncryptionKey(t *testing.T) {
	valid := base64.StdEncoding.EncodeToString(make([]byte, encryptionKeyBytes))
	if err := validateEncryptionKey(valid); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	for _, key := range []string{"not-base64", base64.StdEncoding.EncodeToString(make([]byte, 16))} {
		if err := validateEncryptionKey(key); err == nil {
			t.Errorf("invalid key %q accepted", key)
		}
	}
}

func TestIdentityProviderSecretsStayEncryptedOutsideServerConfig(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  auth:\n    oidc:\n      providers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, encryptionKeyBytes))
	providers := []map[string]any{{
		"name": "work", "display_name": "Work", "enabled": true,
		"oidc": map[string]any{"issuer": "https://idp.example", "client_id": "tachyonci", "client_secret": "raw-provider-secret", "scopes": []string{"openid"}},
	}}
	if err := SaveIdentityProviders("oidc", providers, key); err != nil {
		t.Fatal(err)
	}
	serverYAML, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), "raw-provider-secret") {
		t.Fatal("provider secret was written to server.yml")
	}
	if strings.Contains(string(secretYAML), "raw-provider-secret") || !strings.Contains(string(secretYAML), "enc:v1:") {
		t.Fatal("provider secret was not encrypted in secrets.yml")
	}
	secrets, found, err := LoadIdentityProviderSecrets(key)
	if err != nil || !found {
		t.Fatalf("load identity provider secrets = (%v, %t)", err, found)
	}
	var stored fileConfig
	if err := yaml.Unmarshal(serverYAML, &stored); err != nil {
		t.Fatal(err)
	}
	mergeIdentityProviderSecrets(&stored.Server.Auth, secrets)
	if got := stored.Server.Auth.OIDC.Providers[0]["oidc"].(map[string]any)["client_secret"]; got != "raw-provider-secret" {
		t.Fatalf("runtime provider secret = %#v", got)
	}
}

func TestSAMLRotationStoresBothPrivateKeysAsSecrets(t *testing.T) {
	configDir := t.TempDir()
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  auth:\n    saml:\n      providers: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, encryptionKeyBytes))
	currentKey, nextKey := "current-private-key", "next-private-key"
	certificate, nextCertificate := "current-public-certificate", "next-public-certificate"
	providers := []map[string]any{{
		"name": "work", "enabled": true,
		"saml": map[string]any{
			"sp_private_key_pem": currentKey, "sp_private_key_pem_next": nextKey,
			"sp_certificate_pem": certificate, "sp_certificate_pem_next": nextCertificate,
			"sp_promote_at": "2026-12-27T12:00:00Z",
		},
	}}
	if err := SaveIdentityProviders("saml", providers, key); err != nil {
		t.Fatal(err)
	}
	serverYAML, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretYAML, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(serverYAML), currentKey) || strings.Contains(string(serverYAML), nextKey) {
		t.Fatal("SAML private key was written to server.yml")
	}
	if !strings.Contains(string(serverYAML), nextCertificate) || strings.Contains(string(secretYAML), currentKey) || strings.Contains(string(secretYAML), nextKey) {
		t.Fatal("SAML certificates or encrypted private keys are stored in the wrong file")
	}
	secrets, found, err := LoadIdentityProviderSecrets(key)
	if err != nil || !found {
		t.Fatalf("load SAML rotation secrets = (%v, %t)", err, found)
	}
	if len(secrets["saml"]) != 1 || secrets["saml"][0]["sp_private_key_pem"] != currentKey || secrets["saml"][0]["sp_private_key_pem_next"] != nextKey {
		t.Fatalf("loaded SAML rotation secrets = %#v", secrets["saml"])
	}
}

func TestBackupDefaultsIncludeRetentionPolicy(t *testing.T) {
	backup := fileBackup{}
	if !applyBackupDefaults(&backup) {
		t.Fatal("applyBackupDefaults() reported no defaults applied")
	}
	if backup.Enabled == nil || !*backup.Enabled || backup.HourlyEnabled == nil || *backup.HourlyEnabled {
		t.Fatalf("backup schedule defaults = (%v, %v), want daily on and hourly off", backup.Enabled, backup.HourlyEnabled)
	}
	if backup.Retention.MaxBackups == nil || *backup.Retention.MaxBackups != 1 || backup.Retention.MaxTotalSize != "10%" {
		t.Fatalf("backup retention defaults = %+v, want max_backups=1 and max_total_size=10%%", backup.Retention)
	}
	if backup.Retention.KeepWeekly != 0 || backup.Retention.KeepMonthly != 0 || backup.Retention.KeepYearly != 0 {
		t.Fatalf("optional backup retention defaults = %+v, want all disabled", backup.Retention)
	}
}

func TestPIDFileDefaultsEnabledAndCanBeDisabled(t *testing.T) {
	defaultServer := fileServer{}
	if !applyPIDFileDefault(&defaultServer) || defaultServer.PIDFile == nil || !*defaultServer.PIDFile {
		t.Fatal("PID file default was not enabled")
	}
	disabled := false
	server := fileServer{PIDFile: &disabled}
	if applyPIDFileDefault(&server) || server.PIDFile == nil || *server.PIDFile {
		t.Fatal("explicit PID file disable was not preserved")
	}
	cfg, err := buildServerConfig(fileConfig{Server: server})
	if err != nil || cfg.PIDFileEnabled {
		t.Fatalf("PID file config = (%v, %v), want disabled", cfg.PIDFileEnabled, err)
	}
}

func TestUpdateBranchNormalizationAndConfigPersistence(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"stable", "stable"}, {"beta", "beta"}, {"daily", "devel"},
		{"rolling", "devel"}, {"dev", "devel"}, {"development", "devel"},
	} {
		got, err := normalizeUpdateBranch(test.input)
		if err != nil || got != test.want {
			t.Errorf("normalizeUpdateBranch(%q) = (%q, %v), want %q", test.input, got, err, test.want)
		}
	}
	if _, err := normalizeUpdateBranch("nightly"); err == nil {
		t.Fatal("normalizeUpdateBranch accepted an unknown channel")
	}
	server, err := buildServerConfig(fileConfig{Server: fileServer{Update: fileUpdate{Branch: "daily", AutoInstall: true, DeferDays: 7, CLIMinVersion: "abcdef0"}}})
	if err != nil || server.Update.Branch != "devel" || !server.Update.AutoInstall || server.Update.DeferDays != 7 || server.Update.CLIMinVersion != "abcdef0" || server.Update.AgentMinVersion != "" {
		t.Fatalf("update config = (%+v, %v)", server.Update, err)
	}
	for _, test := range []struct {
		branch, value string
		valid         bool
	}{{"stable", "1.2.3", true}, {"stable", "1.2.3-beta", false}, {"beta", "20261202120000-beta", true}, {"beta", "20261302120000-beta", false}, {"devel", "abcdef0", true}, {"devel", "1.2.3", false}} {
		if got := validChannelVersion(test.branch, test.value); got != test.valid {
			t.Errorf("validChannelVersion(%q, %q) = %t, want %t", test.branch, test.value, got, test.valid)
		}
	}
	for _, test := range []struct {
		branch, agentVersion string
		wantError            bool
	}{{"stable", "1.2.3", false}, {"stable", "20261202120000-beta", true}, {"beta", "20261202120000-beta", false}, {"devel", "", false}, {"devel", "abcdef0", true}} {
		err := validateUpdateMinimumVersions(test.branch, "", test.agentVersion)
		if (err != nil) != test.wantError {
			t.Errorf("validateUpdateMinimumVersions(%q, %q) error = %v, want error %t", test.branch, test.agentVersion, err, test.wantError)
		}
	}
	if settings, err := buildServerConfig(fileConfig{Server: fileServer{Update: fileUpdate{Branch: "beta", CLIMinVersion: "1.2.3"}}}); err != nil || settings.Update.CLIMinVersion != "" {
		t.Fatalf("invalid channel minimum version = (%+v, %v), want configuration default without a minimum", settings.Update, err)
	}
	if settings, err := buildServerConfig(fileConfig{Server: fileServer{Update: fileUpdate{DeferDays: 366}}}); err != nil || settings.Update.DeferDays != 0 {
		t.Fatalf("invalid defer_days = (%d, %v), want default 0", settings.Update.DeferDays, err)
	}

	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n  branding:\n    title: Keep this\n    description: Existing description\n    favicon: assets/favicon.svg\n    logo: assets/logo.svg\n    content:\n      about:\n        format: md\n        body: Existing page content\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetUpdateBranch("daily"); err != nil {
		t.Fatalf("SetUpdateBranch() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Server.Update.Branch != "devel" || saved.Server.Port != 8080 || saved.Server.Branding.Title != "Keep this" {
		t.Fatalf("saved config = %+v, want canonical branch and preserved values", saved.Server)
	}
	if err := SetBranding(" TachyonCI ", " Build safer software "); err != nil {
		t.Fatalf("SetBranding() error = %v", err)
	}
	if err := SetBranding("", "tagline"); err == nil {
		t.Fatal("SetBranding() accepted an empty title")
	}
	if err := SetBrandingAndUI("TachyonCI", "Build safer software", "light", "#123456"); err != nil {
		t.Fatalf("SetBrandingAndUI() error = %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	brandingPath := filepath.Join(configDir, "server.d", "branding.yml")
	brandingData, err := os.ReadFile(brandingPath)
	if err != nil {
		t.Fatal(err)
	}
	var branding struct {
		Server struct {
			Branding fileBranding `yaml:"branding"`
		} `yaml:"server"`
		Web fileWeb `yaml:"web"`
	}
	if err := yaml.Unmarshal(brandingData, &branding); err != nil {
		t.Fatal(err)
	}
	if branding.Server.Branding.Title != "TachyonCI" || branding.Server.Branding.Tagline != "Build safer software" || branding.Server.Branding.Description != "Existing description" || branding.Server.Branding.Favicon != "assets/favicon.svg" || branding.Server.Branding.Logo != "assets/logo.svg" || branding.Server.Branding.Content["about"].Body != "Existing page content" || saved.Server.Update.Branch != "devel" {
		t.Fatalf("branding update did not persist to branding.yml or preserve updates: %+v", branding)
	}
	if branding.Web.UI.Theme != "light" || branding.Web.UI.Accent != "#123456" {
		t.Fatalf("UI settings were not persisted to branding.yml: %+v", branding.Web.UI)
	}
	if err := SetMode("dev"); err != nil {
		t.Fatalf("SetMode() error = %v", err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Server.Mode != "development" || saved.Server.Update.Branch != "devel" || saved.Server.Branding.Title != "Keep this" {
		t.Fatalf("mode update did not preserve existing settings: %+v", saved.Server)
	}
}

func TestSaveFileConfigRetainsBrandingInServerYML(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	if err := saveFileConfig(fileConfig{Server: fileServer{Branding: fileBranding{Title: "TachyonCI", Tagline: "Build safer software"}}}); err != nil {
		t.Fatalf("saveFileConfig() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Server.Branding.Title != "TachyonCI" || saved.Server.Branding.Tagline != "Build safer software" {
		t.Fatalf("server.yml lost branding settings: %+v", saved.Server.Branding)
	}
	if saved.Server.SEO != nil {
		t.Fatalf("server.yml retained SEO settings: %+v", saved.Server.SEO)
	}
}

func TestLoadFileConfigRetainsBrandingAndSEORootKeys(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  branding:\n    title: Legacy name\n  seo:\n    keywords: [legacy, metadata]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stored, err := loadFileConfig()
	if err != nil {
		t.Fatalf("loadFileConfig() error = %v", err)
	}
	if stored.Server.Branding.Title != "Legacy name" || stored.Server.SEO == nil || strings.Join(stored.Server.SEO.Keywords, ",") != "legacy,metadata" {
		t.Fatalf("loaded branding configuration = (title=%q, seo=%+v)", stored.Server.Branding.Title, stored.Server.SEO)
	}
}

func TestLoadRuntimePreservesSEOAndUIInSupplyingFile(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  seo:\n    keywords: [legacy, metadata]\n    opengraph:\n      enabled: false\nweb:\n  ui:\n    theme: light\n    accent: '#123456'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server:\n  security:\n    encryption_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n    encryption_key_version: 7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.EncryptionKeyVersion != 7 {
		t.Fatalf("runtime encryption key version = %d, want 7", loaded.EncryptionKeyVersion)
	}
	if strings.Join(loaded.Server.SEO.Keywords, ",") != "legacy,metadata" || loaded.Server.SEO.OpenGraph.Enabled {
		t.Fatalf("loaded SEO settings = %+v", loaded.Server.SEO)
	}
	if loaded.Server.UI.Theme != "light" || loaded.Server.UI.Accent != "#123456" {
		t.Fatalf("loaded migrated UI settings = %+v", loaded.Server.UI)
	}
	var serverFile fileConfig
	serverData, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(serverData, &serverFile); err != nil {
		t.Fatal(err)
	}
	if serverFile.Server.SEO == nil || strings.Join(serverFile.Server.SEO.Keywords, ",") != "legacy,metadata" ||
		serverFile.Server.SEO.OpenGraph.Enabled == nil || *serverFile.Server.SEO.OpenGraph.Enabled {
		t.Fatalf("server.yml lost source SEO settings: %+v", serverFile.Server.SEO)
	}
	if serverFile.Web.UI.Theme != "light" || serverFile.Web.UI.Accent != "#123456" {
		t.Fatalf("server.yml lost source UI settings: %+v", serverFile.Web.UI)
	}
	dropIns, err := os.ReadDir(filepath.Join(configDir, "server.d"))
	if err != nil || len(dropIns) != 0 {
		t.Fatalf("LoadRuntime unexpectedly wrote configuration drop-ins: %v, error %v", dropIns, err)
	}
}

func TestMaintenanceAreaConfiguresCLIBinaryDownloads(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	dataDir := filepath.Join(configDir, "data")
	t.Setenv("DATA_DIR", dataDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(areaDir, "maintenance.yml"), []byte("cli:\n  binary_download:\n    dir: '{data_dir}/releases'\n    require_auth: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stored, err := loadFileConfig()
	if err != nil {
		t.Fatal(err)
	}
	got := buildCLIConfig(stored.CLI)
	if got.BinaryDirectory != filepath.Join(dataDir, "releases") || !got.RequireAuth {
		t.Fatalf("CLI config = %+v, want configured path and required auth", got)
	}
	if got := buildCLIConfig(fileCLI{}); got.BinaryDirectory != filepath.Join(dataDir, "cli") || got.RequireAuth {
		t.Fatalf("default CLI config = %+v, want public downloads from data_dir/cli", got)
	}
}

func TestLoadFileConfigMergesOrderedDropInsAndSecrets(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  address: 127.0.0.1\n  users:\n    registration:\n      mode: private\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"10-network.yaml": "server:\n  address: 192.0.2.10\n  users:\n    registration:\n      mode: private\n",
		"20-network.yml":  "server:\n  address: 192.0.2.20\n",
		".ignored.yml":    "server:\n  address: 192.0.2.30\n",
		"notes.txt":       "server:\n  address: 192.0.2.40\n",
	} {
		if err := os.WriteFile(filepath.Join(areaDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  security:\n    encryption_key: MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadFileConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Address != "192.0.2.20" || loaded.Server.Users.Registration.Mode != "private" {
		t.Fatalf("merged server settings = address %q, user.registration.mode %q", loaded.Server.Address, loaded.Server.Users.Registration.Mode)
	}
	if loaded.Server.Security.EncryptionKey != "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" {
		t.Fatalf("secrets file encryption key = %q", loaded.Server.Security.EncryptionKey)
	}
}

func TestLoadFileConfigMigratesLegacyRateLimitInPlace(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	original := []byte("# keep this comment\nserver:\n  port: 8080\n  rate_limit: # old rate policy\n    read:\n      requests: 240\n      window: 30\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadFileConfig()
	if err != nil {
		t.Fatalf("loadFileConfig() error = %v", err)
	}
	if loaded.Limit.Read.Requests == nil || *loaded.Limit.Read.Requests != 240 {
		t.Fatalf("legacy rate limit was not loaded: %+v", loaded.Limit.Read)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("read migration backup: %v", err)
	}
	if !bytes.Equal(backup, original) {
		t.Fatal("migration backup does not contain the exact original bytes")
	}
	info, err := os.Stat(path + ".bak")
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup permissions = %v, error %v; want 0600", info, err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(updated, []byte("# keep this comment")) || !bytes.Contains(updated, []byte("# old rate policy")) {
		t.Fatalf("migration did not preserve comments: %s", updated)
	}
	if bytes.Contains(updated, []byte("rate_limit:")) || !bytes.Contains(updated, []byte("limit:")) {
		t.Fatalf("legacy key was not renamed to limit: %s", updated)
	}
}

func TestMigrateLegacyRateLimitAliasesMergeEqualValues(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	original := []byte("rate_limit:\n  read:\n    requests: 120\n    window: 60\nlimits:\n  read:\n    requests: 120\n    window: 60\n  write:\n    requests: 10\n    window: 60\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFileConfig(); err != nil {
		t.Fatal(err)
	}
	updated, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored fileConfig
	if err := yaml.Unmarshal(updated, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Limit.Read.Requests == nil || *stored.Limit.Read.Requests != 120 || stored.Limit.Write.Requests == nil || *stored.Limit.Write.Requests != 10 {
		t.Fatalf("merged limit = %+v", stored.Limit)
	}
	if bytes.Contains(updated, []byte("rate_limit:")) || bytes.Contains(updated, []byte("limits:")) {
		t.Fatalf("legacy aliases remain after equal values merged: %s", updated)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatalf("backup bytes mismatch, error = %v", err)
	}
}

func TestMigrateLegacyRateLimitAliasConflictPreservesOriginal(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	original := []byte("rate_limit:\n  read:\n    requests: 41\n    window: 33\n  write:\n    requests: 77\nlimits:\n  read:\n    requests: 42\n    window: 33\n  write:\n    requests: 77\n")
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	got := migrateLegacyRateLimitKeys(path, original)
	var effective fileConfig
	if err := yaml.Unmarshal(got, &effective); err != nil {
		t.Fatalf("parse effective read-through configuration: %v", err)
	}
	if effective.Limit.Read.Requests != nil || effective.Limit.Read.Window == nil || *effective.Limit.Read.Window != 33 || effective.Limit.Write.Requests == nil || *effective.Limit.Write.Requests != 77 {
		t.Fatalf("effective configuration did not omit only the conflict: %+v", effective.Limit)
	}
	current, err := os.ReadFile(path)
	if err != nil || bytes.Equal(current, original) {
		t.Fatalf("nonconflicting keys were not migrated, error = %v", err)
	}
	var persisted fileConfig
	if err := yaml.Unmarshal(current, &persisted); err != nil {
		t.Fatalf("parse migrated aliases: %v", err)
	}
	if persisted.LegacyRateLimit.Read.Requests == nil || *persisted.LegacyRateLimit.Read.Requests != 41 || persisted.LegacyLimits.Read.Requests == nil || *persisted.LegacyLimits.Read.Requests != 42 {
		t.Fatalf("conflicting alias values were not preserved: %+v", persisted)
	}
	if persisted.Limit.Read.Window == nil || *persisted.Limit.Read.Window != 33 || persisted.Limit.Write.Requests == nil || *persisted.Limit.Write.Requests != 77 {
		t.Fatalf("nonconflicting values were not migrated: %+v", persisted.Limit)
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil || !bytes.Equal(backup, original) {
		t.Fatalf("conflict backup bytes mismatch, error = %v", err)
	}
	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() with conflicting aliases: %v", err)
	}
	if !slices.Contains(loaded.StartupHealthReasons, "config_conflict") {
		t.Fatalf("startup health reasons = %v, want config_conflict", loaded.StartupHealthReasons)
	}
	if loaded.Server.RateLimit.Read.Requests != 120 || loaded.Server.RateLimit.Read.Window != 33*time.Second || loaded.Server.RateLimit.Write.Requests != 77 {
		t.Fatalf("effective rate limits = %+v; conflict should default while unrelated legacy keys migrate", loaded.Server.RateLimit)
	}
}

func TestLoadFileConfigIgnoresUnparseableFilesAndSecuresInputs(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(mainPath, []byte("server: [broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	secretsPath := filepath.Join(configDir, "secrets.yml")
	if err := os.WriteFile(secretsPath, []byte("server: [broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	dropInPath := filepath.Join(areaDir, "10-mode.yml")
	if err := os.WriteFile(dropInPath, []byte("server:\n  mode: development\n"), 0o666); err != nil {
		t.Fatal(err)
	}

	loaded, err := loadFileConfig()
	if err != nil {
		t.Fatalf("loadFileConfig() error = %v, want malformed files ignored", err)
	}
	if loaded.Server.Mode != "development" {
		t.Fatalf("server.mode = %q, want valid drop-in value", loaded.Server.Mode)
	}
	for _, path := range []string{mainPath, secretsPath, dropInPath} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("config file %q mode = %v, error %v; want 0600", path, info, err)
		}
	}
}

func TestLoadFileConfigUsesDefaultsForInvalidMergedValues(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("PORT", "")
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  mode: development\n  port: invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := loadFileConfig()
	if err != nil {
		t.Fatalf("loadFileConfig() error = %v, want invalid value to use defaults", err)
	}
	if _, err := parsePortSetting(loaded.Server.Port); err == nil {
		t.Fatalf("server.port = %v, want invalid value preserved for runtime validation", loaded.Server.Port)
	}
	if loaded.Server.Mode != "development" {
		t.Fatalf("server.mode = %q, want valid value retained", loaded.Server.Mode)
	}
	settings, err := buildServerConfig(loaded)
	if err != nil || settings.Port < 64000 || settings.Port > 64999 || settings.Mode != "development" {
		t.Fatalf("runtime settings for invalid port = (%+v, %v), want a default port and retained mode", settings, err)
	}
}

func TestLoadFileConfigTreatsNullAndDuplicateKeysAsInvalidValues(t *testing.T) {
	for _, test := range []struct {
		name    string
		content string
	}{
		{name: "null", content: "server:\n  mode: development\n  port: null\n"},
		{name: "duplicate", content: "server:\n  mode: development\n  mode: debug\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := configTestTempDir(t)
			t.Setenv("CONFIG_DIR", configDir)
			if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			loaded, err := loadFileConfig()
			if err != nil {
				t.Fatalf("loadFileConfig() error = %v", err)
			}
			if test.name == "null" && loaded.Server.Mode != "development" {
				t.Fatalf("valid sibling setting lost: server.mode = %q", loaded.Server.Mode)
			}
			if test.name == "duplicate" && loaded.Server.Mode != "" {
				t.Fatalf("duplicate setting = %q, want reset value", loaded.Server.Mode)
			}
		})
	}
}

func TestPeekEarlyStartupUsesOnlyMainAndOrderedDropIns(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	dropInDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(dropInDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  port: 8080\n  address: 127.0.0.1\n  daemonize: true\n  pidfile: false\n  security:\n    encryption_key: ignored-by-peek\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "10-listener.yml"), []byte("server:\n  port: 8443\n  address: 192.0.2.10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "20-listener.yaml"), []byte("server:\n  port: 9443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dropInDir, "30-invalid.yml"), []byte("server: [broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "secrets.yml"), []byte("server:\n  port: 1234\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	got := PeekEarlyStartup()
	if !got.HasPort || got.Port != 9443 || got.Address != "192.0.2.10" || !got.Daemonize || got.PIDFileEnabled {
		t.Fatalf("early startup config = %+v, want ordered drop-in listener values and main daemon/PID values", got)
	}
}

func TestReadStatusListenerIsReadOnlyAndUsesOrderedDropIns(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("LISTEN", "127.0.0.9")
	t.Setenv("PORT", "64444")
	if err := os.MkdirAll(filepath.Join(configDir, "server.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	serverPath := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(serverPath, []byte("server:\n  address: 127.0.0.1\n  port: 8080\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "server.d", "10-listener.yml"), []byte("server:\n  port: 8443\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	address, port, useTLS, err := ReadStatusListener()
	if err != nil {
		t.Fatalf("ReadStatusListener() error = %v", err)
	}
	if address != "127.0.0.1" || port != 64444 || useTLS {
		t.Fatalf("ReadStatusListener() = (%q, %d, %t), want (127.0.0.1, 64444, false)", address, port, useTLS)
	}
	info, err := os.Stat(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o400 {
		t.Fatalf("server.yml permissions = %o, want unchanged 400", info.Mode().Perm())
	}
}

func TestBuildServerConfigUsesLISTENOverStoredAddress(t *testing.T) {
	t.Setenv("LISTEN", "0.0.0.0")
	settings, err := buildServerConfig(fileConfig{Server: fileServer{Address: "192.0.2.10"}})
	if err != nil {
		t.Fatalf("buildServerConfig() error = %v", err)
	}
	if settings.Host != "0.0.0.0" {
		t.Fatalf("server listen address = %q, want LISTEN override 0.0.0.0", settings.Host)
	}
}

func TestBuildServerConfigKeepsListenerWhenMFAConfigIsInvalid(t *testing.T) {
	t.Setenv("LISTEN", "")
	settings, err := buildServerConfig(fileConfig{Server: fileServer{
		Address: "0.0.0.0", Port: 64580,
		SSL:      fileSSL{Enabled: true, Cert: "/config/tachyonci/server.crt", Key: "/config/tachyonci/server.key"},
		Security: fileSecurity{MFA: fileMFA{Methods: []string{}}},
	}})
	if err != nil {
		t.Fatalf("buildServerConfig() error = %v", err)
	}
	if settings.Host != "0.0.0.0" || settings.Port != 64580 || !settings.TLSEnabled {
		t.Fatalf("invalid MFA settings discarded listener config: host=%q port=%d TLS=%t", settings.Host, settings.Port, settings.TLSEnabled)
	}
	if len(settings.MFA.Methods) == 0 {
		t.Fatal("invalid MFA methods did not fall back to supported defaults")
	}
}

func TestReadStatusListenerSelectsHTTPSOnlyAndDualPortProtocols(t *testing.T) {
	for _, test := range []struct {
		name    string
		port    string
		ssl     string
		want    int
		wantTLS bool
	}{
		{name: "443 is HTTPS only", port: "443", want: 443, wantTLS: true},
		{name: "SSL enabled forces HTTPS", port: "8443", ssl: "  ssl:\n    enabled: true\n", want: 8443, wantTLS: true},
		{name: "dual pair status uses HTTP", port: "8080,8443", ssl: "  ssl:\n    enabled: true\n", want: 8080},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := configTestTempDir(t)
			t.Setenv("CONFIG_DIR", configDir)
			t.Setenv("LISTEN", "")
			t.Setenv("PORT", "")
			contents := "server:\n  address: 127.0.0.1\n  port: " + test.port + "\n" + test.ssl
			if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			address, port, useTLS, err := ReadStatusListener()
			if err != nil {
				t.Fatalf("ReadStatusListener() error = %v", err)
			}
			if address != "127.0.0.1" || port != test.want || useTLS != test.wantTLS {
				t.Fatalf("ReadStatusListener() = (%q, %d, %t), want (127.0.0.1, %d, %t)", address, port, useTLS, test.want, test.wantTLS)
			}
		})
	}
}

func TestInitialPortAndBuildServerConfig(t *testing.T) {
	t.Setenv("PORT", "64443")
	if got, err := initialPort(); err != nil || got != (listenerPorts{HTTP: 64443}) {
		t.Fatalf("initialPort() = (%d, %v), want (64443, nil)", got, err)
	}
	t.Setenv("PORT", "70000")
	if got, err := initialPort(); err != nil || got.HTTP < 64000 || got.HTTP > 64999 {
		t.Fatalf("initialPort() = (%+v, %v), want random default for out-of-range PORT", got, err)
	}
	t.Setenv("PORT", "invalid")
	if got, err := initialPort(); err != nil || got.HTTP < 64000 || got.HTTP > 64999 {
		t.Fatalf("initialPort() = (%+v, %v), want random default for invalid PORT", got, err)
	}

	t.Setenv("PORT", "")
	t.Setenv("MODE", "debug")
	t.Setenv("DOMAIN", "ci.example.test")
	cfg, err := buildServerConfig(fileConfig{Server: fileServer{
		Address: "127.0.0.1", Port: 8080, Mode: "production", FQDN: "stored.example.test",
		Branding:  fileBranding{Title: "TachyonCI", Tagline: "Build safer software", Description: "Secure build automation."},
		AdminPath: "ops", APIVersion: "v2", SSL: fileSSL{Enabled: true, MinVersion: "TLS1.3"}, Pages: filePages{Help: fileHelpPages{MCP: "project help"}},
	}, User: fileUsers{Registration: fileUserRegistration{Mode: "private"}}, Web: fileWeb{CORS: "https://console.example.test"}})
	if err != nil {
		t.Fatalf("buildServerConfig() error = %v", err)
	}
	if cfg.Host != "127.0.0.1" || cfg.Port != 8080 || cfg.Mode != "debug" || cfg.Domain != "ci.example.test" || strings.Join(cfg.URLDomains, ",") != "ci.example.test" || cfg.AdminPath != "ops" || cfg.APIVersion != "v2" || !cfg.TLSEnabled || cfg.TLSMinVersion != "TLS1.3" || cfg.CORS != "https://console.example.test" || cfg.MCPHelp != "project help" || !cfg.UsersEnabled || cfg.RegistrationMode != "private" || cfg.ApplicationName != "TachyonCI" || cfg.Tagline != "Build safer software" || cfg.BrandingDescription != "Secure build automation." {
		t.Fatalf("buildServerConfig() = %+v", cfg)
	}
	var stored fileConfig
	if err := yaml.Unmarshal([]byte("user:\n  registration:\n    mode: private\n"), &stored); err != nil {
		t.Fatalf("decode canonical user configuration: %v", err)
	}
	canonical, err := buildServerConfig(stored)
	if err != nil || !canonical.UsersEnabled || canonical.RegistrationMode != "private" {
		t.Fatalf("canonical user configuration = (%+v, %v)", canonical, err)
	}
	if cfg, err := buildServerConfig(fileConfig{}); err != nil || !cfg.UsersEnabled || cfg.RegistrationMode != "open" || cfg.APIVersion != "v1" {
		t.Fatalf("default server config = (%+v, %v), want enabled/open and API v1", cfg, err)
	}
	if cfg, err := buildServerConfig(fileConfig{}); err != nil || cfg.PartialSessionTTL != 5*time.Minute {
		t.Fatalf("default partial session TTL = (%v, %v), want 5m", cfg.PartialSessionTTL, err)
	}
	for value, want := range map[string]time.Duration{"1m": time.Minute, "5m": 5 * time.Minute, "15m": 15 * time.Minute} {
		settings, err := buildServerConfig(fileConfig{Server: fileServer{Users: fileUsers{Auth: fileUserAuth{PartialSessionTTL: value}}}})
		if err != nil || settings.PartialSessionTTL != want {
			t.Errorf("partial session TTL %q = (%v, %v), want %v", value, settings.PartialSessionTTL, err, want)
		}
	}
	for _, value := range []string{"30s", "16m", "invalid"} {
		settings, err := buildServerConfig(fileConfig{Server: fileServer{Users: fileUsers{Auth: fileUserAuth{PartialSessionTTL: value}}}})
		if err != nil || settings.PartialSessionTTL != 5*time.Minute || !settings.UsersEnabled {
			t.Errorf("invalid partial session TTL %q = (%+v, %v), want 5m with users preserved", value, settings, err)
		}
	}
	if settings, err := buildServerConfig(fileConfig{Server: fileServer{Users: fileUsers{Registration: fileUserRegistration{Mode: "invite-only"}}}}); err != nil || settings.RegistrationMode != "open" {
		t.Fatalf("unsupported registration mode = (%q, %v), want default open", settings.RegistrationMode, err)
	}
	for value, want := range map[string]time.Duration{
		"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
		"48h": 48 * time.Hour, "7d": 7 * 24 * time.Hour,
	} {
		settings, err := buildServerConfig(fileConfig{Server: fileServer{Users: fileUsers{Registration: fileUserRegistration{InviteExpiration: value}}}})
		if err != nil || settings.InviteExpiration != want {
			t.Errorf("invite expiration %q = (%v, %v), want %v", value, settings.InviteExpiration, err, want)
		}
	}
	if settings, err := buildServerConfig(fileConfig{Server: fileServer{Users: fileUsers{Registration: fileUserRegistration{InviteExpiration: "2d"}}}}); err != nil || settings.InviteExpiration != 7*24*time.Hour {
		t.Fatalf("unsupported invite expiration = (%v, %v), want default seven days", settings.InviteExpiration, err)
	}
	if settings, err := buildServerConfig(fileConfig{Server: fileServer{AdminPath: "healthz"}}); err != nil || settings.AdminPath != defaultAdminPath {
		t.Fatalf("reserved admin path = (%q, %v), want default", settings.AdminPath, err)
	}
	for alias, want := range map[string]string{"prod": "production", "dev": "development", "devel": "development"} {
		t.Setenv("MODE", alias)
		cfg, err := buildServerConfig(fileConfig{Server: fileServer{Mode: "production", AdminPath: "ops"}})
		if err != nil || cfg.Mode != want {
			t.Errorf("buildServerConfig(MODE=%q) = (%q, %v), want %q", alias, cfg.Mode, err, want)
		}
	}
	t.Setenv("MODE", "invalid")
	if settings, err := buildServerConfig(fileConfig{Server: fileServer{Mode: "production", AdminPath: "ops"}}); err != nil || settings.Mode != "production" {
		t.Fatalf("invalid MODE = (%q, %v), want production default", settings.Mode, err)
	}
}

func TestUserRoleConfigurationSeedsCustomRoles(t *testing.T) {
	var roles fileUserRoles
	if err := yaml.Unmarshal([]byte("available:\n  - admin\n  - moderator\n  - user\n  - readonly\ndefault: readonly\npermissions_readonly:\n  - read\n"), &roles); err != nil {
		t.Fatalf("decode user roles: %v", err)
	}
	defaultRole, available, definitions, err := buildUserRoleSettings(roles)
	if err != nil {
		t.Fatalf("build user role settings: %v", err)
	}
	if defaultRole != "readonly" || !reflect.DeepEqual(available, []string{"admin", "moderator", "user", "readonly"}) {
		t.Fatalf("role settings default/options = %q/%v", defaultRole, available)
	}
	var custom *UserRoleDefinition
	for index := range definitions {
		if definitions[index].Name == "readonly" {
			custom = &definitions[index]
		}
	}
	if custom == nil || custom.Builtin || !reflect.DeepEqual(custom.Permissions, []string{"read"}) {
		t.Fatalf("custom role definition = %+v", custom)
	}

	if _, _, _, err := buildUserRoleSettings(fileUserRoles{Available: []string{"user", "readonly"}, Permissions: map[string][]string{"readonly": {"unknown"}}}); err == nil {
		t.Fatal("unknown custom role permission was accepted")
	}
}

func TestBuildServerConfigNormalizesAndDeduplicatesDomainEntries(t *testing.T) {
	t.Setenv("MODE", "production")
	t.Setenv("DOMAIN", "https://MyApp.com:8443/path?q=1#section, myapp.com., ftp://bad.example.com, user@example.net")

	settings, err := buildServerConfig(fileConfig{Server: fileServer{FQDN: "stored.example.com"}})
	if err != nil {
		t.Fatalf("buildServerConfig() error = %v", err)
	}
	if settings.Domain != "myapp.com" || !reflect.DeepEqual(settings.URLDomains, []string{"myapp.com"}) {
		t.Fatalf("DOMAIN normalization = (primary %q, entries %#v), want (myapp.com, [myapp.com])", settings.Domain, settings.URLDomains)
	}
}

func TestParsePortSettingSupportsSingleAndDualPorts(t *testing.T) {
	for _, test := range []struct {
		value any
		want  listenerPorts
		bad   bool
	}{
		{value: 8090, want: listenerPorts{HTTP: 8090}},
		{value: "8090,8443", want: listenerPorts{HTTP: 8090, HTTPS: 8443}},
		{value: " 80 , 443 ", want: listenerPorts{HTTP: 80, HTTPS: 443}},
		{value: "0", bad: true},
		{value: "8090,70000", bad: true},
		{value: "8090,8443,9443", bad: true},
		{value: "8090,8090", bad: true},
	} {
		got, err := parsePortSetting(test.value)
		if test.bad {
			if err == nil {
				t.Errorf("parsePortSetting(%v) = %+v, want error", test.value, got)
			}
			continue
		}
		if err != nil || got != test.want {
			t.Errorf("parsePortSetting(%v) = (%+v, %v), want %+v", test.value, got, err, test.want)
		}
	}
}

func TestBuildServerConfigDualPortsRequireAndEnableTLS(t *testing.T) {
	t.Setenv("PORT", "")
	dual := fileConfig{Server: fileServer{Port: "8090,8443", SSL: fileSSL{Enabled: true}}}
	settings, err := buildServerConfig(dual)
	if err != nil || settings.Port != 8090 || settings.HTTPSPort != 8443 || !settings.TLSEnabled {
		t.Fatalf("dual-port settings = (%+v, %v), want HTTP 8090, HTTPS 8443 with TLS", settings, err)
	}
	dual.Server.SSL.Enabled = false
	if _, err := buildServerConfigValidated(dual); err == nil {
		t.Fatal("dual-port configuration started without server.ssl.enabled")
	}
	singleTLS, err := buildServerConfig(fileConfig{Server: fileServer{Port: 443}})
	if err != nil || singleTLS.Port != 443 || !singleTLS.TLSEnabled {
		t.Fatalf("single port 443 settings = (%+v, %v), want HTTPS-only", singleTLS, err)
	}
}

func TestBuildSEOConfigAppliesDefaultsAndFiltersCustomMetadata(t *testing.T) {
	seo := buildSEOConfig(fileSEO{
		Keywords:       []string{" ci ", "build automation", ""},
		Author:         "Example Org",
		TitleSeparator: " | ",
		Sitemap:        fileSEOSitemap{MaxURLs: 2, IncludeImages: true},
		Feed:           fileSEOFeed{MaxItems: 12, Title: "CI news"},
		MetaTags:       map[string]string{"color-scheme": "dark light", "description": "override", "bad name": "ignored"},
		Canonical:      "https://example.test/platform",
		OpenGraph:      fileOpenGraph{Type: "website"},
	}, "TachyonCI")
	if strings.Join(seo.Keywords, ",") != "ci,build automation" || seo.Author != "Example Org" || seo.TitleSeparator != " | " || seo.Canonical != "https://example.test/platform" || !seo.OpenGraph.Enabled || seo.OpenGraph.SiteName != "TachyonCI" || !seo.Twitter.Enabled || seo.Twitter.Card != "summary_large_image" {
		t.Fatalf("SEO config = %+v", seo)
	}
	if len(seo.MetaTags) != 1 || seo.MetaTags["color-scheme"] != "dark light" {
		t.Fatalf("custom metadata = %+v, want only the valid non-reserved entry", seo.MetaTags)
	}
	if seo.Sitemap.MaxURLs != 2 || !seo.Sitemap.IncludeImages {
		t.Fatalf("sitemap configuration = %+v", seo.Sitemap)
	}
	if seo.Feed.MaxItems != 12 || seo.Feed.Title != "CI news" {
		t.Fatalf("feed configuration = %+v", seo.Feed)
	}

	invalid := buildSEOConfig(fileSEO{
		TitleSeparator: "too long separator",
		Canonical:      "https://example.test?query=value",
		Twitter:        fileTwitterCard{Card: "large"},
	}, "TachyonCI")
	if invalid.TitleSeparator != " - " || invalid.Canonical != "" || invalid.Twitter.Card != "summary_large_image" {
		t.Fatalf("invalid SEO values = %+v", invalid)
	}
	if got := buildSEOConfig(fileSEO{Sitemap: fileSEOSitemap{MaxURLs: 50001}}, "TachyonCI").Sitemap.MaxURLs; got != 50000 {
		t.Fatalf("invalid sitemap limit = %d, want default 50000", got)
	}
	if got := buildSEOConfig(fileSEO{}, "TachyonCI").Sitemap.MaxURLs; got != 50000 {
		t.Fatalf("default sitemap limit = %d, want 50000", got)
	}
	feedDefaults := buildSEOConfig(fileSEO{}, "TachyonCI").Feed
	if feedDefaults.MaxItems != 50 || feedDefaults.Title != "TachyonCI" {
		t.Fatalf("default feed configuration = %+v", feedDefaults)
	}
	if got := buildSEOConfig(fileSEO{Feed: fileSEOFeed{MaxItems: 201}}, "TachyonCI").Feed.MaxItems; got != 50 {
		t.Fatalf("invalid feed item limit = %d, want default 50", got)
	}
	disabled := false
	optOut := buildSEOConfig(fileSEO{OpenGraph: fileOpenGraph{Enabled: &disabled}, Twitter: fileTwitterCard{Enabled: &disabled}}, "TachyonCI")
	if optOut.OpenGraph.Enabled || optOut.Twitter.Enabled {
		t.Fatalf("disabled social metadata groups remained enabled: %+v", optOut)
	}
}

func TestBuildSEOConfigValidatesVerificationMetadata(t *testing.T) {
	seo := buildSEOConfig(fileSEO{Verification: fileVerification{
		Google: "G_123", Bing: "AB12CD", Yandex: "ab12cd", Baidu: "Baidu12", Pinterest: "a1b2c3", Facebook: "facebook12",
		Custom: []fileVerificationTag{
			{Name: "norton-safeweb-site-verification", Content: "safe-code"},
			{Property: "fb:app_id", Content: "123456789"},
			{Name: "bad name", Content: "ignored"},
			{Name: "both", Property: "fb:app_id", Content: "ignored"},
			{Name: "empty-content", Content: " "},
		},
	}}, "TachyonCI")
	if len(seo.Verification) != 8 {
		t.Fatalf("verification tags = %+v, want six providers and two valid custom tags", seo.Verification)
	}
	want := map[string]string{
		"google-site-verification": "G_123", "msvalidate.01": "AB12CD",
		"yandex-verification": "ab12cd", "baidu-site-verification": "Baidu12",
		"p:domain_verify": "a1b2c3", "fb:domain_verification": "facebook12",
		"norton-safeweb-site-verification": "safe-code", "fb:app_id": "123456789",
	}
	for _, tag := range seo.Verification {
		attribute := tag.Name
		if attribute == "" {
			attribute = tag.Property
		}
		if want[attribute] != tag.Content {
			t.Errorf("verification tag %q = %q, want %q", attribute, tag.Content, want[attribute])
		}
		delete(want, attribute)
	}
	if len(want) != 0 {
		t.Errorf("missing verification tags: %+v", want)
	}
}

func TestSetSEOVerificationPersistsOnlyValidSettings(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	input := SEOVerificationInput{
		Google: "G_123", Bing: "AB12CD", Facebook: "facebook12",
		Custom: []VerificationMetaTag{{Name: "norton-safeweb-site-verification", Content: "safe-code"}, {Property: "fb:app_id", Content: "123456789"}},
	}
	if err := SetSEOVerification(input); err != nil {
		t.Fatalf("SetSEOVerification(valid) error = %v", err)
	}
	path := filepath.Join(configDir, "server.d", "branding.yml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Server.Branding.SEO == nil || saved.Server.Branding.SEO.Verification.Google != "G_123" || len(saved.Server.Branding.SEO.Verification.Custom) != 2 {
		t.Fatalf("persisted verification settings = %+v", saved.Server.Branding.SEO)
	}
	if err := SetSEOVerification(SEOVerificationInput{Bing: "lowercase"}); err == nil {
		t.Fatal("SetSEOVerification(invalid) succeeded")
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Server.Branding.SEO.Verification.Bing != "AB12CD" {
		t.Fatalf("invalid save changed persisted settings: %+v", saved.Server.Branding.SEO.Verification)
	}
}

func TestNormalizeBrandImageAllowsOnlyHTTPSDataAndSafeAssets(t *testing.T) {
	configDir := configTestTempDir(t)
	dataDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATA_DIR", dataDir)
	assets := filepath.Join(dataDir, "assets")
	if err := os.Mkdir(assets, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "logo.svg"), []byte("<svg></svg>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "notes.txt"), []byte("not an image"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "logo.gif"), []byte("gif"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(assets, "large.png"), make([]byte, paths.BrandAssetMaxSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ input, want string }{
		{"https://cdn.example.test/logo.svg", "https://cdn.example.test/logo.svg"},
		{"HTTPS://cdn.example.test/logo.svg", "https://cdn.example.test/logo.svg"},
		{"data:image/png;base64,AAAA", "data:image/png;base64,AAAA"},
		{"DATA:image/png;base64,AAAA", "DATA:image/png;base64,AAAA"},
		{"data:image/gif;base64,R0lGODlh", ""},
		{"data:image/png;base64," + strings.Repeat("A", 350*1024), ""},
		{"data:image/png;base64,not-base64", ""},
		{"data:text/html;base64,PHNjcmlwdD4=", ""},
		{"logo.svg", "/assets/logo.svg"},
		{"javascript:alert(1)", ""},
		{"../server.yml", ""},
		{"notes.txt", ""},
		{"logo.gif", ""},
		{"large.png", ""},
		{"missing.svg", ""},
	} {
		if got := normalizeBrandImage(test.input, "server.branding.logo"); got != test.want {
			t.Errorf("normalizeBrandImage(%q) = %q, want %q", test.input, got, test.want)
		}
	}
}

func TestMCPHelpDefaultsAndPersistsInPagesAreaFile(t *testing.T) {
	stored := fileConfig{FirstRun: true}
	changed, err := applyInitOnlyEnv(&stored)
	if err != nil || !changed || stored.Server.Pages.Help.MCP != DefaultMCPHelp {
		t.Fatalf("MCP default = %t, %v, %q", changed, err, stored.Server.Pages.Help.MCP)
	}
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	areaPath := filepath.Join(areaDir, "pages.yml")
	if err := os.WriteFile(areaPath, []byte("server:\n  pages:\n    contact:\n      enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	content := "## Project guidance\n\nUse `projects_list` for the caller's projects."
	if err := SaveMCPHelp(content); err != nil {
		t.Fatalf("SaveMCPHelp() error = %v", err)
	}
	loaded, err := loadFileConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Server.Pages.Help.MCP != content {
		t.Fatalf("stored MCP help = %q, want %q", loaded.Server.Pages.Help.MCP, content)
	}
	areaData, err := os.ReadFile(areaPath)
	if err != nil || !strings.Contains(string(areaData), "contact:") || !strings.Contains(string(areaData), "mcp:") {
		t.Fatalf("pages area file = %q, error %v", areaData, err)
	}
	if info, err := os.Stat(areaPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("pages area file mode = %v, error %v", info, err)
	}
	if info, err := os.Stat(areaDir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("pages area directory mode = %v, error %v", info, err)
	}
	for _, invalid := range []string{" \n ", strings.Repeat("x", MaxMCPHelpBytes+1)} {
		if err := SaveMCPHelp(invalid); err == nil {
			t.Errorf("SaveMCPHelp accepted %d-byte invalid content", len(invalid))
		}
	}
}

func TestDatabaseConnectionEnvironmentSeedsOnFirstRunOnly(t *testing.T) {
	t.Setenv("DATABASE_DRIVER", "sqlite")
	// trufflehog:ignore
	t.Setenv("DATABASE_URL", "postgres://user:secret@example.invalid/test") // trufflehog:ignore
	stored := fileConfig{FirstRun: true}
	changed, err := applyInitOnlyEnv(&stored)
	if err != nil || !changed {
		t.Fatalf("applyInitOnlyEnv() = (%t, %v), want initial connection saved", changed, err)
	}
	// trufflehog:ignore
	if stored.Server.Database.Driver != "postgres" || stored.Server.Database.URL != "postgres://user:secret@example.invalid/test" { // trufflehog:ignore
		t.Fatalf("seeded database config = %+v, want URL scheme to select postgres", stored.Server.Database)
	}

	t.Setenv("DATABASE_DRIVER", "mysql")
	t.Setenv("DATABASE_URL", "mysql://ignored.invalid/next")
	got := buildDatabaseConfig(fileDatabase{Driver: stored.Server.Database.Driver, URL: stored.Server.Database.URL, MaxConns: 8, MaxIdle: 3})
	if got.Type != "postgres" || got.DSN != stored.Server.Database.URL || got.MaxConns != 8 || got.MaxIdleConn != 3 {
		t.Fatalf("buildDatabaseConfig() = %+v, want saved PostgreSQL connection", got)
	}

	t.Setenv("DATABASE_URL", "")
	got = buildDatabaseConfig(fileDatabase{Driver: "sqlite"})
	if got.DSN != paths.DatabaseDir()+"/server.db" {
		t.Fatalf("default SQLite DSN = %q", got.DSN)
	}
}

func TestLibSQLDatabaseConfigUsesURLDriverAndSeparateToken(t *testing.T) {
	for _, scheme := range []string{"libsql", "https", "http"} {
		url := scheme + "://database.example.test"
		got := buildDatabaseConfig(fileDatabase{URL: url, Token: "separate-token", SSLCa: "private-ca.pem"})
		if got.Type != "libsql" || got.DSN != url || got.Token != "separate-token" || got.SSLCa != "private-ca.pem" {
			t.Errorf("buildDatabaseConfig(%q) = %+v", url, got)
		}
	}
}

func TestTopLevelDatabaseAndCacheSettingsParseForRuntime(t *testing.T) {
	var stored fileConfig
	if err := yaml.Unmarshal([]byte(`db:
  driver: postgres
  host: db.internal
  port: "5432"
  name: app
  username: appuser
  sslmode: verify-full
  cache:
    path: /var/lib/app/db/cache.db
    sync_interval: 45s
    max_age: 2h
  sync:
    enabled: false
    interval: 8s
  pool:
    max_open: 40
    max_idle: 8
    max_lifetime: 10m
    max_idle_time: 2m
cache:
  type: valkey
  host: cache.internal
  port: 6380
  db: 3
  tls: true
  tls_skip_verify: false
  pool_size: 12
  min_idle: 4
  timeout: 7s
  prefix: "app:"
  ttl: 3h
  cluster: true
  cluster_nodes: ["cache-a:6379", "cache-b:6379"]
`), &stored); err != nil {
		t.Fatalf("unmarshal top-level connection settings: %v", err)
	}
	stored.Database = mergeFileDatabase(stored.Server.Database, stored.Database)
	database := buildDatabaseConfig(stored.Database)
	if database.Type != "postgres" || database.Host != "db.internal" || database.Port != "5432" || database.SSLMode != "verify-full" || database.Cache.SyncInterval != 45*time.Second || database.Sync.Enabled || database.Pool.MaxOpen != 40 {
		t.Fatalf("database config = %+v", database)
	}
	cache := buildCacheConfig(stored.Cache)
	if cache.Type != "valkey" || cache.Host != "cache.internal" || cache.Port != 6380 || cache.DB != 3 || !cache.TLS || cache.TLSSkipVerify || cache.PoolSize != 12 || cache.Timeout != 7*time.Second || cache.TTL != 3*time.Hour || !cache.Cluster || len(cache.ClusterNodes) != 2 {
		t.Fatalf("cache config = %+v", cache)
	}
}

func TestCachePrivateCAEnablesCertificateVerificationByDefault(t *testing.T) {
	var stored fileConfig
	if err := yaml.Unmarshal([]byte("cache:\n  type: valkey\n  tls: true\n  tls_ca: private-ca.pem\n"), &stored); err != nil {
		t.Fatalf("unmarshal cache settings: %v", err)
	}
	if cache := buildCacheConfig(stored.Cache); cache.TLSSkipVerify {
		t.Fatal("cache TLS with a private CA must verify certificates by default")
	}

	if err := yaml.Unmarshal([]byte("cache:\n  type: valkey\n  tls: true\n  tls_skip_verify: true\n  tls_ca: private-ca.pem\n"), &stored); err != nil {
		t.Fatalf("unmarshal explicit cache TLS settings: %v", err)
	}
	if cache := buildCacheConfig(stored.Cache); !cache.TLSSkipVerify {
		t.Fatal("explicit tls_skip_verify setting must take precedence over the CA default")
	}
}

func TestSaveDatabaseURLMovesCredentialToSecretsFile(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// trufflehog:ignore
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  database:\n    url: postgres://user:secret@example.invalid/db\n"), 0o600); err != nil { // trufflehog:ignore
		t.Fatal(err)
	}
	// trufflehog:ignore
	if err := os.WriteFile(filepath.Join(areaDir, "database.yml"), []byte("server:\n  database:\n    max_conns: 8\n    url: postgres://user:secret@example.invalid/db\n"), 0o600); err != nil { // trufflehog:ignore
		t.Fatal(err)
	}
	if err := SaveDatabaseURL("postgres://user:secret@example.invalid/db"); err != nil {
		t.Fatalf("SaveDatabaseURL() error = %v", err)
	}
	for _, path := range []string{filepath.Join(configDir, "server.yml"), filepath.Join(areaDir, "database.yml")} {
		data, err := os.ReadFile(path)
		if err != nil || strings.Contains(string(data), "secret") {
			t.Errorf("credential remained in %s: %q (error %v)", path, data, err)
		}
	}
	loaded, err := loadFileConfig()
	if err != nil || loaded.Server.Database.URL != "postgres://user:secret@example.invalid/db" {
		t.Fatalf("loaded database URL = %q, error %v", loaded.Server.Database.URL, err)
	}
}

func TestMigrateDatabaseCacheSecretsEncryptsBeforeRemovingSources(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	areaDir := filepath.Join(configDir, "server.d")
	if err := os.MkdirAll(areaDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mainConfig := filepath.Join(configDir, "server.yml")
	dropIn := filepath.Join(areaDir, "connections.yml")
	// trufflehog:ignore
	mainData := []byte("db:\n  password: db-pass\n  token: db-token\n  url: postgres://u:p@db/app\ncache:\n  password: cache-pass\n  url: valkey://cache-pass@cache:6379/0\n") // trufflehog:ignore
	dropInData := []byte("db:\n  password: db-pass\n")
	if err := os.WriteFile(mainConfig, mainData, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dropIn, dropInData, 0o600); err != nil {
		t.Fatal(err)
	}
	stored := fileConfig{
		// trufflehog:ignore
		Database: fileDatabase{Password: "db-pass", Token: "db-token", URL: "postgres://u:p@db/app"}, // trufflehog:ignore
		Cache:    fileCache{Password: "cache-pass", URL: "valkey://cache-pass@cache:6379/0"},
	}
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	changed, err := MigrateDatabaseCacheSecrets(&stored, key)
	if err != nil || !changed {
		t.Fatalf("MigrateDatabaseCacheSecrets() = (%t, %v)", changed, err)
	}
	// trufflehog:ignore
	if stored.Database.Password != "db-pass" || stored.Database.Token != "db-token" || stored.Database.URL != "postgres://u:p@db/app" || stored.Cache.Password != "cache-pass" || stored.Cache.URL != "valkey://cache-pass@cache:6379/0" { // trufflehog:ignore
		t.Fatalf("runtime secret values were not restored: db=%+v cache=%+v", stored.Database, stored.Cache)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretRoot, err := parseSecretYAML(secretData, "secrets.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ path, want string }{
		{"db.password", "db-pass"}, {"db.token", "db-token"}, {"db.url", "postgres://u:p@db/app"},
		{"cache.password", "cache-pass"}, {"cache.url", "valkey://cache-pass@cache:6379/0"},
	} {
		parts := strings.Split(test.path, ".")
		node := yamlMappingLookup(secretRoot.Content[0], parts...)
		if node == nil || !strings.HasPrefix(node.Value, "enc:v1:") {
			t.Errorf("%s secret = %v, want enc:v1 value", test.path, node)
			continue
		}
		value, err := decryptSecretAt(node.Value, key, test.path)
		if err != nil || value != test.want {
			t.Errorf("decrypt %s = (%q, %v), want %q", test.path, value, err, test.want)
		}
	}
	for _, source := range []string{mainConfig, dropIn} {
		data, err := os.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "db-pass") || strings.Contains(string(data), "db-token") || strings.Contains(string(data), "u:p@db") || strings.Contains(string(data), "cache-pass") {
			t.Errorf("secret remained in source %s: %s", source, data)
		}
		if _, err := os.Stat(source + ".bak"); err != nil {
			t.Errorf("source backup %s missing: %v", source+".bak", err)
		}
	}
}

func TestMigrateDatabaseCacheSecretsKeepsSourceWhenEncryptionFails(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	data := []byte("db:\n  password: do-not-remove\n")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	stored := fileConfig{Database: fileDatabase{Password: "do-not-remove"}}
	if _, err := MigrateDatabaseCacheSecrets(&stored, "invalid-key"); err == nil {
		t.Fatal("MigrateDatabaseCacheSecrets() accepted an invalid encryption key")
	}
	after, err := os.ReadFile(path)
	if err != nil || string(after) != string(data) {
		t.Fatalf("source changed after encryption failure: %q, error %v", after, err)
	}
}

func TestMigrateDatabaseCacheSecretsKeepsEnvironmentReferencesEncrypted(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DB_PASSWORD", "live-db-password")
	t.Setenv("CACHE_URL", "rediss://user:live-cache-password@cache.internal/0")
	stored := fileConfig{
		Database: fileDatabase{Password: "${DB_PASSWORD}"},
		Cache:    fileCache{URL: "${CACHE_URL}"},
	}
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	changed, err := MigrateDatabaseCacheSecrets(&stored, key)
	if err != nil || !changed {
		t.Fatalf("MigrateDatabaseCacheSecrets() = (%t, %v)", changed, err)
	}
	if stored.Database.Password != "live-db-password" || stored.Cache.URL != "rediss://user:live-cache-password@cache.internal/0" {
		t.Fatalf("expanded runtime secrets = db %q, cache %q", stored.Database.Password, stored.Cache.URL)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretRoot, err := parseSecretYAML(secretData, "secrets.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ path, want string }{
		{"db.password", "${DB_PASSWORD}"}, {"cache.url", "${CACHE_URL}"},
	} {
		parts := strings.Split(test.path, ".")
		node := yamlMappingLookup(secretRoot.Content[0], parts...)
		if node == nil || !strings.HasPrefix(node.Value, "enc:v1:") {
			t.Errorf("%s reference not encrypted: %v", test.path, node)
			continue
		}
		value, err := decryptSecretAt(node.Value, key, test.path)
		if err != nil || value != test.want {
			t.Errorf("decrypt %s = (%q, %v), want %q", test.path, value, err, test.want)
		}
	}
}

func TestLibSQLTokenFromEnvironmentURLReferenceMovesToCanonicalTokenSecret(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	t.Setenv("DATABASE_URL", "libsql://db.example.test?authToken=runtime-token")
	configPath := filepath.Join(configDir, "server.yml")
	configData := []byte("db:\n  driver: libsql\n  url: ${DATABASE_URL}\n")
	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	stored := fileConfig{Database: fileDatabase{Driver: "libsql", URL: "${DATABASE_URL}"}}
	if _, err := MigrateDatabaseCacheSecrets(&stored, key); err != nil {
		t.Fatalf("migrate URL reference: %v", err)
	}
	if !normalizeLibSQLDatabaseURL(&stored.Database) {
		t.Fatal("normalizeLibSQLDatabaseURL() did not extract the referenced URL token")
	}
	if _, err := MigrateDatabaseCacheSecrets(&stored, key); err != nil {
		t.Fatalf("migrate extracted token: %v", err)
	}
	if stored.Database.URL != "libsql://db.example.test" || stored.Database.Token != "runtime-token" {
		t.Fatalf("runtime database settings = URL %q, token %q", stored.Database.URL, stored.Database.Token)
	}
	secretData, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
	if err != nil {
		t.Fatal(err)
	}
	secretRoot, err := parseSecretYAML(secretData, "secrets.yml")
	if err != nil {
		t.Fatal(err)
	}
	urlNode := yamlMappingLookup(secretRoot.Content[0], "db", "url")
	tokenNode := yamlMappingLookup(secretRoot.Content[0], "db", "token")
	if urlNode == nil || !strings.HasPrefix(urlNode.Value, "enc:v1:") || tokenNode == nil || !strings.HasPrefix(tokenNode.Value, "enc:v1:") {
		t.Fatalf("secrets must contain encrypted db.url reference and db.token: %s", secretData)
	}
	urlReference, err := decryptSecretAt(urlNode.Value, key, "db.url")
	if err != nil || urlReference != "${DATABASE_URL}" {
		t.Fatalf("db.url secret = (%q, %v), want encrypted environment reference", urlReference, err)
	}
	token, err := decryptSecretAt(tokenNode.Value, key, "db.token")
	if err != nil || token != "runtime-token" {
		t.Fatalf("db.token secret = (%q, %v), want extracted token", token, err)
	}
	after, err := os.ReadFile(configPath)
	if err != nil || strings.Contains(string(after), "DATABASE_URL") || strings.Contains(string(after), "runtime-token") {
		t.Fatalf("source configuration retained URL reference or token: %q, error %v", after, err)
	}
}

func TestLibSQLURLTokenMovesToSecretsAndExistingTokenWins(t *testing.T) {
	for _, test := range []struct {
		name       string
		configured string
		query      string
		wantToken  string
	}{
		{name: "move query token", query: "authToken=url-token", wantToken: "url-token"},
		{name: "existing secret wins", configured: "saved-token", query: "auth_token=url-token", wantToken: "saved-token"},
	} {
		t.Run(test.name, func(t *testing.T) {
			configDir := configTestTempDir(t)
			t.Setenv("CONFIG_DIR", configDir)
			url := "libsql://database.example.test?" + test.query
			database := fileDatabase{Driver: "libsql", URL: url, Token: test.configured}
			if !normalizeLibSQLDatabaseURL(&database) {
				t.Fatal("normalizeLibSQLDatabaseURL() did not report a change")
			}
			if database.URL != "libsql://database.example.test" || database.Token != test.wantToken {
				t.Fatalf("normalized database = URL %q, token %q; want clean URL and token %q", database.URL, database.Token, test.wantToken)
			}
			path := filepath.Join(configDir, "server.yml")
			if err := os.WriteFile(path, []byte("server:\n  database:\n    driver: libsql\n    url: "+database.URL+"\n    token: "+database.Token+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			dropInDir := filepath.Join(configDir, "server.d")
			if err := os.MkdirAll(dropInDir, 0o700); err != nil {
				t.Fatal(err)
			}
			dropInPath := filepath.Join(dropInDir, "database.yml")
			if err := os.WriteFile(dropInPath, []byte("server:\n  database:\n    token: "+database.Token+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := SaveDatabaseToken(database.Token); err != nil {
				t.Fatalf("SaveDatabaseToken(): %v", err)
			}
			secretFile, err := os.ReadFile(filepath.Join(configDir, "secrets.yml"))
			if err != nil || !strings.Contains(string(secretFile), "token: "+test.wantToken) {
				t.Fatalf("secrets file does not contain the database token: %q (%v)", secretFile, err)
			}
			data, err := os.ReadFile(path)
			if err != nil || strings.Contains(string(data), test.wantToken) {
				t.Fatalf("database token remained in %s: %q (%v)", path, data, err)
			}
			dropInData, err := os.ReadFile(dropInPath)
			if err != nil || strings.Contains(string(dropInData), test.wantToken) {
				t.Fatalf("database token remained in %s: %q (%v)", dropInPath, dropInData, err)
			}
			loaded, err := loadFileConfig()
			if err != nil || loaded.Server.Database.Token != test.wantToken || loaded.Server.Database.URL != database.URL {
				t.Fatalf("loaded libSQL settings = (%q, %q), error %v", loaded.Server.Database.URL, loaded.Server.Database.Token, err)
			}
		})
	}
}

func TestSetBackupSettingsValidatesAndPersistsCompletePolicy(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n  branding:\n    title: Preserve me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := BackupConfig{
		Enabled: true, HourlyEnabled: true,
		Retention: BackupRetentionConfig{MaxBackups: 2, KeepWeekly: 4, KeepMonthly: 6, KeepYearly: 2, MaxTotalSize: "25%"},
	}
	if err := SetBackupSettings(settings); err != nil {
		t.Fatalf("SetBackupSettings() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Server.Backup.Enabled == nil || !*saved.Server.Backup.Enabled || saved.Server.Backup.HourlyEnabled == nil || !*saved.Server.Backup.HourlyEnabled ||
		saved.Server.Backup.Retention.MaxBackups == nil || *saved.Server.Backup.Retention.MaxBackups != 2 || saved.Server.Backup.Retention.KeepWeekly != 4 || saved.Server.Backup.Retention.MaxTotalSize != "25%" ||
		saved.Scheduler.Tasks["backup_daily"].Enabled == nil || !*saved.Scheduler.Tasks["backup_daily"].Enabled || saved.Scheduler.Tasks["backup_hourly"].Enabled == nil || !*saved.Scheduler.Tasks["backup_hourly"].Enabled || saved.Server.Branding.Title != "Preserve me" {
		t.Fatalf("saved backup policy = %+v", saved.Server)
	}
	for _, invalid := range []BackupConfig{
		{Retention: BackupRetentionConfig{MaxBackups: 0}},
		{Retention: BackupRetentionConfig{MaxBackups: 1, KeepWeekly: -1}},
		{Retention: BackupRetentionConfig{MaxBackups: 1, MaxTotalSize: "invalid"}},
	} {
		if err := SetBackupSettings(invalid); err == nil {
			t.Errorf("SetBackupSettings(%+v) accepted invalid retention", invalid.Retention)
		}
	}
}

func TestSetNotificationSettingsPersistsValidatedDropin(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.d", "notifications.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("server:\n  notifications:\n    email:\n      smtp:\n        host: mail.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := NotificationConfig{
		RetentionDays: 30, BackupSuccess: true, BackupFailure: false, SSLExpiring: true,
		SSLExpiringDays: 21, SSLRenewalFailure: false,
		SecurityAlerts: true, UpdateAvailable: true,
	}
	if err := SetNotificationSettings(settings); err != nil {
		t.Fatalf("SetNotificationSettings() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read notification drop-in: %v", err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatalf("decode notification drop-in: %v", err)
	}
	got := buildNotificationConfig(saved.Server.Notifications)
	if got != settings || saved.Server.Notifications.Email.SMTP.Host != "mail.example.test" {
		t.Fatalf("saved notification settings = %+v, want %+v", got, settings)
	}
	for _, invalidDays := range []int{0} {
		invalid := settings
		invalid.SSLExpiringDays = invalidDays
		if err := SetNotificationSettings(invalid); err == nil {
			t.Errorf("SetNotificationSettings() accepted %d expiry days", invalidDays)
		}
	}
}

func TestSetRobotsConfigPersistsValidatedWebDropin(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.d", "web.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("web:\n  cors: https://client.example.test\n  headers:\n    honor_dnt: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := WebRobotsConfig{Allow: []string{" / ", "/api"}, Deny: []string{"/server/administration"}}
	if err := SetRobotsConfig(settings); err != nil {
		t.Fatalf("SetRobotsConfig() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read web.yml: %v", err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatalf("decode web.yml: %v", err)
	}
	if strings.Join(saved.Web.Robots.Allow, ",") != "/,/api" || strings.Join(saved.Web.Robots.Deny, ",") != "/server/administration" {
		t.Fatalf("saved robots rules = %+v", saved.Web.Robots)
	}
	if saved.Web.CORS != "https://client.example.test" || !saved.Web.Headers.HonorDNT {
		t.Fatalf("unrelated web settings changed: %+v", saved.Web)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("web.yml mode = %v, error=%v", info, err)
	}
	if err := SetRobotsConfig(WebRobotsConfig{Allow: []string{"relative"}}); err == nil {
		t.Fatal("SetRobotsConfig() accepted a relative path")
	}
}

func TestTrackingConfigValidationAndPersistence(t *testing.T) {
	for _, test := range []struct {
		name string
		cfg  TrackingConfig
		want bool
	}{
		{name: "disabled", cfg: TrackingConfig{}, want: true},
		{name: "google", cfg: TrackingConfig{Type: "google", ID: "G-ABC123"}, want: true},
		{name: "matomo", cfg: TrackingConfig{Type: "matomo", ID: "1", URL: "https://stats.example.test"}, want: true},
		{name: "self-hosted custom HTTPS port", cfg: TrackingConfig{Type: "umami", ID: "01234567-89ab-cdef-0123-456789abcdef", URL: "https://stats.example.test:8443"}, want: true},
		{name: "plausible", cfg: TrackingConfig{Type: "plausible", ID: "example.test"}, want: true},
		{name: "invalid google", cfg: TrackingConfig{Type: "google", ID: "javascript:alert(1)"}},
		{name: "private HTTP URL", cfg: TrackingConfig{Type: "umami", ID: "01234567-89ab-cdef-0123-456789abcdef", URL: "http://analytics.example.test"}},
		{name: "unknown provider", cfg: TrackingConfig{Type: "unknown"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := ValidateTracking(test.cfg)
			if (err == nil) != test.want {
				t.Fatalf("ValidateTracking(%+v) error = %v, want valid=%t", test.cfg, err, test.want)
			}
		})
	}
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	if err := SetTrackingConfig(TrackingConfig{Type: "plausible", ID: "example.test", URL: "https://analytics.example.test/"}); err != nil {
		t.Fatalf("SetTrackingConfig() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.d", "privacy.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Server.Tracking.Type != "plausible" || saved.Server.Tracking.ID != "example.test" || saved.Server.Tracking.URL != "https://analytics.example.test" {
		t.Fatalf("persisted tracking config = %+v", saved.Server.Tracking)
	}
}

func TestPrivacyConfigValidationAndPersistence(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	settings := buildPrivacyConfig(filePrivacy{})
	settings.HashReportIPs, settings.ConsentPolicyVersion = false, "privacy-2"
	settings.ConsentShowUntilAcknowledged, settings.ConsentShowPreferences = false, false
	settings.ConsentMessage, settings.ConsentMessageIfSold = "Notice", "Sold notice"
	settings.ConsentPolicyText, settings.ConsentPolicyURL = "Policy", "/privacy"
	settings.ConsentDeclineText, settings.ConsentAcceptText = "No", "Yes"
	settings.ConsentPreferencesText, settings.DataSold = "Settings", true
	settings.DataSharing = []PrivacyDataSharing{{Condition: "analytics", When: "With consent", Data: "Page views"}}
	settings.RetentionPeriod = "Retain for 14 days."
	settings.CookiePreferences.Description = "Optional preference storage."
	settings.ThirdPartyServices = []PrivacyThirdPartyService{{Name: "Metrics", Purpose: "Analytics", DataSent: "Page views", PolicyURL: "https://metrics.example/policy"}}
	if err := SetPrivacyConfig(settings); err != nil {
		t.Fatalf("SetPrivacyConfig() error = %v", err)
	}
	data, err := os.ReadFile(filepath.Join(configDir, "server.d", "privacy.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var stored fileConfig
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	got := buildPrivacyConfig(stored.Server.Privacy)
	if !reflect.DeepEqual(got, settings) {
		t.Fatalf("persisted privacy config = %+v, want %+v", got, settings)
	}
	if err := ValidatePrivacyConfig(PrivacyConfig{ConsentPolicyVersion: "bad/version", ConsentPolicyURL: "/server/privacy"}); err == nil {
		t.Fatal("ValidatePrivacyConfig accepted an invalid policy version")
	}
	if err := ValidatePrivacyConfig(PrivacyConfig{ConsentPolicyVersion: "1", ConsentPolicyURL: "/server/privacy", CookieEssential: PrivacyCookieCategory{Enabled: false}}); err == nil {
		t.Fatal("ValidatePrivacyConfig accepted disabled essential cookies")
	}
	if err := ValidatePrivacyConfig(PrivacyConfig{ConsentPolicyVersion: "1", ConsentPolicyURL: "/server/privacy", CookieEssential: PrivacyCookieCategory{Enabled: true}, ThirdPartyServices: []PrivacyThirdPartyService{{Name: "Metrics", Purpose: "Analytics", DataSent: "Page views", PolicyURL: "http://metrics.example/policy"}}}); err == nil {
		t.Fatal("ValidatePrivacyConfig accepted a non-HTTPS third-party policy URL")
	}
}

func TestWebAdminSettingsValidateAndPreserveOtherWebDropinValues(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	webPath := filepath.Join(configDir, "server.d", "web.yml")
	if err := os.MkdirAll(filepath.Dir(webPath), 0o700); err != nil {
		t.Fatal(err)
	}
	original := "web:\n  robots:\n    allow: [/]\n  headers:\n    honor_dnt: false\n    custom_value: preserve-me\n  csp:\n    report_only: true\n  reports:\n    custom_value: preserve-me-too\n"
	if err := os.WriteFile(webPath, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := WebAdminSettings{CORS: "https://frontend.example.test", HonorSecGPC: true, HonorDNT: true, ReportsSampleRate: 0.25, ReportsRatePerMinute: 120, ReportsIPBurst: 20}
	if err := SetWebAdminSettings(settings); err != nil {
		t.Fatalf("SetWebAdminSettings() error = %v", err)
	}
	data, err := os.ReadFile(webPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Web.CORS != settings.CORS || saved.Web.Headers.HonorSecGPC == nil || !*saved.Web.Headers.HonorSecGPC || !saved.Web.Headers.HonorDNT || saved.Web.CSP.ReportsSampleRate == nil || *saved.Web.CSP.ReportsSampleRate != settings.ReportsSampleRate || saved.Web.Reports.RateLimitPerMinute != settings.ReportsRatePerMinute || saved.Web.Reports.RateLimitPerIPBurst != settings.ReportsIPBurst {
		t.Fatalf("saved web settings = %+v", saved.Web)
	}
	if !strings.Contains(string(data), "preserve-me") || !strings.Contains(string(data), "preserve-me-too") || !strings.Contains(string(data), "robots:") || !strings.Contains(string(data), "report_only: true") {
		t.Fatalf("unrelated web settings were lost: %s", data)
	}
	for _, invalid := range []WebAdminSettings{
		{CORS: "https://one.example.test, *", HonorSecGPC: true, ReportsSampleRate: 0.5, ReportsRatePerMinute: 60, ReportsIPBurst: 10},
		{CORS: "javascript:alert(1)", HonorSecGPC: true, ReportsSampleRate: 0.5, ReportsRatePerMinute: 60, ReportsIPBurst: 10},
		{CORS: "", HonorSecGPC: true, ReportsSampleRate: 1.1, ReportsRatePerMinute: 60, ReportsIPBurst: 10},
		{CORS: "", HonorSecGPC: true, ReportsSampleRate: 0.5, ReportsRatePerMinute: 60, ReportsIPBurst: 61},
	} {
		if err := ValidateWebAdminSettings(invalid); err == nil {
			t.Errorf("ValidateWebAdminSettings(%+v) accepted invalid values", invalid)
		}
	}
}

func TestSetSecurityTxtSettingsPersistsAuthoritativeAreaFiles(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	webPath := filepath.Join(configDir, "server.d", "web.yml")
	contactPath := filepath.Join(configDir, "server.d", "contact.yml")
	if err := os.MkdirAll(filepath.Dir(webPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(webPath, []byte("web:\n  cors: https://client.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contactPath, []byte("server:\n  contact:\n    general:\n      email: help@example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expires := time.Now().UTC().AddDate(0, 3, 0).Format("2006-01-02")
	if err := SetSecurityTxtSettings("https://security.example.test/report", "security@example.test", expires); err != nil {
		t.Fatalf("SetSecurityTxtSettings() error = %v", err)
	}
	var web fileConfig
	webData, err := os.ReadFile(webPath)
	if err != nil || yaml.Unmarshal(webData, &web) != nil {
		t.Fatalf("read/decode web.yml: error=%v", err)
	}
	wantExpiry, _ := time.Parse("2006-01-02", expires)
	if web.Web.Security.ReportURL != "https://security.example.test/report" || web.Web.Security.Expires != wantExpiry.UTC().Format(time.RFC3339) || web.Web.CORS != "https://client.example.test" {
		t.Fatalf("persisted web security = %+v, cors=%q", web.Web.Security, web.Web.CORS)
	}
	var contact fileConfig
	contactData, err := os.ReadFile(contactPath)
	if err != nil || yaml.Unmarshal(contactData, &contact) != nil {
		t.Fatalf("read/decode contact.yml: error=%v", err)
	}
	if contact.Server.Contact.Security.Email == nil || *contact.Server.Contact.Security.Email != "security@example.test" || contact.Server.Contact.General.Email == nil || *contact.Server.Contact.General.Email != "help@example.test" {
		t.Fatalf("persisted contact settings = %+v", contact.Server.Contact)
	}
	if err := SetSecurityTxtSettings("http://unsafe.example.test", "security@example.test", expires); err == nil {
		t.Fatal("SetSecurityTxtSettings() accepted an HTTP report URL")
	}
	if err := SetSecurityTxtSettings("https://security.example.test/report", "invalid", expires); err == nil {
		t.Fatal("SetSecurityTxtSettings() accepted an invalid contact address")
	}
	beforeWeb, err := os.ReadFile(webPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(contactPath, []byte("server: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SetSecurityTxtSettings("https://new.example.test/report", "security@example.test", expires); err == nil {
		t.Fatal("SetSecurityTxtSettings() accepted malformed contact configuration")
	}
	afterWeb, err := os.ReadFile(webPath)
	if err != nil || string(afterWeb) != string(beforeWeb) {
		t.Fatalf("web.yml changed after contact configuration failure: err=%v", err)
	}
}

func TestSetSecurityPolicyPersistsUnderWebSecurityAndValidatesText(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	serverPath := filepath.Join(configDir, "server.d", "server.yml")
	if err := os.MkdirAll(filepath.Dir(serverPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(serverPath, []byte("web:\n  cors: https://client.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	policy := "# Coordinated disclosure\n\nReport privately.\n"
	if err := SetSecurityPolicy(policy); err != nil {
		t.Fatalf("SetSecurityPolicy() error = %v", err)
	}
	data, err := os.ReadFile(serverPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved fileConfig
	if err := yaml.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Web.Security.Policy == nil || *saved.Web.Security.Policy != policy || saved.Web.CORS != "https://client.example.test" {
		t.Fatalf("persisted policy/cors = %v/%q", saved.Web.Security.Policy, saved.Web.CORS)
	}
	if err := SetSecurityPolicy(strings.Repeat("x", 65537)); err == nil {
		t.Fatal("SetSecurityPolicy() accepted more than 65,536 bytes")
	}
	if err := SetSecurityPolicy(string([]byte{0xff})); err == nil {
		t.Fatal("SetSecurityPolicy() accepted invalid UTF-8")
	}
}

func TestLoadBackupRetentionWarnsAndUsesSafeDefaults(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	if err := os.WriteFile(filepath.Join(configDir, "server.yml"), []byte("server:\n  backup:\n    retention:\n      max_backups: many\n      keep_weekly: -5\n      keep_monthly: 14\n      max_total_size: invalid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() rejected invalid retention values instead of warning: %v", err)
	}
	retention := loaded.Server.Backup.Retention
	if retention.MaxBackups != 1 || retention.KeepWeekly != 0 || retention.KeepMonthly != 14 || retention.MaxTotalSize != "10%" {
		t.Fatalf("normalized retention = %+v", retention)
	}
}

func TestAccountLockoutDefaultsOverridesAndValidation(t *testing.T) {
	defaults, err := buildAccountLockoutConfig(fileAccountLockout{})
	if err != nil || defaults.SoftAttempts != 5 || defaults.SoftWindow != 15*time.Minute || defaults.HardAttempts != 10 || defaults.HardDuration != time.Hour || defaults.PermanentAttempts != 15 || defaults.PermanentWindow != 24*time.Hour {
		t.Fatalf("account lockout defaults = (%+v, %v)", defaults, err)
	}
	var input fileAccountLockout
	if err := yaml.Unmarshal([]byte("soft_lock_attempts: 4\nsoft_lock_window: 10m\nsoft_lock_duration: 12m\nhard_lock_attempts: 8\nhard_lock_window: 45m\nhard_lock_duration: 90m\npermanent_lock_attempts: 12\npermanent_lock_window: 12h\n"), &input); err != nil {
		t.Fatal(err)
	}
	configured, err := buildAccountLockoutConfig(input)
	if err != nil || configured.SoftAttempts != 4 || configured.SoftWindow != 10*time.Minute || configured.HardDuration != 90*time.Minute || configured.PermanentWindow != 12*time.Hour {
		t.Fatalf("configured account lockout = (%+v, %v)", configured, err)
	}
	input.HardAttempts = intPointer(3)
	if _, err := buildAccountLockoutConfig(input); err == nil {
		t.Fatal("accepted non-increasing account lockout thresholds")
	}
}

func TestSaveAccountLockoutConfigPersistsAndLoads(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	want := AccountLockoutConfig{
		SoftAttempts: 4, SoftWindow: 10 * time.Minute, SoftDuration: 12 * time.Minute,
		HardAttempts: 8, HardWindow: 45 * time.Minute, HardDuration: 90 * time.Minute,
		PermanentAttempts: 12, PermanentWindow: 12 * time.Hour,
	}
	if err := SaveAccountLockoutConfig(want); err != nil {
		t.Fatalf("SaveAccountLockoutConfig() error = %v", err)
	}
	loaded, err := LoadRuntime()
	if err != nil {
		t.Fatalf("LoadRuntime() error = %v", err)
	}
	if loaded.Server.AccountLockout != want {
		t.Fatalf("loaded lockout config = %+v, want %+v", loaded.Server.AccountLockout, want)
	}
}

func TestWebSecurityHeaderConfigurationDefaultsAndOverrides(t *testing.T) {
	defaults := buildWebHSTSConfig(fileWebHSTS{})
	wantDefaults := WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true}
	if defaults != wantDefaults {
		t.Fatalf("HSTS defaults = %+v, want %+v", defaults, wantDefaults)
	}
	configured := buildWebHSTSConfig(fileWebHSTS{
		Enabled: boolValue(false), MaxAgeSeconds: intPointer(0), IncludeSubdomains: boolValue(false), Preload: boolValue(false),
	})
	if configured != (WebHSTSConfig{MaxAgeSeconds: 0}) {
		t.Fatalf("configured HSTS = %+v", configured)
	}
	_, csp := buildWebReportConfig(fileWeb{CSP: fileWebCSP{Enabled: boolValue(false)}})
	if csp.Enabled {
		t.Fatal("CSP enablement override was ignored")
	}
}

func TestPasswordPolicyDefaultsAndComplianceMinimums(t *testing.T) {
	defaults, err := buildPasswordPolicyConfig(filePasswordPolicy{}, nil)
	if err != nil || defaults != (PasswordPolicyConfig{MinLength: 8}) {
		t.Fatalf("password policy defaults = (%+v, %v)", defaults, err)
	}
	configured, err := buildPasswordPolicyConfig(filePasswordPolicy{
		MinLength: intPointer(16), MaxAgeDays: intPointer(30), HistoryCount: intPointer(15),
	}, map[string]bool{"hipaa": true})
	want := PasswordPolicyConfig{MinLength: 16, RequireUppercase: true, RequireNumber: true, RequireSpecial: true, MaxAgeDays: 30, HistoryCount: 15}
	if err != nil || configured != want {
		t.Fatalf("configured compliant policy = (%+v, %v), want %+v", configured, err, want)
	}
	compliant, err := buildPasswordPolicyConfig(filePasswordPolicy{}, map[string]bool{"pci-dss": true})
	want = PasswordPolicyConfig{MinLength: 12, RequireUppercase: true, RequireNumber: true, RequireSpecial: true, MaxAgeDays: 90, HistoryCount: 12}
	if err != nil || compliant != want {
		t.Fatalf("PCI-DSS policy = (%+v, %v), want %+v", compliant, err, want)
	}
}

func TestBuildServerConfigExposesCompliantPasswordPolicy(t *testing.T) {
	settings, err := buildServerConfig(fileConfig{Server: fileServer{
		Security: fileSecurity{Password: filePasswordPolicy{
			MinLength: intPointer(16), RequireUppercase: boolValue(false),
			RequireLowercase: boolValue(true), RequireNumber: boolValue(false),
			RequireSpecial: boolValue(false), MaxAgeDays: intPointer(30), HistoryCount: intPointer(2),
		}},
		Compliance: map[string]bool{"soc2": true},
	}})
	want := PasswordPolicyConfig{
		MinLength: 16, RequireUppercase: true, RequireLowercase: true,
		RequireNumber: true, RequireSpecial: true, MaxAgeDays: 30, HistoryCount: 12,
	}
	if err != nil || settings.PasswordPolicy != want {
		t.Fatalf("server password policy = (%+v, %v), want %+v", settings.PasswordPolicy, err, want)
	}
}

func TestPasswordPolicyRejectsInvalidNumericSettings(t *testing.T) {
	for _, policy := range []filePasswordPolicy{
		{MinLength: intPointer(0)},
		{MaxAgeDays: intPointer(-1)},
		{HistoryCount: intPointer(-1)},
	} {
		if _, err := buildPasswordPolicyConfig(policy, nil); err == nil {
			t.Fatalf("accepted invalid password policy: %+v", policy)
		}
	}
}

func TestTrustedIPConfigNormalizesAndSkipsInvalidOrOverlyBroadEntries(t *testing.T) {
	entries, err := buildTrustedIPConfig([]fileAllowlistEntry{
		{CIDR: "192.0.2.7/24", Description: " office "},
		{CIDR: "192.0.2.0/24", Description: "duplicate"},
		{CIDR: "2001:db8::1"},
		{CIDR: "10.0.0.0/7"},
		{CIDR: "not-an-ip"},
		{CIDR: "198.51.100.20", Description: strings.Repeat("x", 513)},
	})
	if err != nil || len(entries) != 3 || entries[0].CIDR != "192.0.2.0/24" || entries[0].Description != "office" || entries[1].CIDR != "192.0.2.0/24" || entries[1].Description != "duplicate" || entries[2].CIDR != "2001:db8::1/128" || entries[2].Description != "(no description)" {
		t.Fatalf("trusted IP config = (%+v, %v)", entries, err)
	}
}

func TestTrustedProxyConfigCanonicalizesProxiesAndValidatesHeader(t *testing.T) {
	var input fileTrustedProxies
	if err := yaml.Unmarshal([]byte("additional:\n  - 203.0.113.10\n  - 198.51.100.7/24\n  - lb.internal.example\n  - ::ffff:192.0.2.9\nclient_ip_header: x-forwarded-for\n"), &input); err != nil {
		t.Fatal(err)
	}
	got, err := buildTrustedProxyConfig(input, "10.4.2.3")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"203.0.113.10/32", "198.51.100.0/24", "lb.internal.example", "192.0.2.9/32"}
	if strings.Join(got.Additional, ",") != strings.Join(want, ",") || got.ClientIPHeader != "X-Forwarded-For" || got.ListenAddress != "10.4.2.3" {
		t.Fatalf("trusted proxy config = %+v", got)
	}
	defaults, err := buildTrustedProxyConfig(fileTrustedProxies{}, "[::]")
	if err != nil || defaults.ClientIPHeader != "auto" || defaults.ListenAddress != "[::]" {
		t.Fatalf("trusted proxy defaults = (%+v, %v)", defaults, err)
	}
	for _, tc := range []struct {
		name  string
		input fileTrustedProxies
	}{
		{name: "unsupported header", input: fileTrustedProxies{ClientIPHeader: "X-Forwarded-Host"}},
		{name: "invalid proxy value", input: fileTrustedProxies{Additional: []string{"https://proxy.example.test"}}},
		{name: "empty proxy value", input: fileTrustedProxies{Additional: []string{"  "}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildTrustedProxyConfig(tc.input, "[::]"); err == nil {
				t.Fatal("invalid trusted proxy configuration was accepted")
			}
		})
	}
}

func TestGeoIPConfigDefaultsAndNormalizesCountryPolicies(t *testing.T) {
	var input fileGeoIP
	if err := yaml.Unmarshal([]byte("deny_countries: [cn, RU, CN]\nallow_countries: [us, ca]\nunknown_behavior: block\ntor_behavior: block\ncontent_restrictions:\n  us: [project:42, project:42]\n  UNKNOWN: [build:550e8400-e29b-41d4-a716-446655440000]\npresets:\n  north_america: [us, CA]\n"), &input); err != nil {
		t.Fatal(err)
	}
	got, err := buildGeoIPConfig(input)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got.DenyCountries, ",") != "CN,RU" || strings.Join(got.AllowCountries, ",") != "US,CA" || strings.Join(got.Presets["north_america"], ",") != "US,CA" || got.UnknownBehavior != "block" || got.TorBehavior != "block" || strings.Join(got.ContentRestrictions["US"], ",") != "project:42" {
		t.Fatalf("GeoIP config = %+v", got)
	}
	defaults, err := buildGeoIPConfig(fileGeoIP{})
	if err != nil || defaults.UnknownBehavior != "allow" || defaults.TorBehavior != "allow" {
		t.Fatalf("GeoIP behavior defaults = (%+v, %v), want allow/allow", defaults, err)
	}
	if _, err := buildGeoIPConfig(fileGeoIP{DenyCountries: []string{"USA"}}); err == nil {
		t.Fatal("GeoIP config accepted a non-alpha-2 country code")
	}
	if _, err := buildGeoIPConfig(fileGeoIP{UnknownBehavior: "deny"}); err == nil {
		t.Fatal("GeoIP config accepted an unsupported unknown behavior")
	}
	if _, err := buildGeoIPConfig(fileGeoIP{ContentRestrictions: map[string][]string{"US": {"project:bad/id"}}}); err == nil {
		t.Fatal("GeoIP config accepted a URL-like content ID")
	}
	if _, err := buildGeoIPConfig(fileGeoIP{Presets: map[string][]string{"Uppercase": {"US"}}}); err == nil {
		t.Fatal("GeoIP config accepted an uppercase preset name")
	}
	if _, err := buildGeoIPConfig(fileGeoIP{Presets: map[string][]string{"large": make([]string, 251)}}); err == nil {
		t.Fatal("GeoIP config accepted more than 250 codes in a preset")
	}
}

func TestDeprecatedGeoIPEnabledSettingIsRemoved(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  geoip:\n    enabled: false\n    deny_countries: [CN]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := removeDeprecatedGeoIPEnabled()
	if err != nil || !removed {
		t.Fatalf("removeDeprecatedGeoIPEnabled() = (%t, %v)", removed, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored fileConfig
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Server.GeoIP.DenyCountries[0] != "CN" || strings.Contains(string(data), "enabled:") {
		t.Fatalf("GeoIP migration did not preserve policy and remove enabled: %s", data)
	}
}

func TestSetGeoIPConfigPersistsPolicyAndPreservesOtherSettings(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n  branding:\n    title: Keep this\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := GeoIPConfig{
		DenyCountries: []string{"CN", "RU"}, AllowCountries: []string{"US"},
		UnknownBehavior: "block", TorBehavior: "allow",
		ContentRestrictions: map[string][]string{"US": {"project:42"}, "TOR": {"build:7"}},
		Presets:             map[string][]string{"north_america": {"US", "CA"}},
	}
	if err := SetGeoIPConfig(settings); err != nil {
		t.Fatalf("SetGeoIPConfig() error = %v", err)
	}
	var stored fileConfig
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	got, err := buildGeoIPConfig(stored.Server.GeoIP)
	if err != nil || strings.Join(got.DenyCountries, ",") != "CN,RU" || strings.Join(got.AllowCountries, ",") != "US" || strings.Join(got.Presets["north_america"], ",") != "US,CA" || got.UnknownBehavior != "block" || got.TorBehavior != "allow" || strings.Join(got.ContentRestrictions["US"], ",") != "project:42" {
		t.Fatalf("persisted GeoIP config = (%+v, %v)", got, err)
	}
	if stored.Server.Port != 8080 || stored.Server.Branding.Title != "Keep this" {
		t.Fatalf("GeoIP settings did not preserve unrelated config: %+v", stored.Server)
	}
}

func TestBlocklistsConfigDefaultsAndValidatesSources(t *testing.T) {
	var input fileBlocklists
	if err := yaml.Unmarshal([]byte("extra_sources:\n  - id: office_domains\n    type: domain\n    url: https://feeds.example.test/domains.txt\n"), &input); err != nil {
		t.Fatal(err)
	}
	got, err := buildBlocklistsConfig(input)
	if err != nil || !got.Enabled || !got.AutoUpdate || !got.LogBlocked || got.Action != "reject" || len(got.ExtraSources) != 1 || !got.ExtraSources[0].Enabled {
		t.Fatalf("blocklist defaults = (%+v, %v)", got, err)
	}
	if _, err := buildBlocklistsConfig(fileBlocklists{Action: "ignore"}); err == nil {
		t.Fatal("blocklists accepted an unsupported action")
	}
	if _, err := buildBlocklistsConfig(fileBlocklists{ExtraSources: []fileBlocklistSource{{ID: "bad", Type: "ip", URL: "http://feeds.example.test/list.txt"}}}); err == nil {
		t.Fatal("blocklists accepted a non-HTTPS source URL")
	}
	if _, err := buildBlocklistsConfig(fileBlocklists{ExtraSources: []fileBlocklistSource{{ID: "office", Type: "ip", URL: "https://feeds.example.test/list.txt"}, {ID: "office", Type: "ip", URL: "https://feeds.example.test/other.txt"}}}); err == nil {
		t.Fatal("blocklists accepted duplicate source IDs")
	}
}

func TestSetBlocklistsConfigPersistsAndPreservesOtherSettings(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n  security:\n    webhook_secret: keep-this\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := BlocklistsConfig{Enabled: true, AutoUpdate: false, Action: "drop", RejectMessage: "Blocked", LogBlocked: false, ExtraSources: []blocklist.Source{{ID: "office", Type: "ip", URL: "https://feeds.example.test/list.txt", Enabled: true}}}
	if err := SetBlocklistsConfig(settings); err != nil {
		t.Fatalf("SetBlocklistsConfig() error = %v", err)
	}
	var stored fileConfig
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	got, err := buildBlocklistsConfig(stored.Server.Security.Blocklists)
	if err != nil || !got.Enabled || got.AutoUpdate || got.Action != "drop" || got.RejectMessage != "Blocked" || got.LogBlocked || len(got.ExtraSources) != 1 || got.ExtraSources[0].ID != "office" {
		t.Fatalf("persisted blocklists = (%+v, %v)", got, err)
	}
	if stored.Server.Port != 8080 || stored.Server.Security.WebhookSecret != "keep-this" {
		t.Fatalf("blocklist settings did not preserve unrelated config: %+v", stored.Server)
	}
}

func TestIPBlockConfigDefaultsAndValidatesDurations(t *testing.T) {
	defaults, err := buildIPBlockConfig(fileIPBlock{})
	if err != nil || !defaults.Enabled || !defaults.Escalation || defaults.FirstDuration != time.Hour || defaults.MaxDuration != 7*24*time.Hour {
		t.Fatalf("IP block defaults = (%+v, %v)", defaults, err)
	}
	parsed, err := buildIPBlockConfig(fileIPBlock{Enabled: boolValue(false), Escalation: boolValue(false), FirstDuration: "30m", MaxDuration: "48h"})
	if err != nil || parsed.Enabled || parsed.Escalation || parsed.FirstDuration != 30*time.Minute || parsed.MaxDuration != 48*time.Hour {
		t.Fatalf("parsed IP block settings = (%+v, %v)", parsed, err)
	}
	for _, invalid := range []fileIPBlock{{FirstDuration: "0s"}, {FirstDuration: "48h", MaxDuration: "1h"}, {MaxDuration: "366d"}} {
		if _, err := buildIPBlockConfig(invalid); err == nil {
			t.Errorf("buildIPBlockConfig(%+v) accepted invalid durations", invalid)
		}
	}
}

func TestRateLimitConfigDefaultsAndValidatesRanges(t *testing.T) {
	defaults, err := buildRateLimitConfig(fileRateLimit{})
	if err != nil || defaults.Read.Requests != 120 || defaults.Read.Window != time.Minute || defaults.Write.Requests != 10 || defaults.Health.Requests != 120 || defaults.Strict != (RateLimitClassConfig{Requests: 10, Window: 900 * time.Second}) || defaults.AuthFailures != (AuthFailuresRateLimitConfig{Requests: 5, Window: 900 * time.Second, PrefixRequests: 20, GlobalRequests: 1000}) || defaults.FileUpload != (RateLimitClassConfig{Requests: 10, Window: time.Hour}) || defaults.GlobalBurst != 240 {
		t.Fatalf("rate limit defaults = (%+v, %v)", defaults, err)
	}
	configured, err := buildRateLimitConfig(fileRateLimit{
		Read:         fileRateLimitClass{Requests: intPointer(240), Window: intPointer(30)},
		Write:        fileRateLimitClass{Requests: intPointer(20), Window: intPointer(120)},
		Strict:       fileRateLimitClass{Requests: intPointer(30), Window: intPointer(300)},
		AuthFailures: fileAuthFailuresRateLimit{Requests: intPointer(6), Window: intPointer(600), PrefixRequests: intPointer(25), GlobalRequests: intPointer(2000)},
		FileUpload:   fileRateLimitClass{Requests: intPointer(12), Window: intPointer(7200)},
		GlobalBurst:  intPointer(500),
	})
	if err != nil || configured.Read.Requests != 240 || configured.Read.Window != 30*time.Second || configured.Write.Requests != 20 || configured.Write.Window != 2*time.Minute || configured.Strict.Requests != 30 || configured.Strict.Window != 300*time.Second || configured.AuthFailures != (AuthFailuresRateLimitConfig{Requests: 6, Window: 600 * time.Second, PrefixRequests: 25, GlobalRequests: 2000}) || configured.FileUpload != (RateLimitClassConfig{Requests: 12, Window: 7200 * time.Second}) || configured.GlobalBurst != 500 {
		t.Fatalf("configured rate limits = (%+v, %v)", configured, err)
	}
	for _, valid := range []fileRateLimit{
		{Read: fileRateLimitClass{Requests: intPointer(1), Window: intPointer(1)}, AuthFailures: fileAuthFailuresRateLimit{Requests: intPointer(1), Window: intPointer(1), PrefixRequests: intPointer(1), GlobalRequests: intPointer(1)}},
		{Strict: fileRateLimitClass{Requests: intPointer(1_000_000), Window: intPointer(86_400)}, FileUpload: fileRateLimitClass{Requests: intPointer(1_000_000), Window: intPointer(86_400)}, GlobalBurst: intPointer(1_000_000)},
		{AuthFailures: fileAuthFailuresRateLimit{Requests: intPointer(1_000_000), Window: intPointer(86_400), PrefixRequests: intPointer(1_000_000), GlobalRequests: intPointer(1_000_000)}},
	} {
		if _, err := buildRateLimitConfig(valid); err != nil {
			t.Errorf("buildRateLimitConfig(%+v) rejected a boundary value: %v", valid, err)
		}
	}
	for _, input := range []fileRateLimit{
		{Read: fileRateLimitClass{Requests: intPointer(0)}},
		{Read: fileRateLimitClass{Requests: intPointer(-1)}},
		{Write: fileRateLimitClass{Requests: intPointer(1_000_001)}},
		{Health: fileRateLimitClass{Window: intPointer(0)}},
		{Read: fileRateLimitClass{Window: intPointer(86_401)}},
		{GlobalBurst: intPointer(0)},
		{GlobalBurst: intPointer(1_000_001)},
		{Strict: fileRateLimitClass{Requests: intPointer(0)}},
		{Strict: fileRateLimitClass{Window: intPointer(86_401)}},
		{AuthFailures: fileAuthFailuresRateLimit{Requests: intPointer(0)}},
		{AuthFailures: fileAuthFailuresRateLimit{Window: intPointer(86_401)}},
		{AuthFailures: fileAuthFailuresRateLimit{PrefixRequests: intPointer(1_000_001)}},
		{AuthFailures: fileAuthFailuresRateLimit{GlobalRequests: intPointer(0)}},
		{FileUpload: fileRateLimitClass{Requests: intPointer(1_000_001)}},
		{FileUpload: fileRateLimitClass{Window: intPointer(0)}},
	} {
		if _, err := buildRateLimitConfig(input); err == nil {
			t.Errorf("buildRateLimitConfig(%+v) accepted invalid values", input)
		}
	}
	serverSettings, err := buildServerConfig(fileConfig{Server: fileServer{RateLimit: fileRateLimit{
		Read: fileRateLimitClass{Requests: intPointer(240), Window: intPointer(30)}, GlobalBurst: intPointer(500),
	}}})
	if err != nil || serverSettings.RateLimit.Read.Requests != 240 || serverSettings.RateLimit.Read.Window != 30*time.Second || serverSettings.RateLimit.Write.Requests != 10 || serverSettings.RateLimit.GlobalBurst != 500 {
		t.Fatalf("server rate limit settings = (%+v, %v)", serverSettings.RateLimit, err)
	}
	canonical, err := buildServerConfig(fileConfig{Limit: fileRateLimit{Read: fileRateLimitClass{Requests: intPointer(300)}}, Server: fileServer{RateLimit: fileRateLimit{Read: fileRateLimitClass{Requests: intPointer(240)}}}})
	if err != nil || canonical.RateLimit.Read.Requests != 300 {
		t.Fatalf("canonical limit precedence = (%+v, %v)", canonical.RateLimit, err)
	}
	legacy, err := buildServerConfig(fileConfig{Server: fileServer{RateLimit: fileRateLimit{Strict: fileRateLimitClass{Requests: intPointer(15)}}}})
	if err != nil || legacy.RateLimit.Strict.Requests != 15 {
		t.Fatalf("legacy rate limit fallback = (%+v, %v)", legacy.RateLimit, err)
	}
}

func TestSaveRateLimitConfigPreservesOtherServerSettings(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n  security:\n    webhook_secret: keep-this\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := RateLimitConfig{
		Read:         RateLimitClassConfig{Requests: 240, Window: 30 * time.Second},
		Write:        RateLimitClassConfig{Requests: 20, Window: 2 * time.Minute},
		Health:       RateLimitClassConfig{Requests: 120, Window: time.Minute},
		Strict:       RateLimitClassConfig{Requests: 30, Window: 300 * time.Second},
		AuthFailures: AuthFailuresRateLimitConfig{Requests: 6, Window: 600 * time.Second, PrefixRequests: 25, GlobalRequests: 2000},
		FileUpload:   RateLimitClassConfig{Requests: 12, Window: 7200 * time.Second},
		GlobalBurst:  500,
	}
	if err := SaveRateLimitConfig(settings); err != nil {
		t.Fatalf("SaveRateLimitConfig() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored fileConfig
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	got, err := buildRateLimitConfig(stored.Limit)
	if err != nil || got != settings {
		t.Fatalf("persisted rate limits = (%+v, %v), want %+v", got, err, settings)
	}
	if stored.Server.Port != 8080 || stored.Server.Security.WebhookSecret != "keep-this" {
		t.Fatalf("rate limit update changed unrelated configuration: %+v", stored.Server)
	}
	var root map[string]any
	if err := yaml.Unmarshal(data, &root); err != nil {
		t.Fatal(err)
	}
	if _, exists := root["server"].(map[string]any)["rate_limit"]; exists {
		t.Fatal("rate limit update wrote a legacy server.rate_limit key")
	}
}

func TestSetIPBlockConfigPersistsWithinSecurityAndPreservesOtherSettings(t *testing.T) {
	configDir := configTestTempDir(t)
	t.Setenv("CONFIG_DIR", configDir)
	path := filepath.Join(configDir, "server.yml")
	if err := os.WriteFile(path, []byte("server:\n  port: 8080\n  security:\n    webhook_secret: keep-this\n    blocklists:\n      enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := IPBlockConfig{Enabled: false, Escalation: true, FirstDuration: 30 * time.Minute, MaxDuration: 48 * time.Hour}
	if err := SetIPBlockConfig(settings); err != nil {
		t.Fatalf("SetIPBlockConfig() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored fileConfig
	if err := yaml.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	got, err := buildIPBlockConfig(stored.Server.Security.IPBlock)
	if err != nil || got != settings {
		t.Fatalf("persisted IP block settings = (%+v, %v), want %+v", got, err, settings)
	}
	if stored.Server.Port != 8080 || stored.Server.Security.WebhookSecret != "keep-this" || stored.Server.Security.Blocklists.Enabled == nil || *stored.Server.Security.Blocklists.Enabled {
		t.Fatalf("IP block settings did not preserve unrelated config: %+v", stored.Server)
	}
}

func intPointer(value int) *int { return &value }

func TestMaintenanceConfigDefaultsAndValidation(t *testing.T) {
	var input fileMaintenance
	if err := yaml.Unmarshal([]byte("self_healing:\n  retry_interval: 45s\n  max_attempts: 3\ncleanup:\n  disk_threshold: 92\n  log_retention_days: 10\nnotify:\n  on_enter: false\n"), &input); err != nil {
		t.Fatal(err)
	}
	got, err := buildMaintenanceConfig(input)
	if err != nil || got.RetryInterval != 45*time.Second || got.MaxAttempts != 3 || got.DiskThreshold != 92 || got.LogRetentionDays != 10 || got.NotifyOnEnter || !got.NotifyOnExit {
		t.Fatalf("maintenance settings = (%+v, %v)", got, err)
	}
	defaults, err := buildMaintenanceConfig(fileMaintenance{})
	if err != nil || defaults.RetryInterval != 30*time.Second || defaults.DiskThreshold != 90 || defaults.LogRetentionDays != 7 || !defaults.NotifyOnEnter || !defaults.NotifyOnExit {
		t.Fatalf("maintenance defaults = (%+v, %v)", defaults, err)
	}
	for _, invalid := range []fileMaintenance{
		{SelfHealing: struct {
			RetryInterval string `yaml:"retry_interval"`
			MaxAttempts   int    `yaml:"max_attempts"`
		}{RetryInterval: "bad"}},
		{SelfHealing: struct {
			RetryInterval string `yaml:"retry_interval"`
			MaxAttempts   int    `yaml:"max_attempts"`
		}{MaxAttempts: -1}},
		{Cleanup: struct {
			DiskThreshold    int `yaml:"disk_threshold"`
			LogRetentionDays int `yaml:"log_retention_days"`
		}{DiskThreshold: 101}},
	} {
		if _, err := buildMaintenanceConfig(invalid); err == nil {
			t.Errorf("buildMaintenanceConfig(%+v) accepted invalid settings", invalid)
		}
	}
}

func TestRestoreConfigDefaultsAndInvalidValues(t *testing.T) {
	defaults := buildRestoreConfig(fileRestore{})
	if defaults.MaxArchiveSize != 20_000_000_000 || defaults.MaxExpandedSize != 50_000_000_000 || defaults.MaxFiles != 1_000_000 || defaults.MaxPathLength != 4096 {
		t.Fatalf("restore defaults = %+v", defaults)
	}
	var input fileRestore
	if err := yaml.Unmarshal([]byte("max_archive_size: 2TB\nmax_expanded_size: 60GB\nmax_files: 25\nmax_path_length: 512\n"), &input); err != nil {
		t.Fatal(err)
	}
	got := buildRestoreConfig(input)
	if got.MaxArchiveSize != 2_000_000_000_000 || got.MaxExpandedSize != 60_000_000_000 || got.MaxFiles != 25 || got.MaxPathLength != 512 {
		t.Fatalf("configured restore limits = %+v", got)
	}
	if err := yaml.Unmarshal([]byte("max_archive_size: 12345\n"), &input); err != nil {
		t.Fatal(err)
	}
	if got := buildRestoreConfig(input); got.MaxArchiveSize != 12345 {
		t.Fatalf("bare byte size = %d, want 12345", got.MaxArchiveSize)
	}
	zero := 0
	input = fileRestore{MaxArchiveSize: "0", MaxExpandedSize: "not-a-size", MaxFiles: &zero, MaxPathLength: &zero}
	got = buildRestoreConfig(input)
	if got != defaults {
		t.Fatalf("invalid restore limits = %+v, want defaults %+v", got, defaults)
	}
}

func TestWebUINotificationConfigDefaultsAndIndividualFallback(t *testing.T) {
	defaults := buildWebUINotificationConfig(fileNotificationWebUI{})
	if defaults.Position != "top-right" || defaults.Duration != 3 || defaults.WarningDuration != 5 {
		t.Fatalf("WebUI notification defaults = %+v", defaults)
	}
	negative := -1
	zero := 0
	configured := buildWebUINotificationConfig(fileNotificationWebUI{
		Position:        "bottom-left",
		Duration:        &negative,
		WarningDuration: &zero,
	})
	if configured.Position != "bottom-left" || configured.Duration != 3 || configured.WarningDuration != 0 {
		t.Fatalf("WebUI notification fallback = %+v", configured)
	}
}

func TestNotificationTransportPoliciesUseDocumentedDefaults(t *testing.T) {
	disk, err := buildDiskLowNotificationConfig(fileDiskLowNotify{})
	if err != nil || !disk.Enabled || disk.ThresholdPercent != 85 || disk.Repeat != 24*time.Hour {
		t.Fatalf("disk-low defaults = %+v, %v", disk, err)
	}
	database, err := buildDatabaseErrorNotificationConfig(fileDatabaseErrorNotify{})
	if err != nil || !database.Enabled || database.Failures != 3 || database.Repeat != 24*time.Hour {
		t.Fatalf("database-error defaults = %+v, %v", database, err)
	}
	fallback, err := buildDiskLowNotificationConfig(fileDiskLowNotify{ThresholdPercent: intPointer(101)})
	if err != nil || fallback.ThresholdPercent != 85 {
		t.Fatalf("invalid disk threshold fallback = %+v, %v", fallback, err)
	}
}
