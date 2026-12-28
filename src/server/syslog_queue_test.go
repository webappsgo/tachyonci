package server

import (
	"reflect"
	"strings"
	"testing"
)

func TestRedactSyslogMessageRemovesConfiguredAndStructuredSecrets(t *testing.T) {
	// trufflehog:ignore
	message := `token=assignment password: "json-password" api_key:yaml-key https://user:pass@example.test/path` // trufflehog:ignore
	redacted := redactSyslogMessage(message, []string{"configured-secret"})
	for _, secret := range []string{"assignment", "json-password", "yaml-key", "user:pass", "configured-secret"} {
		if strings.Contains(redacted, secret) {
			t.Errorf("redacted syslog message retained %q: %s", secret, redacted)
		}
	}
	for _, key := range []string{"token", "password", "api_key"} {
		if !strings.Contains(redacted, key) {
			t.Errorf("redacted syslog message lost field name %q: %s", key, redacted)
		}
	}
}

func TestCollectConfiguredSecretStringsUsesSensitiveFieldNames(t *testing.T) {
	type credentials struct {
		Password string
		APIKey   string
		Label    string
	}
	value := struct {
		WebhookSecret string
		Nested        credentials
	}{
		WebhookSecret: "hook-value",
		Nested:        credentials{Password: "password-value", APIKey: "api-value", Label: "ordinary-label"},
	}
	secrets := collectConfiguredSecretStrings(reflect.ValueOf(value), "", false, make(map[uintptr]bool))
	joined := strings.Join(secrets, "|")
	for _, secret := range []string{"hook-value", "password-value", "api-value"} {
		if !strings.Contains(joined, secret) {
			t.Errorf("configured secret %q was not collected: %v", secret, secrets)
		}
	}
	if strings.Contains(joined, "ordinary-label") {
		t.Fatalf("non-secret field was collected: %v", secrets)
	}
}
