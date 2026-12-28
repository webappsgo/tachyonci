package config

import "testing"

func TestSensitiveValueEncryptionBindsFieldContext(t *testing.T) {
	key := "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
	ciphertext, err := EncryptSensitiveValue("resource-reference", key, "privacy_cleanup_outbox.reference_enc")
	if err != nil {
		t.Fatalf("EncryptSensitiveValue() error = %v", err)
	}
	if got, err := DecryptSensitiveValue(ciphertext, key, "privacy_cleanup_outbox.reference_enc"); err != nil || got != "resource-reference" {
		t.Fatalf("DecryptSensitiveValue() = %q, %v", got, err)
	}
	if _, err := DecryptSensitiveValue(ciphertext, key, "another.field"); err == nil {
		t.Fatal("DecryptSensitiveValue() accepted a ciphertext from a different field")
	}
	if _, err := EncryptSensitiveValue("value", key, ""); err == nil {
		t.Fatal("EncryptSensitiveValue() accepted an empty context")
	}
}
