package node

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestBootstrapCipherRoundTripAndFieldBinding(t *testing.T) {
	cipher, err := NewBootstrapCipher("node_0123456789abcdefghijklmnopqrstuv", "cluster_abc123", "node2.example.com")
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte(`{"password":"secret"}`)
	encoded, err := cipher.Encrypt("database.password_encrypted", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded[0] != bootstrapWireVersion {
		t.Fatalf("wire version = %d, want %d", decoded[0], bootstrapWireVersion)
	}
	got, err := cipher.Decrypt("database.password_encrypted", encoded)
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt() = %q, %v; want %q", got, err, plaintext)
	}
	if _, err := cipher.Decrypt("cache.password_encrypted", encoded); err == nil {
		t.Fatal("Decrypt() accepted ciphertext moved to another field")
	}
	wrongHost := *cipher
	wrongHost.hostname = "node3.example.com"
	if _, err := wrongHost.Decrypt("database.password_encrypted", encoded); err == nil {
		t.Fatal("Decrypt() accepted ciphertext for another hostname")
	}
	second, err := cipher.Encrypt("database.password_encrypted", plaintext)
	if err != nil {
		t.Fatal(err)
	}
	if second == encoded {
		t.Fatal("Encrypt() reused the same nonce and ciphertext")
	}
}

func TestBootstrapCipherRejectsMalformedPayloads(t *testing.T) {
	cipher, err := NewBootstrapCipher("join-token", "cluster_abc123", "node2.example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, encoded := range []string{"!", base64.StdEncoding.EncodeToString([]byte{bootstrapWireVersion}), base64.StdEncoding.EncodeToString(append([]byte{bootstrapWireVersion + 1}, make([]byte, 28)...))} {
		if _, err := cipher.Decrypt("secrets.encrypted", encoded); err == nil {
			t.Errorf("Decrypt(%q) accepted malformed payload", encoded)
		}
	}
	if _, err := NewBootstrapCipher(" ", "cluster_abc123", "node2.example.com"); err == nil {
		t.Fatal("NewBootstrapCipher() accepted an empty token")
	}
	if _, err := cipher.Encrypt("../secrets", []byte("secret")); err == nil {
		t.Fatal("Encrypt() accepted a non-JSON field path")
	}
	if validBootstrapField(strings.Repeat("a", 129)) {
		t.Fatal("validBootstrapField() accepted a field longer than 128 bytes")
	}
}
