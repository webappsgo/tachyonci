package credential

import (
	"encoding/base64"
	"testing"
)

const testEncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="

func TestEncryptDecrypt(t *testing.T) {
	encryptor := NewEncryptor(testEncryptionKey)
	ciphertext, err := encryptor.Encrypt("credential value")
	if err != nil {
		t.Fatalf("Encrypt() error = %v", err)
	}
	plaintext, err := encryptor.Decrypt(ciphertext)
	if err != nil || plaintext != "credential value" {
		t.Fatalf("Decrypt() = (%q, %v), want original plaintext", plaintext, err)
	}
	if empty, err := encryptor.Encrypt(""); err != nil || empty != "" {
		t.Fatalf("Encrypt(empty) = (%q, %v), want (empty, nil)", empty, err)
	}
	if empty, err := encryptor.Decrypt(""); err != nil || empty != "" {
		t.Fatalf("Decrypt(empty) = (%q, %v), want (empty, nil)", empty, err)
	}
}

func TestDecryptRejectsInvalidAndUnauthenticatedCiphertext(t *testing.T) {
	encryptor := NewEncryptor(testEncryptionKey)
	if _, err := encryptor.Decrypt("not base64!"); err == nil {
		t.Fatal("Decrypt() accepted invalid base64")
	}
	if _, err := encryptor.Decrypt(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("Decrypt() accepted a ciphertext shorter than the nonce")
	}
	ciphertext, err := encryptor.Encrypt("secret")
	if err != nil {
		t.Fatal(err)
	}
	otherKey := NewEncryptor("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=")
	otherKey.masterKey[0] ^= 0xff
	if _, err := otherKey.Decrypt(ciphertext); err == nil {
		t.Fatal("Decrypt() accepted ciphertext encrypted with a different key")
	}
}

func TestUserKeysAreScopedToUserID(t *testing.T) {
	encryptor := NewEncryptor(testEncryptionKey)
	ciphertext, err := encryptor.EncryptWithUserKey("user secret", 42)
	if err != nil {
		t.Fatalf("EncryptWithUserKey() error = %v", err)
	}
	plaintext, err := encryptor.DecryptWithUserKey(ciphertext, 42)
	if err != nil || plaintext != "user secret" {
		t.Fatalf("DecryptWithUserKey() = (%q, %v), want original plaintext", plaintext, err)
	}
	if _, err := encryptor.DecryptWithUserKey(ciphertext, 43); err == nil {
		t.Fatal("DecryptWithUserKey() accepted ciphertext for a different user")
	}
}

func TestEncryptorRejectsMissingOrInvalidKey(t *testing.T) {
	for _, key := range []string{"", "not-base64", base64.StdEncoding.EncodeToString([]byte("short"))} {
		encryptor := NewEncryptor(key)
		if _, err := encryptor.Encrypt("secret"); err == nil {
			t.Errorf("Encrypt() accepted invalid key %q", key)
		}
		if _, err := encryptor.Decrypt("ciphertext"); err == nil {
			t.Errorf("Decrypt() accepted invalid key %q", key)
		}
	}
}

func TestGenerateMasterKey(t *testing.T) {
	key, err := GenerateMasterKey()
	if err != nil {
		t.Fatalf("GenerateMasterKey() error = %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatalf("generated key is not base64: %v", err)
	}
	if len(decoded) != keySize {
		t.Fatalf("decoded key length = %d, want %d", len(decoded), keySize)
	}
}
