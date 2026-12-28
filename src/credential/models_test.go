package credential

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestCredentialRequestValidationAndExpirationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		req  CreateUserCredentialRequest
		want error
	}{
		{"missing type", CreateUserCredentialRequest{Name: "key", PrivateKey: "secret"}, ErrInvalidCredentialType},
		{"missing name", CreateUserCredentialRequest{Type: CredentialTypeSSH, PrivateKey: "secret"}, ErrCredentialNameRequired},
		{"missing value", CreateUserCredentialRequest{Type: CredentialTypeSSH, Name: "key"}, ErrCredentialValueRequired},
		{"generated key", CreateUserCredentialRequest{Type: CredentialTypeSSH, Name: "key", Generate: true}, nil},
		{"provided public key", CreateUserCredentialRequest{Type: CredentialTypeSSH, Name: "key", PublicKey: "public"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.req.Validate(); err != tc.want {
				t.Fatalf("Validate() error = %v, want %v", err, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		name string
		req  CreateProjectCredentialRequest
		want error
	}{
		{"missing type", CreateProjectCredentialRequest{Name: "token", Value: "secret"}, ErrInvalidCredentialType},
		{"missing value", CreateProjectCredentialRequest{Type: CredentialTypeSecret, Name: "token"}, ErrCredentialValueRequired},
		{"password value", CreateProjectCredentialRequest{Type: CredentialTypePassword, Name: "login", Password: "pw"}, nil},
	} {
		if err := tc.req.Validate(); err != tc.want {
			t.Errorf("project %s Validate() error = %v, want %v", tc.name, err, tc.want)
		}
	}

	past, future := time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
	if (&UserCredential{}).IsExpired() || (&ProjectCredential{ExpiresAt: &future}).IsExpired() {
		t.Fatal("credential without an expired timestamp is expired")
	}
	if !(&UserCredential{ExpiresAt: &past}).IsExpired() || !(&ProjectCredential{ExpiresAt: &past}).IsExpired() {
		t.Fatal("credential with a past expiration is not expired")
	}
}

func TestCredentialJSONNeverExposesEncryptedValues(t *testing.T) {
	userJSON, err := json.Marshal(UserCredential{PrivateKeyEncrypted: "private-ciphertext"})
	if err != nil || string(userJSON) == "" || json.Valid(userJSON) == false {
		t.Fatalf("marshal user credential = %s, %v", userJSON, err)
	}
	projectJSON, err := json.Marshal(ProjectCredential{ValueEncrypted: "secret-ciphertext"})
	if err != nil || !json.Valid(projectJSON) {
		t.Fatalf("marshal project credential = %s, %v", projectJSON, err)
	}
	if strings.Contains(string(userJSON), "private-ciphertext") || strings.Contains(string(projectJSON), "secret-ciphertext") {
		t.Fatalf("credential JSON leaked encrypted value: user=%s project=%s", userJSON, projectJSON)
	}
}
