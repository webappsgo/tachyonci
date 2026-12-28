package server

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUserReauthProofIsSessionBoundAndSingleUse(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	now := time.Now().UTC()
	expires, err := srv.issueUserReauthProof(context.Background(), 17, "session-a", now)
	if err != nil || !expires.Equal(now.Add(15*time.Minute)) {
		t.Fatalf("issueProof() = (%v, %v)", expires, err)
	}
	if srv.consumeUserReauthProof(context.Background(), 18, "session-a", now) {
		t.Fatal("proof transferred to another account")
	}
	if srv.consumeUserReauthProof(context.Background(), 17, "session-b", now) {
		t.Fatal("proof transferred to another session")
	}
	srv.userReauth = nil
	if !srv.consumeUserReauthProof(context.Background(), 17, "session-a", now) {
		t.Fatal("valid proof was rejected after the in-memory runtime was cleared")
	}
	if srv.consumeUserReauthProof(context.Background(), 17, "session-a", now) {
		t.Fatal("proof replay was accepted")
	}
	if _, err := srv.issueUserReauthProof(context.Background(), 17, "session-a", now); err != nil {
		t.Fatal(err)
	}
	if srv.consumeUserReauthProof(context.Background(), 17, "session-a", now.Add(15*time.Minute)) {
		t.Fatal("expired proof was accepted")
	}
	if err := srv.cleanupUserReauthProofs(context.Background(), now.Add(15*time.Minute)); err != nil {
		t.Fatalf("clean expired and used proofs: %v", err)
	}
	var remaining int
	if err := srv.db.QueryRow(context.Background(), `SELECT COUNT(*) FROM reauth_proofs WHERE user_id = ?`, 17).Scan(&remaining); err != nil {
		t.Fatalf("count retained proofs: %v", err)
	}
	if remaining != 0 {
		t.Fatalf("retained proof rows = %d, want 0", remaining)
	}
}

func TestUserSessionFingerprintUsesCredentialDigest(t *testing.T) {
	first := httptest.NewRequest("POST", "/api/v1/users/reauthenticate", nil)
	first.Header.Set("Authorization", "Bearer private-session-token")
	second := httptest.NewRequest("POST", "/api/v1/users/reauthenticate", nil)
	second.Header.Set("Authorization", "Bearer private-session-token")
	other := httptest.NewRequest("POST", "/api/v1/users/reauthenticate", nil)
	other.Header.Set("Authorization", "Bearer different-session-token")
	if userSessionFingerprint(first) != userSessionFingerprint(second) {
		t.Fatal("same session produced different fingerprints")
	}
	if userSessionFingerprint(first) == userSessionFingerprint(other) {
		t.Fatal("different sessions produced the same fingerprint")
	}
	if userSessionFingerprint(first) == "private-session-token" {
		t.Fatal("session fingerprint exposed the raw credential")
	}
}
