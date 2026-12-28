package user

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testJWTSecret = "deterministic-unit-test-secret-32-bytes"

func TestAuthManagerRequiresAdequateSecret(t *testing.T) {
	for _, secret := range []string{"", "too-short"} {
		if _, err := NewAuthManager(secret); err == nil {
			t.Errorf("NewAuthManager(%q) succeeded, want error", secret)
		}
	}
	if _, err := NewAuthManager(testJWTSecret); err != nil {
		t.Fatalf("NewAuthManager(valid secret) error = %v", err)
	}
}

func TestTokenValidationKeepsBearerLifetimeFixed(t *testing.T) {
	manager, err := NewAuthManager(testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	user := &User{ID: 17, Username: "alice", IsAdmin: true}
	token, err := manager.GenerateToken(user)
	if err != nil {
		t.Fatalf("GenerateToken() error = %v", err)
	}
	claims, err := manager.ValidateToken(token)
	if err != nil {
		t.Fatalf("ValidateToken() error = %v", err)
	}
	if claims.UserID != user.ID || claims.Username != user.Username || !claims.IsAdmin || claims.Issuer != "tachyonci" {
		t.Fatalf("claims = %#v, want user identity and admin status", claims)
	}
	validatedClaims, err := manager.ValidateToken(token)
	if err != nil || validatedClaims.ExpiresAt == nil || claims.ExpiresAt == nil || !validatedClaims.ExpiresAt.Equal(claims.ExpiresAt.Time) {
		t.Fatalf("ValidateToken() changed bearer expiry: (%#v, %v)", validatedClaims, err)
	}
	wrongManager, err := NewAuthManager("different-unit-test-secret-32-bytes-long")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrongManager.ValidateToken(token); err == nil {
		t.Fatal("ValidateToken() accepted a token signed with another secret")
	}
	if _, err := manager.ValidateToken("not a JWT"); err == nil {
		t.Fatal("ValidateToken() accepted a malformed token")
	}
}

func TestPreviousCookieSigningKeyValidatesOnlyDuringOverlapAndResigns(t *testing.T) {
	manager, err := NewAuthManager(testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	token, err := manager.GenerateToken(&User{ID: 17, Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	payload, _, err := verifyUserSessionCookie(token, manager.cookieSigningKey, nil, time.Time{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	previous := []byte(strings.Repeat("p", 32))
	manager.SetPreviousCookieSigningKey(previous, time.Now().Add(time.Hour))
	oldToken, err := signUserSessionCookie(payload, previous)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := manager.ValidateToken(oldToken)
	if err != nil || !claims.CookieSignedWithPrevious {
		t.Fatalf("previous key validation = (%+v, %v)", claims, err)
	}
	currentToken, err := manager.ResignCookie(oldToken)
	if err != nil {
		t.Fatal(err)
	}
	claims, err = manager.ValidateToken(currentToken)
	if err != nil || claims.CookieSignedWithPrevious {
		t.Fatalf("re-signed cookie validation = (%+v, %v)", claims, err)
	}
	manager.SetPreviousCookieSigningKey(previous, time.Now().Add(-time.Second))
	if _, err := manager.ValidateToken(oldToken); err == nil {
		t.Fatal("expired previous signing key remained accepted")
	}
}

func TestValidateTokenRejectsExpiredToken(t *testing.T) {
	manager, err := NewAuthManager(testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	claims := &Claims{UserID: 17, Username: "alice", RegisteredClaims: jwt.RegisteredClaims{
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(-time.Hour)),
		IssuedAt:  jwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
		NotBefore: jwt.NewNumericDate(time.Now().Add(-2 * time.Hour)),
	}}
	serialized, err := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(manager.jwtSecret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.ValidateToken(serialized); err == nil {
		t.Fatal("ValidateToken() accepted an expired token")
	}
}

func TestGenerateSessionID(t *testing.T) {
	manager, err := NewAuthManager(testJWTSecret)
	if err != nil {
		t.Fatal(err)
	}
	first, err := manager.GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID() error = %v", err)
	}
	second, err := manager.GenerateSessionID()
	if err != nil {
		t.Fatalf("GenerateSessionID() error = %v", err)
	}
	if len(first) != 64 || len(second) != 64 {
		t.Fatalf("session ID lengths = %d and %d, want 64", len(first), len(second))
	}
	if _, err := hex.DecodeString(first); err != nil {
		t.Fatalf("session ID is not hexadecimal: %v", err)
	}
}
