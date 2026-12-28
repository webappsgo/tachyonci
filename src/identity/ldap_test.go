package identity

import (
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

func TestLDAPIdentityThrottleAndServiceBindBackoff(t *testing.T) {
	authenticator, err := NewLDAPAuthenticator("directory", LDAPConfig{
		Server: "ldap://127.0.0.1:389", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "none",
	})
	if err != nil {
		t.Fatal(err)
	}
	key := ldapIdentityKey("person")
	for range 5 {
		authenticator.recordIdentityFailure(key, time.Now())
	}
	if !authenticator.identityBlocked(key, time.Now()) {
		t.Fatal("identity was not blocked after repeated failures")
	}
	authenticator.mu.Lock()
	authenticator.serviceBlocked[authenticator.config.Server] = time.Now().Add(time.Minute)
	authenticator.mu.Unlock()
	if _, err := authenticator.serviceConnection(authenticator.config.Server); !errors.Is(err, errLDAPProviderBackoff) {
		t.Fatalf("service bind backoff was not enforced: %v", err)
	}
}

func TestLDAPReferralTransportAndHopLimit(t *testing.T) {
	authenticator, err := NewLDAPAuthenticator("directory", LDAPConfig{
		Server: "ldap://directory.example:389", BaseDN: "dc=example,dc=com", UserFilter: "(uid={username})", TLSMode: "starttls",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := authenticator.validateReferral("ldaps://referral.example:636/dc%3Dexample"); err == nil {
		t.Fatal("referral that changes the configured TLS policy was accepted")
	}
	if _, _, err := authenticator.searchWithReferrals("ldap://directory.example:389", (*ldap.SearchRequest)(nil), make(map[string]struct{}), 6); err == nil {
		t.Fatal("referral traversal exceeded its hop limit")
	}
}
