package git

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
)

func TestLimitedResponseBodyEnforcesSharedCloneBudget(t *testing.T) {
	budget := &responseBudget{remaining: 4}
	first := &limitedResponseBody{ReadCloser: io.NopCloser(strings.NewReader("abc")), budget: budget}
	if contents, err := io.ReadAll(first); err != nil || string(contents) != "abc" {
		t.Fatalf("first response = %q, %v", contents, err)
	}
	second := &limitedResponseBody{ReadCloser: io.NopCloser(strings.NewReader("de")), budget: budget}
	contents, err := io.ReadAll(second)
	if string(contents) != "d" || !errors.Is(err, ErrCloneResponseLimit) {
		t.Fatalf("second response = %q, %v; want byte budget error after one byte", contents, err)
	}
}

func TestClonePublicHTTPSRejectsUnsafeRepositoryURLs(t *testing.T) {
	for _, repositoryURL := range []string{
		"http://github.com/example/repository.git",
		"file:///etc/passwd",
		"https://user:password@example.com/repository.git",
		"https://example.com:8443/repository.git",
		"https://127.0.0.1/repository.git",
		"https://[::1]/repository.git",
		"https://metadata.google.internal/repository.git",
		"https://service.local/repository.git",
		"https://example.com/repository.git?token=secret",
	} {
		t.Run(repositoryURL, func(t *testing.T) {
			if _, err := ClonePublicHTTPS(context.Background(), filepath.Join(t.TempDir(), "clone"), CloneOptions{URL: repositoryURL}); err == nil {
				t.Fatalf("ClonePublicHTTPS(%q) succeeded, want rejection", repositoryURL)
			}
		})
	}
}

func TestValidatePublicHTTPSURLAcceptsPublicHostnamesWithoutResolvingDNS(t *testing.T) {
	if err := ValidatePublicHTTPSURL("https://example.test/owner/repository.git"); err != nil {
		t.Fatalf("ValidatePublicHTTPSURL() error = %v", err)
	}
}

func TestPublicUnicastRejectsSpecialAndPrivateAddresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "100.100.100.200", "168.63.129.16", "169.254.169.254", "192.0.2.1", "::1", "fc00::1", "fd00:ec2::254", "fe80::1", "224.0.0.1"} {
		if publicUnicast(net.ParseIP(address)) {
			t.Errorf("publicUnicast(%q) = true, want false", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !publicUnicast(net.ParseIP(address)) {
			t.Errorf("publicUnicast(%q) = false, want true", address)
		}
	}
}
