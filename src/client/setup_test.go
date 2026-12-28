package main

import (
	"bufio"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/common/display"
)

func TestHasNoResolvedClientServer(t *testing.T) {
	for _, test := range []struct {
		name string
		err  string
		want bool
	}{
		{name: "no configured server", err: "server URL is required; configure server.primary", want: true},
		{name: "invalid configured server", err: "no TachyonCI server URL passed /api/autodiscover", want: true},
		{name: "explicit variable failure", err: "TACHYONCI_SERVER_PRIMARY did not resolve to a TachyonCI server", want: false},
		{name: "nil error", err: "", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			var err error
			if test.err != "" {
				err = errors.New(test.err)
			}
			if got := hasNoResolvedClientServer(err); got != test.want {
				t.Fatalf("hasNoResolvedClientServer(%v) = %t, want %t", err, got, test.want)
			}
		})
	}
}

func TestShouldOfferClientSetupRequiresInteractiveMode(t *testing.T) {
	err := errors.New("server URL is required")
	for _, test := range []struct {
		name string
		env  display.DisplayEnv
		want bool
	}{
		{name: "terminal", env: display.DisplayEnv{Mode: display.DisplayModeTUI}, want: true},
		{name: "GUI", env: display.DisplayEnv{Mode: display.DisplayModeGUI}, want: true},
		{name: "headless", env: display.DisplayEnv{Mode: display.DisplayModeHeadless}, want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := shouldOfferClientSetup(err, test.env); got != test.want {
				t.Fatalf("shouldOfferClientSetup() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestVerifySetupConnectionChecksProjectAndToken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/autodiscover":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true,"data":{"name":"` + projectName + `"}}`))
		case "/api/v1/server/auth/check":
			if r.Header.Get("Authorization") != "Bearer valid" {
				http.Error(w, "invalid", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	if err := verifySetupConnection(server.URL, "", "v1"); err != nil {
		t.Fatalf("project check without token failed: %v", err)
	}
	if err := verifySetupConnection(server.URL, "valid", "v1"); err != nil {
		t.Fatalf("project and token checks failed: %v", err)
	}
	if err := verifySetupConnection(server.URL, "invalid", "v1"); err == nil || !strings.Contains(err.Error(), "rejected the API token") {
		t.Fatalf("invalid token error = %v", err)
	}
}

func TestReadSetupChoiceUsesDefaultsAndExplicitAnswers(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader("\ny\nn\n"))
	for _, test := range []struct {
		prompt       string
		defaultValue bool
		want         bool
	}{
		{prompt: "save", defaultValue: true, want: true},
		{prompt: "default", defaultValue: false, want: true},
		{prompt: "cancel", defaultValue: true, want: false},
	} {
		got, err := readSetupChoice(reader, test.prompt, test.defaultValue)
		if err != nil {
			t.Fatalf("readSetupChoice(%q): %v", test.prompt, err)
		}
		if got != test.want {
			t.Errorf("readSetupChoice(%q) = %t, want %t", test.prompt, got, test.want)
		}
	}
}
