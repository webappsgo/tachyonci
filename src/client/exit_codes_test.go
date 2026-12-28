package main

import (
	"bytes"
	"flag"
	"net/http"
	"strings"
	"testing"

	servercli "github.com/webappsgo/tachyonci/src/cli"
)

func TestClientAPIExitCode(t *testing.T) {
	for _, test := range []struct {
		name      string
		status    int
		errorCode string
		want      int
	}{
		{name: "authentication", status: http.StatusUnauthorized, want: 77},
		{name: "permission", status: http.StatusForbidden, want: 77},
		{name: "missing resource", status: http.StatusNotFound, want: 66},
		{name: "canonical missing resource", status: http.StatusBadRequest, errorCode: "NOT_FOUND", want: 66},
		{name: "validation", status: http.StatusUnprocessableEntity, errorCode: "VALIDATION_FAILED", want: 65},
		{name: "bad request", status: http.StatusBadRequest, errorCode: "BAD_REQUEST", want: 65},
		{name: "rate limit", status: http.StatusTooManyRequests, want: 75},
		{name: "maintenance", status: http.StatusServiceUnavailable, want: 69},
		{name: "server error", status: http.StatusInternalServerError, errorCode: "SERVER_ERROR", want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := clientAPIExitCode(test.status, test.errorCode); got != test.want {
				t.Fatalf("clientAPIExitCode(%d, %q) = %d, want %d", test.status, test.errorCode, got, test.want)
			}
		})
	}
}

func TestClientHelpEndsWithExitCodes(t *testing.T) {
	flags := flag.NewFlagSet("tachyonci-cli", flag.ContinueOnError)
	var output bytes.Buffer
	flags.SetOutput(&output)
	flags.String("server", "", "TachyonCI server URL")
	showUsage(flags)
	got := output.String()
	if !strings.Contains(got, "-server string") || !strings.HasSuffix(got, "Exit codes: 0 success, 1 general error, 2 usage, 65 invalid data, 66 not found, 69 unavailable, 74 I/O, 75 temporary failure, 77 authentication or permission, 78 configuration.\n") {
		t.Fatalf("client help does not end with its exit-code block: %q", got)
	}
}

func TestClientUsageErrorsUseExitCodeTwo(t *testing.T) {
	if err := run([]string{"--unknown-flag"}); servercli.ExitCode(err) != 2 {
		t.Fatalf("run(unknown flag) error = %v, exit code %d; want 2", err, servercli.ExitCode(err))
	}
	for _, args := range [][]string{{"unknown"}, {"projects", "create"}, {"api", "TRACE", "/health"}} {
		err := (&client{}).command(args)
		if got := servercli.ExitCode(err); got != 2 {
			t.Errorf("command(%v) error = %v, exit code %d; want 2", args, err, got)
		}
	}
}
