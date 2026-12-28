package main

import (
	"errors"
	"net/http"
	"os"
	"testing"

	outputcli "github.com/webappsgo/tachyonci/src/cli"
)

func TestAgentExitCode(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "usage", err: outputcli.NewUsageError(errors.New("bad arguments")), want: 2},
		{name: "missing file", err: os.ErrNotExist, want: 66},
		{name: "unauthorized", err: &APIError{StatusCode: http.StatusUnauthorized}, want: 77},
		{name: "forbidden", err: &APIError{StatusCode: http.StatusForbidden}, want: 77},
		{name: "not found", err: &APIError{StatusCode: http.StatusNotFound}, want: 66},
		{name: "invalid input", err: &APIError{StatusCode: http.StatusUnprocessableEntity, Code: "VALIDATION_FAILED"}, want: 65},
		{name: "bad request", err: &APIError{StatusCode: http.StatusBadRequest, Code: "BAD_REQUEST"}, want: 65},
		{name: "maintenance", err: &APIError{StatusCode: http.StatusServiceUnavailable}, want: 69},
		{name: "restart required", err: restartRequired{}, want: 75},
		{name: "general failure", err: errors.New("failed"), want: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := agentExitCode(test.err); got != test.want {
				t.Fatalf("agentExitCode(%v) = %d, want %d", test.err, got, test.want)
			}
		})
	}
}
