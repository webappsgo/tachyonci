package cli

import (
	"errors"
	"net"
	"os"
	"testing"
)

func TestExitCode(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{name: "success", want: 0},
		{name: "general failure", err: errors.New("failed"), want: 1},
		{name: "usage failure", err: NewUsageError(errors.New("bad arguments")), want: 2},
		{name: "specific code", err: NewExitCodeError(77, errors.New("denied")), want: 77},
		{name: "wrapped specific code", err: errors.Join(errors.New("outer"), NewExitCodeError(66, errors.New("missing"))), want: 66},
		{name: "missing input", err: os.ErrNotExist, want: 66},
		{name: "permission failure", err: os.ErrPermission, want: 77},
		{name: "file I/O failure", err: &os.PathError{Op: "read", Path: "data", Err: errors.New("disk error")}, want: 74},
		{name: "network failure", err: &net.DNSError{Err: "no such host", Name: "server.example", IsNotFound: true}, want: 69},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ExitCode(test.err); got != test.want {
				t.Fatalf("ExitCode(%v) = %d, want %d", test.err, got, test.want)
			}
		})
	}
}

func TestUsageHint(t *testing.T) {
	for _, test := range []struct {
		name   string
		binary string
		err    error
		want   string
	}{
		{name: "unknown command", binary: "tachyonci-agent", err: NewUsageError(errors.New(`unknown command "wat"`)), want: "Run 'tachyonci-agent --help' for usage."},
		{name: "command-specific usage", binary: "tachyonci-cli", err: NewUsageError(errors.New("usage: tachyonci-cli login USERNAME"))},
		{name: "runtime error", binary: "tachyonci", err: errors.New("server unavailable")},
		{name: "empty binary", err: NewUsageError(errors.New("bad arguments")), want: "Run --help for usage."},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := UsageHint(test.binary, test.err); got != test.want {
				t.Fatalf("UsageHint(%q, %v) = %q, want %q", test.binary, test.err, got, test.want)
			}
		})
	}
}
