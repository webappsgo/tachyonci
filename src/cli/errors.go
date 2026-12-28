package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
)

// UsageError identifies an invalid command or missing command argument.
type UsageError struct {
	Err error
}

func (e UsageError) Error() string { return e.Err.Error() }

func (e UsageError) Unwrap() error { return e.Err }

// NewUsageError marks an error as a command-usage failure.
func NewUsageError(err error) error {
	return UsageError{Err: err}
}

// IsUsageError reports whether err describes an invalid command invocation.
func IsUsageError(err error) bool {
	var usage UsageError
	return errors.As(err, &usage)
}

// UsageHint returns a generic help hint for usage errors without a specific
// command usage line.
func UsageHint(binary string, err error) string {
	if !IsUsageError(err) || strings.HasPrefix(strings.ToLower(strings.TrimSpace(err.Error())), "usage:") {
		return ""
	}
	if binary == "" {
		return "Run --help for usage."
	}
	return fmt.Sprintf("Run '%s --help' for usage.", binary)
}

// ExitCodeError associates a command failure with its documented process code.
type ExitCodeError struct {
	Code int
	Err  error
}

func (e ExitCodeError) Error() string { return e.Err.Error() }

func (e ExitCodeError) Unwrap() error { return e.Err }

// NewExitCodeError associates an error with a documented process exit code.
func NewExitCodeError(code int, err error) error {
	return ExitCodeError{Code: code, Err: err}
}

func writeCommandOutput(stdout io.Writer, output, operation string) error {
	return writeCommandStream(stdout, output, "standard output", operation)
}

func writeCommandDiagnostic(stderr io.Writer, output, operation string) error {
	return writeCommandStream(stderr, output, "standard error", operation)
}

func writeCommandStream(stream io.Writer, output, streamName, operation string) error {
	if stream == nil {
		return NewExitCodeError(74, fmt.Errorf("%s is unavailable", streamName))
	}
	written, err := io.WriteString(stream, output)
	if err != nil {
		return NewExitCodeError(74, fmt.Errorf("%s: %w", operation, err))
	}
	if written != len(output) {
		return NewExitCodeError(74, io.ErrShortWrite)
	}
	return nil
}

// ExitCode returns the documented process code for a command error.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	var coded ExitCodeError
	if errors.As(err, &coded) {
		return coded.Code
	}
	var usage UsageError
	if errors.As(err, &usage) {
		return 2
	}
	if errors.Is(err, os.ErrPermission) {
		return 77
	}
	if errors.Is(err, os.ErrNotExist) {
		return 66
	}
	var pathError *os.PathError
	if errors.As(err, &pathError) {
		return 74
	}
	var networkError net.Error
	if errors.As(err, &networkError) {
		return 69
	}
	return 1
}
