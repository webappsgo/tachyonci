//go:build !windows

package main

import (
	"io"
	"log/slog"
)

func configureLogOutput(writer io.Writer, level string) error {
	parsedLevel, err := parseAgentLogLevel(level)
	if err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(writer, &slog.HandlerOptions{Level: parsedLevel})))
	agentLogCloser = nil
	if closer, ok := writer.(io.Closer); ok {
		agentLogCloser = closer
	}
	return nil
}
