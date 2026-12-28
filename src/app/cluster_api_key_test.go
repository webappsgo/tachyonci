package app

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/webappsgo/tachyonci/src/database"
)

type clusterStateReaderFunc func(context.Context, string) (string, bool, error)

func (f clusterStateReaderFunc) GetClusterState(ctx context.Context, key string) (string, bool, error) {
	return f(ctx, key)
}

func (f clusterStateReaderFunc) Dialect() string {
	return "postgres"
}

type sqliteClusterStateReader struct{ read bool }

func (s *sqliteClusterStateReader) GetClusterState(context.Context, string) (string, bool, error) {
	s.read = true
	return "", false, nil
}

func (s *sqliteClusterStateReader) Dialect() string {
	return "sqlite"
}

func TestWarnClusterAPIKeyEnabledOnlyLogsTheExactWarning(t *testing.T) {
	for _, test := range []struct {
		name        string
		found       bool
		readErr     error
		wantLevel   slog.Level
		wantMessage string
	}{
		{name: "unset"},
		{name: "configured", found: true, wantLevel: slog.LevelWarn, wantMessage: clusterAPIKeyWarning},
		{name: "read failure", readErr: errors.New("database unavailable"), wantLevel: slog.LevelError, wantMessage: "could not inspect global cluster API key state"},
	} {
		t.Run(test.name, func(t *testing.T) {
			handler := &recordingLogHandler{minimum: slog.LevelWarn}
			logger := slog.New(handler)
			var queriedKey string
			state := clusterStateReaderFunc(func(_ context.Context, key string) (string, bool, error) {
				queriedKey = key
				return "secret-hash-that-must-not-be-logged", test.found, test.readErr
			})

			warnClusterAPIKeyEnabled(context.Background(), state, logger)

			if queriedKey != database.ClusterAPIKeyStateKey {
				t.Fatalf("queried cluster state key = %q", queriedKey)
			}
			if test.wantMessage == "" {
				if len(handler.records) != 0 {
					t.Fatalf("unset key emitted log records: %+v", handler.records)
				}
				return
			}
			if len(handler.records) != 1 {
				t.Fatalf("log record count = %d, want 1", len(handler.records))
			}
			record := handler.records[0]
			if record.Level != test.wantLevel || record.Message != test.wantMessage {
				t.Fatalf("log record = level %s message %q", record.Level, record.Message)
			}
			if record.Message == clusterAPIKeyWarning && record.Level != slog.LevelWarn {
				t.Fatalf("cluster key warning level = %s", record.Level)
			}
		})
	}
}

func TestWarnClusterAPIKeyEnabledSkipsSQLite(t *testing.T) {
	state := &sqliteClusterStateReader{}
	handler := &recordingLogHandler{minimum: slog.LevelWarn}
	warnClusterAPIKeyEnabled(context.Background(), state, slog.New(handler))
	if state.read {
		t.Fatal("SQLite startup read cluster-only state")
	}
	if len(handler.records) != 0 {
		t.Fatalf("SQLite startup logged cluster-key state: %+v", handler.records)
	}
}
