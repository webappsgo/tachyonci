package app

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"
)

type recordingLogHandler struct {
	minimum slog.Level
	records []slog.Record
	attrs   []slog.Attr
	groups  []string
	err     error
}

func (h *recordingLogHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= h.minimum
}

func (h *recordingLogHandler) Handle(_ context.Context, record slog.Record) error {
	h.records = append(h.records, record.Clone())
	return h.err
}

func (h *recordingLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.attrs = append(append([]slog.Attr(nil), h.attrs...), attrs...)
	return &clone
}

func (h *recordingLogHandler) WithGroup(name string) slog.Handler {
	clone := *h
	clone.groups = append(append([]string(nil), h.groups...), name)
	return &clone
}

func TestLoggingHandlersFilterFanOutAndPreserveDerivedHandlers(t *testing.T) {
	ctx := context.Background()
	firstErr := errors.New("first sink failed")
	first := &recordingLogHandler{minimum: slog.LevelDebug, err: firstErr}
	second := &recordingLogHandler{minimum: slog.LevelWarn}
	fanout := &fanoutHandler{handlers: []slog.Handler{first, second}}
	if !fanout.Enabled(ctx, slog.LevelInfo) || fanout.Enabled(ctx, slog.LevelDebug-1) {
		t.Fatal("fanout Enabled did not reflect child handlers")
	}
	record := slog.NewRecord(time.Unix(1, 0), slog.LevelInfo, "request handled", 0)
	if err := fanout.Handle(ctx, record); !errors.Is(err, firstErr) {
		t.Fatalf("fanout Handle error = %v", err)
	}
	if len(first.records) != 1 || len(second.records) != 0 || first.records[0].Message != record.Message {
		t.Fatalf("fanout records = first:%d second:%d", len(first.records), len(second.records))
	}
	derived := fanout.WithAttrs([]slog.Attr{slog.String("service", "tachyonci")}).WithGroup("http")
	derivedFanout, ok := derived.(*fanoutHandler)
	if !ok {
		t.Fatalf("derived handler type = %T", derived)
	}
	derivedFirst := derivedFanout.handlers[0].(*recordingLogHandler)
	if len(derivedFirst.attrs) != 1 || derivedFirst.attrs[0].Key != "service" || len(derivedFirst.groups) != 1 || derivedFirst.groups[0] != "http" {
		t.Fatalf("derived handler attrs=%v groups=%v", derivedFirst.attrs, derivedFirst.groups)
	}

	debugOnly := levelFilterHandler{next: first, debug: true}
	if debugOnly.Enabled(ctx, slog.LevelInfo) || !debugOnly.Enabled(ctx, slog.LevelDebug) {
		t.Fatal("debug filter accepted a non-debug record or rejected debug")
	}
	errorOnly := levelFilterHandler{next: second, error: true}
	if errorOnly.Enabled(ctx, slog.LevelWarn) || !errorOnly.Enabled(ctx, slog.LevelError) {
		t.Fatal("error filter accepted a warning or rejected an error")
	}
	if err := errorOnly.Handle(ctx, record); err != nil {
		t.Fatalf("filtered handler forwarding error = %v", err)
	}
	if _, ok := errorOnly.WithAttrs([]slog.Attr{slog.Bool("safe", true)}).(levelFilterHandler); !ok {
		t.Fatal("level filter WithAttrs changed the handler type")
	}
	if _, ok := errorOnly.WithGroup("request").(levelFilterHandler); !ok {
		t.Fatal("level filter WithGroup changed the handler type")
	}
}
