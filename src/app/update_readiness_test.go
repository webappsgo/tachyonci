package app

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestWaitForLocalReadinessAcceptsHealthyBoundListener(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/server/healthz" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"healthy"}`)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})
	if err := waitForLocalReadiness(context.Background(), &config.Config{Server: config.ServerSettings{Host: "127.0.0.1"}}, listener, time.Now().Add(2*time.Second)); err != nil {
		t.Fatalf("waitForLocalReadiness() error = %v", err)
	}
}

func TestWaitForLocalReadinessRejectsMissingListener(t *testing.T) {
	err := waitForLocalReadiness(context.Background(), &config.Config{}, nil, time.Now().Add(time.Second))
	if err == nil {
		t.Fatal("waitForLocalReadiness() accepted a missing listener")
	}
}

func TestWaitForLocalReadinessRejectsUnhealthyResponse(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"status":"unhealthy"}`)
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	})
	err = waitForLocalReadiness(context.Background(), &config.Config{}, listener, time.Now().Add(550*time.Millisecond))
	if err == nil {
		t.Fatal("waitForLocalReadiness() accepted an unhealthy response")
	}
}
