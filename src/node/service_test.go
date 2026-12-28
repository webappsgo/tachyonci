package node

import (
	"context"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func newNodeTestService(t *testing.T) (*Service, *database.Database) {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("database.New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(context.Background()); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	return NewService(db), db
}

func TestHeartbeatStatusThresholds(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		age  time.Duration
		want string
	}{
		{name: "fresh", age: 30 * time.Second, want: "healthy"},
		{name: "healthy boundary", age: 90 * time.Second, want: "healthy"},
		{name: "degraded", age: 90*time.Second + time.Nanosecond, want: "degraded"},
		{name: "degraded boundary", age: 5*time.Minute - time.Nanosecond, want: "degraded"},
		{name: "offline boundary", age: 5 * time.Minute, want: "offline"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := heartbeatStatus(now.Add(-test.age), now); got != test.want {
				t.Fatalf("heartbeatStatus(age %s) = %q, want %q", test.age, got, test.want)
			}
		})
	}
}

func TestClusterNodeStateRequiresRemoteDatabase(t *testing.T) {
	service, _ := newNodeTestService(t)
	ctx := context.Background()
	if _, err := service.GenerateTokenForNode(ctx, "build.example.test", "worker", "admin-id", "primary-node"); err == nil {
		t.Fatal("GenerateTokenForNode() accepted local SQLite cluster state")
	}
	if _, err := service.ConsumeJoinToken(ctx, "node_0123456789abcdefghijklmnopqrstuv", "build.example.test"); err == nil {
		t.Fatal("ConsumeJoinToken() accepted local SQLite cluster state")
	}
	if _, err := service.List(ctx); err == nil {
		t.Fatal("List() read cluster nodes from local SQLite")
	}
	if _, err := service.GetByID(ctx, "primary-node"); err == nil {
		t.Fatal("GetByID() read cluster nodes from local SQLite")
	}
}

func TestJoinHostnameNormalization(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "normalized", input: "  Worker.Example.Test  ", want: "worker.example.test"},
		{name: "empty", input: "", wantErr: true},
		{name: "scheme", input: "https://worker.example.test", wantErr: true},
		{name: "port", input: "worker.example.test:8080", wantErr: true},
		{name: "invalid label", input: "-worker.example.test", wantErr: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := normalizeJoinHostname(test.input)
			if (err != nil) != test.wantErr {
				t.Fatalf("normalizeJoinHostname() error = %v, wantErr %t", err, test.wantErr)
			}
			if err == nil && got != test.want {
				t.Errorf("normalizeJoinHostname() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestNodeIdentityIDValidation(t *testing.T) {
	for _, value := range []string{"node-1", "a", "node99"} {
		if !validNodeIdentityID(value) {
			t.Errorf("validNodeIdentityID(%q) = false", value)
		}
	}
	for _, value := range []string{"", "-node", "node-", "Node", "node_one", "a.b", "nöde"} {
		if validNodeIdentityID(value) {
			t.Errorf("validNodeIdentityID(%q) = true", value)
		}
	}
}
