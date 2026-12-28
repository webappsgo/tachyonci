package server

import (
	"context"
	"errors"
	"testing"

	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	projects "github.com/webappsgo/tachyonci/src/project"
	"github.com/webappsgo/tachyonci/src/queue"
)

func TestBuildQueueResolvesProjectOwnersForAdmission(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatalf("database.New() error = %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("Migrate() error = %v", err)
	}
	for _, user := range []struct{ name, email string }{
		{"queue-owner-a", "queue-a@example.test"},
		{"queue-owner-b", "queue-b@example.test"},
	} {
		if _, err := db.Exec(ctx, "INSERT INTO users(username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", user.name, user.email, "hashed"); err != nil {
			t.Fatalf("insert user %s: %v", user.name, err)
		}
	}
	for _, project := range []struct {
		owner int
		name  string
	}{{1, "owner-a-first"}, {1, "owner-a-second"}, {2, "owner-b"}} {
		if _, err := db.Exec(ctx, "INSERT INTO projects(user_id, name, repository_url) VALUES (?, ?, ?)", project.owner, project.name, "https://example.test/"+project.name); err != nil {
			t.Fatalf("insert project %s: %v", project.name, err)
		}
	}

	buildQueue := queue.NewBuildQueueWithPolicy(nil, nil, 1, queue.QueuePolicy{QueueLimit: 5, PerUserQueueLimit: 1})
	buildQueue.SetOwnerResolver(projectOwnerResolver(projects.NewService(db)))
	for _, build := range []*builds.Build{{ID: 1, ProjectID: 1}, {ID: 2, ProjectID: 3}} {
		if err := buildQueue.Enqueue(build); err != nil {
			t.Fatalf("Enqueue(project %d) error = %v", build.ProjectID, err)
		}
	}
	if err := buildQueue.Enqueue(&builds.Build{ID: 3, ProjectID: 2}); !errors.Is(err, queue.ErrPerUserQueueFull) {
		t.Fatalf("second project for owner 1 enqueue error = %v, want per-user quota rejection", err)
	}
}
