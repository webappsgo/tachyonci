package captcha

import (
	"context"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestChallengeIsValidAndConsumedExactlyOnce(t *testing.T) {
	service, db := newTestService(t)
	ctx := context.Background()
	now := time.Now().UTC()
	challenge, err := service.Issue(ctx, now)
	if err != nil {
		t.Fatalf("Issue() error = %v", err)
	}
	parts := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(challenge.Question, "What is "), "?"))
	if len(parts) != 3 {
		t.Fatalf("unexpected question format %q", challenge.Question)
	}
	left, err := strconv.Atoi(parts[0])
	if err != nil {
		t.Fatalf("parse left operand: %v", err)
	}
	right, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatalf("parse right operand: %v", err)
	}
	answer := left + right
	if parts[1] == "-" {
		answer = left - right
	}
	valid, err := service.Verify(ctx, challenge.ID, fmt.Sprint(answer), now.Add(time.Second))
	if err != nil || !valid {
		t.Fatalf("Verify(correct answer) = (%v, %v), want (true, nil)", valid, err)
	}
	valid, err = service.Verify(ctx, challenge.ID, fmt.Sprint(answer), now.Add(2*time.Second))
	if err != nil || valid {
		t.Fatalf("Verify(replay) = (%v, %v), want (false, nil)", valid, err)
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM captcha_challenges").Scan(&count); err != nil || count != 0 {
		t.Fatalf("consumed challenge count = %d, error = %v; want 0", count, err)
	}
}

func TestWrongAndExpiredAnswersConsumeChallenge(t *testing.T) {
	service, db := newTestService(t)
	ctx := context.Background()
	now := time.Now().UTC()
	challenge, err := service.Issue(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := service.Verify(ctx, challenge.ID, "wrong", now.Add(time.Second))
	if err != nil || valid {
		t.Fatalf("Verify(wrong answer) = (%v, %v), want (false, nil)", valid, err)
	}
	valid, err = service.Verify(ctx, challenge.ID, "1", now.Add(2*time.Second))
	if err != nil || valid {
		t.Fatalf("Verify(consumed challenge) = (%v, %v), want (false, nil)", valid, err)
	}

	expired, err := service.Issue(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	valid, err = service.Verify(ctx, expired.ID, "1", now.Add(challengeLifetime+time.Second))
	if err != nil || valid {
		t.Fatalf("Verify(expired challenge) = (%v, %v), want (false, nil)", valid, err)
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM captcha_challenges WHERE id = ?", expired.ID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired challenge count = %d, error = %v; want 0", count, err)
	}
}

func TestIssueExpiresOldChallenges(t *testing.T) {
	service, db := newTestService(t)
	ctx := context.Background()
	old := time.Now().UTC().Add(-2 * challengeLifetime)
	if _, err := db.Exec(ctx, "INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)", strings.Repeat("a", 32), strings.Repeat("b", 64), old); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Issue(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRow(ctx, "SELECT COUNT(*) FROM captcha_challenges WHERE id = ?", strings.Repeat("a", 32)).Scan(&count); err != nil || count != 0 {
		t.Fatalf("expired challenge count = %d, error = %v; want 0", count, err)
	}
}

func TestChallengeWritesUseOwnedSQLiteStore(t *testing.T) {
	service, _ := newTestService(t)
	now := time.Now().UTC()
	challenge, err := service.Issue(context.Background(), now)
	if err != nil {
		t.Fatalf("Issue() through owned SQLite store: %v", err)
	}
	parts := strings.Fields(strings.TrimSuffix(strings.TrimPrefix(challenge.Question, "What is "), "?"))
	left, err := strconv.Atoi(parts[0])
	if err != nil {
		t.Fatalf("parse left operand: %v", err)
	}
	right, err := strconv.Atoi(parts[2])
	if err != nil {
		t.Fatalf("parse right operand: %v", err)
	}
	answer := left + right
	if parts[1] == "-" {
		answer = left - right
	}
	valid, err := service.Verify(context.Background(), challenge.ID, fmt.Sprint(answer), now.Add(time.Second))
	if err != nil || !valid {
		t.Fatalf("Verify() through owned SQLite store = (%v, %v), want (true, nil)", valid, err)
	}
}

func newTestService(t *testing.T) (*Service, *database.Database) {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{
		Type:        "sqlite",
		DSN:         filepath.Join(t.TempDir(), "server.db"),
		MaxConns:    1,
		MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewService(db, "sqlite"), db
}
