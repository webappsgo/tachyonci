package database

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestConsumeActorRateLimitIsAtomicAndResetsByHour(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}
	start := time.Date(2026, 12, 18, 10, 30, 0, 0, time.UTC)
	const attempts = 32
	var wg sync.WaitGroup
	var mu sync.Mutex
	allowed := 0
	errorsFound := make(chan error, attempts)
	for range attempts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := db.ConsumeActorRateLimit(ctx, "admin:alice", "pgp_sensitive", 5, start)
			if err != nil {
				errorsFound <- err
				return
			}
			if ok {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	close(errorsFound)
	for err := range errorsFound {
		t.Errorf("ConsumeActorRateLimit() error = %v", err)
	}
	if allowed != 5 {
		t.Fatalf("concurrent allowed operations = %d, want 5", allowed)
	}
	if ok, err := db.ConsumeActorRateLimit(ctx, "admin:alice", "pgp_sensitive", 5, start.Add(time.Hour)); err != nil || !ok {
		t.Fatalf("ConsumeActorRateLimit() after window = (%t, %v), want (true, nil)", ok, err)
	}
	if ok, err := db.ConsumeActorRateLimit(ctx, "admin:bob", "pgp_sensitive", 5, start); err != nil || !ok {
		t.Fatalf("ConsumeActorRateLimit() for another actor = (%t, %v), want (true, nil)", ok, err)
	}
}
