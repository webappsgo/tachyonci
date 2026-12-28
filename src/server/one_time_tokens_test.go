package server

import (
	"testing"
	"time"
)

func TestOneTimeTokenStoreExpiresAndRespectsCapacity(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	store := newOneTimeTokenStore(1)
	if !store.consume("first", now.Add(time.Minute), now) {
		t.Fatal("consume(first) = false, want true")
	}
	if store.consume("first", now.Add(time.Minute), now) {
		t.Fatal("consume(first) accepted a replay")
	}
	if store.consume("second", now.Add(2*time.Minute), now) {
		t.Fatal("consume(second) exceeded the bounded capacity")
	}
	later := now.Add(2 * time.Minute)
	if !store.consume("second", later.Add(time.Minute), later) {
		t.Fatal("consume(second) after expiry = false, want true")
	}
}
