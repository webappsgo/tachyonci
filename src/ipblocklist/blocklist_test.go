package ipblocklist

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestLookupMatchesMostSpecificIPv4AndIPv6Rules(t *testing.T) {
	lookup := NewLookup()
	if err := lookup.Load([]Entry{
		{ID: 1, CIDR: "192.0.2.0/24", Reason: "network"},
		{ID: 2, CIDR: "192.0.2.10", Reason: "host"},
		{ID: 3, CIDR: "2001:db8::/32", Reason: "v6"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		address string
		wantID  int64
	}{
		{address: "192.0.2.4", wantID: 1},
		{address: "192.0.2.10", wantID: 2},
		{address: "2001:db8::1", wantID: 3},
	} {
		got := lookup.Match(netip.MustParseAddr(test.address))
		if got == nil || got.ID != test.wantID {
			t.Errorf("Match(%s) = %+v, want entry %d", test.address, got, test.wantID)
		}
	}
	if got := lookup.Match(netip.MustParseAddr("192.0.3.1")); got != nil {
		t.Errorf("Match(non-blocked address) = %+v, want nil", got)
	}
	if lookup.Count() != 3 {
		t.Fatalf("Count() = %d, want 3", lookup.Count())
	}
}

func TestLookupFallsBackToOlderActiveRuleWhenNewerDuplicateExpires(t *testing.T) {
	expired := time.Now().Add(-time.Second)
	lookup := NewLookup()
	if err := lookup.Load([]Entry{
		{ID: 1, IP: "192.0.2.10", Reason: "permanent"},
		{ID: 2, IP: "192.0.2.10", Reason: "temporary", ExpiresAt: &expired},
	}); err != nil {
		t.Fatal(err)
	}
	if got := lookup.Match(netip.MustParseAddr("192.0.2.10")); got == nil || got.ID != 1 {
		t.Fatalf("Match() with expired duplicate = %+v, want older active rule", got)
	}
}

func TestRepositoryPersistsCanonicalRulesAndDeletes(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repository, err := New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := repository.Add(ctx, Entry{CIDR: "192.0.2.9/24", Reason: "abuse", BlockedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if entry.CIDR != "192.0.2.0/24" || entry.BlockedBy != "operator" || entry.Reason != "abuse" || entry.Type != BlockTypePermanent {
		t.Fatalf("Add() = %+v, want canonical rule and actor metadata", entry)
	}
	matched, err := repository.Check(ctx, "192.0.2.42")
	if err != nil || matched == nil || matched.ID != entry.ID {
		t.Fatalf("Check() = (%+v, %v), want the added rule", matched, err)
	}
	expires := time.Now().Add(time.Hour)
	if err := repository.UpdateManualAction(ctx, entry.ID, BlockTypeTemporary, &expires, "operator-two"); err != nil {
		t.Fatal(err)
	}
	if matched, err = repository.Check(ctx, "192.0.2.42"); err != nil || matched == nil || matched.Type != BlockTypeTemporary || matched.BlockedBy != "operator-two" {
		t.Fatalf("Check() after extension = (%+v, %v), want updated temporary rule", matched, err)
	}
	if err := repository.UpdateManualAction(ctx, entry.ID, BlockTypePermanent, nil, "operator"); err != nil {
		t.Fatal(err)
	}
	entries, err := repository.List(ctx)
	if err != nil || len(entries) != 1 || entries[0].BlockedBy != "operator" || entries[0].Type != BlockTypePermanent || entries[0].ExpiresAt != nil {
		t.Fatalf("List() = (%+v, %v), want one persisted rule", entries, err)
	}
	if err := repository.Delete(ctx, entry.ID); err != nil {
		t.Fatal(err)
	}
	if matched, err := repository.Check(ctx, "192.0.2.42"); err != nil || matched != nil {
		t.Fatalf("Check() after delete = (%+v, %v), want no match", matched, err)
	}
	if err := repository.Delete(ctx, entry.ID); !errors.Is(err, ErrEntryNotFound) {
		t.Fatalf("Delete(missing) error = %v, want ErrEntryNotFound", err)
	}
}

func TestRepositoryRejectsMalformedAddressesAndInvalidActors(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: ":memory:", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	repository, err := New(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Add(ctx, Entry{CIDR: "not-an-ip"}); !errors.Is(err, ErrInvalidCIDR) {
		t.Fatalf("Add(invalid CIDR) error = %v, want ErrInvalidCIDR", err)
	}
	if _, err := repository.Add(ctx, Entry{CIDR: "192.0.2.1", BlockedBy: string(make([]byte, 256))}); !errors.Is(err, ErrInvalidEntry) {
		t.Fatalf("Add(long actor) error = %v, want ErrInvalidEntry", err)
	}
	if _, err := repository.Check(ctx, "invalid"); err == nil {
		t.Fatal("Check(invalid address) succeeded")
	}
}
