package ipallowlist

import (
	"context"
	"net/netip"
	"sync"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestLookupMatchesIPv4IPv6AndMostSpecificPrefix(t *testing.T) {
	lookup := NewLookup()
	if err := lookup.Load([]Entry{
		{CIDR: "192.0.2.0/24"},
		{CIDR: "192.0.2.10"},
		{CIDR: "2001:db8::/32"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		address string
		wantID  string
	}{
		{"192.0.2.4", entryID("192.0.2.0/24")}, {"192.0.2.10", entryID("192.0.2.10/32")}, {"2001:db8::1", entryID("2001:db8::/32")},
	} {
		got := lookup.Match(netip.MustParseAddr(test.address))
		if got == nil || got.ID != test.wantID {
			t.Errorf("Match(%s) = %v, want entry %s", test.address, got, test.wantID)
		}
	}
	for _, address := range []string{"192.0.3.1", "2001:db9::1", "invalid"} {
		if ip, err := netip.ParseAddr(address); err == nil && lookup.Contains(ip) {
			t.Errorf("Contains(%s) unexpectedly true", address)
		}
	}
}

func TestMappedIPv4AddressesNormalizeToIPv4Prefixes(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"::ffff:192.0.2.0/120", "192.0.2.0/24"},
		{"::ffff:192.0.2.10", "192.0.2.10/32"},
	} {
		_, got, err := parseCIDR(test.input)
		if err != nil || got != test.want {
			t.Errorf("parseCIDR(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
}

func TestRepositoryPersistsAndReloadsAllowlistEntries(t *testing.T) {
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
	entry, err := repository.Add(ctx, Entry{CIDR: "192.0.2.9/24", AddedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	if entry.CIDR != "192.0.2.0/24" || entry.Description != "(no description)" || entry.AddedBy != "operator" {
		t.Fatalf("added entry = %+v", entry)
	}
	matched, err := repository.Check(ctx, "192.0.2.42")
	if err != nil || matched == nil || matched.ID != entry.ID {
		t.Fatalf("Check() = (%+v, %v)", matched, err)
	}
	if _, err := repository.Add(ctx, Entry{CIDR: "192.0.2.0/24"}); err != ErrDuplicateCIDR {
		t.Fatalf("duplicate CIDR error = %v, want ErrDuplicateCIDR", err)
	}
	if _, err := repository.Add(ctx, Entry{CIDR: "192.0.2.0/25"}); err != nil {
		t.Fatalf("overlapping CIDR was rejected: %v", err)
	}
	if err := repository.Delete(ctx, entry.ID); err != nil {
		t.Fatal(err)
	}
	if repository.Lookup().Count() != 1 {
		t.Fatalf("lookup count = %d after delete, want the overlapping entry", repository.Lookup().Count())
	}
	if err := repository.Delete(ctx, entry.ID); err != ErrEntryNotFound {
		t.Fatalf("Delete(missing) error = %v, want ErrEntryNotFound", err)
	}
}

func TestConfigEntriesAreDeduplicatedAndReadOnly(t *testing.T) {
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
	if err := repository.Initialize(ctx, []Entry{{CIDR: "192.0.2.1/24"}, {CIDR: "192.0.2.0/24"}}); err != nil {
		t.Fatal(err)
	}
	entries, err := repository.List(ctx)
	if err != nil || len(entries) != 1 || entries[0].AddedBy != "config" {
		t.Fatalf("config entries = %+v, %v", entries, err)
	}
	if err := repository.Delete(ctx, entries[0].ID); err != ErrConfigEntry {
		t.Fatalf("Delete(config) = %v, want ErrConfigEntry", err)
	}
}

func TestConcurrentDuplicateAddReturnsConflict(t *testing.T) {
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
	start := make(chan struct{})
	results := make(chan error, 2)
	var group sync.WaitGroup
	for range 2 {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			_, err := repository.Add(ctx, Entry{CIDR: "198.51.100.0/24", AddedBy: "operator"})
			results <- err
		}()
	}
	close(start)
	group.Wait()
	close(results)
	successes, duplicates := 0, 0
	for err := range results {
		switch err {
		case nil:
			successes++
		case ErrDuplicateCIDR:
			duplicates++
		default:
			t.Fatalf("concurrent Add() error = %v", err)
		}
	}
	if successes != 1 || duplicates != 1 {
		t.Fatalf("concurrent adds produced %d successes and %d conflicts; want one each", successes, duplicates)
	}
}

func TestInitializeReplacesConfigEntriesWithoutChangingManualEntries(t *testing.T) {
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
	manual, err := repository.Add(ctx, Entry{CIDR: "198.51.100.1", AddedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}
	configured := []Entry{{CIDR: "192.0.2.0/24", Description: "office"}, {CIDR: "192.0.2.0/24", Description: "duplicate"}}
	if err := repository.Initialize(ctx, configured); err != nil {
		t.Fatal(err)
	}
	if err := repository.Initialize(ctx, configured); err != nil {
		t.Fatal(err)
	}
	entries, err := repository.List(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries after repeated initialization = %+v, %v", entries, err)
	}
	if err := repository.Initialize(ctx, []Entry{{CIDR: "203.0.113.0/24"}}); err != nil {
		t.Fatal(err)
	}
	entries, err = repository.List(ctx)
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries after config replacement = %+v, %v", entries, err)
	}
	var hasManual, hasNewConfig bool
	for _, entry := range entries {
		hasManual = hasManual || entry.ID == manual.ID
		hasNewConfig = hasNewConfig || entry.CIDR == "203.0.113.0/24"
	}
	if !hasManual || !hasNewConfig {
		t.Fatalf("manual or refreshed config entry missing: %+v", entries)
	}
}
