package database

import (
	"context"
	"testing"
)

func TestSQLiteHasNoClusterStateTableOrOperations(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := (&SQLiteDriver{}).Migrate(ctx, sqlDB); err != nil {
		t.Fatalf("migrate SQLite: %v", err)
	}
	var count int
	if err := sqlDB.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='srv_cluster_state'`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("SQLite cluster-state table count = %d, error=%v; want 0", count, err)
	}
	db := &Database{primary: sqlDB, dbType: "sqlite"}
	if value, found, err := db.GetClusterState(ctx, "cluster.id"); err == nil || found || value != "" {
		t.Fatalf("SQLite cluster-state read = %q, %v, %v; want unavailable", value, found, err)
	}
	if err := db.SetClusterState(ctx, "cluster.id", "value"); err == nil {
		t.Fatal("SQLite cluster-state write unexpectedly succeeded")
	}
	if err := db.DeleteClusterState(ctx, "cluster.id"); err == nil {
		t.Fatal("SQLite cluster-state delete unexpectedly succeeded")
	}
	if _, err := ResolveTableName("libsql", "cluster_state"); err == nil {
		t.Fatal("single-instance libSQL unexpectedly resolved shared cluster state")
	}
}

func TestInitializeClusterStateHasSingleWinnerAndSeedsPrimary(t *testing.T) {
	ctx := context.Background()
	sqlDB, err := (&SQLiteDriver{}).Connect(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if _, err := sqlDB.ExecContext(ctx, `CREATE TABLE srv_cluster_state ("key" TEXT NOT NULL, node_id TEXT NOT NULL DEFAULT '', "value" TEXT NOT NULL, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY ("key", node_id))`); err != nil {
		t.Fatal(err)
	}
	db := &Database{primary: sqlDB, dbType: "postgres"}
	initialized, err := db.InitializeClusterState(ctx, "cluster_0123456789ab", "TachyonCI cluster", "node-a", "api-key-hash")
	if err != nil || !initialized {
		t.Fatalf("first initialization = (%t, %v), want success", initialized, err)
	}
	initialized, err = db.InitializeClusterState(ctx, "cluster_abcdef012345", "Other cluster", "node-b", "other-hash")
	if err != nil || initialized {
		t.Fatalf("second initialization = (%t, %v), want no-op", initialized, err)
	}
	for key, want := range map[string]string{
		"cluster.id": "cluster_0123456789ab", "cluster.name": "TachyonCI cluster",
		"cluster.primary": `{"node_id":"node-a","epoch":1}`, ClusterAPIKeyStateKey: "api-key-hash",
	} {
		got, found, err := db.GetClusterState(ctx, key)
		if err != nil || !found || got != want {
			t.Errorf("cluster state %q = (%q, %t, %v), want %q", key, got, found, err, want)
		}
	}
	changed, err := db.CompareAndSetClusterState(ctx, "cluster.primary", `{"node_id":"node-b","epoch":1}`, `{"node_id":"node-b","epoch":2}`)
	if err != nil || changed {
		t.Fatalf("compare-and-set with stale value = (%t, %v), want no change", changed, err)
	}
	changed, err = db.CompareAndSetClusterState(ctx, "cluster.primary", `{"node_id":"node-a","epoch":1}`, `{"node_id":"node-b","epoch":2}`)
	if err != nil || !changed {
		t.Fatalf("compare-and-set primary = (%t, %v), want transition", changed, err)
	}
	if value, found, err := db.GetClusterState(ctx, "cluster.primary"); err != nil || !found || value != `{"node_id":"node-b","epoch":2}` {
		t.Fatalf("cluster.primary after election = (%q, %t, %v)", value, found, err)
	}
	deleted, err := db.DeleteClusterStateIfValue(ctx, "cluster.primary", `{"node_id":"node-a","epoch":1}`)
	if err != nil || deleted {
		t.Fatalf("compare-and-delete with stale value = (%t, %v), want no change", deleted, err)
	}
	deleted, err = db.DeleteClusterStateIfValue(ctx, "cluster.primary", `{"node_id":"node-b","epoch":2}`)
	if err != nil || !deleted {
		t.Fatalf("compare-and-delete primary = (%t, %v), want deletion", deleted, err)
	}
	if _, found, err := db.GetClusterState(ctx, "cluster.primary"); err != nil || found {
		t.Fatalf("cluster.primary after compare-and-delete = found %t, error %v", found, err)
	}
}
