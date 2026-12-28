package database

import (
	"context"
	"database/sql"
	"os"
	"strconv"
	"testing"
	"time"
)

func TestRemoteClusterStateMigrationAndNodeScopedCRUD(t *testing.T) {
	for _, config := range []struct {
		name, dsnEnv, dialect, databaseName string
		connect                             func(string) (*sql.DB, error)
	}{
		{name: "postgres", dsnEnv: "TACHYONCI_TEST_POSTGRES_DSN", dialect: "postgres", databaseName: "tachyonci_test", connect: (&PostgresDriver{}).Connect},
		{name: "mysql", dsnEnv: "TACHYONCI_TEST_MYSQL_DSN", dialect: "mysql", databaseName: "tachyonci_test", connect: (&MySQLDriver{}).Connect},
		{name: "mssql", dsnEnv: "TACHYONCI_TEST_MSSQL_DSN", dialect: "mssql", databaseName: "tachyonci_test", connect: (MSSQLConnector{}).Connect},
	} {
		t.Run(config.name, func(t *testing.T) {
			dsn := os.Getenv(config.dsnEnv)
			if dsn == "" {
				t.Skipf("set %s to run against a disposable %s test database; this test drops only srv_cluster_state", config.dsnEnv, config.name)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()

			db, err := config.connect(dsn)
			if err != nil {
				t.Fatalf("connect to %s test database: %v", config.name, err)
			}
			t.Cleanup(func() { _ = db.Close() })
			db.SetMaxOpenConns(1)
			if err := db.PingContext(ctx); err != nil {
				t.Fatalf("ping %s test database: %v", config.name, err)
			}
			currentDatabaseQuery := "SELECT DATABASE()"
			switch config.dialect {
			case "postgres":
				currentDatabaseQuery = "SELECT current_database()"
			case "mssql":
				currentDatabaseQuery = "SELECT DB_NAME()"
			}
			var currentDatabase string
			if err := db.QueryRowContext(ctx, currentDatabaseQuery).Scan(&currentDatabase); err != nil {
				t.Fatalf("identify %s test database before table reset: %v", config.name, err)
			}
			if currentDatabase != config.databaseName {
				t.Fatalf("refusing to reset srv_cluster_state in database %q; test requires %q", currentDatabase, config.databaseName)
			}

			table, err := clusterStateTable(config.dialect)
			if err != nil {
				t.Fatalf("resolve cluster-state table for %s: %v", config.name, err)
			}
			if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS `+table); err != nil {
				t.Fatalf("drop only srv_cluster_state from explicitly supplied test database: %v", err)
			}
			t.Cleanup(func() {
				cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cleanupCancel()
				_, _ = db.ExecContext(cleanupCtx, `DROP TABLE IF EXISTS `+table)
			})
			for run := 1; run <= 2; run++ {
				if err := migrateClusterStateSchema(ctx, db, config.dialect); err != nil {
					t.Fatalf("fresh cluster state migration run %d: %v", run, err)
				}
			}
			if _, err := db.ExecContext(ctx, `DROP TABLE IF EXISTS `+table); err != nil {
				t.Fatalf("drop fresh srv_cluster_state before legacy migration: %v", err)
			}

			legacyDDL := `CREATE TABLE srv_cluster_state (
				name VARCHAR(255) PRIMARY KEY,
				state_value TEXT NOT NULL,
				updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
			)`
			switch config.dialect {
			case "mysql":
				legacyDDL += ` ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`
			case "mssql":
				legacyDDL = `CREATE TABLE dbo.srv_cluster_state (
					name NVARCHAR(255) PRIMARY KEY,
					state_value NVARCHAR(MAX) NOT NULL,
					updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
				)`
			}
			if _, err := db.ExecContext(ctx, legacyDDL); err != nil {
				t.Fatalf("create legacy cluster state table: %v", err)
			}

			const legacyKey = "cluster.id"
			const legacyValue = "legacy-cluster-value"
			legacyTime := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
			insertQuery := `INSERT INTO srv_cluster_state (name, state_value, updated_at) VALUES (?, ?, ?)`
			selectLegacyQuery := `SELECT updated_at FROM ` + table + ` WHERE name = ?`
			switch config.dialect {
			case "postgres":
				insertQuery = `INSERT INTO srv_cluster_state (name, state_value, updated_at) VALUES ($1, $2, $3)`
				selectLegacyQuery = `SELECT updated_at FROM ` + table + ` WHERE name = $1`
			case "mssql":
				insertQuery = `INSERT INTO ` + table + ` (name, state_value, updated_at) VALUES (@p1, @p2, @p3)`
				selectLegacyQuery = `SELECT updated_at FROM ` + table + ` WHERE name = @p1`
			}
			if _, err := db.ExecContext(ctx, insertQuery, legacyKey, legacyValue, legacyTime); err != nil {
				t.Fatalf("insert legacy cluster state: %v", err)
			}
			var timestampBefore time.Time
			if err := db.QueryRowContext(ctx, selectLegacyQuery, legacyKey).Scan(&timestampBefore); err != nil {
				t.Fatalf("read legacy cluster state timestamp: %v", err)
			}

			for run := 1; run <= 2; run++ {
				if err := migrateClusterStateSchema(ctx, db, config.dialect); err != nil {
					t.Fatalf("cluster state migration run %d: %v", run, err)
				}
			}

			var migratedValue string
			var timestampAfter any
			keyColumn := clusterStateColumn(config.dialect, "key")
			migratedQuery := `SELECT ` + clusterStateColumn(config.dialect, "value") + `, updated_at FROM ` + table + ` WHERE ` + keyColumn + ` = ` + placeholder(config.dialect, 1) + ` AND node_id = ''`
			if err := db.QueryRowContext(ctx, migratedQuery, legacyKey).Scan(&migratedValue, &timestampAfter); err != nil {
				t.Fatalf("read migrated legacy state: %v", err)
			}
			if migratedValue != legacyValue {
				t.Fatalf("migrated legacy value = %q, want %q", migratedValue, legacyValue)
			}
			if config.dialect == "mssql" {
				unixSeconds, ok := timestampAfter.(int64)
				if !ok || unixSeconds != legacyTime.Unix() {
					t.Fatalf("migrated MSSQL timestamp = %#v, want Unix seconds %d", timestampAfter, legacyTime.Unix())
				}
			} else {
				migratedTime, ok := timestampAfter.(time.Time)
				if !ok || !migratedTime.Equal(timestampBefore) {
					t.Fatalf("migrated timestamp = %#v, want preserved %s", timestampAfter, timestampBefore)
				}
			}

			appDB := &Database{primary: db, dbType: config.dialect}
			if value, found, err := appDB.GetClusterState(ctx, legacyKey); err != nil || !found || value != legacyValue {
				t.Fatalf("legacy global state = %q, %v, %v; want %q, true, nil", value, found, err, legacyValue)
			}

			if err := appDB.SetClusterStateForNode(ctx, "worker.status", "node-a", "queued"); err != nil {
				t.Fatalf("insert node-a state: %v", err)
			}
			if err := appDB.SetClusterStateForNode(ctx, "worker.status", "node-a", "running"); err != nil {
				t.Fatalf("upsert node-a state: %v", err)
			}
			if err := appDB.SetClusterStateForNode(ctx, "worker.status", "node-b", "idle"); err != nil {
				t.Fatalf("insert node-b state: %v", err)
			}
			for _, want := range []struct{ nodeID, value string }{{"node-a", "running"}, {"node-b", "idle"}} {
				got, found, err := appDB.GetClusterStateForNode(ctx, "worker.status", want.nodeID)
				if err != nil || !found || got != want.value {
					t.Errorf("node %s state = %q, %v, %v; want %q, true, nil", want.nodeID, got, found, err, want.value)
				}
			}
			if err := appDB.DeleteClusterStateForNode(ctx, "worker.status", "node-a"); err != nil {
				t.Fatalf("delete node-a state: %v", err)
			}
			if got, found, err := appDB.GetClusterStateForNode(ctx, "worker.status", "node-a"); err != nil || found {
				t.Fatalf("deleted node-a state = %q, %v, %v; want absent", got, found, err)
			}
			if got, found, err := appDB.GetClusterStateForNode(ctx, "worker.status", "node-b"); err != nil || !found || got != "idle" {
				t.Fatalf("node-b state after deleting node-a = %q, %v, %v; want %q, true, nil", got, found, err, "idle")
			}
		})
	}
}

func TestRemoteMSSQLFullSchemaMigrationAndRepeat(t *testing.T) {
	dsn := os.Getenv("TACHYONCI_TEST_MSSQL_FULL_DSN")
	if dsn == "" {
		t.Skip("set TACHYONCI_TEST_MSSQL_FULL_DSN to run against a fresh disposable SQL Server test database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	db, err := (MSSQLConnector{}).Connect(dsn)
	if err != nil {
		t.Fatalf("connect to SQL Server test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	if err := db.PingContext(ctx); err != nil {
		t.Fatalf("ping SQL Server test database: %v", err)
	}
	var currentDatabase string
	if err := db.QueryRowContext(ctx, "SELECT DB_NAME()").Scan(&currentDatabase); err != nil {
		t.Fatalf("identify SQL Server test database before migration: %v", err)
	}
	if currentDatabase != "tachyonci_test_fullschema2" {
		t.Fatalf("refusing full schema migration in database %q; test requires %q", currentDatabase, "tachyonci_test_fullschema2")
	}
	for run := 1; run <= 2; run++ {
		if err := (MSSQLConnector{}).Migrate(ctx, db); err != nil {
			t.Fatalf("SQL Server full schema migration run %d: %v", run, err)
		}
	}
	for _, table := range []string{
		"srv_admin_sessions", "srv_cluster_state", "srv_nodes",
		"usr_admins", "usr_users", "usr_passkeys", "usr_totp_secrets",
	} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = @p1`, table).Scan(&count); err != nil {
			t.Fatalf("inspect SQL Server table %s after repeated migration: %v", table, err)
		}
		if count != 1 {
			t.Errorf("SQL Server table dbo.%s exists %d times; want 1", table, count)
		}
	}
	for _, table := range []string{"usr_passkeys", "usr_totp_secrets"} {
		var count int
		if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS WHERE TABLE_SCHEMA = N'dbo' AND TABLE_NAME = @p1 AND COLUMN_NAME = N'user_type'`, table).Scan(&count); err != nil {
			t.Fatalf("inspect account-kind column on dbo.%s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("SQL Server table dbo.%s has %d user_type columns; want 1", table, count)
		}
	}
}

func placeholder(dialect string, index int) string {
	if dialect == "postgres" {
		return "$" + strconv.Itoa(index)
	}
	if dialect == "mssql" || dialect == "sqlserver" {
		return "@p" + strconv.Itoa(index)
	}
	return "?"
}
