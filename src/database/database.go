package database

import (
	"context"
	"crypto/x509"
	"database/sql"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
)

// Database represents the database abstraction layer
type Database struct {
	primary     *sql.DB
	replicas    []*sql.DB
	cache       *sql.DB // SQLite cache for failover
	dbType      string
	serverStore *SQLiteStore
	usersStore  *SQLiteStore
	mu          sync.RWMutex
}

// RateLimitCounter is the persisted two-window counter row.
type RateLimitCounter struct {
	Key         string
	Count       int
	PrevCount   int
	WindowStart int64
	UpdatedAt   int64
}

// Driver interface for database operations
type Driver interface {
	Connect(dsn string) (*sql.DB, error)
	Migrate(ctx context.Context, db *sql.DB) error
	GetType() string
}

// New creates a new database instance
func New(ctx context.Context, cfg config.DatabaseConfig) (*Database, error) {
	if cfg.Type == "sqlite" {
		resolved, err := ResolveSQLiteLocation(cfg.DSN, paths.DatabaseDir())
		if err != nil {
			return nil, fmt.Errorf("resolve SQLite database location: %w", err)
		}
		cfg.DSN = resolved
	}
	if cfg.Type == "sqlite" && strings.TrimSpace(cfg.SSLCa) != "" {
		return nil, fmt.Errorf("db.ssl_ca is not supported by the SQLite driver")
	}
	var databaseCAPool *x509.CertPool
	if dbCAConfigured(cfg) {
		if _, err := caMode(cfg); err != nil {
			return nil, err
		}
		var err error
		databaseCAPool, err = loadDatabaseCA(cfg.SSLCa)
		if err != nil {
			return nil, err
		}
	}
	clientCertificate, err := loadDatabaseClientCertificate(cfg.SSLCert, cfg.SSLKey)
	if err != nil {
		return nil, err
	}
	if clientCertificate != nil && (cfg.Type == "sqlite" || cfg.Type == "libsql" || cfg.Type == "turso") {
		return nil, fmt.Errorf("db.ssl_cert and db.ssl_key are not supported by the %s driver", cfg.Type)
	}
	if clientCertificate != nil && configuredSSLMode(cfg) == "disable" {
		return nil, fmt.Errorf("db.ssl_cert and db.ssl_key cannot be used with db.sslmode=disable")
	}
	sslMode := configuredSSLMode(cfg)
	if dbCAConfigured(cfg) {
		sslMode = configuredSSLMode(cfg)
		if sslMode == "" {
			sslMode = "verify-full"
		}
	} else if clientCertificate != nil && sslMode == "" {
		sslMode = "require"
	}
	var driver Driver

	// Select driver based on type
	switch cfg.Type {
	case "sqlite":
		driver = &SQLiteDriver{}
	case "libsql", "turso":
		driver = &LibSQLDriver{Token: cfg.Token}
	case "postgres", "postgresql":
		driver = &PostgresDriver{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}
	case "mysql", "mariadb":
		driver = &MySQLDriver{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}
	case "mssql", "sqlserver":
		driver = MSSQLConnector{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}
	default:
		return nil, fmt.Errorf("unsupported database type: %s", cfg.Type)
	}

	// Connect to primary database
	primary, err := driver.Connect(cfg.DSN)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to primary database: %w", err)
	}

	// SQLite uses one persistent connection so its attached users schema stays available.
	if cfg.Type == "sqlite" {
		primary.SetMaxOpenConns(1)
		primary.SetMaxIdleConns(1)
		primary.SetConnMaxLifetime(0)
	} else {
		primary.SetMaxOpenConns(cfg.MaxConns)
		primary.SetMaxIdleConns(cfg.MaxIdleConn)
	}

	// Verify connection
	if err := primary.PingContext(ctx); err != nil {
		_ = primary.Close()
		return nil, fmt.Errorf("failed to ping primary database: %w", err)
	}
	if cfg.Type == "sqlite" {
		if err := AttachSQLiteUsersDatabase(ctx, primary, cfg.DSN); err != nil {
			_ = primary.Close()
			return nil, fmt.Errorf("failed to attach users database: %w", err)
		}
	}

	db := &Database{
		primary: primary,
		dbType:  cfg.Type,
	}
	if err := db.Migrate(ctx); err != nil {
		_ = primary.Close()
		return nil, fmt.Errorf("failed to apply startup migrations: %w", err)
	}
	if cfg.Type == "sqlite" && cfg.DSN != ":memory:" {
		serverPath, err := filepath.Abs(cfg.DSN)
		if err != nil {
			_ = primary.Close()
			return nil, fmt.Errorf("resolve server database path: %w", err)
		}
		serverStore, err := OpenSQLiteStore(serverPath, cfg.MaxConns)
		if err != nil {
			_ = primary.Close()
			return nil, fmt.Errorf("open server SQLite store: %w", err)
		}
		usersStore, err := OpenSQLiteStore(filepath.Join(filepath.Dir(serverPath), UsersDatabase), cfg.MaxConns)
		if err != nil {
			_ = serverStore.Close()
			_ = primary.Close()
			return nil, fmt.Errorf("open users SQLite store: %w", err)
		}
		db.serverStore = serverStore
		db.usersStore = usersStore
	}

	// Connect to replicas if configured
	for _, replicaDSN := range cfg.Replicas {
		replica, err := driver.Connect(replicaDSN)
		if err != nil {
			// Log error but don't fail
			fmt.Printf("Warning: failed to connect to replica: %v\n", err)
			continue
		}
		replica.SetMaxOpenConns(cfg.MaxConns)
		replica.SetMaxIdleConns(cfg.MaxIdleConn)
		db.replicas = append(db.replicas, replica)
	}

	return db, nil
}

// OpenMaintenanceSessionDatabase opens only the existing stores needed to
// validate an administrator session. It never creates files or runs schema
// migrations. usersAvailable is false only when the configured user store
// cannot be opened, allowing the startup handler to select its read-only
// sessionless exception.
func OpenMaintenanceSessionDatabase(ctx context.Context, cfg config.DatabaseConfig) (*Database, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	typeName := strings.ToLower(strings.TrimSpace(cfg.Type))
	if typeName == "sqlite" {
		serverPath, err := ResolveSQLiteLocation(cfg.DSN, paths.DatabaseDir())
		if err != nil {
			return nil, true, fmt.Errorf("resolve SQLite database location for session validation: %w", err)
		}
		if serverPath == ":memory:" {
			return nil, false, nil
		}
		usersStore, err := OpenSQLiteReadOnlyStore(filepath.Join(filepath.Dir(serverPath), UsersDatabase), cfg.MaxConns)
		if err != nil {
			return nil, false, nil
		}
		serverStore, err := OpenSQLiteReadOnlyStore(serverPath, cfg.MaxConns)
		if err != nil {
			_ = usersStore.Close()
			return nil, true, fmt.Errorf("open server SQLite store for session validation: %w", err)
		}
		return &Database{dbType: typeName, serverStore: serverStore, usersStore: usersStore}, true, nil
	}

	driver, err := maintenanceDatabaseDriver(cfg)
	if err != nil {
		return nil, true, err
	}
	primary, err := driver.Connect(cfg.DSN)
	if err != nil {
		return nil, false, nil
	}
	if err := primary.PingContext(ctx); err != nil {
		_ = primary.Close()
		return nil, false, nil
	}
	primary.SetMaxOpenConns(cfg.MaxConns)
	primary.SetMaxIdleConns(cfg.MaxIdleConn)
	return &Database{primary: primary, dbType: typeName}, true, nil
}

func maintenanceDatabaseDriver(cfg config.DatabaseConfig) (Driver, error) {
	var databaseCAPool *x509.CertPool
	if dbCAConfigured(cfg) {
		if _, err := caMode(cfg); err != nil {
			return nil, err
		}
		var err error
		databaseCAPool, err = loadDatabaseCA(cfg.SSLCa)
		if err != nil {
			return nil, err
		}
	}
	clientCertificate, err := loadDatabaseClientCertificate(cfg.SSLCert, cfg.SSLKey)
	if err != nil {
		return nil, err
	}
	sslMode := configuredSSLMode(cfg)
	if dbCAConfigured(cfg) && sslMode == "" {
		sslMode = "verify-full"
	} else if clientCertificate != nil && sslMode == "" {
		sslMode = "require"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Type)) {
	case "libsql", "turso":
		return &LibSQLDriver{Token: cfg.Token}, nil
	case "postgres", "postgresql":
		return &PostgresDriver{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}, nil
	case "mysql", "mariadb":
		return &MySQLDriver{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}, nil
	case "mssql", "sqlserver":
		return MSSQLConnector{CAPool: databaseCAPool, ClientCertificate: clientCertificate, SSLMode: sslMode}, nil
	default:
		return nil, fmt.Errorf("unsupported database type for maintenance session validation: %s", cfg.Type)
	}
}

// ConnectionStats returns primary pool statistics without exposing the handle.
func (d *Database) ConnectionStats() (sql.DBStats, bool) {
	if d == nil {
		return sql.DBStats{}, false
	}
	d.mu.RLock()
	primary := d.primary
	if primary == nil {
		primary = d.cache
	}
	d.mu.RUnlock()
	if primary == nil {
		return sql.DBStats{}, false
	}
	return primary.Stats(), true
}

// SnapshotSQLite snapshots one configured local database through its write
// handle for an online backup.
func (d *Database) SnapshotSQLite(ctx context.Context, name, target string) error {
	if d == nil {
		return fmt.Errorf("SQLite database is unavailable")
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	var store *SQLiteStore
	switch name {
	case ServerDatabase:
		store = d.serverStore
	case UsersDatabase:
		store = d.usersStore
	default:
		return fmt.Errorf("unknown SQLite database %q", name)
	}
	if store == nil {
		return fmt.Errorf("SQLite store %q is unavailable", name)
	}
	return store.SnapshotInto(ctx, target)
}

// SQLiteStoresAvailable reports whether both local database files have their
// dedicated read/write stores open.
func (d *Database) SQLiteStoresAvailable() bool {
	if d == nil {
		return false
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.serverStore != nil && d.usersStore != nil
}

// Migrate runs database migrations
func (d *Database) Migrate(ctx context.Context) error {
	ctx, cancel := withDatabaseMigrationTimeout(ctx)
	defer cancel()
	var driver Driver

	switch d.dbType {
	case "sqlite":
		driver = &SQLiteDriver{}
	case "libsql", "turso":
		driver = &SQLiteDriver{}
	case "postgres", "postgresql":
		driver = &PostgresDriver{}
	case "mysql", "mariadb":
		driver = &MySQLDriver{}
	case "mssql", "sqlserver":
		driver = MSSQLConnector{}
	default:
		return fmt.Errorf("unsupported database type: %s", d.dbType)
	}

	if err := driver.Migrate(ctx, d.primary); err != nil {
		return err
	}
	if d.dbType == "libsql" || d.dbType == "turso" {
		for _, statement := range []string{
			`CREATE TABLE IF NOT EXISTS srv_webhook_deliveries (provider TEXT NOT NULL, delivery_id TEXT NOT NULL, received_at INTEGER NOT NULL, PRIMARY KEY (provider, delivery_id))`,
			`CREATE INDEX IF NOT EXISTS idx_srv_webhook_deliveries_received_at ON srv_webhook_deliveries(received_at)`,
		} {
			if _, err := d.primary.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("create libSQL webhook delivery schema: %w", err)
			}
		}
	}
	return nil
}

func withDatabaseMigrationTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 5*time.Minute)
}

// Query executes a query that returns rows with failover support
func (d *Database) Query(ctx context.Context, query string, args ...interface{}) (*sql.Rows, error) {
	resolved, err := ResolveSQLTableNames(d.GetType(), query)
	if err != nil {
		return nil, err
	}
	query = resolved
	query = BindSQLPlaceholders(d.Dialect(), query)
	d.mu.RLock()
	defer d.mu.RUnlock()
	if store := d.sqliteStoreForSQLQuery(query); store != nil {
		return store.r.QueryContext(ctx, query, args...)
	}

	// Try primary first
	if d.primary != nil {
		rows, err := d.primary.QueryContext(ctx, query, args...)
		if err == nil {
			return rows, nil
		}
		fmt.Printf("Primary query failed: %v, trying replicas\n", err)
	}

	// Try replicas
	for _, replica := range d.replicas {
		rows, err := replica.QueryContext(ctx, query, args...)
		if err == nil {
			return rows, nil
		}
	}

	// Last resort: try cache
	if d.cache != nil {
		return d.cache.QueryContext(ctx, query, args...)
	}
	return nil, fmt.Errorf("all database connections failed")
}

// QueryRow executes a query that returns a single row
func (d *Database) QueryRow(ctx context.Context, query string, args ...interface{}) *sql.Row {
	resolved, err := ResolveSQLTableNames(d.GetType(), query)
	if err != nil {
		query = "SELECT FROM"
	} else {
		query = resolved
	}
	query = BindSQLPlaceholders(d.Dialect(), query)
	d.mu.RLock()
	defer d.mu.RUnlock()
	if store := d.sqliteStoreForSQLQuery(query); store != nil {
		return store.r.QueryRowContext(ctx, query, args...)
	}

	if d.primary != nil {
		return d.primary.QueryRowContext(ctx, query, args...)
	}

	// Try replicas
	for _, replica := range d.replicas {
		return replica.QueryRowContext(ctx, query, args...)
	}

	// Try cache
	if d.cache != nil {
		return d.cache.QueryRowContext(ctx, query, args...)
	}

	return nil
}

// Exec executes a query without returning rows
func (d *Database) Exec(ctx context.Context, query string, args ...interface{}) (sql.Result, error) {
	resolved, err := ResolveSQLTableNames(d.GetType(), query)
	if err != nil {
		return nil, err
	}
	query = resolved
	query = BindSQLPlaceholders(d.Dialect(), query)
	d.mu.RLock()
	if store := d.sqliteStoreForSQLQuery(query); store != nil {
		var result sql.Result
		err := store.Write(ctx, func(tx *sql.Tx) error {
			var execErr error
			result, execErr = tx.ExecContext(ctx, query, args...)
			return execErr
		})
		d.mu.RUnlock()
		return result, err
	}
	d.mu.RUnlock()
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.primary == nil {
		return nil, fmt.Errorf("no primary database connection")
	}

	result, err := d.primary.ExecContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}

	// Async replication to other databases
	go d.replicateWrite(query, args...)

	return result, nil
}

// replicateWrite asynchronously replicates writes to replicas and cache
func (d *Database) replicateWrite(query string, args ...interface{}) {
	ctx := context.Background()

	// Replicate to replicas
	for _, replica := range d.replicas {
		if _, err := replica.ExecContext(ctx, query, args...); err != nil {
			fmt.Printf("Failed to replicate to replica: %v\n", err)
		}
	}

	// Replicate to cache
	if d.cache != nil {
		if _, err := d.cache.ExecContext(ctx, query, args...); err != nil {
			fmt.Printf("Failed to replicate to cache: %v\n", err)
		}
	}
}

// BeginTx starts a transaction
func (d *Database) BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.primary == nil {
		return nil, fmt.Errorf("no primary database connection")
	}

	return d.primary.BeginTx(ctx, opts)
}

// Close closes all database connections
func (d *Database) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()

	var errs []error

	if d.primary != nil {
		if err := d.primary.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	for _, replica := range d.replicas {
		if err := replica.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if d.cache != nil {
		if err := d.cache.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if d.serverStore != nil {
		if err := d.serverStore.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if d.usersStore != nil {
		if err := d.usersStore.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("errors closing database connections: %v", errs)
	}

	return nil
}

// Ping checks if the database is reachable
func (d *Database) Ping(ctx context.Context) error {
	d.mu.RLock()
	defer d.mu.RUnlock()

	if d.primary == nil {
		return fmt.Errorf("no database connection")
	}
	if err := d.primary.PingContext(ctx); err != nil {
		return fmt.Errorf("ping primary database: %w", err)
	}
	if d.serverStore != nil {
		if err := d.serverStore.Ping(ctx); err != nil {
			return fmt.Errorf("ping server.db store: %w", err)
		}
	}
	if d.usersStore != nil {
		if err := d.usersStore.Ping(ctx); err != nil {
			return fmt.Errorf("ping users.db store: %w", err)
		}
	}
	return nil
}

// GetType returns the configured database driver name.
func (d *Database) GetType() string {
	if d == nil {
		return ""
	}
	return d.dbType
}

// Dialect returns the SQL syntax dialect used by the configured database driver.
func (d *Database) Dialect() string {
	if d.dbType == "libsql" || d.dbType == "turso" {
		return "sqlite"
	}
	return d.dbType
}

// Write runs one short database transaction through the configured server store.
func (d *Database) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	if d == nil || fn == nil {
		return fmt.Errorf("database write is unavailable")
	}
	d.mu.RLock()
	store, primary := d.serverStore, d.primary
	d.mu.RUnlock()
	if store != nil {
		return store.Write(ctx, fn)
	}
	if primary == nil {
		return fmt.Errorf("database write is unavailable")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	return WithSerializableRetry(ctx, primary, 3, fn)
}

// WriteForTable runs a transaction through the store that owns table. SQLite
// writes stay on the assigned file; remote database writes use the shared
// primary transaction.
func (d *Database) WriteForTable(ctx context.Context, table string, fn func(*sql.Tx) error) error {
	if d == nil || fn == nil {
		return fmt.Errorf("database write is unavailable")
	}
	if _, err := ResolveTableName(d.GetType(), table); err != nil {
		return err
	}
	registration, registered := ownershipRegistrations[table]
	_, canonicalUserTable := canonicalUserTables[table]
	_, canonicalServerTable := serverTables[table]
	userTable := canonicalUserTable || registered && registration.Database == UsersDatabase && !registration.Legacy
	serverTable := canonicalServerTable || registered && registration.Database == ServerDatabase && !registration.Legacy
	if userTable == serverTable {
		return fmt.Errorf("table %q has no registered database owner", table)
	}
	owner := ServerDatabase
	if userTable {
		owner = UsersDatabase
	}
	d.mu.RLock()
	var store *SQLiteStore
	if owner == UsersDatabase {
		store = d.usersStore
	} else {
		store = d.serverStore
	}
	isFileSQLite := d.dbType == "sqlite"
	d.mu.RUnlock()
	if isFileSQLite {
		if store == nil {
			d.mu.RLock()
			splitStoresOpen := d.serverStore != nil || d.usersStore != nil
			d.mu.RUnlock()
			if !splitStoresOpen {
				return d.WritePrimary(ctx, fn)
			}
			return fmt.Errorf("SQLite store for %q is unavailable", table)
		}
		return store.Write(ctx, fn)
	}
	return d.Write(ctx, fn)
}

// WriteImportBatchForTable writes at most 500 imported rows in one transaction
// on the store that owns table.
func (d *Database) WriteImportBatchForTable(ctx context.Context, table string, rows int, fn func(*sql.Tx) error) error {
	if rows < 0 || rows > 500 {
		return fmt.Errorf("import batch for %q contains %d rows; maximum is 500", table, rows)
	}
	if rows == 0 {
		return nil
	}
	return d.WriteForTable(ctx, table, fn)
}

// WritePrimary runs a transaction on the compatibility connection, including
// attached SQLite schemas that cannot be reached through an individual store.
func (d *Database) WritePrimary(ctx context.Context, fn func(*sql.Tx) error) error {
	if d == nil || fn == nil {
		return fmt.Errorf("database write is unavailable")
	}
	d.mu.RLock()
	primary := d.primary
	d.mu.RUnlock()
	if primary == nil {
		return fmt.Errorf("database write is unavailable")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}
	return WithSerializableRetry(ctx, primary, 3, fn)
}

// WithPrimarySession reserves one primary connection for operations whose
// locks are scoped to a database session.
func (d *Database) WithPrimarySession(ctx context.Context, fn func(context.Context, *sql.Conn) error) error {
	if d == nil || fn == nil {
		return fmt.Errorf("database session is unavailable")
	}
	sessionCtx := ctx
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		sessionCtx, cancel = context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
	}
	d.mu.RLock()
	primary := d.primary
	d.mu.RUnlock()
	if primary == nil {
		return fmt.Errorf("database session is unavailable")
	}
	conn, err := primary.Conn(sessionCtx)
	if err != nil {
		return fmt.Errorf("reserve primary database session: %w", err)
	}
	return func() (operationErr error) {
		defer func() {
			if err := conn.Close(); err != nil {
				if operationErr == nil {
					operationErr = fmt.Errorf("close primary database session: %w", err)
					return
				}
				operationErr = fmt.Errorf("%w; close primary database session: %v", operationErr, err)
			}
		}()
		return fn(sessionCtx, conn)
	}()
}

// Read runs one query callback through the configured server store.
func (d *Database) Read(ctx context.Context, fn func(ReadQuerier) error) error {
	if d == nil || fn == nil {
		return fmt.Errorf("database read is unavailable")
	}
	d.mu.RLock()
	store, usersStore, primary := d.serverStore, d.usersStore, d.primary
	d.mu.RUnlock()
	if store != nil {
		readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		return store.Read(readCtx, func(server ReadQuerier) error {
			return fn(sqliteSplitReadQuerier{ctx: readCtx, server: server, users: usersStore})
		})
	}
	if primary == nil {
		return fmt.Errorf("database read is unavailable")
	}
	return fn(readContext{ctx: ctx, db: primary})
}

// ReadSQLiteFile runs a read callback against one local SQLite file without
// exposing either database handle.
func (d *Database) ReadSQLiteFile(ctx context.Context, name string, fn func(ReadQuerier) error) error {
	if d == nil || fn == nil {
		return fmt.Errorf("SQLite read is unavailable")
	}
	if d.GetType() != "sqlite" {
		return fmt.Errorf("database is not a local SQLite store")
	}
	d.mu.RLock()
	var store *SQLiteStore
	switch name {
	case ServerDatabase:
		store = d.serverStore
	case UsersDatabase:
		store = d.usersStore
	default:
		d.mu.RUnlock()
		return fmt.Errorf("unknown SQLite database %q", name)
	}
	d.mu.RUnlock()
	if store == nil {
		return fmt.Errorf("SQLite store %q is unavailable", name)
	}
	return store.Read(ctx, fn)
}

type sqliteSplitReadQuerier struct {
	ctx    context.Context
	server ReadQuerier
	users  *SQLiteStore
}

func (q sqliteSplitReadQuerier) Query(query string, args ...any) (*sql.Rows, error) {
	resolved, err := ResolveSQLTableNames("sqlite", query)
	if err != nil {
		return nil, err
	}
	if owner, found := databaseForSQLQuery(resolved); found && owner == UsersDatabase && q.users != nil {
		return q.users.r.QueryContext(q.ctx, resolved, args...)
	}
	return q.server.Query(resolved, args...)
}

func (q sqliteSplitReadQuerier) QueryRow(query string, args ...any) *sql.Row {
	resolved, err := ResolveSQLTableNames("sqlite", query)
	if err != nil {
		return q.server.QueryRow("SELECT FROM", args...)
	}
	if owner, found := databaseForSQLQuery(resolved); found && owner == UsersDatabase && q.users != nil {
		return q.users.r.QueryRowContext(q.ctx, resolved, args...)
	}
	return q.server.QueryRow(resolved, args...)
}

func (d *Database) sqliteStoreForSQLQuery(query string) *SQLiteStore {
	if d == nil || d.dbType != "sqlite" {
		return nil
	}
	owner, found := databaseForSQLQuery(query)
	if !found {
		return nil
	}
	if owner == UsersDatabase {
		return d.usersStore
	}
	if owner == ServerDatabase {
		return d.serverStore
	}
	return nil
}

// SaveRateLimitCounters flushes hot counters and expires rows beyond shared retention.
func (d *Database) SaveRateLimitCounters(ctx context.Context, counters []RateLimitCounter, now, retention int64) error {
	if retention <= 0 {
		return fmt.Errorf("invalid rate-limit retention")
	}
	table, keyColumn, _, _, err := rateLimitTableColumns(d.Dialect())
	if err != nil {
		return err
	}
	deleteQuery := BindSQLPlaceholders(d.Dialect(), "DELETE FROM "+table+" WHERE window_start + ? <= ?")
	upsert := `INSERT INTO ` + table + ` (` + keyColumn + `, count, prev_count, window_start, updated_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT (` + keyColumn + `) DO UPDATE SET count = excluded.count, prev_count = excluded.prev_count, window_start = excluded.window_start, updated_at = excluded.updated_at`
	switch d.Dialect() {
	case "mysql", "mariadb":
		upsert = "INSERT INTO srv_rate_limits (`key`, count, prev_count, window_start, updated_at) VALUES (?, ?, ?, ?, ?) ON DUPLICATE KEY UPDATE count = VALUES(count), prev_count = VALUES(prev_count), window_start = VALUES(window_start), updated_at = VALUES(updated_at)"
	case "mssql", "sqlserver":
		upsert = `MERGE dbo.srv_rate_limits WITH (HOLDLOCK) AS target USING (SELECT @p1 AS [key], @p2 AS count, @p3 AS prev_count, @p4 AS window_start, @p5 AS updated_at) AS source ON target.[key] = source.[key] WHEN MATCHED THEN UPDATE SET count = source.count, prev_count = source.prev_count, window_start = source.window_start, updated_at = source.updated_at WHEN NOT MATCHED THEN INSERT ([key], count, prev_count, window_start, updated_at) VALUES (source.[key], source.count, source.prev_count, source.window_start, source.updated_at);`
	}
	upsert = BindSQLPlaceholders(d.Dialect(), upsert)
	return d.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, deleteQuery, retention, now); err != nil {
			return err
		}
		for _, counter := range counters {
			if len(counter.Key) != 64 || counter.Count < 0 || counter.PrevCount < 0 || counter.WindowStart < 0 {
				return fmt.Errorf("invalid rate-limit counter row")
			}
			if _, err := tx.ExecContext(ctx, upsert, counter.Key, counter.Count, counter.PrevCount, counter.WindowStart, counter.UpdatedAt); err != nil {
				return err
			}
		}
		return nil
	})
}

// LoadRateLimitCounters reads persisted two-window counter rows.
func (d *Database) LoadRateLimitCounters(ctx context.Context) ([]RateLimitCounter, error) {
	table, keyColumn, _, _, err := rateLimitTableColumns(d.Dialect())
	if err != nil {
		return nil, err
	}
	query := BindSQLPlaceholders(d.Dialect(), `SELECT `+keyColumn+`, count, prev_count, window_start, updated_at FROM `+table)
	counters := make([]RateLimitCounter, 0)
	err = d.Read(ctx, func(q ReadQuerier) (readErr error) {
		rows, err := q.Query(query)
		if err != nil {
			return err
		}
		defer func() {
			if closeErr := rows.Close(); readErr == nil && closeErr != nil {
				readErr = closeErr
			}
		}()
		for rows.Next() {
			var counter RateLimitCounter
			if err := rows.Scan(&counter.Key, &counter.Count, &counter.PrevCount, &counter.WindowStart, &counter.UpdatedAt); err != nil {
				return err
			}
			counters = append(counters, counter)
		}
		return rows.Err()
	})
	return counters, err
}

func rateLimitTableColumns(dialect string) (table, key, count, previous string, err error) {
	table, err = ResolveTableName(dialect, "rate_limits")
	if err != nil {
		return "", "", "", "", err
	}
	key, count, previous = `"key"`, "count", "prev_count"
	if dialect == "mysql" || dialect == "mariadb" {
		key = "`key`"
	}
	if dialect == "mssql" || dialect == "sqlserver" {
		key = "[key]"
	}
	return
}

// HasTokenPrefix reports whether a live or revoked token row uses this prefix.
func (d *Database) HasTokenPrefix(ctx context.Context, prefix string) (bool, error) {
	if len(prefix) != 8 {
		return false, nil
	}
	table, err := ResolveTableName(d.GetType(), "tokens")
	if err != nil {
		return false, err
	}
	read := d.Read
	if d.dbType == "sqlite" {
		d.mu.RLock()
		usersStore := d.usersStore
		d.mu.RUnlock()
		if usersStore != nil {
			read = usersStore.Read
		} else {
			table = `users."tokens"`
		}
	}
	query := BindSQLPlaceholders(d.Dialect(), `SELECT COUNT(*) FROM `+table+` WHERE token_prefix = ?`)
	var matches int
	err = read(ctx, func(q ReadQuerier) error {
		return q.QueryRow(query, prefix).Scan(&matches)
	})
	if err != nil {
		return false, err
	}
	return matches > 0, nil
}

// DriverType returns the configured database driver name.
func (d *Database) DriverType() string {
	return d.dbType
}
