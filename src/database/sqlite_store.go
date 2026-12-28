package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/server/metrics"
)

// ReadQuerier exposes query operations without exposing a database handle.
type ReadQuerier interface {
	Query(string, ...any) (*sql.Rows, error)
	QueryRow(string, ...any) *sql.Row
}

// SQLiteStore owns separate read and write pools for one SQLite file.
type SQLiteStore struct {
	w        *sql.DB
	r        *sql.DB
	path     string
	readOnly bool
}

// OpenSQLiteStore opens independently pooled handles for one resolved path.
func OpenSQLiteStore(path string, readers int) (*SQLiteStore, error) {
	if path == "" {
		return nil, fmt.Errorf("SQLite path is required")
	}
	if readers < 1 {
		readers = 1
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("create SQLite directory: %w", err)
	}
	file, err := os.OpenFile(absPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create SQLite file: %w", err)
	}
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return nil, fmt.Errorf("secure SQLite file: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close SQLite file: %w", err)
	}
	base := "file:" + (&url.URL{Path: absPath}).EscapedPath() + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	w, err := sql.Open("sqlite", base+"&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("open SQLite write handle: %w", err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	r, err := sql.Open("sqlite", base+"&_pragma=query_only(1)")
	if err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("open SQLite read handle: %w", err)
	}
	r.SetMaxOpenConns(readers)
	r.SetMaxIdleConns(readers)
	r.SetConnMaxLifetime(0)
	store := &SQLiteStore{w: w, r: r, path: absPath}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.verify(ctx); err != nil {
		_ = store.Close()
		return nil, fmt.Errorf("SQLite database %q failed verification: %w", absPath, err)
	}
	return store, nil
}

// OpenSQLiteReadOnlyStore opens an existing SQLite file without creating,
// chmodding, or changing its journal configuration.
func OpenSQLiteReadOnlyStore(path string, readers int) (*SQLiteStore, error) {
	if path == "" {
		return nil, fmt.Errorf("SQLite path is required")
	}
	if readers < 1 {
		readers = 1
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve SQLite path: %w", err)
	}
	info, err := os.Stat(absPath)
	if err != nil {
		return nil, fmt.Errorf("inspect SQLite database: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("SQLite database is not a regular file")
	}
	base := (&url.URL{Scheme: "file", Path: filepath.ToSlash(absPath)}).String() + "?mode=ro&_pragma=busy_timeout(10000)&_pragma=query_only(1)"
	readDB, err := sql.Open("sqlite", base)
	if err != nil {
		return nil, fmt.Errorf("open SQLite read-only handle: %w", err)
	}
	readDB.SetMaxOpenConns(readers)
	readDB.SetMaxIdleConns(readers)
	readDB.SetConnMaxLifetime(0)
	store := &SQLiteStore{r: readDB, path: absPath, readOnly: true}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := readDB.PingContext(ctx); err != nil {
		_ = readDB.Close()
		return nil, fmt.Errorf("ping SQLite read-only handle: %w", err)
	}
	return store, nil
}

// Read runs a query callback against the read-only pool.
func (s *SQLiteStore) Read(ctx context.Context, fn func(ReadQuerier) error) error {
	if s == nil || s.r == nil {
		return fmt.Errorf("SQLite read handle is unavailable")
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	return fn(readContext{ctx: ctx, db: s.r})
}

// Write runs a short write transaction and retries only SQLite busy errors.
func (s *SQLiteStore) Write(ctx context.Context, fn func(*sql.Tx) error) error {
	if s != nil && s.readOnly {
		return fmt.Errorf("SQLite store is read-only")
	}
	if s == nil || s.w == nil {
		return fmt.Errorf("SQLite write handle is unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	started := time.Now()
	var waited time.Duration
	var retries uint64
	callerPC, _, _, callerOK := runtime.Caller(1)
	defer func() {
		metrics.RecordDatabaseWrite(waited, retries)
		if waited > time.Second {
			caller := "unknown"
			if callerOK {
				if function := runtime.FuncForPC(callerPC); function != nil {
					caller = function.Name()
				}
			}
			slog.Warn("db.busy", "wait_ms", waited.Milliseconds(), "caller", caller)
		}
	}()
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		var beginWait time.Duration
		beginWait, err = s.writeOnce(ctx, fn)
		waited += beginWait
		if !sqliteBusy(err) {
			return err
		}
		if attempt == 4 {
			return err
		}
		retries++
		wait := time.Duration(25<<attempt)*time.Millisecond + time.Duration(rand.Intn(25))*time.Millisecond
		waited += wait
		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
	return fmt.Errorf("SQLite write stopped after %s: %w", time.Since(started), err)
}

func (s *SQLiteStore) writeOnce(ctx context.Context, fn func(*sql.Tx) error) (time.Duration, error) {
	begin := time.Now()
	tx, err := s.w.BeginTx(ctx, nil)
	waited := time.Since(begin)
	if err != nil {
		return waited, err
	}
	if err := fn(tx); err != nil {
		if rollbackErr := tx.Rollback(); rollbackErr != nil {
			return waited, errors.Join(err, fmt.Errorf("rollback SQLite write: %w", rollbackErr))
		}
		return waited, err
	}
	if err := tx.Commit(); err != nil {
		if _, rollbackErr := s.w.ExecContext(context.Background(), "ROLLBACK"); rollbackErr != nil {
			return waited, errors.Join(err, fmt.Errorf("recover SQLite write connection after failed commit: %w", rollbackErr))
		}
		return waited, err
	}
	return waited, nil
}

// Checkpoint truncates the WAL after callers have drained in-flight work.
func (s *SQLiteStore) Checkpoint(ctx context.Context) error {
	if s == nil || s.w == nil {
		return fmt.Errorf("SQLite write handle is unavailable")
	}
	_, err := s.w.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	return err
}

// Ping checks both independently pooled handles for this SQLite file.
func (s *SQLiteStore) Ping(ctx context.Context) error {
	if s == nil || s.r == nil || (!s.readOnly && s.w == nil) {
		return fmt.Errorf("SQLite handles are unavailable")
	}
	if !s.readOnly {
		if err := s.w.PingContext(ctx); err != nil {
			return fmt.Errorf("ping SQLite write handle: %w", err)
		}
	}
	if err := s.r.PingContext(ctx); err != nil {
		return fmt.Errorf("ping SQLite read handle: %w", err)
	}
	return nil
}

// SnapshotInto writes a consistent online snapshot through this store's write
// handle. The destination must not already exist.
func (s *SQLiteStore) SnapshotInto(ctx context.Context, target string) error {
	if s == nil || s.w == nil {
		return fmt.Errorf("SQLite write handle is unavailable")
	}
	absoluteTarget, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve SQLite snapshot destination: %w", err)
	}
	if absoluteTarget == s.path {
		return fmt.Errorf("SQLite snapshot destination must differ from its source")
	}
	if _, err := os.Lstat(absoluteTarget); err == nil {
		return fmt.Errorf("SQLite snapshot destination already exists")
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect SQLite snapshot destination: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	quoted := strings.ReplaceAll(absoluteTarget, "'", "''")
	if _, err := s.w.ExecContext(ctx, "VACUUM INTO '"+quoted+"'"); err != nil {
		return fmt.Errorf("create SQLite online snapshot: %w", err)
	}
	return os.Chmod(absoluteTarget, 0o600)
}

// Close closes the read pool before the write pool.
func (s *SQLiteStore) Close() error {
	if s == nil {
		return nil
	}
	var checkpointErr error
	if !s.readOnly {
		checkpointCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		checkpointErr = s.Checkpoint(checkpointCtx)
		cancel()
	}
	var readErr, writeErr error
	if s.r != nil {
		readErr = s.r.Close()
	}
	if s.w != nil {
		writeErr = s.w.Close()
	}
	if checkpointErr != nil || readErr != nil || writeErr != nil {
		return errors.Join(checkpointErr, readErr, writeErr)
	}
	return nil
}

func (s *SQLiteStore) verify(ctx context.Context) error {
	for label, db := range map[string]*sql.DB{"write": s.w, "read": s.r} {
		if err := db.PingContext(ctx); err != nil {
			return fmt.Errorf("ping SQLite %s handle: %w", label, err)
		}
		var journal string
		if err := db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal); err != nil {
			return fmt.Errorf("read SQLite %s journal mode: %w", label, err)
		}
		if !strings.EqualFold(journal, "wal") {
			return fmt.Errorf("SQLite %s handle journal mode is %q, want WAL", label, journal)
		}
		var busyTimeout, foreignKeys, synchronous int
		if err := db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
			return fmt.Errorf("read SQLite %s busy timeout: %w", label, err)
		}
		if busyTimeout != 10000 {
			return fmt.Errorf("SQLite %s busy timeout is %d ms, want 10000 ms", label, busyTimeout)
		}
		if err := db.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
			return fmt.Errorf("read SQLite %s foreign key setting: %w", label, err)
		}
		if foreignKeys != 1 {
			return fmt.Errorf("SQLite %s foreign key enforcement is disabled", label)
		}
		if err := db.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
			return fmt.Errorf("read SQLite %s synchronous setting: %w", label, err)
		}
		if synchronous != 1 {
			return fmt.Errorf("SQLite %s synchronous mode is %d, want NORMAL", label, synchronous)
		}
	}
	var queryOnly int
	if err := s.r.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); err != nil {
		return fmt.Errorf("read SQLite query-only setting: %w", err)
	}
	if queryOnly != 1 {
		return fmt.Errorf("SQLite read handle is not query-only")
	}
	return nil
}

func sqliteBusy(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToUpper(err.Error())
	return strings.Contains(message, "SQLITE_BUSY") || strings.Contains(message, "SQLITE_LOCKED") || strings.Contains(message, "DATABASE IS LOCKED")
}

type readContext struct {
	ctx context.Context
	db  *sql.DB
}

func (q readContext) Query(query string, args ...any) (*sql.Rows, error) {
	return q.db.QueryContext(q.ctx, query, args...)
}

func (q readContext) QueryRow(query string, args ...any) *sql.Row {
	return q.db.QueryRowContext(q.ctx, query, args...)
}
