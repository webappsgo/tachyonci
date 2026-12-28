package server

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

const requestWindowHours = 24

// publicRequestStats stores a cached cluster aggregate and local deltas.
type publicRequestStats struct {
	mu             sync.Mutex
	flushMu        sync.Mutex
	persistedTotal int64
	persistedHours map[int64]int64
	pendingTotal   int64
	pendingHours   map[int64]int64
	active         int
}

func countedRequest(path string) bool {
	if path == "/server/healthz" || path == "/healthz" || strings.HasPrefix(path, "/api/") && strings.HasSuffix(path, "/healthz") {
		return false
	}
	if path == "/metrics" || strings.HasPrefix(path, "/metrics/") || path == "/server/metrics" || strings.HasPrefix(path, "/server/metrics/") || strings.Contains(path, "/server/metrics/") || strings.HasSuffix(path, "/server/metrics") {
		return false
	}
	segments := strings.Split(path, "/")
	if len(segments) > 2 && segments[1] == "api" && segments[2] == "metrics" || len(segments) > 3 && segments[1] == "api" && segments[3] == "metrics" {
		return false
	}
	return true
}

// apiMetricEndpoint groups requests by the versioned resource root so record
// identifiers and user-controlled path values never become metric labels.
func apiMetricEndpoint(method, path string) string {
	segments := strings.Split(strings.Trim(path, "/"), "/")
	if len(segments) >= 3 && segments[0] == "api" {
		return method + " /" + strings.Join(segments[:3], "/")
	}
	if len(segments) >= 2 && segments[0] == "api" {
		return method + " /" + strings.Join(segments[:2], "/")
	}
	return method + " /api/other"
}

func (s *publicRequestStats) beginRequest(now time.Time, counted bool) func() {
	s.mu.Lock()
	s.active++
	if counted {
		hour := now.Unix() / 3600
		s.pendingTotal++
		if s.pendingHours == nil {
			s.pendingHours = make(map[int64]int64)
		}
		s.pendingHours[hour]++
	}
	s.mu.Unlock()
	return func() {
		s.mu.Lock()
		if s.active > 0 {
			s.active--
		}
		s.mu.Unlock()
	}
}

func (s *publicRequestStats) recordRequest(now time.Time) {
	finish := s.beginRequest(now, true)
	finish()
}

func (s *publicRequestStats) snapshot(now time.Time) (total, last24Hours int64, active int) {
	currentHour := now.Unix() / 3600
	oldestHour := currentHour - requestWindowHours + 1
	s.mu.Lock()
	defer s.mu.Unlock()
	total = s.persistedTotal + s.pendingTotal
	active = s.active
	for hour, count := range s.persistedHours {
		if hour >= oldestHour && hour <= currentHour {
			last24Hours += count
		}
	}
	for hour, count := range s.pendingHours {
		if hour >= oldestHour && hour <= currentHour {
			last24Hours += count
		}
	}
	return total, last24Hours, active
}

// refreshAndPersist applies local deltas atomically to shared database rows,
// then refreshes the cache so other cluster nodes' increments become visible.
func (s *publicRequestStats) refreshAndPersist(ctx context.Context, db *database.Database, now time.Time) error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()

	s.mu.Lock()
	totalDelta := s.pendingTotal
	hourDeltas := make(map[int64]int64, len(s.pendingHours))
	for hour, count := range s.pendingHours {
		hourDeltas[hour] = count
	}
	s.mu.Unlock()

	if totalDelta > 0 {
		if err := db.WriteForTable(ctx, "server_request_hours", func(tx *sql.Tx) error {
			if err := incrementLifetime(ctx, tx, db.GetType(), totalDelta); err != nil {
				return err
			}
			for hour, count := range hourDeltas {
				if err := incrementHour(ctx, tx, db.GetType(), hour, count); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("flush request statistics: %w", err)
		}
		s.mu.Lock()
		s.persistedTotal += totalDelta
		s.pendingTotal -= totalDelta
		if s.persistedHours == nil {
			s.persistedHours = make(map[int64]int64)
		}
		for hour, count := range hourDeltas {
			s.persistedHours[hour] += count
			s.pendingHours[hour] -= count
			if s.pendingHours[hour] == 0 {
				delete(s.pendingHours, hour)
			}
		}
		s.mu.Unlock()
	}

	return s.loadPersisted(ctx, db, now)
}

func (s *publicRequestStats) loadPersisted(ctx context.Context, db *database.Database, now time.Time) error {
	var totalRaw sql.NullString
	query := `SELECT value FROM server_settings WHERE key = ?`
	if db.GetType() == "postgres" || db.GetType() == "postgresql" {
		query = `SELECT value FROM server_settings WHERE key = $1`
	} else if db.GetType() == "mysql" || db.GetType() == "mariadb" {
		query = "SELECT value FROM server_settings WHERE `key` = ?"
	}
	query = database.BindSQLPlaceholders(db.GetType(), query)
	total := int64(0)
	currentHour := now.Unix() / 3600
	oldestHour := currentHour - requestWindowHours + 1
	hourQuery := `SELECT hour_start, request_count FROM server_request_hours WHERE hour_start >= ? AND hour_start <= ?`
	if db.GetType() == "postgres" || db.GetType() == "postgresql" {
		hourQuery = `SELECT hour_start, request_count FROM server_request_hours WHERE hour_start >= $1 AND hour_start <= $2`
	}
	hours := make(map[int64]int64, requestWindowHours)
	err := db.Read(ctx, func(read database.ReadQuerier) error {
		if err := read.QueryRow(query, "health.requests_total").Scan(&totalRaw); err != nil && err != sql.ErrNoRows {
			return fmt.Errorf("read persisted request total: %w", err)
		}
		rows, err := read.Query(database.BindSQLPlaceholders(db.GetType(), hourQuery), oldestHour, currentHour)
		if err != nil {
			return fmt.Errorf("read persisted hourly request counts: %w", err)
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var hour, count int64
			if err := rows.Scan(&hour, &count); err != nil {
				return fmt.Errorf("scan persisted hourly request count: %w", err)
			}
			hours[hour] = count
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate persisted hourly request counts: %w", err)
		}
		return rows.Close()
	})
	if err != nil {
		return err
	}
	if totalRaw.Valid {
		if _, scanErr := fmt.Sscan(totalRaw.String, &total); scanErr != nil || total < 0 {
			return fmt.Errorf("decode persisted request total")
		}
	}
	pruneQuery := `DELETE FROM server_request_hours WHERE hour_start < ?`
	if db.GetType() == "postgres" || db.GetType() == "postgresql" {
		pruneQuery = `DELETE FROM server_request_hours WHERE hour_start < $1`
	}
	pruneQuery = database.BindSQLPlaceholders(db.GetType(), pruneQuery)
	if err := db.WriteForTable(ctx, "server_request_hours", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, pruneQuery, oldestHour)
		return err
	}); err != nil {
		return fmt.Errorf("prune expired hourly request counts: %w", err)
	}
	s.mu.Lock()
	s.persistedTotal = total
	s.persistedHours = hours
	s.mu.Unlock()
	return nil
}

func incrementLifetime(ctx context.Context, tx *sql.Tx, dbType string, count int64) error {
	query := `INSERT INTO server_settings (key, value, type, category) VALUES (?, ?, 'integer', 'health') ON CONFLICT(key) DO UPDATE SET value = CAST(server_settings.value AS BIGINT) + CAST(excluded.value AS BIGINT)`
	switch dbType {
	case "postgres", "postgresql":
		query = `INSERT INTO server_settings (key, value, type, category) VALUES ($1, $2, 'integer', 'health') ON CONFLICT(key) DO UPDATE SET value = CAST(server_settings.value AS BIGINT) + CAST(EXCLUDED.value AS BIGINT)`
	case "mysql", "mariadb":
		query = "INSERT INTO server_settings (`key`, value, type, category) VALUES (?, ?, 'integer', 'health') ON DUPLICATE KEY UPDATE value = CAST(value AS SIGNED) + CAST(VALUES(value) AS SIGNED)"
	}
	resolved, err := database.ResolveSQLTableNames(dbType, query)
	if err != nil {
		return fmt.Errorf("resolve request-statistics table: %w", err)
	}
	query = database.BindSQLPlaceholders(dbType, resolved)
	if _, err := tx.ExecContext(ctx, query, "health.requests_total", fmt.Sprint(count)); err != nil {
		return fmt.Errorf("increment shared request total: %w", err)
	}
	return nil
}

func incrementHour(ctx context.Context, tx *sql.Tx, dbType string, hour, count int64) error {
	query := `INSERT INTO server_request_hours (hour_start, request_count) VALUES (?, ?) ON CONFLICT(hour_start) DO UPDATE SET request_count = server_request_hours.request_count + excluded.request_count`
	switch dbType {
	case "postgres", "postgresql":
		query = `INSERT INTO server_request_hours (hour_start, request_count) VALUES ($1, $2) ON CONFLICT(hour_start) DO UPDATE SET request_count = server_request_hours.request_count + EXCLUDED.request_count`
	case "mysql", "mariadb":
		query = "INSERT INTO server_request_hours (hour_start, request_count) VALUES (?, ?) ON DUPLICATE KEY UPDATE request_count = request_count + VALUES(request_count)"
	}
	resolved, err := database.ResolveSQLTableNames(dbType, query)
	if err != nil {
		return fmt.Errorf("resolve request-statistics table: %w", err)
	}
	query = database.BindSQLPlaceholders(dbType, resolved)
	if _, err := tx.ExecContext(ctx, query, hour, count); err != nil {
		return fmt.Errorf("increment hourly request count: %w", err)
	}
	return nil
}
