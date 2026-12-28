package server

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

type userActivityEvent struct {
	Timestamp time.Time `json:"timestamp"`
	Result    string    `json:"result"`
}

type userAPIRequestCount struct {
	Date     string `json:"date"`
	Requests int64  `json:"requests"`
}

func (s *Server) recordUserLoginActivity(ctx context.Context, userID int, result string) error {
	if s.db == nil || userID < 1 || (result != "success" && result != "failure") {
		return nil
	}
	query, err := resolveServerSQL(`INSERT INTO user_activity (user_id, event_type, created_at, result) VALUES (?, 'login', ?, ?)`, s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "user_activity", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, userID, time.Now().UTC().Unix(), result)
		return err
	})
}

func (s *Server) recordUserAPIActivity(ctx context.Context, userID int) error {
	if s.db == nil || userID < 1 {
		return nil
	}
	now := time.Now().UTC()
	upsert := `INSERT INTO user_api_daily_counts (user_id, activity_date, request_count) VALUES (?, ?, 1) ON CONFLICT(user_id, activity_date) DO UPDATE SET request_count = request_count + 1`
	switch s.db.Dialect() {
	case "postgres", "postgresql":
		upsert = `INSERT INTO user_api_daily_counts (user_id, activity_date, request_count) VALUES ($1, $2, 1) ON CONFLICT(user_id, activity_date) DO UPDATE SET request_count = user_api_daily_counts.request_count + 1`
	case "mysql", "mariadb":
		upsert = `INSERT INTO user_api_daily_counts (user_id, activity_date, request_count) VALUES (?, ?, 1) ON DUPLICATE KEY UPDATE request_count = request_count + 1`
	}
	query, err := resolveServerSQL(upsert, s.db.GetType())
	if err != nil {
		return err
	}
	return s.db.WriteForTable(ctx, "user_api_daily_counts", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, userID, now.Format("2006-01-02"))
		return err
	})
}

func (s *Server) userActivitySummary(ctx context.Context, userID int) ([]userActivityEvent, []userAPIRequestCount, error) {
	if s.db == nil || userID < 1 {
		return nil, nil, fmt.Errorf("user activity storage is unavailable")
	}
	logins := make([]userActivityEvent, 0)
	loginQuery := `SELECT created_at, result FROM user_activity WHERE user_id = ? AND event_type = 'login' ORDER BY created_at DESC, id DESC LIMIT 20`
	if s.db.GetType() == "mssql" || s.db.GetType() == "sqlserver" {
		loginQuery = `SELECT TOP (20) created_at, result FROM user_activity WHERE user_id = ? AND event_type = 'login' ORDER BY created_at DESC, id DESC`
	}
	loginQuery, err := resolveServerSQL(loginQuery, s.db.GetType())
	if err != nil {
		return nil, nil, err
	}
	if err := s.db.Read(ctx, func(q database.ReadQuerier) error {
		rows, err := q.Query(loginQuery, userID)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var createdAt int64
			var result string
			if err := rows.Scan(&createdAt, &result); err != nil {
				return err
			}
			logins = append(logins, userActivityEvent{Timestamp: time.Unix(createdAt, 0).UTC(), Result: result})
		}
		return rows.Err()
	}); err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	cutoff := now.AddDate(0, 0, -29).Format("2006-01-02")
	countsQuery := `SELECT activity_date, request_count FROM user_api_daily_counts WHERE user_id = ? AND activity_date >= ? ORDER BY activity_date DESC`
	if s.db.GetType() == "postgres" || s.db.GetType() == "postgresql" {
		countsQuery = `SELECT TO_CHAR(activity_date, 'YYYY-MM-DD'), request_count FROM user_api_daily_counts WHERE user_id = $1 AND activity_date >= $2 ORDER BY activity_date DESC`
	}
	countsQuery, err = resolveServerSQL(countsQuery, s.db.GetType())
	if err != nil {
		return nil, nil, err
	}
	countsByDate := make(map[string]int64, 30)
	if err := s.db.Read(ctx, func(q database.ReadQuerier) error {
		rows, err := q.Query(countsQuery, userID, cutoff)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var count userAPIRequestCount
			if err := rows.Scan(&count.Date, &count.Requests); err != nil {
				return err
			}
			if len(count.Date) >= len("2006-01-02") {
				count.Date = count.Date[:len("2006-01-02")]
			}
			countsByDate[count.Date] = count.Requests
		}
		return rows.Err()
	}); err != nil {
		return nil, nil, err
	}
	counts := make([]userAPIRequestCount, 0, 30)
	for day := now.AddDate(0, 0, -29); !day.After(now); day = day.AddDate(0, 0, 1) {
		date := day.Format("2006-01-02")
		counts = append(counts, userAPIRequestCount{Date: date, Requests: countsByDate[date]})
	}
	return logins, counts, nil
}

func (s *Server) userActivityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		user := users.GetUserFromContext(r.Context())
		if user == nil || user.IsAdmin {
			next.ServeHTTP(w, r)
			return
		}
		response := &trackedResponseWriter{ResponseWriter: w}
		defer func() {
			if recovered := recover(); recovered != nil {
				_ = s.recordUserAPIActivity(r.Context(), user.ID)
				panic(recovered)
			}
			_ = s.recordUserAPIActivity(r.Context(), user.ID)
		}()
		next.ServeHTTP(response, r)
	})
}
