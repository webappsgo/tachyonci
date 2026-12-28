package audit

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

type Repository interface {
	Log(ctx context.Context, event *AuditEvent) error
	Query(ctx context.Context, filter *AuditFilter) ([]AuditEvent, error)
	Count(ctx context.Context, filter *AuditFilter) (int64, error)
	Cleanup(ctx context.Context, olderThan time.Time) (int64, error)
}

type SQLRepository struct {
	ownerDB *database.Database
	dialect string
}

func auditWhere(filter *AuditFilter) (string, []interface{}) {
	var conditions []string
	var args []interface{}
	if filter != nil {
		if filter.UserID != nil {
			conditions = append(conditions, "user_id = ?")
			args = append(args, *filter.UserID)
		}
		if filter.Action != "" {
			conditions = append(conditions, "action = ?")
			args = append(args, filter.Action)
		}
		if filter.Resource != "" {
			conditions = append(conditions, "resource = ?")
			args = append(args, filter.Resource)
		}
		if filter.Category != "" {
			conditions = append(conditions, "category = ?")
			args = append(args, filter.Category)
		}
		if filter.Severity != "" {
			conditions = append(conditions, "severity = ?")
			args = append(args, filter.Severity)
		}
		if filter.Actor != "" {
			conditions = append(conditions, "LOWER(username) LIKE ?")
			args = append(args, "%"+strings.ToLower(filter.Actor)+"%")
		}
		if filter.IPAddress != "" {
			conditions = append(conditions, "ip_address LIKE ?")
			args = append(args, "%"+filter.IPAddress+"%")
		}
		if filter.StartTime != nil {
			conditions = append(conditions, "timestamp >= ?")
			args = append(args, *filter.StartTime)
		}
		if filter.EndTime != nil {
			conditions = append(conditions, "timestamp <= ?")
			args = append(args, *filter.EndTime)
		}
		if filter.Success != nil {
			conditions = append(conditions, "success = ?")
			args = append(args, *filter.Success)
		}
	}
	if len(conditions) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conditions, " AND "), args
}

func NewSQLRepositoryWithDatabase(db *database.Database) *SQLRepository {
	if db == nil {
		return &SQLRepository{dialect: "sqlite"}
	}
	return &SQLRepository{ownerDB: db, dialect: db.Dialect()}
}

func (r *SQLRepository) bind(query string) (string, error) {
	query, err := database.ResolveSQLTableNames(r.dialect, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(r.dialect, query), nil
}

func (r *SQLRepository) Log(ctx context.Context, event *AuditEvent) error {
	query, err := r.bind(`
		INSERT INTO audit_log (
			timestamp, user_id, username, action, category, severity, actor_type, actor_id, resource, resource_id,
			details, ip_address, user_agent, success, error
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}

	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now()
	}

	var result sql.Result
	err = r.ownerDB.WriteForTable(ctx, "audit_log", func(tx *sql.Tx) error {
		var writeErr error
		result, writeErr = tx.ExecContext(ctx, query,
			event.Timestamp, event.UserID, event.Username, event.Action,
			event.Category, event.Severity, event.ActorType, event.ActorID, event.Resource, event.ResourceID, event.Details, event.IPAddress,
			event.UserAgent, event.Success, event.Error,
		)
		return writeErr
	})
	if err != nil {
		return fmt.Errorf("failed to log audit event: %w", err)
	}

	id, err := result.LastInsertId()
	if err == nil {
		event.ID = id
	}

	return nil
}

func (r *SQLRepository) Query(ctx context.Context, filter *AuditFilter) ([]AuditEvent, error) {
	query := "SELECT id, timestamp, user_id, username, action, category, severity, actor_type, actor_id, resource, resource_id, details, ip_address, user_agent, success, error FROM audit_log"
	where, args := auditWhere(filter)
	query += where

	query += " ORDER BY timestamp DESC"

	if filter != nil {
		if filter.Limit > 0 {
			if r.dialect == "mssql" || r.dialect == "sqlserver" {
				query += " OFFSET ? ROWS FETCH NEXT ? ROWS ONLY"
				args = append(args, filter.Offset, filter.Limit)
			} else {
				query += " LIMIT ?"
				args = append(args, filter.Limit)
			}
		}
		if filter.Offset > 0 && filter.Limit == 0 {
			query += " OFFSET ?"
			args = append(args, filter.Offset)
		}
	}
	query, err := r.bind(query)
	if err != nil {
		return nil, err
	}

	var events []AuditEvent
	err = r.ownerDB.Read(ctx, func(read database.ReadQuerier) error {
		rows, queryErr := read.Query(query, args...)
		if queryErr != nil {
			return fmt.Errorf("failed to query audit log: %w", queryErr)
		}
		defer func() { _ = rows.Close() }()

		for rows.Next() {
			var event AuditEvent
			var resourceID sql.NullInt64
			var actorID, details, ipAddress, userAgent, errMsg sql.NullString

			if scanErr := rows.Scan(
				&event.ID, &event.Timestamp, &event.UserID, &event.Username,
				&event.Action, &event.Category, &event.Severity, &event.ActorType, &actorID, &event.Resource, &resourceID, &details,
				&ipAddress, &userAgent, &event.Success, &errMsg,
			); scanErr != nil {
				return fmt.Errorf("failed to scan audit event: %w", scanErr)
			}

			if resourceID.Valid {
				event.ResourceID = resourceID.Int64
			}
			if actorID.Valid {
				event.ActorID = actorID.String
			}
			if details.Valid {
				event.Details = details.String
				event.AuditID = auditIDFromDetails(details.String)
			}
			if ipAddress.Valid {
				event.IPAddress = ipAddress.String
			}
			if userAgent.Valid {
				event.UserAgent = userAgent.String
			}
			if errMsg.Valid {
				event.Error = errMsg.String
			}
			event.Username = maskAuditEmails(event.Username)
			event.ActorID = maskAuditEmails(event.ActorID)
			event.Details = maskAuditEmails(event.Details)
			event.Error = maskAuditEmails(event.Error)

			events = append(events, event)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}

func (r *SQLRepository) Count(ctx context.Context, filter *AuditFilter) (int64, error) {
	query := "SELECT COUNT(*) FROM audit_log"
	where, args := auditWhere(filter)
	query += where

	var count int64
	query, err := r.bind(query)
	if err != nil {
		return 0, err
	}
	err = r.ownerDB.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, args...).Scan(&count)
	})
	return count, err
}

func (r *SQLRepository) Cleanup(ctx context.Context, olderThan time.Time) (int64, error) {
	query, err := r.bind("DELETE FROM audit_log WHERE timestamp < ?")
	if err != nil {
		return 0, err
	}
	var result sql.Result
	err = r.ownerDB.WriteForTable(ctx, "audit_log", func(tx *sql.Tx) error {
		var writeErr error
		result, writeErr = tx.ExecContext(ctx, query, olderThan)
		return writeErr
	})
	if err != nil {
		return 0, fmt.Errorf("failed to cleanup audit log: %w", err)
	}

	count, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}

	return count, nil
}
