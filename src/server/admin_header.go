package server

import (
	"context"
	"database/sql"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/database"
)

type AdminHeaderData struct {
	OnlineAdmins     []string
	OnlineAdminCount int64
	Notifications    []AdminHeaderNotification
	UnreadCount      int64
	LoadFailed       bool
}

type AdminHeaderNotification struct {
	ID        int64
	Type      string
	Title     string
	Message   string
	URL       string
	Read      bool
	CreatedAt time.Time
}

type adminHeaderDataProvider func(context.Context, int64, bool) (AdminHeaderData, error)

func newAdminHeaderDataProvider(db *database.Database, idleTimeout time.Duration) adminHeaderDataProvider {
	if idleTimeout <= 0 {
		idleTimeout = admin.AdminSessionIdleTimeout
	}
	return func(ctx context.Context, ownerID int64, adminOwner bool) (AdminHeaderData, error) {
		data := AdminHeaderData{}
		err := db.Read(ctx, func(read database.ReadQuerier) error {
			if adminOwner {
				now := time.Now().UTC()
				query, err := resolveServerSQL("SELECT DISTINCT admin_id FROM admin_sessions WHERE expires_at > ? AND last_active > ?", db.GetType())
				if err != nil {
					return err
				}
				rows, err := read.Query(query, now.Unix(), now.Add(-idleTimeout).Unix())
				if err != nil {
					return err
				}
			activeIDs := make(map[int64]struct{})
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					_ = rows.Close()
					return err
				}
				activeIDs[id] = struct{}{}
			}
			rowsErr := rows.Err()
			if closeErr := rows.Close(); rowsErr == nil {
				rowsErr = closeErr
			}
			if rowsErr != nil {
				return rowsErr
			}

			query, err = resolveServerSQL("SELECT id, username FROM admins WHERE enabled = 1 ORDER BY username", db.GetType())
			if err != nil {
				return err
			}
			rows, err = read.Query(query)
			if err != nil {
				return err
			}
			for rows.Next() {
				var id int64
				var username string
				if err := rows.Scan(&id, &username); err != nil {
					_ = rows.Close()
					return err
				}
				if _, active := activeIDs[id]; active {
					data.OnlineAdmins = append(data.OnlineAdmins, username)
				}
			}
			rowsErr = rows.Err()
			if closeErr := rows.Close(); rowsErr == nil {
				rowsErr = closeErr
			}
			if rowsErr != nil {
				return rowsErr
			}
			data.OnlineAdminCount = int64(len(data.OnlineAdmins))
			}

			table, ownerColumn := "user_notifications", "user_id"
			if adminOwner {
				table, ownerColumn = "admin_notifications", "admin_id"
			}
			query, err := resolveServerSQL("SELECT COUNT(*) FROM "+table+" WHERE "+ownerColumn+" = ? AND read_at IS NULL", db.GetType())
			if err != nil {
				return err
			}
			if err := read.QueryRow(query, ownerID).Scan(&data.UnreadCount); err != nil {
				return err
			}
			limit := " LIMIT 100"
			if db.GetType() == "mssql" || db.GetType() == "sqlserver" {
				limit = " OFFSET 0 ROWS FETCH NEXT 100 ROWS ONLY"
			}
			query, err = resolveServerSQL("SELECT id, type, title, message, url, read_at, created_at FROM "+table+" WHERE "+ownerColumn+" = ? ORDER BY created_at DESC, id DESC"+limit, db.GetType())
			if err != nil {
				return err
			}
			rows, err := read.Query(query, ownerID)
			if err != nil {
				return err
			}
			for rows.Next() {
				var item AdminHeaderNotification
				var readAt sql.NullTime
				if err := rows.Scan(&item.ID, &item.Type, &item.Title, &item.Message, &item.URL, &readAt, &item.CreatedAt); err != nil {
					_ = rows.Close()
					return err
				}
				item.Read = readAt.Valid
				data.Notifications = append(data.Notifications, item)
			}
			rowsErr := rows.Err()
			if closeErr := rows.Close(); rowsErr == nil {
				rowsErr = closeErr
			}
			return rowsErr
		})
		return data, err
	}
}
