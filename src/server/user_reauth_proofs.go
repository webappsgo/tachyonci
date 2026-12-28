package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"time"
)

func (s *Server) issueUserReauthProof(ctx context.Context, userID int, binding string, now time.Time) (time.Time, error) {
	if s.db == nil || userID <= 0 || binding == "" {
		return time.Time{}, fmt.Errorf("reauthentication proof storage is unavailable")
	}
	idBytes := make([]byte, 32)
	if _, err := rand.Read(idBytes); err != nil {
		return time.Time{}, fmt.Errorf("generate reauthentication proof ID: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(idBytes)
	expires := now.UTC().Add(15 * time.Minute)
	err := s.db.WriteForTable(ctx, "reauth_proofs", func(tx *sql.Tx) error {
		deleteQuery, err := resolveServerSQL(`DELETE FROM reauth_proofs WHERE user_id = ? AND binding = ?`, s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, deleteQuery, userID, binding); err != nil {
			return fmt.Errorf("replace reauthentication proof: %w", err)
		}
		insertQuery, err := resolveServerSQL(`INSERT INTO reauth_proofs (id, user_id, binding, expires_at, used_at) VALUES (?, ?, ?, ?, NULL)`, s.db.GetType())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, insertQuery, id, userID, binding, expires.Unix()); err != nil {
			return fmt.Errorf("store reauthentication proof: %w", err)
		}
		return nil
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("write reauthentication proof: %w", err)
	}
	return expires, nil
}

func (s *Server) consumeUserReauthProof(ctx context.Context, userID int, binding string, now time.Time) bool {
	if s.db == nil || userID <= 0 || binding == "" {
		return false
	}
	selectQuery, err := resolveServerSQL(`SELECT id FROM reauth_proofs WHERE user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL ORDER BY expires_at DESC LIMIT 1`, s.db.GetType())
	if err != nil {
		return false
	}
	updateQuery, err := resolveServerSQL(`UPDATE reauth_proofs SET used_at = ? WHERE id = ? AND user_id = ? AND binding = ? AND expires_at > ? AND used_at IS NULL`, s.db.GetType())
	if err != nil {
		return false
	}
	consumed := false
	err = s.db.WriteForTable(ctx, "reauth_proofs", func(tx *sql.Tx) error {
		var id string
		if err := tx.QueryRowContext(ctx, selectQuery, userID, binding, now.UTC().Unix()).Scan(&id); err != nil {
			if err == sql.ErrNoRows {
				return nil
			}
			return err
		}
		result, err := tx.ExecContext(ctx, updateQuery, now.UTC().Unix(), id, userID, binding, now.UTC().Unix())
		if err != nil {
			return err
		}
		changed, err := result.RowsAffected()
		consumed = err == nil && changed == 1
		return err
	})
	return err == nil && consumed
}

func (s *Server) cleanupUserReauthProofs(ctx context.Context, now time.Time) error {
	if s.db == nil {
		return nil
	}
	query, err := resolveServerSQL(`DELETE FROM reauth_proofs WHERE expires_at <= ? OR used_at IS NOT NULL`, s.db.GetType())
	if err != nil {
		return err
	}
	if err := s.db.WriteForTable(ctx, "reauth_proofs", func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, query, now.UTC().Unix())
		return err
	}); err != nil {
		return fmt.Errorf("clean up reauthentication proofs: %w", err)
	}
	return nil
}
