package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/database"
)

const partialSessionPurposeLogin2FA = "login_2fa"

func (s *Server) storePartialSession(ctx context.Context, token, accountType string, accountID int, expiresAt time.Time) error {
	if s.db == nil {
		return errors.New("partial session store is unavailable")
	}
	if (accountType != "admin" && accountType != "user") || accountID < 1 || token == "" || !expiresAt.After(time.Now()) {
		return errors.New("invalid partial session")
	}
	query, err := resolveServerSQL("DELETE FROM partial_sessions WHERE expires_at <= ?", s.db.GetType())
	if err != nil {
		return fmt.Errorf("resolve partial session cleanup: %w", err)
	}
	insert, err := resolveServerSQL("INSERT INTO partial_sessions (token_hash, account_type, account_id, purpose, expires_at) VALUES (?, ?, ?, ?, ?)", s.db.GetType())
	if err != nil {
		return fmt.Errorf("resolve partial session insert: %w", err)
	}
	if err := s.db.WriteForTable(ctx, "partial_sessions", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, query, time.Now().Unix()); err != nil {
			return fmt.Errorf("clean expired partial sessions: %w", err)
		}
		_, err := tx.ExecContext(ctx, insert, hashPartialSession(token), accountType, accountID, partialSessionPurposeLogin2FA, expiresAt.Unix())
		return err
	}); err != nil {
		return fmt.Errorf("store partial session: %w", err)
	}
	s.logPartialSessionAudit(ctx, "audit.partial_session_token_issued", accountType, accountID)
	return nil
}

func (s *Server) partialSessionActive(ctx context.Context, token, accountType string, accountID int, now time.Time) (bool, error) {
	if s.db == nil {
		return false, errors.New("partial session store is unavailable")
	}
	query, err := resolveServerSQL("SELECT 1 FROM partial_sessions WHERE token_hash = ? AND account_type = ? AND account_id = ? AND purpose = ? AND expires_at > ?", s.db.GetType())
	if err != nil {
		return false, fmt.Errorf("resolve partial session query: %w", err)
	}
	var found int
	err = s.db.Read(ctx, func(read database.ReadQuerier) error {
		return read.QueryRow(query, hashPartialSession(token), accountType, accountID, partialSessionPurposeLogin2FA, now.Unix()).Scan(&found)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("validate partial session: %w", err)
	}
	return true, nil
}

func (s *Server) consumePartialSession(ctx context.Context, token, accountType string, accountID int, now time.Time) (bool, error) {
	if s.db == nil {
		return false, errors.New("partial session store is unavailable")
	}
	query, err := resolveServerSQL("DELETE FROM partial_sessions WHERE token_hash = ? AND account_type = ? AND account_id = ? AND purpose = ? AND expires_at > ?", s.db.GetType())
	if err != nil {
		return false, fmt.Errorf("resolve partial session delete: %w", err)
	}
	var count int64
	err = s.db.WriteForTable(ctx, "partial_sessions", func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, query, hashPartialSession(token), accountType, accountID, partialSessionPurposeLogin2FA, now.Unix())
		if err != nil {
			return err
		}
		count, err = result.RowsAffected()
		return err
	})
	if err != nil {
		return false, fmt.Errorf("consume partial session: %w", err)
	}
	if count == 1 {
		s.logPartialSessionAudit(ctx, "audit.partial_session_token_consumed", accountType, accountID)
	}
	return count == 1, nil
}

func (s *Server) logPartialSessionAudit(ctx context.Context, action, accountType string, accountID int) {
	if s.auditService == nil {
		return
	}
	event := &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: accountType, ActorID: fmt.Sprint(accountID), UserID: int64(accountID),
		Action: action, Category: "authentication", Severity: "info", Resource: "partial_session", Success: true,
	}
	if accountType == "admin" {
		event.UserID = 0
	}
	if err := s.auditService.Log(ctx, event); err != nil {
		log.Printf("write partial session audit event %s: %v", action, err)
	}
}

func hashPartialSession(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func (s *Server) createAdminPartialSession(ctx context.Context, account *admin.Account) (string, error) {
	return s.createAdminPartialSessionSource(ctx, account, "local")
}

func (s *Server) createAdminPartialSessionSource(ctx context.Context, account *admin.Account, source string, idp ...string) (string, error) {
	if s.adminSessions == nil || account == nil {
		return "", errors.New("administrator partial session is unavailable")
	}
	token, err := s.adminSessions.GeneratePartialWithSource(account, s.partialSessionTTL(), source, idp...)
	if err != nil {
		return "", err
	}
	claims, err := s.adminSessions.ValidatePartial(token)
	if err != nil || claims.ExpiresAt == nil {
		return "", errors.New("could not validate generated administrator partial session")
	}
	if err := s.storePartialSession(ctx, token, "admin", account.ID, claims.ExpiresAt.Time); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Server) partialSessionTTL() time.Duration {
	if s != nil && s.config != nil && s.config.Server.PartialSessionTTL >= time.Minute && s.config.Server.PartialSessionTTL <= 15*time.Minute {
		return s.config.Server.PartialSessionTTL
	}
	return 5 * time.Minute
}

func (s *Server) validateAdminPartialSession(ctx context.Context, token string) (*admin.PartialClaims, error) {
	if s.adminSessions == nil {
		return nil, admin.ErrInvalidCredentials
	}
	claims, err := s.adminSessions.ValidatePartial(token)
	if err != nil || claims.ExpiresAt == nil {
		return nil, admin.ErrInvalidCredentials
	}
	active, err := s.partialSessionActive(ctx, token, "admin", claims.AdminID, time.Now())
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, admin.ErrInvalidCredentials
	}
	return claims, nil
}

func (s *Server) consumeAdminPartialSession(ctx context.Context, token string, claims *admin.PartialClaims) (bool, error) {
	if claims == nil {
		return false, admin.ErrInvalidCredentials
	}
	return s.consumePartialSession(ctx, token, "admin", claims.AdminID, time.Now())
}
