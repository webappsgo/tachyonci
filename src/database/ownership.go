package database

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

const (
	ServerDatabase = "server.db"
	UsersDatabase  = "users.db"
)

// OwnershipRegistration describes where a table belongs and how account data
// is handled when its owning account is deleted.
type OwnershipRegistration struct {
	Table           string
	Database        string
	OwnerColumn     string
	ReferenceColumn string
	TargetKind      string
	ReferenceAction string
	CleanupAction   string
	Legacy          bool
}

var ownershipRegistrations = buildOwnershipRegistrations()

var serverTables = map[string]struct{}{
	"admin_sessions": {}, "app_secret_revocations": {}, "app_secrets": {}, "audit_log": {}, "backups": {},
	"captcha_challenges": {}, "cluster_join_tokens": {}, "cluster_state": {},
	"compliance_breach_events": {}, "compliance_breaches": {}, "compliance_reports": {},
	"config": {}, "config_meta": {}, "ip_blocklist": {},
	"learned_origins": {}, "nodes": {}, "rate_limits": {}, "scheduler_history": {},
	"scheduler_tasks": {}, "security_allowlist": {}, "security_pgp_key_metadata": {},
	"security_reports": {}, "security_thanks": {}, "webhook_deliveries": {},
	"secrets": {}, "server_request_hours": {}, "server_settings": {},
}

var canonicalUserTables = map[string]struct{}{
	"admins": {}, "custom_domain_audit": {}, "custom_domains": {},
	"email_verifications": {}, "password_history": {}, "password_resets": {},
	"account_lockout_migrations": {}, "account_locks": {}, "login_failures": {}, "passkeys": {}, "reauth_proofs": {}, "recovery_acknowledgements": {},
	"recovery_keys": {}, "server_roles": {}, "tokens": {}, "totp_secrets": {},
	"trusted_devices": {}, "user_sessions": {}, "users": {},
	"webauthn_challenges": {}, "webauthn_users": {},
}

var remoteOnlyTables = map[string]struct{}{
	"cluster_join_tokens": {}, "cluster_state": {}, "nodes": {}, "secrets": {},
}

// ResolveTableName returns the canonical physical table name for a logical
// table in the configured database mode.
func ResolveTableName(dialect, logical string) (string, error) {
	dialect = strings.ToLower(strings.TrimSpace(dialect))
	logical = strings.TrimSpace(logical)
	if logical == "" || strings.ContainsAny(logical, ".`\"[] \t\r\n") {
		return "", fmt.Errorf("invalid logical table name %q", logical)
	}
	registration, registered := ownershipRegistrations[logical]
	_, canonicalUserTable := canonicalUserTables[logical]
	userTable := canonicalUserTable || registered && registration.Database == UsersDatabase && !registration.Legacy
	_, canonicalServerTable := serverTables[logical]
	serverTable := canonicalServerTable || registered && registration.Database == ServerDatabase && !registration.Legacy
	if userTable == serverTable {
		return "", fmt.Errorf("logical table %q has no unique database owner", logical)
	}
	if dialect == "sqlite" || dialect == "libsql" || dialect == "turso" {
		if _, remoteOnly := remoteOnlyTables[logical]; remoteOnly {
			return "", fmt.Errorf("table %q is unavailable in a single-instance database", logical)
		}
		if dialect == "sqlite" {
			return logical, nil
		}
	}
	prefix := "srv_"
	if userTable {
		prefix = "usr_"
	}
	name := prefix + logical
	if dialect == "mssql" || dialect == "sqlserver" {
		return "dbo." + name, nil
	}
	if dialect != "postgres" && dialect != "postgresql" && dialect != "mysql" && dialect != "mariadb" && dialect != "libsql" && dialect != "turso" {
		return "", fmt.Errorf("unsupported database dialect %q", dialect)
	}
	return name, nil
}

func buildOwnershipRegistrations() map[string]OwnershipRegistration {
	registrations := make(map[string]OwnershipRegistration)
	register := func(database, ownerColumn, action string, legacy bool, tables ...string) {
		for _, table := range tables {
			registrations[table] = OwnershipRegistration{
				Table: table, Database: database, OwnerColumn: ownerColumn,
				CleanupAction: action, Legacy: legacy,
			}
		}
	}
	register(UsersDatabase, "user_id", "delete-owned-rows", false,
		"user_sessions", "password_resets",
		"email_verifications", "user_email_preferences", "user_email_change_tokens",
		"user_activations", "user_consents", "user_preferences", "projects", "cloud_accounts",
		"user_budgets", "user_nodes", "notification_configs", "user_notifications",
		"privacy_requests", "privacy_subjects", "user_avatar_settings",
		"user_credentials", "project_credentials", "user_activity", "user_api_daily_counts",
		"totp_secrets", "passkeys", "webauthn_challenges", "recovery_keys",
		"recovery_acknowledgements", "webauthn_users")
	register(UsersDatabase, "subject_ref", "preserve-until-cleanup", false, "privacy_cleanup_outbox")
	register(UsersDatabase, "id", "delete-account-row", false, "admins", "users")
	register(UsersDatabase, "account_id", "delete-account-history", false, "login_failures", "account_locks")
	register(UsersDatabase, "migration_key", "preserve-migration-state", false, "account_lockout_migrations")
	register(UsersDatabase, "created_by", "preserve-invite-history", false, "invites")
	register(UsersDatabase, "owner_id", "delete-owned-rows", false, "tokens")
	register(UsersDatabase, "account_id", "delete-account-history", false, "password_history")
	register(UsersDatabase, "account_id", "delete-account-auth-state", false, "partial_sessions")
	register(UsersDatabase, "admin_id", "delete-admin-owned-rows", false,
		"admin_notifications", "admin_notification_preferences", "admin_ui_preferences")
	register(UsersDatabase, "owner_id", "delete-owned-rows-by-owner-type", false, "managed_agents")
	register(UsersDatabase, "agent_id", "delete-agent-owned-rows", false, "managed_agent_metrics")
	register(UsersDatabase, "project_id", "delete-through-project-owner", false, "builds")
	register(UsersDatabase, "build_id", "delete-through-build-owner", false,
		"artifacts", "build_security_reports", "notification_logs")
	register(ServerDatabase, "user_id", "delete-audit-mirror-rows", false, "audit_log")
	register(UsersDatabase, "user_id", "delete-account-auth-state", false, "reauth_proofs")
	register(UsersDatabase, "user_id", "migrate-legacy-privacy-request", true, "user_data_requests")
	register(UsersDatabase, "request_id", "migrate-legacy-privacy-capability", true, "user_data_status_capabilities")
	register(UsersDatabase, "user_id", "delete-legacy-settings-source", true,
		"user_notification_preferences", "user_profile_visibility", "user_public_profiles")
	register(UsersDatabase, "user_id", "delete-legacy-after-migration", true,
		"usr_reauth_proofs", "usr_totp_secrets", "usr_passkeys", "usr_webauthn_challenges",
		"usr_recovery_keys", "usr_recovery_acknowledgements", "usr_webauthn_users")
	register(UsersDatabase, "user_id", "delete-legacy-after-migration", true,
		"user_login_failures", "user_account_locks")
	privacyRequests := registrations["privacy_requests"]
	privacyRequests.ReferenceColumn = "file_path"
	privacyRequests.TargetKind = "file"
	privacyRequests.ReferenceAction = "delete-export-file"
	registrations["privacy_requests"] = privacyRequests
	avatarSettings := registrations["user_avatar_settings"]
	avatarSettings.ReferenceColumn = "avatar_url"
	avatarSettings.TargetKind = "file"
	avatarSettings.ReferenceAction = "delete-avatar-files"
	registrations["user_avatar_settings"] = avatarSettings
	artifacts := registrations["artifacts"]
	artifacts.ReferenceColumn = "storage_path"
	artifacts.TargetKind = "provider"
	artifacts.ReferenceAction = "delete-artifact-object"
	registrations["artifacts"] = artifacts
	auditLog := registrations["audit_log"]
	auditLog.ReferenceColumn = "user_id"
	auditLog.TargetKind = "database"
	auditLog.ReferenceAction = "delete-audit-mirror-rows"
	registrations["audit_log"] = auditLog
	return registrations
}

// OwnershipRegistry returns a stable snapshot of the declared table owners.
func OwnershipRegistry() []OwnershipRegistration {
	registrations := make([]OwnershipRegistration, 0, len(ownershipRegistrations))
	for _, registration := range ownershipRegistrations {
		registrations = append(registrations, registration)
	}
	sort.Slice(registrations, func(i, j int) bool {
		return registrations[i].Table < registrations[j].Table
	})
	return registrations
}

func OwnershipRegistrationFor(table string) (OwnershipRegistration, bool) {
	registration, ok := ownershipRegistrations[table]
	return registration, ok
}

// ValidateSQLiteOwnershipRegistry fails if subject rows are stored in a table
// that has no explicit owner and cleanup registration.
func ValidateSQLiteOwnershipRegistry(ctx context.Context, db *sql.DB) error {
	if db == nil {
		return fmt.Errorf("SQLite ownership validation requires a database connection")
	}
	attached, err := SQLiteUsersDatabaseAttached(ctx, db)
	if err != nil {
		return err
	}
	schemas := []string{"main"}
	if attached {
		schemas = append(schemas, "users")
	}
	tableSet := make(map[string]map[string]struct{}, len(schemas))
	type tableLocation struct{ schema, name string }
	var tables []tableLocation
	for _, schema := range schemas {
		tableSet[schema] = make(map[string]struct{})
		rows, err := db.QueryContext(ctx, `SELECT name FROM `+schema+`.sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
		if err != nil {
			return fmt.Errorf("list SQLite tables in %s for ownership validation: %w", schema, err)
		}
		for rows.Next() {
			var table string
			if err := rows.Scan(&table); err != nil {
				_ = rows.Close()
				return fmt.Errorf("read SQLite table in %s for ownership validation: %w", schema, err)
			}
			tableSet[schema][table] = struct{}{}
			tables = append(tables, tableLocation{schema: schema, name: table})
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
	}

	for _, location := range tables {
		table := location.name
		quoted := `"` + strings.ReplaceAll(table, `"`, `""`) + `"`
		columns, err := db.QueryContext(ctx, "PRAGMA "+location.schema+".table_info("+quoted+")")
		if err != nil {
			return fmt.Errorf("inspect owner columns for %s: %w", table, err)
		}
		hasUserID := false
		hasRegisteredOwner := false
		for columns.Next() {
			var cid, notNull, primaryKey int
			var name, dataType string
			var defaultValue sql.NullString
			if err := columns.Scan(&cid, &name, &dataType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = columns.Close()
				return fmt.Errorf("read owner columns for %s: %w", table, err)
			}
			hasUserID = hasUserID || name == "user_id"
			if registration, ok := ownershipRegistrations[table]; ok && name == registration.OwnerColumn {
				hasRegisteredOwner = true
			}
		}
		if err := columns.Err(); err != nil {
			_ = columns.Close()
			return fmt.Errorf("read owner columns for %s: %w", table, err)
		}
		if err := columns.Close(); err != nil {
			return err
		}
		foreignKeys, err := db.QueryContext(ctx, "PRAGMA "+location.schema+".foreign_key_list("+quoted+")")
		if err != nil {
			return fmt.Errorf("inspect owner foreign keys for %s: %w", table, err)
		}
		referencesUsers := false
		for foreignKeys.Next() {
			var id, sequence int
			var referencedTable, from, to, onUpdate, onDelete, match string
			if err := foreignKeys.Scan(&id, &sequence, &referencedTable, &from, &to, &onUpdate, &onDelete, &match); err != nil {
				_ = foreignKeys.Close()
				return fmt.Errorf("read owner foreign keys for %s: %w", table, err)
			}
			referencesUsers = referencesUsers || (referencedTable == "users" && to == "id")
		}
		if err := foreignKeys.Err(); err != nil {
			_ = foreignKeys.Close()
			return fmt.Errorf("read owner foreign keys for %s: %w", table, err)
		}
		if err := foreignKeys.Close(); err != nil {
			return err
		}
		if hasUserID || referencesUsers {
			registration, ok := ownershipRegistrations[table]
			wrongDatabase := attached && registration.Database != map[bool]string{true: UsersDatabase, false: ServerDatabase}[location.schema == "users"]
			if !ok || registration.OwnerColumn != "user_id" || registration.CleanupAction == "" || wrongDatabase {
				return fmt.Errorf("subject table %q has no ownership and cleanup registration", table)
			}
		}
		if _, registered := ownershipRegistrations[table]; registered && !hasRegisteredOwner {
			return fmt.Errorf("registered subject table %q has no owner column %q", table, ownershipRegistrations[table].OwnerColumn)
		}
		if attached {
			wantSchema := "main"
			if registration, ok := ownershipRegistrations[table]; ok && registration.Database == UsersDatabase {
				wantSchema = "users"
			} else if _, ok := canonicalUserTables[table]; ok {
				wantSchema = "users"
			}
			if location.schema != wantSchema {
				return fmt.Errorf("registered table %q is in %s, want %s", table, location.schema, wantSchema)
			}
		}
	}
	for table := range ownershipRegistrations {
		if ownershipRegistrations[table].Legacy {
			continue
		}
		schema := "main"
		if attached && ownershipRegistrations[table].Database == UsersDatabase {
			schema = "users"
		}
		if _, exists := tableSet[schema][table]; !exists {
			return fmt.Errorf("ownership registry table %q is absent from the SQLite schema", table)
		}
	}
	return nil
}
