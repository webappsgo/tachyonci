package database

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	_ "modernc.org/sqlite" // Pure Go SQLite driver (no CGO)
)

// SQLiteDriver implements the Driver interface for SQLite
type SQLiteDriver struct{}

// Connect establishes a connection to SQLite
func (d *SQLiteDriver) Connect(dsn string) (*sql.DB, error) {
	if dsn != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dsn), 0o700); err != nil {
			return nil, fmt.Errorf("failed to create database directory: %w", err)
		}
		file, err := os.OpenFile(dsn, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			return nil, fmt.Errorf("failed to create database file: %w", err)
		}
		if err := file.Chmod(0o600); err != nil {
			_ = file.Close()
			return nil, fmt.Errorf("failed to secure database file: %w", err)
		}
		if err := file.Close(); err != nil {
			return nil, fmt.Errorf("failed to close database file: %w", err)
		}

		dsn = dsn + "?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)&_pragma=cache_size(-64000)"
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open SQLite database: %w", err)
	}

	// SQLite specific settings
	db.SetMaxOpenConns(1) // SQLite doesn't support multiple concurrent writes
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if dsn == ":memory:" {
		if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("enable SQLite foreign keys: %w", err)
		}
	}
	var foreignKeys int
	if err := db.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("read SQLite foreign key setting: %w", err)
	}
	if foreignKeys != 1 {
		_ = db.Close()
		return nil, fmt.Errorf("SQLite foreign key enforcement is disabled")
	}
	if dsn != ":memory:" {
		var journalMode string
		if err := db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("read SQLite journal mode: %w", err)
		}
		if !strings.EqualFold(journalMode, "wal") {
			_ = db.Close()
			return nil, fmt.Errorf("SQLite journal mode is %q, want WAL", journalMode)
		}
	}

	return db, nil
}

// Migrate runs SQLite-specific migrations
func (d *SQLiteDriver) Migrate(ctx context.Context, db *sql.DB) error {
	attached, err := SQLiteUsersDatabaseAttached(ctx, db)
	if err != nil {
		return err
	}
	foreignKeysDisabled := false
	if attached {
		if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys = OFF"); err != nil {
			return fmt.Errorf("disable SQLite foreign keys during schema migration: %w", err)
		}
		foreignKeysDisabled = true
		defer func() {
			if foreignKeysDisabled {
				_, _ = db.ExecContext(context.Background(), "PRAGMA foreign_keys = ON")
			}
		}()
		if err := migrateLegacySQLiteUsersTables(ctx, db); err != nil {
			return fmt.Errorf("migrate legacy users database tables: %w", err)
		}
	}
	migrations := []string{
		`CREATE TABLE IF NOT EXISTS app_secrets (
			name TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			version INTEGER NOT NULL DEFAULT 1,
			updated_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS app_secret_revocations (
			name TEXT NOT NULL,
			version INTEGER NOT NULL,
			node_id TEXT NOT NULL,
			revoked_at TEXT NOT NULL,
			PRIMARY KEY (name, version, node_id)
		)`,
		`CREATE TABLE IF NOT EXISTS rate_limits (
			"key" TEXT PRIMARY KEY,
			count INTEGER NOT NULL DEFAULT 1,
			prev_count INTEGER NOT NULL DEFAULT 0,
			window_start INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE INDEX IF NOT EXISTS idx_rate_limits_window ON rate_limits(window_start)`,
		`CREATE TABLE IF NOT EXISTS webhook_deliveries (
			provider TEXT NOT NULL,
			delivery_id TEXT NOT NULL,
			received_at INTEGER NOT NULL,
			PRIMARY KEY (provider, delivery_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_webhook_deliveries_received_at ON webhook_deliveries(received_at)`,
		`CREATE TABLE IF NOT EXISTS invites (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			code_hash VARCHAR(64) NOT NULL UNIQUE,
			kind VARCHAR(16) NOT NULL,
			role VARCHAR(64) NOT NULL,
			username VARCHAR(255) NULL,
			email VARCHAR(255) NULL,
			max_uses INTEGER NOT NULL DEFAULT 1,
			use_count INTEGER NOT NULL DEFAULT 0,
			status VARCHAR(16) NOT NULL DEFAULT 'active',
			expires_at INTEGER NULL,
			created_by INTEGER NOT NULL DEFAULT 0,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			revoked_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_invites_expiration ON invites(expires_at)`,
		`CREATE TABLE IF NOT EXISTS partial_sessions (
			token_hash VARCHAR(64) PRIMARY KEY,
			account_type VARCHAR(16) NOT NULL,
			account_id BIGINT NOT NULL,
			purpose VARCHAR(32) NOT NULL,
			expires_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_partial_sessions_expires_at ON partial_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS admin_sessions (id TEXT PRIMARY KEY, token_hash VARCHAR(64) NOT NULL UNIQUE, admin_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', idp_sid TEXT, idp_sub TEXT, auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')), ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_source ON admin_sessions(source)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_idp ON admin_sessions(source, idp_sid, idp_sub)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS user_sessions (id TEXT PRIMARY KEY, token_hash VARCHAR(64) NOT NULL UNIQUE, user_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', idp_sid TEXT, idp_sub TEXT, ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, last_active INTEGER NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_source ON user_sessions(source)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_idp ON user_sessions(source, idp_sid, idp_sub)`,
		`CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS security_reports (
			tracking_id VARCHAR(32) PRIMARY KEY,
			id_window BIGINT NOT NULL,
			severity VARCHAR(16) NOT NULL,
			component VARCHAR(255) NOT NULL,
			status VARCHAR(16) NOT NULL DEFAULT 'received',
			body_enc BLOB NOT NULL,
			body_alg VARCHAR(16) NOT NULL,
			contact_enc BLOB,
			credit_pref VARCHAR(8) NOT NULL DEFAULT 'no',
			credit_name VARCHAR(100),
			researcher_language VARCHAR(255) NOT NULL DEFAULT 'en',
			researcher_comment TEXT NOT NULL DEFAULT '',
			disclosure_date DATE,
			cve_requested BOOLEAN NOT NULL DEFAULT FALSE,
			token_hash VARCHAR(64) NOT NULL,
			token_last_used DATE,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			closed_at TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at)`,
		`CREATE TABLE IF NOT EXISTS security_thanks (
			tracking_id VARCHAR(32) PRIMARY KEY,
			credit VARCHAR(120) NOT NULL,
			handle VARCHAR(120),
			visible BOOLEAN NOT NULL DEFAULT TRUE,
			severity VARCHAR(16) NOT NULL,
			disclosed_on DATE NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS captcha_challenges (
			id VARCHAR(32) PRIMARY KEY,
			answer_hash VARCHAR(64) NOT NULL,
			expires_at TIMESTAMP NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at)`,
		// Users table
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			email TEXT UNIQUE NOT NULL,
			verified INTEGER NOT NULL DEFAULT 0,
			password_hash TEXT NOT NULL,
			password_changed_at INTEGER NOT NULL DEFAULT 0,
			must_change_password INTEGER NOT NULL DEFAULT 0,
			role TEXT NOT NULL DEFAULT 'user',
			api_token_hash TEXT UNIQUE,
			is_admin INTEGER DEFAULT 0,
			account_status TEXT NOT NULL DEFAULT 'active',
			last_login INTEGER,
			failed_attempts INTEGER NOT NULL DEFAULT 0,
			locked_until INTEGER,
			display_name TEXT,
			bio TEXT,
			location TEXT,
			website TEXT,
			timezone TEXT,
			visibility TEXT NOT NULL DEFAULT 'public',
			org_visibility INTEGER NOT NULL DEFAULT 1,
			profile_updated_at INTEGER NOT NULL DEFAULT 0,
			source TEXT NOT NULL DEFAULT 'local',
			external_id TEXT,
			groups TEXT,
			last_sync INTEGER,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS password_history (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			account_kind TEXT NOT NULL CHECK (account_kind IN ('admin', 'user')),
			account_id INTEGER NOT NULL,
			hash TEXT NOT NULL,
			created_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_password_history_account ON password_history(account_kind, account_id, created_at, id)`,
		`CREATE TABLE IF NOT EXISTS user_login_failures (
			user_id INTEGER NOT NULL,
			failed_at INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_login_failures_window ON user_login_failures(user_id, failed_at)`,
		`CREATE TABLE IF NOT EXISTS user_account_locks (
			user_id INTEGER PRIMARY KEY,
			locked_until INTEGER NOT NULL,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS security_allowlist (
			cidr VARCHAR(128) NOT NULL UNIQUE,
			description VARCHAR(512) NOT NULL,
			added_at INTEGER NOT NULL,
			added_by VARCHAR(255) NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS password_resets (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_password_resets_expires ON password_resets(expires_at)`,
		`CREATE TABLE IF NOT EXISTS email_verifications (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			email TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			verified_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_email_verifications_expires ON email_verifications(expires_at)`,
		`CREATE TABLE IF NOT EXISTS user_email_preferences (
			user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			notification_email TEXT NOT NULL DEFAULT '',
			notification_verified INTEGER NOT NULL DEFAULT 0,
			use_account_email INTEGER NOT NULL DEFAULT 1,
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS user_email_change_tokens (
			token_hash TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			email TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,
		`CREATE TABLE IF NOT EXISTS user_activations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			token_hash TEXT NOT NULL UNIQUE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activations_expires ON user_activations(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activations_user ON user_activations(user_id)`,
		`CREATE TABLE IF NOT EXISTS user_consents (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			category TEXT NOT NULL CHECK (category IN ('essential', 'preferences', 'analytics')),
			granted INTEGER NOT NULL CHECK (granted IN (0, 1)),
			policy_version TEXT NOT NULL,
			source TEXT NOT NULL CHECK (source IN ('account_update', 'user_import', 'web_consent')),
			occurred_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_consents_user_time ON user_consents(user_id, occurred_at)`,
		`CREATE TABLE IF NOT EXISTS user_preferences (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
			show_email INTEGER NOT NULL DEFAULT 0,
			show_activity INTEGER NOT NULL DEFAULT 1,
			show_orgs INTEGER NOT NULL DEFAULT 1,
			searchable INTEGER NOT NULL DEFAULT 1,
			theme TEXT NOT NULL DEFAULT 'dark',
			font_size TEXT NOT NULL DEFAULT 'medium',
			reduce_motion INTEGER NOT NULL DEFAULT 0,
			date_format TEXT NOT NULL DEFAULT 'auto',
			time_format TEXT NOT NULL DEFAULT 'auto',
			notifications TEXT NOT NULL DEFAULT '{}',
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
		)`,
		`CREATE TABLE IF NOT EXISTS admins (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password TEXT NOT NULL,
			password_changed_at INTEGER NOT NULL DEFAULT 0,
			must_change_password INTEGER NOT NULL DEFAULT 0,
			email TEXT,
			role TEXT NOT NULL DEFAULT 'admin',
			enabled INTEGER NOT NULL DEFAULT 1,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			updated_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			last_login INTEGER,
			failed_attempts INTEGER NOT NULL DEFAULT 0,
			locked_until INTEGER,
			source TEXT NOT NULL DEFAULT 'local',
			external_id TEXT,
			groups TEXT,
			last_sync INTEGER
		)`,

		`CREATE TABLE IF NOT EXISTS reauth_proofs (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			binding TEXT NOT NULL,
			expires_at INTEGER NOT NULL,
			used_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_reauth_proofs_user ON reauth_proofs(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_reauth_proofs_expiry ON reauth_proofs(expires_at)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_admins_username ON admins(username)`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_type TEXT NOT NULL,
			owner_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			token_hash TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'global',
			agent_id TEXT,
			expires_at INTEGER,
			last_used_at INTEGER,
			created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
			UNIQUE(owner_type, owner_id, name)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id)`,
		`CREATE TABLE IF NOT EXISTS managed_agents (
			id TEXT PRIMARY KEY,
			owner_type TEXT NOT NULL,
			owner_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			hostname TEXT NOT NULL,
			os TEXT NOT NULL,
			arch TEXT NOT NULL,
			version TEXT NOT NULL,
			tags TEXT NOT NULL DEFAULT '[]',
			labels TEXT NOT NULL DEFAULT '{}',
			health_json TEXT NOT NULL DEFAULT '{}',
			status TEXT NOT NULL DEFAULT 'offline',
			ip_address TEXT NOT NULL DEFAULT '',
			uptime_seconds INTEGER NOT NULL DEFAULT 0,
			interval_seconds INTEGER NOT NULL DEFAULT 30,
			connected_at INTEGER,
			created_at INTEGER NOT NULL,
			last_seen INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			UNIQUE(owner_type, owner_id, hostname)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_managed_agents_owner ON managed_agents(owner_type, owner_id)`,
		`CREATE TABLE IF NOT EXISTS managed_agent_metrics (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			agent_id TEXT NOT NULL,
			collected_at INTEGER NOT NULL,
			metrics_json TEXT NOT NULL,
			recorded_at TEXT,
			custom_metrics TEXT,
			FOREIGN KEY(agent_id) REFERENCES managed_agents(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_managed_agent_metrics_time ON managed_agent_metrics(agent_id, collected_at)`,
		`INSERT OR IGNORE INTO admins (username, password, email, role, enabled, created_at, updated_at, source)
			SELECT username, password_hash, email, 'admin', 1, CAST(strftime('%s', created_at) AS INTEGER), CAST(strftime('%s', created_at) AS INTEGER), 'local'
			FROM users WHERE is_admin = 1 ORDER BY id`,
		`UPDATE users SET is_admin = 0 WHERE is_admin <> 0`,

		// Projects table
		`CREATE TABLE IF NOT EXISTS projects (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			repository_url TEXT NOT NULL,
			branch TEXT DEFAULT 'main',
			pipeline_config TEXT,
			auto_detect INTEGER DEFAULT 1,
			storage_connection_id TEXT NOT NULL DEFAULT '',
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id),
			UNIQUE(user_id, name)
		)`,

		// Builds table
		`CREATE TABLE IF NOT EXISTS builds (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			project_id INTEGER NOT NULL,
			build_number INTEGER NOT NULL,
			status TEXT,
			trigger TEXT,
			commit_sha TEXT,
			commit_message TEXT,
			commit_author TEXT,
			branch TEXT,
			repository_url TEXT,
			container_image TEXT,
			started_at DATETIME,
			finished_at DATETIME,
			log_path TEXT,
			artifacts TEXT,
			failure_reason TEXT NOT NULL DEFAULT '',
			FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
			UNIQUE(project_id, build_number)
		)`,

		// Artifacts table
		`CREATE TABLE IF NOT EXISTS artifacts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			build_id INTEGER NOT NULL,
			name TEXT NOT NULL,
			path TEXT NOT NULL,
			size INTEGER NOT NULL,
			content_type TEXT,
			hash TEXT NOT NULL,
			storage_type TEXT NOT NULL,
			storage_path TEXT NOT NULL,
			storage_connection_id TEXT NOT NULL DEFAULT '',
			storage_state TEXT NOT NULL DEFAULT 'ready',
			compressed INTEGER DEFAULT 0,
			expires_at DATETIME,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (build_id) REFERENCES builds(id)
		)`,

		// Server settings table
		`CREATE TABLE IF NOT EXISTS server_settings (
			key TEXT PRIMARY KEY,
			value TEXT,
			type TEXT,
			category TEXT,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS server_request_hours (
			hour_start INTEGER PRIMARY KEY,
			request_count INTEGER NOT NULL DEFAULT 0
		)`,

		// Cloud accounts table
		`CREATE TABLE IF NOT EXISTS cloud_accounts (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			provider TEXT,
			account_name TEXT,
			credentials_encrypted TEXT,
			monthly_budget REAL,
			current_spend REAL,
			FOREIGN KEY (user_id) REFERENCES users(id),
			UNIQUE(user_id, provider, account_name)
		)`,
		`CREATE TABLE IF NOT EXISTS user_budgets (
			user_id INTEGER NOT NULL,
			provider TEXT NOT NULL DEFAULT '',
			monthly_budget REAL,
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY(user_id, provider),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,

		// User nodes table
		`CREATE TABLE IF NOT EXISTS user_nodes (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			name TEXT,
			connection_type TEXT,
			connection_details_encrypted TEXT,
			architecture TEXT,
			exclusive INTEGER DEFAULT 1,
			FOREIGN KEY (user_id) REFERENCES users(id),
			UNIQUE(user_id, name)
		)`,

		// Audit log table
		`CREATE TABLE IF NOT EXISTS audit_log (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
			user_id INTEGER NOT NULL,
			username TEXT NOT NULL,
			action TEXT NOT NULL,
			category TEXT NOT NULL DEFAULT 'other',
			severity TEXT NOT NULL DEFAULT 'info',
			actor_type TEXT NOT NULL DEFAULT 'system',
			actor_id TEXT,
			resource TEXT NOT NULL,
			resource_id INTEGER,
			details TEXT,
			ip_address TEXT,
			user_agent TEXT,
			success INTEGER DEFAULT 1,
			error TEXT
		)`,

		// Build security reports table
		`CREATE TABLE IF NOT EXISTS build_security_reports (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			build_id INTEGER NOT NULL,
			scan_type TEXT,
			tool TEXT,
			critical_count INTEGER DEFAULT 0,
			high_count INTEGER DEFAULT 0,
			medium_count INTEGER DEFAULT 0,
			low_count INTEGER DEFAULT 0,
			info_count INTEGER DEFAULT 0,
			total_count INTEGER DEFAULT 0,
			passed BOOLEAN DEFAULT FALSE,
			details TEXT,
			raw_output TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (build_id) REFERENCES builds(id) ON DELETE CASCADE
		)`,

		// Notification configs table
		`CREATE TABLE IF NOT EXISTS notification_configs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			project_id INTEGER,
			name TEXT NOT NULL,
			type TEXT NOT NULL,
			enabled BOOLEAN DEFAULT TRUE,
			config TEXT NOT NULL,
			events TEXT NOT NULL,
			filter TEXT,
			template TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
		)`,

		// Notification logs table
		`CREATE TABLE IF NOT EXISTS notification_logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			config_id INTEGER NOT NULL,
			build_id INTEGER NOT NULL,
			event TEXT NOT NULL,
			success BOOLEAN DEFAULT FALSE,
			error TEXT,
			sent_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			duration INTEGER DEFAULT 0,
			FOREIGN KEY (config_id) REFERENCES notification_configs(id) ON DELETE CASCADE,
			FOREIGN KEY (build_id) REFERENCES builds(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS user_notifications (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			type TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			read_at DATETIME,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON user_notifications(user_id, created_at DESC, id DESC)`,
		`CREATE TABLE IF NOT EXISTS admin_notifications (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
			type TEXT NOT NULL,
			title TEXT NOT NULL,
			message TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			read_at DATETIME,
			created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC, id DESC)`,
		`CREATE TABLE IF NOT EXISTS admin_notification_preferences (
			admin_id INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
			preferences TEXT NOT NULL DEFAULT '{}',
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS admin_ui_preferences (
			admin_id INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
			preferences TEXT NOT NULL DEFAULT '{}',
			updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS privacy_requests (
			id TEXT PRIMARY KEY,
			kind TEXT NOT NULL CHECK (kind IN ('export', 'delete')),
			user_id INTEGER,
			subject_ref TEXT NOT NULL,
			status TEXT NOT NULL CHECK (status IN ('queued', 'processing', 'ready', 'completed', 'failed', 'cancelled', 'expired')),
			active_key TEXT NOT NULL UNIQUE,
			attempts INTEGER NOT NULL DEFAULT 0,
			claimed_at INTEGER,
			claimed_by TEXT,
			error_code TEXT,
			file_path TEXT,
			file_size INTEGER,
			run_after INTEGER NOT NULL,
			status_hash TEXT,
			status_expires_at INTEGER,
			status_used_at INTEGER,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL,
			finished_at INTEGER
		)`,
		`CREATE INDEX IF NOT EXISTS idx_privacy_requests_user ON privacy_requests(user_id, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_privacy_requests_claim ON privacy_requests(status, run_after)`,
		`CREATE TABLE IF NOT EXISTS privacy_subjects (
			subject_ref TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL UNIQUE,
			created_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS privacy_cleanup_outbox (
			id TEXT PRIMARY KEY,
			request_id TEXT NOT NULL,
			subject_ref TEXT NOT NULL,
			target_kind TEXT NOT NULL CHECK (target_kind IN ('database', 'file', 'provider')),
			target TEXT NOT NULL,
			action TEXT NOT NULL,
			reference_enc TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_at INTEGER NOT NULL,
			last_error_code TEXT,
			created_at INTEGER NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_due ON privacy_cleanup_outbox(next_attempt_at)`,
		`CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_request ON privacy_cleanup_outbox(request_id)`,
		`CREATE TABLE IF NOT EXISTS user_avatar_settings (
			user_id INTEGER PRIMARY KEY,
			avatar_type VARCHAR(16) NOT NULL DEFAULT 'gravatar',
			avatar_url TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL DEFAULT 0,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,

		// User credentials table
		`CREATE TABLE IF NOT EXISTS user_credentials (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			credential_type TEXT NOT NULL,
			name TEXT NOT NULL,
			public_key TEXT,
			private_key_encrypted TEXT,
			fingerprint TEXT,
			metadata TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			expires_at DATETIME,
			is_default BOOLEAN DEFAULT FALSE,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,

		// Project credentials table
		`CREATE TABLE IF NOT EXISTS project_credentials (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			project_id INTEGER NOT NULL,
			user_id INTEGER NOT NULL,
			credential_type TEXT NOT NULL,
			name TEXT NOT NULL,
			description TEXT,
			value_encrypted TEXT NOT NULL,
			metadata TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			expires_at DATETIME,
			last_used_at DATETIME,
			FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,

		// Create indices for performance
		`CREATE INDEX IF NOT EXISTS idx_builds_project_id ON builds(project_id)`,
		`CREATE INDEX IF NOT EXISTS idx_builds_status ON builds(status)`,
		`CREATE INDEX IF NOT EXISTS idx_projects_user_id ON projects(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_log_user_id ON audit_log(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_log_timestamp ON audit_log(timestamp)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_log_action ON audit_log(action)`,
		`CREATE INDEX IF NOT EXISTS idx_audit_log_resource ON audit_log(resource)`,
		`CREATE INDEX IF NOT EXISTS idx_notification_configs_user_id ON notification_configs(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_notification_configs_project_id ON notification_configs(project_id)`,
		`CREATE INDEX IF NOT EXISTS idx_notification_logs_build_id ON notification_logs(build_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_credentials_user_id ON user_credentials(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_user_credentials_type ON user_credentials(credential_type)`,
		`CREATE INDEX IF NOT EXISTS idx_project_credentials_project_id ON project_credentials(project_id)`,
		`CREATE INDEX IF NOT EXISTS idx_project_credentials_user_id ON project_credentials(user_id)`,
		`CREATE TABLE IF NOT EXISTS learned_origins (host TEXT PRIMARY KEY, scheme TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https')), first_seen INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), observed_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')), source TEXT NOT NULL DEFAULT 'trusted_proxy')`,
		`CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)`,
		`CREATE TABLE IF NOT EXISTS user_activity (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			user_id INTEGER NOT NULL,
			event_type TEXT NOT NULL,
			created_at INTEGER NOT NULL,
			result TEXT NOT NULL,
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS user_api_daily_counts (
			user_id INTEGER NOT NULL,
			activity_date DATE NOT NULL,
			request_count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY(user_id, activity_date),
			FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
		)`,
	}

	// Execute migrations
	for _, migration := range migrations {
		if attached {
			migration, err = routeSQLiteMigration(migration)
			if err != nil {
				return fmt.Errorf("route migration: %w", err)
			}
		}
		if _, err := db.ExecContext(ctx, migration); err != nil {
			return fmt.Errorf("migration failed: %w\nSQL: %s", err, migration)
		}
	}
	if err := migrateLegacyAllowlist(ctx, db, "sqlite"); err != nil {
		return fmt.Errorf("migrate legacy allowlist: %w", err)
	}
	if err := ensureSQLiteUserActivityTimestamp(ctx, db, attached); err != nil {
		return fmt.Errorf("ensure user activity timestamp: %w", err)
	}
	if err := ensureSessionSchema(ctx, db, "sqlite"); err != nil {
		return fmt.Errorf("ensure session token storage: %w", err)
	}
	if err := migrateSQLiteAppSecrets(ctx, db); err != nil {
		return fmt.Errorf("migrate application secrets: %w", err)
	}
	if err := ensureLearnedOriginScheme(ctx, db); err != nil {
		return fmt.Errorf("ensure learned origin scheme column: %w", err)
	}
	if err := ensureMFASchema(ctx, db, "sqlite"); err != nil {
		return err
	}
	if err := ensureBuildColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure build columns: %w", err)
	}
	if err := ensureStorageBindingColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure storage binding columns: %w", err)
	}
	if err := ensureSecurityThanksColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure security acknowledgment columns: %w", err)
	}
	if err := ensureSQLiteResearcherLanguage(ctx, db); err != nil {
		return fmt.Errorf("ensure security report researcher language: %w", err)
	}
	if err := ensureAuditColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure audit columns: %w", err)
	}
	if attached {
		if err := removeSQLiteAuditUserForeignKey(ctx, db); err != nil {
			return fmt.Errorf("remove audit subject foreign key: %w", err)
		}
	}
	if err := ensureUserActivationColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure user activation columns: %w", err)
	}
	if err := ensureExternalIdentityColumns(ctx, db, "sqlite"); err != nil {
		return fmt.Errorf("ensure external identity columns: %w", err)
	}
	if err := ensureUserModerationColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure user moderation columns: %w", err)
	}
	if err := ensureUserSettingsColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure user settings columns: %w", err)
	}
	if err := migrateUserSettings(ctx, db); err != nil {
		return fmt.Errorf("migrate user settings: %w", err)
	}
	if err := ensurePasswordLifecycleColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure password lifecycle columns: %w", err)
	}
	if err := ensureManagedAgentTelemetryColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure managed agent telemetry columns: %w", err)
	}
	if err := ensureAgentMetricCustomColumn(ctx, db); err != nil {
		return fmt.Errorf("ensure agent metric custom column: %w", err)
	}
	indexExistsQuery := "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?"
	indexCreateQuery := "CREATE UNIQUE INDEX idx_managed_agents_owner_name ON managed_agents(owner_type, owner_id, LOWER(name))"
	if attached {
		indexExistsQuery = "SELECT COUNT(*) FROM users.sqlite_master WHERE type = 'index' AND name = ?"
		indexCreateQuery = `CREATE UNIQUE INDEX users."idx_managed_agents_owner_name" ON managed_agents(owner_type, owner_id, LOWER(name))`
	}
	if err := ensureManagedAgentNameIndex(ctx, db, "sqlite",
		"UPDATE managed_agents SET name = ? WHERE id = ?",
		indexExistsQuery,
		indexCreateQuery); err != nil {
		return fmt.Errorf("ensure managed agent owner name uniqueness: %w", err)
	}
	if err := ensureRoleCatalogueSchema(ctx, db, "sqlite"); err != nil {
		return fmt.Errorf("ensure regular-user role catalogue: %w", err)
	}
	if attached {
		if _, err := db.ExecContext(ctx, "PRAGMA foreign_keys = ON"); err != nil {
			return fmt.Errorf("enable SQLite foreign keys: %w", err)
		}
		foreignKeysDisabled = false
		if err := checkSQLiteForeignKeys(ctx, db, "main"); err != nil {
			return err
		}
		if err := checkSQLiteForeignKeys(ctx, db, "users"); err != nil {
			return err
		}
		if err := ValidateSQLiteOwnershipRegistry(ctx, db); err != nil {
			return fmt.Errorf("validate split SQLite ownership: %w", err)
		}
	}

	return nil
}

var (
	sqliteCreateTablePrefix = regexp.MustCompile(`(?i)^(\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?)([A-Za-z_][A-Za-z0-9_]*)`)
	sqliteCreateIndexPrefix = regexp.MustCompile(`(?i)^(\s*CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s+ON\s+)([A-Za-z_][A-Za-z0-9_]*)`)
)

func ensureSQLiteUserActivityTimestamp(ctx context.Context, db *sql.DB, attached bool) error {
	schema := ""
	if attached {
		schema = "users."
	}
	rows, err := db.QueryContext(ctx, `PRAGMA `+schema+`table_info(user_activity)`)
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var index, notNull, primaryKey int
		var name, columnType string
		var defaultValue any
		if err := rows.Scan(&index, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !columns["created_at"] {
		if _, err := db.ExecContext(ctx, `ALTER TABLE `+schema+`user_activity ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0`); err != nil {
			return err
		}
	}
	if columns["occurred_at"] {
		if _, err := db.ExecContext(ctx, `UPDATE `+schema+`user_activity SET created_at = occurred_at WHERE created_at = 0`); err != nil {
			return err
		}
		index := "idx_user_activity_user_type_time"
		if attached {
			index = "users." + index
		}
		if _, err := db.ExecContext(ctx, `DROP INDEX IF EXISTS `+index); err != nil {
			return err
		}
	}
	createIndex := `CREATE INDEX IF NOT EXISTS idx_user_activity_user ON user_activity(user_id, event_type, created_at DESC)`
	if attached {
		createIndex = `CREATE INDEX IF NOT EXISTS users.idx_user_activity_user ON user_activity(user_id, event_type, created_at DESC)`
	}
	if _, err := db.ExecContext(ctx, createIndex); err != nil {
		return err
	}
	return nil
}

func routeSQLiteMigration(migration string) (string, error) {
	if match := sqliteCreateTablePrefix.FindStringSubmatchIndex(migration); match != nil {
		table := migration[match[4]:match[5]]
		if registration, ok := ownershipRegistrations[table]; ok && registration.Database == UsersDatabase {
			return migration[:match[4]] + `users."` + table + `"` + migration[match[5]:], nil
		}
		return migration, nil
	}
	if match := sqliteCreateIndexPrefix.FindStringSubmatchIndex(migration); match != nil {
		table := migration[match[8]:match[9]]
		if registration, ok := ownershipRegistrations[table]; ok && registration.Database == UsersDatabase {
			index := migration[match[4]:match[5]]
			return migration[:match[4]] + `users."` + index + `"` + migration[match[5]:], nil
		}
	}
	return migration, nil
}

func ensureLearnedOriginScheme(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(learned_origins)`)
	if err != nil {
		return err
	}
	found := false
	for rows.Next() {
		var index int
		var name, columnType string
		var notNull, primaryKey int
		var defaultValue any
		if err := rows.Scan(&index, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "scheme" {
			found = true
		}
	}
	rowsErr := rows.Err()
	closeErr := rows.Close()
	if rowsErr != nil {
		return rowsErr
	}
	if closeErr != nil {
		return closeErr
	}
	if found {
		return nil
	}
	_, err = db.ExecContext(ctx, `ALTER TABLE learned_origins ADD COLUMN scheme TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https'))`)
	return err
}

func ensureStorageBindingColumns(ctx context.Context, db *sql.DB) error {
	for table := range map[string]struct{}{"projects": {}, "artifacts": {}} {
		rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
		if err != nil {
			return err
		}
		found := false
		stateFound := false
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				return err
			}
			if name == "storage_connection_id" {
				found = true
			}
			if name == "storage_state" {
				stateFound = true
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if !found {
			if _, err := db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN storage_connection_id TEXT NOT NULL DEFAULT ''"); err != nil {
				return err
			}
		}
		if table == "artifacts" && !stateFound {
			if _, err := db.ExecContext(ctx, "ALTER TABLE artifacts ADD COLUMN storage_state TEXT NOT NULL DEFAULT 'ready'"); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureManagedAgentTelemetryColumns(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(managed_agents)")
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{
		{"ip_address", "TEXT NOT NULL DEFAULT ''"},
		{"uptime_seconds", "INTEGER NOT NULL DEFAULT 0"},
		{"interval_seconds", "INTEGER NOT NULL DEFAULT 30"},
		{"connected_at", "INTEGER"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE managed_agents ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	return nil
}

func ensureAgentMetricCustomColumn(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(managed_agent_metrics)")
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for _, column := range []struct{ name, definition string }{{"recorded_at", "TEXT"}, {"custom_metrics", "TEXT"}} {
		if columns[column.name] {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE managed_agent_metrics ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	return nil
}

func ensureUserActivationColumns(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(users)")
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if !columns["password_changed_at"] {
		if _, err := db.ExecContext(ctx, "ALTER TABLE users ADD COLUMN password_changed_at INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
	}
	if !columns["role"] {
		_, err = db.ExecContext(ctx, "ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
	}
	return err
}

func ensureUserModerationColumns(ctx context.Context, db *sql.DB) error {
	schema, exists, err := sqliteTableSchema(ctx, db, "users")
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("users table is unavailable")
	}
	table := "users"
	if schema != "main" {
		table = schema + ".users"
	}
	rows, err := db.QueryContext(ctx, "PRAGMA "+schema+".table_info(users)")
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for name, definition := range map[string]string{
		"account_status":  "TEXT NOT NULL DEFAULT 'active'",
		"verified":        "INTEGER NOT NULL DEFAULT 0",
		"last_login":      "INTEGER",
		"failed_attempts": "INTEGER NOT NULL DEFAULT 0",
		"locked_until":    "INTEGER",
		"deleted_at":      "INTEGER",
		"purge_after":     "INTEGER",
	} {
		if !columns[name] {
			if _, err := db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+name+" "+definition); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensureUserSettingsColumns(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(users)")
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	for name, definition := range map[string]string{
		"display_name":       "TEXT",
		"bio":                "TEXT",
		"location":           "TEXT",
		"website":            "TEXT",
		"timezone":           "TEXT",
		"visibility":         "TEXT NOT NULL DEFAULT 'public'",
		"org_visibility":     "INTEGER NOT NULL DEFAULT 1",
		"profile_updated_at": "INTEGER NOT NULL DEFAULT 0",
	} {
		if !columns[name] {
			if _, err := db.ExecContext(ctx, "ALTER TABLE users ADD COLUMN "+name+" "+definition); err != nil {
				return err
			}
		}
	}
	return nil
}

func ensurePasswordLifecycleColumns(ctx context.Context, db *sql.DB) error {
	for table, additions := range map[string][]string{
		"users":  {"must_change_password INTEGER NOT NULL DEFAULT 0"},
		"admins": {"password_changed_at INTEGER NOT NULL DEFAULT 0", "must_change_password INTEGER NOT NULL DEFAULT 0"},
	} {
		rows, err := db.QueryContext(ctx, "PRAGMA table_info("+table+")")
		if err != nil {
			return err
		}
		columns := make(map[string]bool)
		for rows.Next() {
			var cid, notNull, primaryKey int
			var name, columnType string
			var defaultValue sql.NullString
			if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
				_ = rows.Close()
				return err
			}
			columns[name] = true
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, addition := range additions {
			name := strings.Fields(addition)[0]
			if !columns[name] {
				if _, err := db.ExecContext(ctx, "ALTER TABLE "+table+" ADD COLUMN "+addition); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func ensureAuditColumns(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(audit_log)")
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	if err := rows.Close(); err != nil {
		return err
	}
	needsBackfill := !columns["category"] || !columns["severity"] || !columns["actor_type"] || !columns["actor_id"]
	for _, column := range []struct{ name, definition string }{
		{"category", "TEXT NOT NULL DEFAULT 'other'"},
		{"severity", "TEXT NOT NULL DEFAULT 'info'"},
		{"actor_type", "TEXT NOT NULL DEFAULT 'system'"},
		{"actor_id", "TEXT"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE audit_log ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	if !needsBackfill {
		return nil
	}
	_, err = db.ExecContext(ctx, `UPDATE audit_log SET
		category = CASE
			WHEN action LIKE '%login%' OR action LIKE '%logout%' OR action = 'user.register' THEN 'authentication'
			WHEN action LIKE 'settings.%' OR action LIKE 'admin.settings%' THEN 'configuration'
			WHEN action LIKE 'security.%' THEN 'security'
			WHEN action LIKE 'admin.%' THEN 'admin'
			WHEN action LIKE 'user.%' THEN 'user'
			WHEN action LIKE 'org.%' THEN 'org'
			WHEN action LIKE 'project.%' THEN 'project'
			WHEN action LIKE 'build.%' THEN 'build'
			WHEN action LIKE 'credential.%' THEN 'credential'
			WHEN action LIKE 'node.%' THEN 'node'
			ELSE 'other' END,
		severity = CASE WHEN success THEN 'info' ELSE 'warn' END,
		actor_type = CASE
			WHEN user_id > 0 THEN 'owner'
			WHEN username = 'anonymous' THEN 'anonymous'
			WHEN username IN ('system', 'scheduler', 'server') OR username = '' THEN 'system'
			ELSE 'operator' END,
		actor_id = CASE
			WHEN user_id > 0 THEN CAST(user_id AS TEXT)
			WHEN username NOT IN ('system', 'scheduler', 'server', 'anonymous', '') THEN username
			ELSE NULL END
		WHERE category = 'other' OR severity = 'info' OR (actor_type = 'system' AND actor_id IS NULL)`)
	return err
}

// ensureBuildColumns adds build metadata columns to databases created by older
// releases. SQLite's ALTER TABLE support does not provide ADD COLUMN IF NOT
// EXISTS, so inspect the current schema before applying each additive change.
func ensureBuildColumns(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(builds)")
	if err != nil {
		return fmt.Errorf("read builds schema: %w", err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan builds schema: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read builds schema rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close builds schema rows: %w", err)
	}

	for _, column := range []struct {
		name       string
		definition string
	}{
		{name: "commit_message", definition: "TEXT"},
		{name: "commit_author", definition: "TEXT"},
		{name: "branch", definition: "TEXT"},
		{name: "repository_url", definition: "TEXT"},
		{name: "container_image", definition: "TEXT"},
		{name: "failure_reason", definition: "TEXT NOT NULL DEFAULT ''"},
	} {
		if columns[column.name] {
			continue
		}
		statement := fmt.Sprintf("ALTER TABLE builds ADD COLUMN %s %s", column.name, column.definition)
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("add %s: %w", column.name, err)
		}
	}
	return nil
}

func ensureSecurityThanksColumns(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA table_info(security_thanks)")
	if err != nil {
		return fmt.Errorf("read security_thanks schema: %w", err)
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan security_thanks schema: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("read security_thanks schema rows: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close security_thanks schema rows: %w", err)
	}
	for _, column := range []struct{ name, definition string }{
		{name: "handle", definition: "VARCHAR(120)"},
		{name: "visible", definition: "BOOLEAN NOT NULL DEFAULT TRUE"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := db.ExecContext(ctx, "ALTER TABLE security_thanks ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return fmt.Errorf("add %s: %w", column.name, err)
		}
	}
	return nil
}

func ensureSQLiteResearcherLanguage(ctx context.Context, db *sql.DB) error {
	var exists int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('security_reports') WHERE name = 'researcher_language'`).Scan(&exists); err != nil {
		return fmt.Errorf("inspect security report schema: %w", err)
	}
	if exists != 0 {
		return nil
	}
	if _, err := db.ExecContext(ctx, `ALTER TABLE security_reports ADD COLUMN researcher_language VARCHAR(255) NOT NULL DEFAULT 'en'`); err != nil {
		return fmt.Errorf("add security report researcher language: %w", err)
	}
	return nil
}

// GetType returns the database type
func (d *SQLiteDriver) GetType() string {
	return "sqlite"
}
