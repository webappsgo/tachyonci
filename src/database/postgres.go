package database

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// PostgresDriver implements the Driver interface for PostgreSQL
type PostgresDriver struct {
	CAPool            *x509.CertPool
	ClientCertificate *tls.Certificate
	SSLMode           string
}

// Connect establishes a connection to PostgreSQL
func (d *PostgresDriver) Connect(dsn string) (*sql.DB, error) {
	if d.CAPool != nil || d.ClientCertificate != nil {
		cfg, err := configurePostgresTLS(dsn, d.CAPool, d.SSLMode, d.ClientCertificate)
		if err != nil {
			return nil, err
		}
		return stdlib.OpenDB(*cfg), nil
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open PostgreSQL database: %w", err)
	}

	return db, nil
}

func configurePostgresTLS(dsn string, pool *x509.CertPool, mode string, clientCertificate ...*tls.Certificate) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse PostgreSQL connection settings: %w", err)
	}
	if mode == "disable" {
		return nil, fmt.Errorf("db.ssl_ca cannot be used with db.sslmode=disable")
	}
	if mode == "" {
		mode = "verify-full"
	}
	if len(cfg.Fallbacks) == 0 {
		tlsConfig := cfg.TLSConfig
		if tlsConfig == nil {
			tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsConfig = tlsConfig.Clone()
		}
		tlsConfig.RootCAs = pool
		tlsConfig.ServerName = cfg.Host
		if len(clientCertificate) > 0 && clientCertificate[0] != nil {
			tlsConfig.Certificates = []tls.Certificate{*clientCertificate[0]}
		}
		switch mode {
		case "require", "verify-ca":
			tlsConfig.InsecureSkipVerify = true
			tlsConfig.VerifyPeerCertificate = verifyChainWithoutHostname(pool)
		case "prefer", "allow":
			tlsConfig.InsecureSkipVerify = true
		default:
			tlsConfig.InsecureSkipVerify = false
			tlsConfig.VerifyPeerCertificate = nil
		}
		cfg.TLSConfig = tlsConfig
		return cfg, nil
	}
	fallbacks := make([]*pgconn.FallbackConfig, 0, len(cfg.Fallbacks))
	for _, fallback := range cfg.Fallbacks {
		tlsConfig := fallback.TLSConfig
		if tlsConfig == nil && (mode == "prefer" || mode == "allow") && (len(clientCertificate) == 0 || clientCertificate[0] == nil) {
			fallbacks = append(fallbacks, fallback)
			continue
		}
		if tlsConfig == nil {
			tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsConfig = tlsConfig.Clone()
		}
		tlsConfig.RootCAs = pool
		tlsConfig.ServerName = fallback.Host
		if len(clientCertificate) > 0 && clientCertificate[0] != nil {
			tlsConfig.Certificates = []tls.Certificate{*clientCertificate[0]}
		}
		switch mode {
		case "require", "verify-ca":
			tlsConfig.InsecureSkipVerify = true
			tlsConfig.VerifyPeerCertificate = verifyChainWithoutHostname(pool)
		case "prefer", "allow":
			tlsConfig.InsecureSkipVerify = true
		default:
			tlsConfig.InsecureSkipVerify = false
			tlsConfig.VerifyPeerCertificate = nil
		}
		fallbacks = append(fallbacks, &pgconn.FallbackConfig{
			Host:      fallback.Host,
			Port:      fallback.Port,
			TLSConfig: tlsConfig,
		})
	}
	if len(fallbacks) == 0 || fallbacks[0].TLSConfig == nil {
		return nil, fmt.Errorf("db.ssl_ca requires a TLS-enabled PostgreSQL network connection")
	}
	cfg.Fallbacks = fallbacks
	cfg.TLSConfig = fallbacks[0].TLSConfig
	return cfg, nil
}

// Migrate runs PostgreSQL-specific migrations
func (d *PostgresDriver) Migrate(ctx context.Context, db *sql.DB) error {
	migrations := []string{
		`CREATE TABLE IF NOT EXISTS secrets (
			"key" VARCHAR(255) PRIMARY KEY,
			value_enc TEXT NOT NULL,
			version BIGINT NOT NULL DEFAULT 1,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_by VARCHAR(255) NOT NULL DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS app_secrets (
			name VARCHAR(128) PRIMARY KEY,
			secret_value TEXT NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS srv_cluster_state (
			"key" VARCHAR(255) NOT NULL,
			node_id VARCHAR(255) NOT NULL DEFAULT '',
			"value" TEXT NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY ("key", node_id)
		)`,
		`CREATE TABLE IF NOT EXISTS srv_rate_limits (
			"key" TEXT PRIMARY KEY,
			count BIGINT NOT NULL DEFAULT 1,
			prev_count BIGINT NOT NULL DEFAULT 0,
			window_start BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM NOW())::BIGINT,
			updated_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM NOW())::BIGINT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_srv_rate_limits_window ON srv_rate_limits(window_start)`,
		`CREATE TABLE IF NOT EXISTS srv_webhook_deliveries (
			provider VARCHAR(32) NOT NULL,
			delivery_id VARCHAR(255) NOT NULL,
			received_at BIGINT NOT NULL,
			PRIMARY KEY (provider, delivery_id)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_srv_webhook_deliveries_received_at ON srv_webhook_deliveries(received_at)`,
		`CREATE TABLE IF NOT EXISTS partial_sessions (
			token_hash VARCHAR(64) PRIMARY KEY,
			account_type VARCHAR(16) NOT NULL,
			account_id BIGINT NOT NULL,
			purpose VARCHAR(32) NOT NULL,
			expires_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_partial_sessions_expires_at ON partial_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS invites (
			id BIGSERIAL PRIMARY KEY,
			code_hash VARCHAR(64) NOT NULL UNIQUE,
			kind VARCHAR(16) NOT NULL,
			role VARCHAR(64) NOT NULL,
			username VARCHAR(255) NULL,
			email VARCHAR(255) NULL,
			max_uses INTEGER NOT NULL DEFAULT 1,
			use_count INTEGER NOT NULL DEFAULT 0,
			status VARCHAR(16) NOT NULL DEFAULT 'active',
			expires_at BIGINT NULL,
			created_by BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT),
			revoked_at BIGINT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_invites_expiration ON invites(expires_at)`,
		`CREATE TABLE IF NOT EXISTS admin_sessions (id TEXT PRIMARY KEY, token_hash VARCHAR(64) NOT NULL UNIQUE, admin_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', idp_sid TEXT, idp_sub TEXT, auth_method VARCHAR(32) NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')), ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT, created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_source ON admin_sessions(source)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_idp ON admin_sessions(source, idp_sid, idp_sub)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at)`,
		`CREATE TABLE IF NOT EXISTS user_sessions (id TEXT PRIMARY KEY, token_hash VARCHAR(64) NOT NULL UNIQUE, user_id INTEGER NOT NULL, source TEXT NOT NULL DEFAULT 'local', idp_sid TEXT, idp_sub TEXT, ip_address TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL)`,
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
			body_enc BYTEA NOT NULL,
			body_alg VARCHAR(16) NOT NULL,
			contact_enc BYTEA,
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
			id SERIAL PRIMARY KEY,
			username VARCHAR(255) UNIQUE NOT NULL,
			email VARCHAR(255) UNIQUE NOT NULL,
			verified BOOLEAN NOT NULL DEFAULT FALSE,
			password_hash VARCHAR(255) NOT NULL,
			password_changed_at BIGINT NOT NULL DEFAULT 0,
			must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
			role VARCHAR(32) NOT NULL DEFAULT 'user',
			api_token_hash VARCHAR(255) UNIQUE,
			is_admin BOOLEAN DEFAULT FALSE,
			account_status VARCHAR(16) NOT NULL DEFAULT 'active',
			last_login BIGINT,
			failed_attempts INTEGER NOT NULL DEFAULT 0,
			locked_until BIGINT,
			deleted_at BIGINT,
			purge_after BIGINT,
			display_name TEXT,
			bio TEXT,
			location TEXT,
			website TEXT,
			timezone TEXT,
			visibility VARCHAR(16) NOT NULL DEFAULT 'public',
			org_visibility BOOLEAN NOT NULL DEFAULT TRUE,
			profile_updated_at BIGINT NOT NULL DEFAULT 0,
			source VARCHAR(255) NOT NULL DEFAULT 'local',
			external_id TEXT,
			"groups" TEXT,
			last_sync BIGINT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS password_history (
			id BIGSERIAL PRIMARY KEY,
			account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('admin', 'user')),
			account_id BIGINT NOT NULL,
			hash TEXT NOT NULL,
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_password_history_account ON password_history(account_kind, account_id, created_at, id)`,
		`CREATE TABLE IF NOT EXISTS user_login_failures (
			user_id INTEGER NOT NULL,
			failed_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_login_failures_window ON user_login_failures(user_id, failed_at)`,
		`CREATE TABLE IF NOT EXISTS user_account_locks (
			user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			locked_until BIGINT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS srv_security_allowlist (
			cidr VARCHAR(128) NOT NULL UNIQUE,
			description VARCHAR(512) NOT NULL,
			added_at BIGINT NOT NULL,
			added_by VARCHAR(255) NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS password_resets (
			id BIGSERIAL PRIMARY KEY,
			token_hash TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_password_resets_expires ON password_resets(expires_at)`,
		`CREATE TABLE IF NOT EXISTS email_verifications (
			id BIGSERIAL PRIMARY KEY,
			token_hash TEXT NOT NULL UNIQUE,
			user_type TEXT NOT NULL,
			user_id INTEGER NOT NULL,
			email TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			verified_at BIGINT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_email_verifications_expires ON email_verifications(expires_at)`,
		`CREATE TABLE IF NOT EXISTS user_email_preferences (
			user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			notification_email TEXT NOT NULL DEFAULT '',
			notification_verified INTEGER NOT NULL DEFAULT 0,
			use_account_email INTEGER NOT NULL DEFAULT 1,
			updated_at BIGINT NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS user_email_change_tokens (
			token_hash TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			kind TEXT NOT NULL,
			email TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT
		)`,
		`CREATE TABLE IF NOT EXISTS user_activations (
			id BIGSERIAL PRIMARY KEY,
			token_hash TEXT NOT NULL UNIQUE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activations_expires ON user_activations(expires_at)`,
		`CREATE INDEX IF NOT EXISTS idx_user_activations_user ON user_activations(user_id)`,
		`CREATE TABLE IF NOT EXISTS user_consents (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			category TEXT NOT NULL CHECK (category IN ('essential', 'preferences', 'analytics')),
			granted BOOLEAN NOT NULL,
			policy_version TEXT NOT NULL,
			source TEXT NOT NULL CHECK (source IN ('account_update', 'user_import', 'web_consent')),
			occurred_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_consents_user_time ON user_consents(user_id, occurred_at)`,
		`CREATE TABLE IF NOT EXISTS user_preferences (
			id BIGSERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
			show_email BOOLEAN NOT NULL DEFAULT FALSE,
			show_activity BOOLEAN NOT NULL DEFAULT TRUE,
			show_orgs BOOLEAN NOT NULL DEFAULT TRUE,
			searchable BOOLEAN NOT NULL DEFAULT TRUE,
			theme TEXT NOT NULL DEFAULT 'dark',
			font_size TEXT NOT NULL DEFAULT 'medium',
			reduce_motion BOOLEAN NOT NULL DEFAULT FALSE,
			date_format TEXT NOT NULL DEFAULT 'auto',
			time_format TEXT NOT NULL DEFAULT 'auto',
			notifications TEXT NOT NULL DEFAULT '{}',
			created_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT,
			updated_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT
		)`,
		`CREATE TABLE IF NOT EXISTS admins (
			id SERIAL PRIMARY KEY,
			username VARCHAR(255) NOT NULL UNIQUE,
			password TEXT NOT NULL,
			password_changed_at BIGINT NOT NULL DEFAULT 0,
			must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
			email VARCHAR(255),
			role VARCHAR(32) NOT NULL DEFAULT 'admin',
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			created_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT,
			updated_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT,
			last_login BIGINT,
			failed_attempts INTEGER NOT NULL DEFAULT 0,
			locked_until BIGINT,
			source VARCHAR(255) NOT NULL DEFAULT 'local',
			external_id TEXT,
			"groups" TEXT,
			last_sync BIGINT
		)`,

		`CREATE TABLE IF NOT EXISTS usr_reauth_proofs (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			binding TEXT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_usr_reauth_proofs_user ON usr_reauth_proofs(user_id)`,
		`CREATE INDEX IF NOT EXISTS idx_usr_reauth_proofs_expiry ON usr_reauth_proofs(expires_at)`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id SERIAL PRIMARY KEY,
			owner_type VARCHAR(32) NOT NULL,
			owner_id INTEGER NOT NULL,
			name VARCHAR(255) NOT NULL,
			token_hash TEXT NOT NULL,
			token_prefix VARCHAR(8) NOT NULL,
			scope VARCHAR(32) NOT NULL DEFAULT 'global',
			agent_id TEXT,
			expires_at BIGINT,
			last_used_at BIGINT,
			created_at BIGINT NOT NULL DEFAULT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)::BIGINT,
			UNIQUE(owner_type, owner_id, name)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_hash ON tokens(token_hash)`,
		`CREATE INDEX IF NOT EXISTS idx_tokens_owner ON tokens(owner_type, owner_id)`,
		`CREATE TABLE IF NOT EXISTS managed_agents (
			id TEXT PRIMARY KEY,
			owner_type VARCHAR(32) NOT NULL,
			owner_id INTEGER NOT NULL,
			name VARCHAR(255) NOT NULL,
			hostname VARCHAR(255) NOT NULL,
			os VARCHAR(32) NOT NULL,
			arch VARCHAR(32) NOT NULL,
			version VARCHAR(128) NOT NULL,
			tags TEXT NOT NULL DEFAULT '[]',
			labels TEXT NOT NULL DEFAULT '{}',
			health_json TEXT NOT NULL DEFAULT '{}',
			status VARCHAR(32) NOT NULL DEFAULT 'offline',
			ip_address TEXT NOT NULL DEFAULT '',
			uptime_seconds BIGINT NOT NULL DEFAULT 0,
			interval_seconds BIGINT NOT NULL DEFAULT 30,
			connected_at BIGINT,
			created_at BIGINT NOT NULL,
			last_seen BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			UNIQUE(owner_type, owner_id, hostname)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_managed_agents_owner ON managed_agents(owner_type, owner_id)`,
		`CREATE TABLE IF NOT EXISTS managed_agent_metrics (
			id BIGSERIAL PRIMARY KEY,
			agent_id TEXT NOT NULL REFERENCES managed_agents(id) ON DELETE CASCADE,
			collected_at BIGINT NOT NULL,
			metrics_json TEXT NOT NULL,
			recorded_at TEXT,
			custom_metrics TEXT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_managed_agent_metrics_time ON managed_agent_metrics(agent_id, collected_at)`,
		`INSERT INTO admins (username, password, email, role, enabled, created_at, updated_at, source)
			SELECT username, password_hash, email, 'admin', TRUE, EXTRACT(EPOCH FROM created_at)::BIGINT, EXTRACT(EPOCH FROM created_at)::BIGINT, 'local'
			FROM users WHERE is_admin = TRUE ORDER BY id ON CONFLICT (username) DO NOTHING`,
		`UPDATE users SET is_admin = FALSE WHERE is_admin = TRUE`,

		// Projects table
		`CREATE TABLE IF NOT EXISTS projects (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			repository_url TEXT NOT NULL,
			branch VARCHAR(255) DEFAULT 'main',
			pipeline_config JSONB,
			auto_detect BOOLEAN DEFAULT TRUE,
			storage_connection_id TEXT NOT NULL DEFAULT '',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE(user_id, name)
		)`,

		// Builds table
		`CREATE TABLE IF NOT EXISTS builds (
			id SERIAL PRIMARY KEY,
			project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
			build_number INTEGER NOT NULL,
			status VARCHAR(50),
			trigger VARCHAR(50),
			commit_sha VARCHAR(40),
			started_at TIMESTAMP,
			finished_at TIMESTAMP,
			log_path TEXT,
			artifacts JSONB,
			failure_reason TEXT NOT NULL DEFAULT '',
			UNIQUE(project_id, build_number)
		)`,

		// Nodes table
		`CREATE TABLE IF NOT EXISTS nodes (
			id VARCHAR(63) PRIMARY KEY,
			hostname VARCHAR(255) NOT NULL,
			ip_address VARCHAR(45) NOT NULL DEFAULT '',
			public_url VARCHAR(2048) NOT NULL DEFAULT '',
			version VARCHAR(64) NOT NULL DEFAULT '',
			commit_hash VARCHAR(64) NOT NULL DEFAULT '',
			status VARCHAR(16) NOT NULL DEFAULT 'healthy',
			last_heartbeat TIMESTAMP,
			joined_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			uptime_seconds BIGINT NOT NULL DEFAULT 0,
			system_info JSONB NOT NULL DEFAULT '{}'::jsonb,
			installation_secret_version BIGINT NOT NULL DEFAULT 0,
			server_security_encryption_key_version BIGINT NOT NULL DEFAULT 0,
			cookie_signing_key_version BIGINT NOT NULL DEFAULT 0,
			csrf_token_secret_version BIGINT NOT NULL DEFAULT 0,
			learned_origins_version TIMESTAMP
		)`,

		// Cluster join tokens table
		`CREATE TABLE IF NOT EXISTS cluster_join_tokens (
			id UUID PRIMARY KEY,
			token_hash VARCHAR(64) UNIQUE NOT NULL,
			hostname VARCHAR(253) NOT NULL,
			label VARCHAR(80) NOT NULL DEFAULT '',
			created_by VARCHAR(128) NOT NULL DEFAULT '',
			created_on VARCHAR(63) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			used_at TIMESTAMP,
			used_by VARCHAR(63),
			lockout_until TIMESTAMP
		)`,

		// Artifacts table
		`CREATE TABLE IF NOT EXISTS artifacts (
			id SERIAL PRIMARY KEY,
			build_id INTEGER NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			path TEXT NOT NULL,
			size BIGINT NOT NULL,
			content_type VARCHAR(255),
			hash VARCHAR(64) NOT NULL,
			storage_type VARCHAR(50) NOT NULL,
			storage_path TEXT NOT NULL,
			storage_connection_id TEXT NOT NULL DEFAULT '',
			storage_state TEXT NOT NULL DEFAULT 'ready',
			compressed BOOLEAN DEFAULT FALSE,
			expires_at TIMESTAMP,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_build_id ON artifacts(build_id)`,
		`CREATE INDEX IF NOT EXISTS idx_hash ON artifacts(hash)`,

		// Server settings table
		`CREATE TABLE IF NOT EXISTS server_settings (
			key VARCHAR(255) PRIMARY KEY,
			value TEXT,
			type VARCHAR(50),
			category VARCHAR(50),
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS server_request_hours (
			hour_start BIGINT PRIMARY KEY,
			request_count BIGINT NOT NULL DEFAULT 0
		)`,

		// Cloud accounts table
		`CREATE TABLE IF NOT EXISTS cloud_accounts (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			provider VARCHAR(50),
			account_name VARCHAR(255),
			credentials_encrypted TEXT,
			monthly_budget DECIMAL(10,2),
			current_spend DECIMAL(10,2),
			UNIQUE(user_id, provider, account_name)
		)`,
		`CREATE TABLE IF NOT EXISTS user_budgets (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			provider VARCHAR(50) NOT NULL DEFAULT '',
			monthly_budget DECIMAL(14,2),
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY(user_id, provider)
		)`,

		// User nodes table
		`CREATE TABLE IF NOT EXISTS user_nodes (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			name VARCHAR(255),
			connection_type VARCHAR(50),
			connection_details_encrypted JSONB,
			architecture VARCHAR(50),
			exclusive BOOLEAN DEFAULT TRUE,
			UNIQUE(user_id, name)
		)`,

		// Audit log table
		`CREATE TABLE IF NOT EXISTS audit_log (
			id SERIAL PRIMARY KEY,
			timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			username VARCHAR(255) NOT NULL,
			action VARCHAR(255) NOT NULL,
			category VARCHAR(64) NOT NULL DEFAULT 'other',
			severity VARCHAR(16) NOT NULL DEFAULT 'info',
			actor_type VARCHAR(32) NOT NULL DEFAULT 'system',
			actor_id TEXT,
			resource VARCHAR(50) NOT NULL,
			resource_id INTEGER,
			details TEXT,
			ip_address INET,
			user_agent TEXT,
			success BOOLEAN DEFAULT TRUE,
			error TEXT
		)`,

		// Build security reports table
		`CREATE TABLE IF NOT EXISTS build_security_reports (
			id SERIAL PRIMARY KEY,
			build_id INTEGER NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
			scan_type VARCHAR(50),
			tool VARCHAR(255),
			critical_count INTEGER DEFAULT 0,
			high_count INTEGER DEFAULT 0,
			medium_count INTEGER DEFAULT 0,
			low_count INTEGER DEFAULT 0,
			info_count INTEGER DEFAULT 0,
			total_count INTEGER DEFAULT 0,
			passed BOOLEAN DEFAULT FALSE,
			details JSONB,
			raw_output TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Notification configs table
		`CREATE TABLE IF NOT EXISTS notification_configs (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(50) NOT NULL,
			enabled BOOLEAN DEFAULT TRUE,
			config JSONB NOT NULL,
			events JSONB NOT NULL,
			filter TEXT,
			template TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		)`,

		// Notification logs table
		`CREATE TABLE IF NOT EXISTS notification_logs (
			id SERIAL PRIMARY KEY,
			config_id INTEGER NOT NULL REFERENCES notification_configs(id) ON DELETE CASCADE,
			build_id INTEGER NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
			event VARCHAR(50) NOT NULL,
			success BOOLEAN DEFAULT FALSE,
			error TEXT,
			sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			duration INTEGER DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS user_notifications (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			type VARCHAR(32) NOT NULL,
			title VARCHAR(255) NOT NULL,
			message TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			read_at TIMESTAMP,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON user_notifications(user_id, created_at DESC, id DESC)`,
		`CREATE TABLE IF NOT EXISTS admin_notifications (
			id BIGSERIAL PRIMARY KEY,
			admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
			type VARCHAR(32) NOT NULL,
			title VARCHAR(255) NOT NULL,
			message TEXT NOT NULL DEFAULT '',
			url TEXT NOT NULL DEFAULT '',
			read_at TIMESTAMP,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC, id DESC)`,
		`CREATE TABLE IF NOT EXISTS admin_notification_preferences (
			admin_id INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
			preferences JSONB NOT NULL DEFAULT '{}'::jsonb,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS admin_ui_preferences (
			admin_id INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
			preferences JSONB NOT NULL DEFAULT '{}'::jsonb,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		)`,
		`CREATE TABLE IF NOT EXISTS usr_privacy_requests (
			id VARCHAR(36) PRIMARY KEY,
			kind VARCHAR(16) NOT NULL CHECK (kind IN ('export', 'delete')),
			user_id BIGINT,
			subject_ref VARCHAR(64) NOT NULL,
			status VARCHAR(16) NOT NULL CHECK (status IN ('queued', 'processing', 'ready', 'completed', 'failed', 'cancelled', 'expired')),
			active_key VARCHAR(128) NOT NULL UNIQUE,
			attempts INTEGER NOT NULL DEFAULT 0,
			claimed_at BIGINT,
			claimed_by VARCHAR(255),
			error_code VARCHAR(64),
			file_path TEXT,
			file_size BIGINT,
			run_after BIGINT NOT NULL,
			status_hash VARCHAR(64),
			status_expires_at BIGINT,
			status_used_at BIGINT,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			finished_at BIGINT
		)`,
		`CREATE INDEX IF NOT EXISTS idx_usr_privacy_requests_user ON usr_privacy_requests(user_id, created_at)`,
		`CREATE INDEX IF NOT EXISTS idx_usr_privacy_requests_claim ON usr_privacy_requests(status, run_after)`,
		`CREATE TABLE IF NOT EXISTS usr_privacy_subjects (
			subject_ref VARCHAR(64) PRIMARY KEY,
			user_id BIGINT NOT NULL UNIQUE,
			created_at BIGINT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS usr_privacy_cleanup_outbox (
			id VARCHAR(128) PRIMARY KEY,
			request_id VARCHAR(128) NOT NULL,
			subject_ref VARCHAR(128) NOT NULL,
			target_kind VARCHAR(16) NOT NULL CHECK (target_kind IN ('database', 'file', 'provider')),
			target VARCHAR(255) NOT NULL,
			action TEXT NOT NULL,
			reference_enc TEXT NOT NULL,
			attempts INTEGER NOT NULL DEFAULT 0,
			next_attempt_at BIGINT NOT NULL,
			last_error_code VARCHAR(64),
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_usr_privacy_cleanup_outbox_due ON usr_privacy_cleanup_outbox(next_attempt_at)`,
		`CREATE INDEX IF NOT EXISTS idx_usr_privacy_cleanup_outbox_request ON usr_privacy_cleanup_outbox(request_id)`,
		`CREATE TABLE IF NOT EXISTS user_avatar_settings (
			user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			avatar_type VARCHAR(16) NOT NULL DEFAULT 'gravatar',
			avatar_url TEXT NOT NULL DEFAULT '',
			updated_at BIGINT NOT NULL DEFAULT 0
		)`,

		// User credentials table
		`CREATE TABLE IF NOT EXISTS user_credentials (
			id SERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			credential_type VARCHAR(50) NOT NULL,
			name VARCHAR(255) NOT NULL,
			public_key TEXT,
			private_key_encrypted TEXT,
			fingerprint VARCHAR(255),
			metadata JSONB,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP,
			is_default BOOLEAN DEFAULT FALSE
		)`,

		// Project credentials table
		`CREATE TABLE IF NOT EXISTS project_credentials (
			id SERIAL PRIMARY KEY,
			project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			credential_type VARCHAR(50) NOT NULL,
			name VARCHAR(255) NOT NULL,
			description TEXT,
			value_encrypted TEXT NOT NULL,
			metadata JSONB,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP,
			last_used_at TIMESTAMP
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
		`CREATE TABLE IF NOT EXISTS learned_origins (host TEXT PRIMARY KEY, scheme VARCHAR(8) NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https')), first_seen BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), observed_at BIGINT NOT NULL DEFAULT (EXTRACT(EPOCH FROM NOW())::BIGINT), source VARCHAR(32) NOT NULL DEFAULT 'trusted_proxy')`,
		`CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at)`,
		`CREATE TABLE IF NOT EXISTS user_activity (
			id BIGSERIAL PRIMARY KEY,
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			event_type VARCHAR(32) NOT NULL,
			created_at BIGINT NOT NULL,
			result VARCHAR(16) NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS user_api_daily_counts (
			user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			activity_date DATE NOT NULL,
			request_count BIGINT NOT NULL DEFAULT 0,
			PRIMARY KEY(user_id, activity_date)
		)`,
	}
	for i, migration := range migrations {
		resolved, err := resolveRemoteTableReferences("postgres", migration)
		if err != nil {
			return fmt.Errorf("resolve PostgreSQL migration table names: %w", err)
		}
		migrations[i] = resolved
	}

	// Execute migrations
	for _, migration := range migrations {
		if _, err := execRemoteSchema(ctx, db, "postgres", migration); err != nil {
			return fmt.Errorf("migration failed: %w\nSQL: %s", err, migration)
		}
	}
	if err := migrateLegacyAllowlist(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("migrate legacy allowlist: %w", err)
	}
	if err := ensureRemoteUserActivitySchema(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("ensure user activity schema: %w", err)
	}
	if err := ensureRoleCatalogueSchema(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("ensure regular-user role catalogue: %w", err)
	}
	if err := ensureSessionSchema(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("ensure session token storage: %w", err)
	}
	if err := ensureRemoteNodeColumns(ctx, db, "postgres"); err != nil {
		return err
	}
	if err := ensureRemoteJoinTokenColumns(ctx, db, "postgres"); err != nil {
		return err
	}
	if err := migrateLegacyNodeTokens(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("migrate legacy cluster join tokens: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE learned_origins ADD COLUMN IF NOT EXISTS scheme VARCHAR(8) NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https'))`); err != nil {
		return fmt.Errorf("ensure learned origin scheme column: %w", err)
	}
	if err := ensureMFASchema(ctx, db, "postgres"); err != nil {
		return err
	}
	if err := ensureRemoteAppSecretSchema(ctx, db, "postgres"); err != nil {
		return err
	}
	if err := migrateClusterStateSchema(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("migrate cluster state schema: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE security_reports ADD COLUMN IF NOT EXISTS researcher_language VARCHAR(255) NOT NULL DEFAULT 'en'`); err != nil {
		return fmt.Errorf("ensure security report researcher language: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE builds ADD COLUMN IF NOT EXISTS failure_reason TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("ensure build failure reason column: %w", err)
	}
	for _, table := range []string{"projects", "artifacts"} {
		if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE `+table+` ADD COLUMN IF NOT EXISTS storage_connection_id TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("ensure %s storage connection column: %w", table, err)
		}
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS storage_state TEXT NOT NULL DEFAULT 'ready'`); err != nil {
		return fmt.Errorf("ensure artifact storage state column: %w", err)
	}
	if err := ensurePostgresAuditColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure audit columns: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE security_thanks ADD COLUMN IF NOT EXISTS handle VARCHAR(120)`); err != nil {
		return fmt.Errorf("ensure security acknowledgment handle column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE security_thanks ADD COLUMN IF NOT EXISTS visible BOOLEAN NOT NULL DEFAULT TRUE`); err != nil {
		return fmt.Errorf("ensure security acknowledgment visibility column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE users ADD COLUMN IF NOT EXISTS password_changed_at BIGINT NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("ensure user activation columns: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE users ADD COLUMN IF NOT EXISTS role VARCHAR(32) NOT NULL DEFAULT 'user'`); err != nil {
		return fmt.Errorf("ensure user role column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		return fmt.Errorf("ensure user password lifecycle column: %w", err)
	}
	if err := ensureExternalIdentityColumns(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("ensure external identity columns: %w", err)
	}
	for _, column := range []string{
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS account_status VARCHAR(16) NOT NULL DEFAULT 'active'`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS deleted_at BIGINT`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS purge_after BIGINT`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS display_name TEXT`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS bio TEXT`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS location TEXT`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS website TEXT`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS timezone TEXT`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS visibility VARCHAR(16) NOT NULL DEFAULT 'public'`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS org_visibility BOOLEAN NOT NULL DEFAULT TRUE`,
		`ALTER TABLE users ADD COLUMN IF NOT EXISTS profile_updated_at BIGINT NOT NULL DEFAULT 0`,
	} {
		if _, err := execRemoteSchema(ctx, db, "postgres", column); err != nil {
			return fmt.Errorf("ensure user moderation column: %w", err)
		}
	}
	if err := migrateUserSettingsDialect(ctx, db, "postgres"); err != nil {
		return fmt.Errorf("migrate user settings: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE admins ADD COLUMN IF NOT EXISTS password_changed_at BIGINT NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("ensure administrator password timestamp column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE admins ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		return fmt.Errorf("ensure administrator password lifecycle column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE managed_agents ADD COLUMN IF NOT EXISTS ip_address TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("ensure managed agent IP column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE managed_agents ADD COLUMN IF NOT EXISTS uptime_seconds BIGINT NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("ensure managed agent uptime column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE managed_agents ADD COLUMN IF NOT EXISTS interval_seconds BIGINT NOT NULL DEFAULT 30`); err != nil {
		return fmt.Errorf("ensure managed agent interval column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE managed_agents ADD COLUMN IF NOT EXISTS connected_at BIGINT`); err != nil {
		return fmt.Errorf("ensure managed agent connected column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE managed_agent_metrics ADD COLUMN IF NOT EXISTS custom_metrics TEXT`); err != nil {
		return fmt.Errorf("ensure agent metric custom column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "postgres", `ALTER TABLE managed_agent_metrics ADD COLUMN IF NOT EXISTS recorded_at TEXT`); err != nil {
		return fmt.Errorf("ensure agent metric recorded time column: %w", err)
	}
	if err := ensureManagedAgentNameIndex(ctx, db, "postgres",
		"UPDATE managed_agents SET name = $1 WHERE id = $2",
		"SELECT COUNT(*) FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1",
		"CREATE UNIQUE INDEX idx_managed_agents_owner_name ON managed_agents(owner_type, owner_id, LOWER(name))"); err != nil {
		return fmt.Errorf("ensure managed agent owner name uniqueness: %w", err)
	}

	return nil
}

func ensurePostgresAuditColumns(ctx context.Context, db *sql.DB) error {
	auditTable, err := ResolveTableName("postgres", "audit_log")
	if err != nil {
		return err
	}
	rows, err := queryRemoteSchema(ctx, db, "postgres", "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1", auditTable)
	if err != nil {
		return err
	}
	columns := make(map[string]bool)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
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
		{"category", "VARCHAR(64) NOT NULL DEFAULT 'other'"},
		{"severity", "VARCHAR(16) NOT NULL DEFAULT 'info'"},
		{"actor_type", "VARCHAR(32) NOT NULL DEFAULT 'system'"},
		{"actor_id", "TEXT"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := execRemoteSchema(ctx, db, "postgres", "ALTER TABLE audit_log ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	if !needsBackfill {
		return nil
	}
	_, err = execRemoteSchema(ctx, db, "postgres", `UPDATE audit_log SET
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

// GetType returns the database type
func (d *PostgresDriver) GetType() string {
	return "postgres"
}
