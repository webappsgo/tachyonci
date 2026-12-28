package database

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"fmt"
	"net/url"
	"strings"

	"github.com/go-sql-driver/mysql"
)

// MySQLDriver implements the Driver interface for MySQL/MariaDB
type MySQLDriver struct {
	CAPool            *x509.CertPool
	ClientCertificate *tls.Certificate
	SSLMode           string
}

// Connect establishes a connection to MySQL
func (d *MySQLDriver) Connect(dsn string) (*sql.DB, error) {
	fromURL := false
	if strings.HasPrefix(strings.ToLower(dsn), "mysql://") || strings.HasPrefix(strings.ToLower(dsn), "mariadb://") {
		var err error
		dsn, err = mysqlURLToDSN(dsn)
		if err != nil {
			return nil, fmt.Errorf("parse MySQL connection URL: %w", err)
		}
		fromURL = true
	}
	if d.CAPool != nil || d.ClientCertificate != nil {
		cfg, err := configureMySQLTLS(dsn, d.CAPool, d.SSLMode, d.ClientCertificate)
		if err != nil {
			return nil, err
		}
		connector, err := mysql.NewConnector(cfg)
		if err != nil {
			return nil, fmt.Errorf("configure MySQL connection: %w", err)
		}
		return sql.OpenDB(connector), nil
	}
	// Ensure UTF8MB4 is used
	if !fromURL && dsn != "" && dsn[len(dsn)-1] != '?' && dsn[len(dsn)-1] != '&' {
		if dsn[len(dsn)-1] != '/' {
			dsn += "?"
		}
		dsn += "charset=utf8mb4&parseTime=true&loc=Local"
	}

	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open MySQL database: %w", err)
	}

	return db, nil
}

func configureMySQLTLS(dsn string, pool *x509.CertPool, mode string, clientCertificate ...*tls.Certificate) (*mysql.Config, error) {
	cfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse MySQL connection settings: %w", err)
	}
	if mode == "disable" {
		return nil, fmt.Errorf("db.ssl_ca cannot be used with db.sslmode=disable")
	}
	if mode == "" {
		mode = "verify-full"
	}
	if cfg.Net == "unix" {
		return nil, fmt.Errorf("db.ssl_ca requires a TLS-enabled MySQL network connection")
	}
	tlsConfig := databaseTLSConfig(pool, tlsServerName(cfg.Addr))
	if len(clientCertificate) > 0 && clientCertificate[0] != nil {
		tlsConfig.Certificates = []tls.Certificate{*clientCertificate[0]}
	}
	switch mode {
	case "require", "prefer", "allow", "skip-verify":
		tlsConfig.InsecureSkipVerify = true
	}
	cfg.TLSConfig = ""
	cfg.TLS = tlsConfig
	cfg.AllowFallbackToPlaintext = (mode == "prefer" || mode == "allow") && (len(clientCertificate) == 0 || clientCertificate[0] == nil)
	return cfg, nil
}

func mysqlURLToDSN(raw string) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid MySQL URL")
	}
	cfg := mysql.NewConfig()
	cfg.Net = "tcp"
	cfg.Addr = parsed.Host
	cfg.DBName = strings.TrimPrefix(parsed.EscapedPath(), "/")
	if parsed.User != nil {
		cfg.User = parsed.User.Username()
		cfg.Passwd, _ = parsed.User.Password()
	}
	cfg.ParseTime = true
	cfg.Params = make(map[string]string)
	cfg.Params["charset"] = "utf8mb4"
	for name, values := range parsed.Query() {
		if len(values) == 0 {
			continue
		}
		value := values[len(values)-1]
		switch strings.ToLower(name) {
		case "sslmode":
			switch strings.ToLower(value) {
			case "disable":
				cfg.TLSConfig = "false"
			case "prefer":
				cfg.TLSConfig = "preferred"
			case "require":
				cfg.TLSConfig = "true"
			case "verify-ca", "verify-full":
				cfg.TLSConfig = "true"
			}
		case "tls", "ssl":
			cfg.TLSConfig = value
		default:
			cfg.Params[name] = value
		}
	}
	return cfg.FormatDSN(), nil
}

func mysqlMigrationStatements() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS secrets (
			` + "`key`" + ` VARCHAR(255) PRIMARY KEY,
			value_enc MEDIUMTEXT NOT NULL,
			version BIGINT NOT NULL DEFAULT 1,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			updated_by VARCHAR(255) NOT NULL DEFAULT ''
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS app_secrets (
			name VARCHAR(128) PRIMARY KEY,
			secret_value TEXT NOT NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS srv_cluster_state (
			` + "`key`" + ` VARCHAR(255) NOT NULL,
			node_id VARCHAR(255) NOT NULL DEFAULT '',
			` + "`value`" + ` MEDIUMTEXT NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (` + "`key`" + `, node_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS srv_rate_limits (
			` + "`key`" + ` VARCHAR(64) PRIMARY KEY,
			count BIGINT NOT NULL DEFAULT 1,
			prev_count BIGINT NOT NULL DEFAULT 0,
			window_start BIGINT NOT NULL DEFAULT 0,
			updated_at BIGINT NOT NULL DEFAULT 0,
			KEY idx_srv_rate_limits_window (window_start)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS srv_webhook_deliveries (
			provider VARCHAR(32) NOT NULL,
			delivery_id VARCHAR(255) NOT NULL,
			received_at BIGINT NOT NULL,
			PRIMARY KEY (provider, delivery_id),
			KEY idx_srv_webhook_deliveries_received_at (received_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`ALTER TABLE srv_cluster_state MODIFY COLUMN ` + "`value`" + ` MEDIUMTEXT NOT NULL`,

		`CREATE TABLE IF NOT EXISTS partial_sessions (
			token_hash VARCHAR(64) PRIMARY KEY,
			account_type VARCHAR(16) NOT NULL,
			account_id BIGINT NOT NULL,
			purpose VARCHAR(32) NOT NULL,
			expires_at BIGINT NOT NULL,
			KEY idx_partial_sessions_expires_at (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS admin_sessions (id VARCHAR(64) PRIMARY KEY, token_hash CHAR(64) NOT NULL UNIQUE, admin_id INT NOT NULL, source VARCHAR(255) NOT NULL DEFAULT 'local', idp_sid VARCHAR(255) NULL, idp_sub VARCHAR(255) NULL, auth_method VARCHAR(32) NOT NULL DEFAULT 'password', ip_address VARCHAR(128) NOT NULL DEFAULT '', user_agent VARCHAR(512), created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL, KEY idx_admin_sessions_admin (admin_id), KEY idx_admin_sessions_source (source), KEY idx_admin_sessions_idp (source, idp_sid, idp_sub), KEY idx_admin_sessions_expires (expires_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_sessions (id VARCHAR(64) PRIMARY KEY, token_hash CHAR(64) NOT NULL UNIQUE, user_id INT NOT NULL, source VARCHAR(255) NOT NULL DEFAULT 'local', idp_sid VARCHAR(255) NULL, idp_sub VARCHAR(255) NULL, ip_address VARCHAR(128) NOT NULL DEFAULT '', user_agent VARCHAR(512) NOT NULL DEFAULT '', created_at BIGINT NOT NULL, expires_at BIGINT NOT NULL, last_active BIGINT NOT NULL, KEY idx_user_sessions_user (user_id), KEY idx_user_sessions_source (source), KEY idx_user_sessions_idp (source, idp_sid, idp_sub), KEY idx_user_sessions_expires (expires_at)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS security_reports (
			tracking_id VARCHAR(32) PRIMARY KEY,
			id_window BIGINT NOT NULL,
			severity VARCHAR(16) NOT NULL,
			component VARCHAR(255) NOT NULL,
			status VARCHAR(16) NOT NULL DEFAULT 'received',
			body_enc LONGBLOB NOT NULL,
			body_alg VARCHAR(16) NOT NULL,
			contact_enc LONGBLOB,
			credit_pref VARCHAR(8) NOT NULL DEFAULT 'no',
			credit_name VARCHAR(100),
			researcher_language VARCHAR(255) NOT NULL DEFAULT 'en',
			researcher_comment TEXT NOT NULL,
			disclosure_date DATE,
			cve_requested BOOLEAN NOT NULL DEFAULT FALSE,
			token_hash VARCHAR(64) NOT NULL,
			token_last_used DATE,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			closed_at TIMESTAMP,
			KEY idx_security_reports_status (status, created_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS security_thanks (
			tracking_id VARCHAR(32) PRIMARY KEY,
			credit VARCHAR(120) NOT NULL,
			handle VARCHAR(120),
			visible BOOLEAN NOT NULL DEFAULT TRUE,
			severity VARCHAR(16) NOT NULL,
			disclosed_on DATE NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS captcha_challenges (
			id VARCHAR(32) PRIMARY KEY,
			answer_hash VARCHAR(64) NOT NULL,
			expires_at TIMESTAMP NOT NULL,
			KEY idx_captcha_challenges_expires (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		// Users table
		`CREATE TABLE IF NOT EXISTS users (
			id INT AUTO_INCREMENT PRIMARY KEY,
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
			display_name VARCHAR(100) NULL,
			bio TEXT NULL,
			location VARCHAR(255) NULL,
			website VARCHAR(2048) NULL,
			timezone VARCHAR(255) NULL,
			visibility VARCHAR(16) NOT NULL DEFAULT 'public',
			org_visibility BOOLEAN NOT NULL DEFAULT TRUE,
			profile_updated_at BIGINT NOT NULL DEFAULT 0,
			source VARCHAR(255) NOT NULL DEFAULT 'local',
			external_id TEXT,
			` + "`groups`" + ` TEXT,
			last_sync BIGINT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS password_history (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			account_kind VARCHAR(16) NOT NULL,
			account_id BIGINT NOT NULL,
			hash TEXT NOT NULL,
			created_at BIGINT NOT NULL,
			KEY idx_password_history_account (account_kind, account_id, created_at, id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_login_failures (
			user_id INTEGER NOT NULL,
			failed_at BIGINT NOT NULL,
			INDEX idx_user_login_failures_window (user_id, failed_at),
			CONSTRAINT fk_user_login_failures_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_account_locks (
			user_id INTEGER PRIMARY KEY,
			locked_until BIGINT NOT NULL,
			CONSTRAINT fk_user_account_locks_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS srv_security_allowlist (
			cidr VARCHAR(128) NOT NULL UNIQUE,
			description VARCHAR(512) NOT NULL,
			added_at BIGINT NOT NULL,
			added_by VARCHAR(255) NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS password_resets (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			token_hash VARCHAR(64) NOT NULL UNIQUE,
			user_type VARCHAR(16) NOT NULL,
			user_id INT NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT,
			KEY idx_password_resets_expires (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS email_verifications (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			token_hash VARCHAR(64) NOT NULL UNIQUE,
			user_type VARCHAR(16) NOT NULL,
			user_id INT NOT NULL,
			email VARCHAR(255) NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			verified_at BIGINT,
			KEY idx_email_verifications_expires (expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_email_preferences (
			user_id INT PRIMARY KEY,
			notification_email VARCHAR(255) NOT NULL DEFAULT '',
			notification_verified TINYINT NOT NULL DEFAULT 0,
			use_account_email TINYINT NOT NULL DEFAULT 1,
			updated_at BIGINT NOT NULL DEFAULT 0,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_email_change_tokens (
			token_hash VARCHAR(64) PRIMARY KEY,
			user_id INT NOT NULL,
			kind VARCHAR(16) NOT NULL,
			email VARCHAR(255) NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_activations (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			token_hash VARCHAR(64) NOT NULL UNIQUE,
			user_id INT NOT NULL,
			created_at BIGINT NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT,
			KEY idx_user_activations_expires (expires_at),
			KEY idx_user_activations_user (user_id),
			CONSTRAINT fk_user_activations_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_consents (
			id VARCHAR(36) PRIMARY KEY,
			user_id INT NOT NULL,
			category VARCHAR(16) NOT NULL,
			granted BOOLEAN NOT NULL,
			policy_version VARCHAR(64) NOT NULL,
			source VARCHAR(32) NOT NULL,
			occurred_at VARCHAR(32) NOT NULL,
			KEY idx_user_consents_user_time (user_id, occurred_at),
			CONSTRAINT fk_user_consents_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_preferences (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL UNIQUE,
			show_email BOOLEAN NOT NULL DEFAULT FALSE,
			show_activity BOOLEAN NOT NULL DEFAULT TRUE,
			show_orgs BOOLEAN NOT NULL DEFAULT TRUE,
			searchable BOOLEAN NOT NULL DEFAULT TRUE,
			theme VARCHAR(16) NOT NULL DEFAULT 'dark',
			font_size VARCHAR(16) NOT NULL DEFAULT 'medium',
			reduce_motion BOOLEAN NOT NULL DEFAULT FALSE,
			date_format VARCHAR(16) NOT NULL DEFAULT 'auto',
			time_format VARCHAR(8) NOT NULL DEFAULT 'auto',
			notifications TEXT NOT NULL DEFAULT '{}',
			created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()),
			updated_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()),
			CONSTRAINT fk_user_preferences_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS admins (
			id INT AUTO_INCREMENT PRIMARY KEY,
			username VARCHAR(255) NOT NULL UNIQUE,
			password TEXT NOT NULL,
			password_changed_at BIGINT NOT NULL DEFAULT 0,
			must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
			email VARCHAR(255),
			role VARCHAR(32) NOT NULL DEFAULT 'admin',
			enabled BOOLEAN NOT NULL DEFAULT TRUE,
			created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()),
			updated_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()),
			last_login BIGINT,
			failed_attempts INTEGER NOT NULL DEFAULT 0,
			locked_until BIGINT,
			source VARCHAR(255) NOT NULL DEFAULT 'local',
			external_id TEXT,
			` + "`groups`" + ` TEXT,
			last_sync BIGINT
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		`CREATE TABLE IF NOT EXISTS usr_reauth_proofs (
			id CHAR(43) PRIMARY KEY,
			user_id INTEGER NOT NULL,
			binding CHAR(64) NOT NULL,
			expires_at BIGINT NOT NULL,
			used_at BIGINT,
			KEY idx_usr_reauth_proofs_user(user_id),
			KEY idx_usr_reauth_proofs_expiry(expires_at)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS tokens (
			id INT AUTO_INCREMENT PRIMARY KEY,
			owner_type VARCHAR(32) NOT NULL,
			owner_id INTEGER NOT NULL,
			name VARCHAR(255) NOT NULL,
			token_hash TEXT NOT NULL,
			token_prefix VARCHAR(8) NOT NULL,
			scope VARCHAR(32) NOT NULL DEFAULT 'global',
			agent_id TEXT,
			expires_at BIGINT,
			last_used_at BIGINT,
			created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP()),
			UNIQUE KEY unique_owner_token_name(owner_type, owner_id, name),
			INDEX idx_tokens_hash(token_hash(64)),
			INDEX idx_tokens_owner(owner_type, owner_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS managed_agents (
			id VARCHAR(36) PRIMARY KEY,
			owner_type VARCHAR(32) NOT NULL,
			owner_id INTEGER NOT NULL,
			name VARCHAR(255) NOT NULL,
			hostname VARCHAR(255) NOT NULL,
			os VARCHAR(32) NOT NULL,
			arch VARCHAR(32) NOT NULL,
			version VARCHAR(128) NOT NULL,
			tags TEXT NOT NULL,
			labels TEXT NOT NULL,
			health_json TEXT NOT NULL,
			status VARCHAR(32) NOT NULL DEFAULT 'offline',
			ip_address VARCHAR(45) NOT NULL DEFAULT '',
			uptime_seconds BIGINT NOT NULL DEFAULT 0,
			interval_seconds BIGINT NOT NULL DEFAULT 30,
			connected_at BIGINT NULL,
			created_at BIGINT NOT NULL,
			last_seen BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			UNIQUE KEY unique_agent_owner_hostname(owner_type, owner_id, hostname),
			INDEX idx_managed_agents_owner(owner_type, owner_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS managed_agent_metrics (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			agent_id VARCHAR(36) NOT NULL,
			collected_at BIGINT NOT NULL,
			metrics_json TEXT NOT NULL,
			recorded_at TEXT NULL,
			custom_metrics TEXT NULL,
			INDEX idx_managed_agent_metrics_time(agent_id, collected_at),
			FOREIGN KEY(agent_id) REFERENCES managed_agents(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`INSERT IGNORE INTO admins (username, password, email, role, enabled, created_at, updated_at, source)
			SELECT username, password_hash, email, 'admin', TRUE, UNIX_TIMESTAMP(created_at), UNIX_TIMESTAMP(created_at), 'local'
			FROM users WHERE is_admin = TRUE ORDER BY id`,
		`UPDATE users SET is_admin = FALSE WHERE is_admin = TRUE`,

		// Projects table
		`CREATE TABLE IF NOT EXISTS projects (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			name VARCHAR(255) NOT NULL,
			repository_url TEXT NOT NULL,
			branch VARCHAR(255) DEFAULT 'main',
			pipeline_config JSON,
			auto_detect BOOLEAN DEFAULT TRUE,
			storage_connection_id VARCHAR(64) NOT NULL DEFAULT '',
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			UNIQUE KEY unique_user_project (user_id, name),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			INDEX idx_user_id (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Builds table
		"CREATE TABLE IF NOT EXISTS builds (" +
			"id INT AUTO_INCREMENT PRIMARY KEY," +
			"project_id INT NOT NULL," +
			"build_number INT NOT NULL," +
			"status VARCHAR(50)," +
			"`trigger` VARCHAR(50)," +
			"commit_sha VARCHAR(40)," +
			"commit_message TEXT," +
			"commit_author VARCHAR(255)," +
			"branch VARCHAR(255)," +
			"repository_url TEXT," +
			"container_image VARCHAR(255)," +
			"started_at TIMESTAMP NULL," +
			"finished_at TIMESTAMP NULL," +
			"duration INT DEFAULT 0," +
			"log_path TEXT," +
			"artifacts JSON," +
			"failure_reason VARCHAR(64) NOT NULL DEFAULT ''," +
			"UNIQUE KEY unique_project_build (project_id, build_number)," +
			"FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE," +
			"INDEX idx_project_id (project_id)," +
			"INDEX idx_status (status)" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

		// Nodes table
		`CREATE TABLE IF NOT EXISTS nodes (
			id VARCHAR(63) PRIMARY KEY,
			hostname VARCHAR(255) NOT NULL,
			ip_address VARCHAR(45) NOT NULL DEFAULT '',
			public_url VARCHAR(2048) NOT NULL DEFAULT '',
			version VARCHAR(64) NOT NULL DEFAULT '',
			commit_hash VARCHAR(64) NOT NULL DEFAULT '',
			status VARCHAR(16) NOT NULL DEFAULT 'healthy',
			last_heartbeat TIMESTAMP NULL,
			joined_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			uptime_seconds BIGINT NOT NULL DEFAULT 0,
			system_info JSON NOT NULL,
			installation_secret_version BIGINT NOT NULL DEFAULT 0,
			server_security_encryption_key_version BIGINT NOT NULL DEFAULT 0,
			cookie_signing_key_version BIGINT NOT NULL DEFAULT 0,
			csrf_token_secret_version BIGINT NOT NULL DEFAULT 0,
			learned_origins_version TIMESTAMP NULL,
			INDEX idx_nodes_hostname (hostname)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Cluster join tokens table
		`CREATE TABLE IF NOT EXISTS cluster_join_tokens (
			id CHAR(36) PRIMARY KEY,
			token_hash CHAR(64) UNIQUE NOT NULL,
			hostname VARCHAR(253) NOT NULL,
			label VARCHAR(80) NOT NULL DEFAULT '',
			created_by VARCHAR(128) NOT NULL DEFAULT '',
			created_on VARCHAR(63) NOT NULL DEFAULT '',
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			expires_at TIMESTAMP NOT NULL,
			used_at TIMESTAMP NULL,
			used_by VARCHAR(63) NULL,
			lockout_until TIMESTAMP NULL,
			INDEX idx_cluster_join_token_hash (token_hash)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Artifacts table
		`CREATE TABLE IF NOT EXISTS artifacts (
			id INT AUTO_INCREMENT PRIMARY KEY,
			build_id INT NOT NULL,
			name VARCHAR(255) NOT NULL,
			path TEXT NOT NULL,
			size BIGINT NOT NULL,
			content_type VARCHAR(255),
			hash VARCHAR(64) NOT NULL,
			storage_type VARCHAR(50) NOT NULL,
			storage_path TEXT NOT NULL,
			storage_connection_id VARCHAR(64) NOT NULL DEFAULT '',
			storage_state VARCHAR(16) NOT NULL DEFAULT 'ready',
			compressed BOOLEAN DEFAULT FALSE,
			expires_at TIMESTAMP NULL,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (build_id) REFERENCES builds(id) ON DELETE CASCADE,
			INDEX idx_build_id (build_id),
			INDEX idx_hash (hash)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Server settings table
		"CREATE TABLE IF NOT EXISTS server_settings (" +
			"`key` VARCHAR(255) PRIMARY KEY," +
			"value TEXT," +
			"type VARCHAR(50)," +
			"category VARCHAR(50)," +
			"updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
		`CREATE TABLE IF NOT EXISTS server_request_hours (
			hour_start BIGINT PRIMARY KEY,
			request_count BIGINT NOT NULL DEFAULT 0
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Cloud accounts table
		`CREATE TABLE IF NOT EXISTS cloud_accounts (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			provider VARCHAR(50),
			account_name VARCHAR(255),
			credentials_encrypted TEXT,
			monthly_budget DECIMAL(10,2),
			current_spend DECIMAL(10,2),
			UNIQUE KEY unique_cloud_account (user_id, provider, account_name),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			INDEX idx_user_id (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_budgets (
			user_id INT NOT NULL,
			provider VARCHAR(50) NOT NULL DEFAULT '',
			monthly_budget DECIMAL(14,2),
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY(user_id, provider),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// User nodes table
		`CREATE TABLE IF NOT EXISTS user_nodes (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			name VARCHAR(255),
			connection_type VARCHAR(50),
			connection_details_encrypted JSON,
			architecture VARCHAR(50),
			exclusive BOOLEAN DEFAULT TRUE,
			UNIQUE KEY unique_user_node (user_id, name),
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			INDEX idx_user_id (user_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Audit log table
		`CREATE TABLE IF NOT EXISTS audit_log (
			id INT AUTO_INCREMENT PRIMARY KEY,
			timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			user_id INT NOT NULL,
			username VARCHAR(255) NOT NULL,
			action VARCHAR(255) NOT NULL,
			category VARCHAR(64) NOT NULL DEFAULT 'other',
			severity VARCHAR(16) NOT NULL DEFAULT 'info',
			actor_type VARCHAR(32) NOT NULL DEFAULT 'system',
			actor_id VARCHAR(255),
			resource VARCHAR(50) NOT NULL,
			resource_id INT,
			details TEXT,
			ip_address VARCHAR(45),
			user_agent TEXT,
			success BOOLEAN DEFAULT TRUE,
			error TEXT,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			INDEX idx_user_id (user_id),
			INDEX idx_timestamp (timestamp),
			INDEX idx_action (action),
			INDEX idx_resource (resource)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Build security reports table
		`CREATE TABLE IF NOT EXISTS build_security_reports (
			id INT AUTO_INCREMENT PRIMARY KEY,
			build_id INT NOT NULL,
			scan_type VARCHAR(50),
			tool VARCHAR(255),
			critical_count INT DEFAULT 0,
			high_count INT DEFAULT 0,
			medium_count INT DEFAULT 0,
			low_count INT DEFAULT 0,
			info_count INT DEFAULT 0,
			total_count INT DEFAULT 0,
			passed BOOLEAN DEFAULT FALSE,
			details JSON,
			raw_output LONGTEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (build_id) REFERENCES builds(id) ON DELETE CASCADE,
			INDEX idx_build_id (build_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Notification configs table
		`CREATE TABLE IF NOT EXISTS notification_configs (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			project_id INT,
			name VARCHAR(255) NOT NULL,
			type VARCHAR(50) NOT NULL,
			enabled BOOLEAN DEFAULT TRUE,
			config JSON NOT NULL,
			events JSON NOT NULL,
			filter TEXT,
			template TEXT,
			created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
			INDEX idx_user_id (user_id),
			INDEX idx_project_id (project_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// Notification logs table
		`CREATE TABLE IF NOT EXISTS notification_logs (
			id INT AUTO_INCREMENT PRIMARY KEY,
			config_id INT NOT NULL,
			build_id INT NOT NULL,
			event VARCHAR(50) NOT NULL,
			success BOOLEAN DEFAULT FALSE,
			error TEXT,
			sent_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
			duration INT DEFAULT 0,
			FOREIGN KEY (config_id) REFERENCES notification_configs(id) ON DELETE CASCADE,
			FOREIGN KEY (build_id) REFERENCES builds(id) ON DELETE CASCADE,
			INDEX idx_build_id (build_id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_notifications (
			id INT AUTO_INCREMENT PRIMARY KEY,
			user_id INT NOT NULL,
			type VARCHAR(32) NOT NULL,
			title VARCHAR(255) NOT NULL,
			message TEXT NOT NULL,
			url TEXT NOT NULL,
			read_at TIMESTAMP NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
			INDEX idx_user_notifications_owner_created (user_id, created_at, id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS admin_notifications (
			id BIGINT AUTO_INCREMENT PRIMARY KEY,
			admin_id INT NOT NULL,
			type VARCHAR(32) NOT NULL,
			title VARCHAR(255) NOT NULL,
			message TEXT NOT NULL,
			url TEXT NOT NULL,
			read_at TIMESTAMP NULL,
			created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
			FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE,
			INDEX idx_admin_notifications_owner_created (admin_id, created_at, id)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS admin_notification_preferences (
			admin_id INT PRIMARY KEY,
			preferences JSON NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS admin_ui_preferences (
			admin_id INT PRIMARY KEY,
			preferences JSON NOT NULL,
			updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
			FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS usr_privacy_requests (
			id VARCHAR(36) PRIMARY KEY,
			kind VARCHAR(16) NOT NULL CHECK (kind IN ('export', 'delete')),
			user_id BIGINT,
			subject_ref VARCHAR(64) NOT NULL,
			status VARCHAR(16) NOT NULL CHECK (status IN ('queued', 'processing', 'ready', 'completed', 'failed', 'cancelled', 'expired')),
			active_key VARCHAR(128) NOT NULL UNIQUE,
			attempts INT NOT NULL DEFAULT 0,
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
			finished_at BIGINT,
			INDEX idx_usr_privacy_requests_user (user_id, created_at),
			INDEX idx_usr_privacy_requests_claim (status, run_after)
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS usr_privacy_subjects (
			subject_ref VARCHAR(64) PRIMARY KEY,
			user_id BIGINT NOT NULL UNIQUE,
			created_at BIGINT NOT NULL
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS usr_privacy_cleanup_outbox (
			id VARCHAR(128) PRIMARY KEY,
			request_id VARCHAR(128) NOT NULL,
			subject_ref VARCHAR(128) NOT NULL,
			target_kind VARCHAR(16) NOT NULL,
			target VARCHAR(255) NOT NULL,
			action TEXT NOT NULL,
			reference_enc TEXT NOT NULL,
			attempts INT NOT NULL DEFAULT 0,
			next_attempt_at BIGINT NOT NULL,
			last_error_code VARCHAR(64),
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			INDEX idx_usr_privacy_cleanup_outbox_due (next_attempt_at),
			INDEX idx_usr_privacy_cleanup_outbox_request (request_id),
			CHECK (target_kind IN ('database', 'file', 'provider'))
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,
		`CREATE TABLE IF NOT EXISTS user_avatar_settings (
			user_id INT PRIMARY KEY,
			avatar_type VARCHAR(16) NOT NULL DEFAULT 'gravatar',
			avatar_url TEXT NOT NULL,
			updated_at BIGINT NOT NULL DEFAULT 0,
			FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
		) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`,

		// User credentials table
		"CREATE TABLE IF NOT EXISTS user_credentials (" +
			"id INT AUTO_INCREMENT PRIMARY KEY," +
			"user_id INT NOT NULL," +
			"credential_type VARCHAR(50) NOT NULL," +
			"name VARCHAR(255) NOT NULL," +
			"public_key TEXT," +
			"private_key_encrypted TEXT," +
			"fingerprint VARCHAR(255)," +
			"metadata JSON," +
			"created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP," +
			"updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP," +
			"expires_at TIMESTAMP NULL DEFAULT NULL," +
			"is_default BOOLEAN DEFAULT FALSE," +
			"FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE," +
			"INDEX idx_user_id (user_id)," +
			"INDEX idx_credential_type (credential_type)" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",

		// Project credentials table
		"CREATE TABLE IF NOT EXISTS project_credentials (" +
			"id INT AUTO_INCREMENT PRIMARY KEY," +
			"project_id INT NOT NULL," +
			"user_id INT NOT NULL," +
			"credential_type VARCHAR(50) NOT NULL," +
			"name VARCHAR(255) NOT NULL," +
			"description TEXT," +
			"value_encrypted TEXT NOT NULL," +
			"metadata JSON," +
			"created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP," +
			"updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP," +
			"expires_at TIMESTAMP NULL DEFAULT NULL," +
			"last_used_at TIMESTAMP NULL DEFAULT NULL," +
			"FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE," +
			"FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE," +
			"INDEX idx_project_id (project_id)," +
			"INDEX idx_user_id (user_id)" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
		"CREATE TABLE IF NOT EXISTS learned_origins (" +
			"host VARCHAR(263) NOT NULL PRIMARY KEY," +
			"scheme VARCHAR(8) NOT NULL DEFAULT 'https'," +
			"first_seen BIGINT NOT NULL," +
			"observed_at BIGINT NOT NULL," +
			"source VARCHAR(32) NOT NULL DEFAULT 'trusted_proxy'," +
			"INDEX idx_learned_origins_observed (observed_at)" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
		"CREATE TABLE IF NOT EXISTS user_activity (" +
			"id BIGINT AUTO_INCREMENT PRIMARY KEY," +
			"user_id INT NOT NULL," +
			"event_type VARCHAR(32) NOT NULL," +
			"created_at BIGINT NOT NULL DEFAULT (UNIX_TIMESTAMP())," +
			"result VARCHAR(16) NOT NULL," +
			"FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
		"CREATE TABLE IF NOT EXISTS user_api_daily_counts (" +
			"user_id INT NOT NULL," +
			"activity_date DATE NOT NULL," +
			"request_count BIGINT NOT NULL DEFAULT 0," +
			"PRIMARY KEY (user_id, activity_date)," +
			"FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
		"CREATE TABLE IF NOT EXISTS invites (" +
			"id BIGINT AUTO_INCREMENT PRIMARY KEY," +
			"code_hash VARCHAR(64) NOT NULL UNIQUE," +
			"kind VARCHAR(16) NOT NULL," +
			"role VARCHAR(64) NOT NULL," +
			"username VARCHAR(255) NULL DEFAULT NULL," +
			"email VARCHAR(255) NULL DEFAULT NULL," +
			"max_uses INTEGER NOT NULL DEFAULT 1," +
			"use_count INTEGER NOT NULL DEFAULT 0," +
			"status VARCHAR(16) NOT NULL DEFAULT 'active'," +
			"expires_at BIGINT NULL DEFAULT NULL," +
			"created_by BIGINT NOT NULL DEFAULT 0," +
			"created_at BIGINT NOT NULL," +
			"revoked_at BIGINT," +
			"INDEX idx_invites_expiration (expires_at)" +
			") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
	}
}

// Migrate runs MySQL-specific migrations
func (d *MySQLDriver) Migrate(ctx context.Context, db *sql.DB) error {
	migrations := mysqlMigrationStatements()
	for i, migration := range migrations {
		resolved, err := resolveRemoteTableReferences("mysql", migration)
		if err != nil {
			return fmt.Errorf("resolve MySQL migration table names: %w", err)
		}
		migrations[i] = resolved
	}

	// Execute migrations
	for _, migration := range migrations {
		if _, err := execRemoteSchema(ctx, db, "mysql", migration); err != nil {
			return fmt.Errorf("migration failed: %w\nSQL: %s", err, migration)
		}
	}
	if err := migrateLegacyAllowlist(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("migrate legacy allowlist: %w", err)
	}
	if err := ensureRemoteUserActivitySchema(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("ensure user activity schema: %w", err)
	}
	if err := ensureRoleCatalogueSchema(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("ensure regular-user role catalogue: %w", err)
	}
	if err := ensureSessionSchema(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("ensure session token storage: %w", err)
	}
	if err := ensureRemoteNodeColumns(ctx, db, "mysql"); err != nil {
		return err
	}
	if err := ensureRemoteJoinTokenColumns(ctx, db, "mysql"); err != nil {
		return err
	}
	if err := migrateLegacyNodeTokens(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("migrate legacy cluster join tokens: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE learned_origins ADD COLUMN scheme VARCHAR(8) NOT NULL DEFAULT 'https'`); err != nil {
		return fmt.Errorf("ensure learned origin scheme column: %w", err)
	}
	if err := ensureMFASchema(ctx, db, "mysql"); err != nil {
		return err
	}
	if err := ensureExternalIdentityColumns(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("ensure external identity columns: %w", err)
	}
	if err := ensureRemoteAppSecretSchema(ctx, db, "mysql"); err != nil {
		return err
	}
	if err := migrateClusterStateSchema(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("migrate cluster state schema: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE security_reports ADD COLUMN researcher_language VARCHAR(255) NOT NULL DEFAULT 'en'`); err != nil {
		return fmt.Errorf("ensure security report researcher language: %w", err)
	}
	if err := ensureMySQLBuildFailureReasonColumn(ctx, db); err != nil {
		return fmt.Errorf("ensure build failure reason column: %w", err)
	}
	for _, table := range []string{"projects", "artifacts"} {
		if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE `+table+` ADD COLUMN storage_connection_id VARCHAR(64) NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("ensure %s storage connection column: %w", table, err)
		}
	}
	if err := ensureMySQLArtifactStorageStateColumn(ctx, db); err != nil {
		return fmt.Errorf("ensure artifact storage state column: %w", err)
	}
	if err := ensureMySQLAuditColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure audit columns: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE security_thanks ADD COLUMN handle VARCHAR(120)`); err != nil {
		return fmt.Errorf("ensure security acknowledgment handle column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE security_thanks ADD COLUMN visible BOOLEAN NOT NULL DEFAULT TRUE`); err != nil {
		return fmt.Errorf("ensure security acknowledgment visibility column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE users ADD COLUMN password_changed_at BIGINT NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("ensure user activation columns: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE users ADD COLUMN role VARCHAR(32) NOT NULL DEFAULT 'user'`); err != nil {
		return fmt.Errorf("ensure user role column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE users ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		return fmt.Errorf("ensure user password lifecycle column: %w", err)
	}
	for _, column := range []string{
		`ALTER TABLE users ADD COLUMN account_status VARCHAR(16) NOT NULL DEFAULT 'active'`,
		`ALTER TABLE users ADD COLUMN verified BOOLEAN NOT NULL DEFAULT FALSE`,
		`ALTER TABLE users ADD COLUMN deleted_at BIGINT NULL`,
		`ALTER TABLE users ADD COLUMN purge_after BIGINT NULL`,
		`ALTER TABLE users ADD COLUMN display_name VARCHAR(100) NULL`,
		`ALTER TABLE users ADD COLUMN bio TEXT NULL`,
		`ALTER TABLE users ADD COLUMN location VARCHAR(255) NULL`,
		`ALTER TABLE users ADD COLUMN website VARCHAR(2048) NULL`,
		`ALTER TABLE users ADD COLUMN timezone VARCHAR(255) NULL`,
		`ALTER TABLE users ADD COLUMN visibility VARCHAR(16) NOT NULL DEFAULT 'public'`,
		`ALTER TABLE users ADD COLUMN org_visibility BOOLEAN NOT NULL DEFAULT TRUE`,
		`ALTER TABLE users ADD COLUMN profile_updated_at BIGINT NOT NULL DEFAULT 0`,
	} {
		if _, err := execRemoteSchema(ctx, db, "mysql", column); err != nil {
			return fmt.Errorf("ensure user moderation column: %w", err)
		}
	}
	if err := migrateUserSettingsDialect(ctx, db, "mysql"); err != nil {
		return fmt.Errorf("migrate user settings: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE admins ADD COLUMN password_changed_at BIGINT NOT NULL DEFAULT 0`); err != nil {
		return fmt.Errorf("ensure administrator password timestamp column: %w", err)
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE admins ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT FALSE`); err != nil {
		return fmt.Errorf("ensure administrator password lifecycle column: %w", err)
	}
	if err := ensureMySQLManagedAgentTelemetryColumns(ctx, db); err != nil {
		return fmt.Errorf("ensure managed agent telemetry columns: %w", err)
	}
	if err := ensureMySQLAgentMetricCustomColumn(ctx, db); err != nil {
		return fmt.Errorf("ensure agent metric custom column: %w", err)
	}
	managedAgentsTable, err := ResolveTableName("mysql", "managed_agents")
	if err != nil {
		return fmt.Errorf("resolve managed agent table: %w", err)
	}
	if err := ensureManagedAgentNameIndex(ctx, db, "mysql",
		"UPDATE managed_agents SET name = ? WHERE id = ?",
		fmt.Sprintf("SELECT COUNT(*) FROM information_schema.statistics WHERE table_schema = DATABASE() AND table_name = '%s' AND index_name = ?", managedAgentsTable),
		"CREATE UNIQUE INDEX idx_managed_agents_owner_name ON managed_agents(owner_type, owner_id, name)"); err != nil {
		return fmt.Errorf("ensure managed agent owner name uniqueness: %w", err)
	}

	return nil
}

func ensureMySQLBuildFailureReasonColumn(ctx context.Context, db *sql.DB) error {
	buildsTable, err := ResolveTableName("mysql", "builds")
	if err != nil {
		return err
	}
	var count int
	if err := queryRowRemoteSchema(ctx, db, "mysql", `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'failure_reason'`, buildsTable).Scan(&count); err != nil {
		return fmt.Errorf("inspect build failure reason column: %w", err)
	}
	if count > 0 {
		return nil
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE builds ADD COLUMN failure_reason VARCHAR(64) NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("add build failure reason column: %w", err)
	}
	return nil
}

func ensureMySQLArtifactStorageStateColumn(ctx context.Context, db *sql.DB) error {
	artifactsTable, err := ResolveTableName("mysql", "artifacts")
	if err != nil {
		return err
	}
	var count int
	if err := queryRowRemoteSchema(ctx, db, "mysql", `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'storage_state'`, artifactsTable).Scan(&count); err != nil {
		return fmt.Errorf("inspect artifact storage state column: %w", err)
	}
	if count > 0 {
		return nil
	}
	if _, err := execRemoteSchema(ctx, db, "mysql", `ALTER TABLE artifacts ADD COLUMN storage_state VARCHAR(16) NOT NULL DEFAULT 'ready'`); err != nil {
		return fmt.Errorf("add artifact storage state column: %w", err)
	}
	return nil
}

func ensureMySQLManagedAgentTelemetryColumns(ctx context.Context, db *sql.DB) error {
	managedAgentsTable, err := ResolveTableName("mysql", "managed_agents")
	if err != nil {
		return err
	}
	rows, err := queryRemoteSchema(ctx, db, "mysql", "SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?", managedAgentsTable)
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
	for _, column := range []struct{ name, definition string }{
		{"ip_address", "VARCHAR(45) NOT NULL DEFAULT ''"},
		{"uptime_seconds", "BIGINT NOT NULL DEFAULT 0"},
		{"interval_seconds", "BIGINT NOT NULL DEFAULT 30"},
		{"connected_at", "BIGINT NULL"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := execRemoteSchema(ctx, db, "mysql", "ALTER TABLE managed_agents ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	return nil
}

func ensureMySQLAgentMetricCustomColumn(ctx context.Context, db *sql.DB) error {
	metricsTable, err := ResolveTableName("mysql", "managed_agent_metrics")
	if err != nil {
		return err
	}
	rows, err := queryRemoteSchema(ctx, db, "mysql", "SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?", metricsTable)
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
	for _, column := range []struct{ name, definition string }{{"recorded_at", "TEXT NULL"}, {"custom_metrics", "TEXT NULL"}} {
		if columns[column.name] {
			continue
		}
		if _, err := execRemoteSchema(ctx, db, "mysql", "ALTER TABLE managed_agent_metrics ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	return nil
}

func ensureMySQLAuditColumns(ctx context.Context, db *sql.DB) error {
	auditTable, err := ResolveTableName("mysql", "audit_log")
	if err != nil {
		return err
	}
	rows, err := queryRemoteSchema(ctx, db, "mysql", "SELECT column_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ?", auditTable)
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
		{"actor_id", "VARCHAR(255)"},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := execRemoteSchema(ctx, db, "mysql", "ALTER TABLE audit_log ADD COLUMN "+column.name+" "+column.definition); err != nil {
			return err
		}
	}
	if !needsBackfill {
		return nil
	}
	_, err = execRemoteSchema(ctx, db, "mysql", `UPDATE audit_log SET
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
			WHEN user_id > 0 THEN CAST(user_id AS CHAR)
			WHEN username NOT IN ('system', 'scheduler', 'server', 'anonymous', '') THEN username
			ELSE NULL END
		WHERE category = 'other' OR severity = 'info' OR (actor_type = 'system' AND actor_id IS NULL)`)
	return err
}

// GetType returns the database type
func (d *MySQLDriver) GetType() string {
	return "mysql"
}
