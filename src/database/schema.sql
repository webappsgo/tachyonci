-- TachyonCI Database Schema

CREATE TABLE IF NOT EXISTS app_secrets (
    name VARCHAR(128) PRIMARY KEY,
    value TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS app_secret_revocations (
    name VARCHAR(128) NOT NULL,
    version INTEGER NOT NULL,
    node_id VARCHAR(255) NOT NULL,
    revoked_at TIMESTAMP NOT NULL,
    PRIMARY KEY (name, version, node_id)
);

CREATE TABLE IF NOT EXISTS partial_sessions (
    token_hash VARCHAR(64) PRIMARY KEY,
    account_type VARCHAR(16) NOT NULL,
    account_id BIGINT NOT NULL,
    purpose VARCHAR(32) NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_partial_sessions_expires_at ON partial_sessions(expires_at);

CREATE TABLE IF NOT EXISTS admin_sessions (
    id TEXT PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    admin_id INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'local',
    idp_sid TEXT,
    idp_sub TEXT,
    auth_method TEXT NOT NULL DEFAULT 'password' CHECK (auth_method IN ('password', 'server_token')),
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    expires_at INTEGER NOT NULL,
    last_active INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin ON admin_sessions(admin_id);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_source ON admin_sessions(source);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_idp ON admin_sessions(source, idp_sid, idp_sub);
CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);

CREATE TABLE IF NOT EXISTS user_sessions (
    id TEXT PRIMARY KEY,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT 'local',
    idp_sid TEXT,
    idp_sub TEXT,
    ip_address TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_active INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_user_sessions_source ON user_sessions(source);
CREATE INDEX IF NOT EXISTS idx_user_sessions_idp ON user_sessions(source, idp_sid, idp_sub);
CREATE INDEX IF NOT EXISTS idx_user_sessions_expires ON user_sessions(expires_at);

CREATE TABLE IF NOT EXISTS security_reports (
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
);

CREATE INDEX IF NOT EXISTS idx_security_reports_status ON security_reports(status, created_at);

CREATE TABLE IF NOT EXISTS security_thanks (
    tracking_id VARCHAR(32) PRIMARY KEY,
    credit VARCHAR(120) NOT NULL,
    handle VARCHAR(120),
    visible BOOLEAN NOT NULL DEFAULT TRUE,
    severity VARCHAR(16) NOT NULL,
    disclosed_on DATE NOT NULL
);

CREATE TABLE IF NOT EXISTS captcha_challenges (
    id VARCHAR(32) PRIMARY KEY,
    answer_hash VARCHAR(64) NOT NULL,
    expires_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_captcha_challenges_expires ON captcha_challenges(expires_at);

-- Users table
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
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
    groups TEXT,
    last_sync BIGINT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS password_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('admin', 'user')),
    account_id BIGINT NOT NULL,
    hash TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_password_history_account ON password_history(account_kind, account_id, created_at, id);

CREATE TABLE IF NOT EXISTS login_failures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('user', 'admin')),
    account_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_login_failures_account ON login_failures(account_kind, account_id, created_at);

CREATE TABLE IF NOT EXISTS account_locks (
    account_kind VARCHAR(16) NOT NULL CHECK (account_kind IN ('user', 'admin')),
    account_id BIGINT NOT NULL,
    created_at BIGINT NOT NULL DEFAULT (strftime('%s', 'now')),
    PRIMARY KEY (account_kind, account_id)
);

CREATE TABLE IF NOT EXISTS account_lockout_migrations (
    migration_key VARCHAR(128) PRIMARY KEY,
    completed_at BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_allowlist (
    cidr VARCHAR(128) NOT NULL UNIQUE,
    description VARCHAR(512) NOT NULL,
    added_at BIGINT NOT NULL,
    added_by VARCHAR(255) NOT NULL
);

CREATE TABLE IF NOT EXISTS password_resets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_type TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_password_resets_expires ON password_resets(expires_at);

CREATE TABLE IF NOT EXISTS email_verifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT NOT NULL UNIQUE,
    user_type TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    email TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    verified_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_email_verifications_expires ON email_verifications(expires_at);

CREATE TABLE IF NOT EXISTS invites (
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
    created_at INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_invites_expiration ON invites(expires_at);

CREATE TABLE IF NOT EXISTS user_preferences (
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
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_user_preferences_user ON user_preferences(user_id);

CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    password_changed_at BIGINT NOT NULL DEFAULT 0,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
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
);

CREATE TABLE IF NOT EXISTS totp_secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_type TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    secret TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
    pending_expires_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    last_used INTEGER
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_totp_user ON totp_secrets(user_type, user_id);

CREATE TABLE IF NOT EXISTS usr_totp_secrets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL UNIQUE,
    secret TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending_setup' CHECK (state IN ('pending_setup', 'pending_ack', 'active')),
    pending_expires_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    last_used INTEGER
);

CREATE TABLE IF NOT EXISTS passkeys (
    id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL UNIQUE,
    user_type TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    rp_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    credential_json TEXT NOT NULL DEFAULT '',
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT,
    aaguid TEXT,
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')),
    pending_expires_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    last_used INTEGER
);

CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_type, user_id);

CREATE TABLE IF NOT EXISTS usr_passkeys (
    id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL UNIQUE,
    user_id INTEGER NOT NULL,
    rp_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    credential_json TEXT NOT NULL DEFAULT '',
    sign_count INTEGER NOT NULL DEFAULT 0,
    transports TEXT,
    aaguid TEXT,
    state TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('pending_ack', 'active')),
    pending_expires_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    last_used INTEGER
);

CREATE INDEX IF NOT EXISTS idx_usr_passkeys_user ON usr_passkeys(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id TEXT PRIMARY KEY,
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
    user_type TEXT,
    user_id INTEGER,
    binding TEXT,
    challenge TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    session_data TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_webauthn_challenges_expires ON webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS usr_webauthn_challenges (
    id TEXT PRIMARY KEY,
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login', 'reauth')),
    user_id INTEGER,
    binding TEXT,
    challenge TEXT NOT NULL,
    rp_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    session_data TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_usr_webauthn_challenges_expires ON usr_webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS recovery_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_type TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    set_id TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')),
    used_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_recovery_keys_user ON recovery_keys(user_type, user_id, set_id);

CREATE TABLE IF NOT EXISTS usr_recovery_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    set_id TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE,
    state TEXT NOT NULL DEFAULT 'pending_ack' CHECK (state IN ('pending_ack', 'active')),
    used_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_usr_recovery_keys_user ON usr_recovery_keys(user_id, set_id);

CREATE TABLE IF NOT EXISTS recovery_acknowledgements (
    id_hash TEXT PRIMARY KEY,
    user_type TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')),
    credential_id TEXT NOT NULL,
    set_id TEXT NOT NULL,
    set_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE TABLE IF NOT EXISTS usr_recovery_acknowledgements (
    id_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    credential_kind TEXT NOT NULL CHECK (credential_kind IN ('totp', 'passkey')),
    credential_id TEXT NOT NULL,
    set_id TEXT NOT NULL,
    set_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE TABLE IF NOT EXISTS webauthn_users (
    user_id INTEGER NOT NULL,
    rp_id TEXT NOT NULL,
    user_handle TEXT NOT NULL,
    PRIMARY KEY (user_id, rp_id),
    UNIQUE (rp_id, user_handle)
);

CREATE TABLE IF NOT EXISTS usr_webauthn_users (
    user_id INTEGER NOT NULL,
    rp_id TEXT NOT NULL,
    user_handle TEXT NOT NULL,
    PRIMARY KEY (user_id, rp_id),
    UNIQUE (rp_id, user_handle)
);

CREATE TABLE IF NOT EXISTS reauth_proofs (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    binding TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER
);

CREATE INDEX IF NOT EXISTS idx_reauth_proofs_user ON reauth_proofs(user_id);
CREATE INDEX IF NOT EXISTS idx_reauth_proofs_expiry ON reauth_proofs(expires_at);

-- Projects table
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    name VARCHAR(255) NOT NULL,
    repository_url TEXT NOT NULL,
    branch VARCHAR(255) DEFAULT 'main',
    pipeline_config TEXT,
    auto_detect BOOLEAN DEFAULT TRUE,
    storage_connection_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id),
    UNIQUE(user_id, name)
);

-- Builds table
CREATE TABLE IF NOT EXISTS builds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL,
    build_number INTEGER NOT NULL,
    status VARCHAR(50) NOT NULL DEFAULT 'queued',
    trigger VARCHAR(50) NOT NULL DEFAULT 'manual',
    commit_sha VARCHAR(40),
    commit_message TEXT,
    commit_author VARCHAR(255),
    branch VARCHAR(255),
    repository_url TEXT,
    container_image VARCHAR(255),
    started_at TIMESTAMP,
    finished_at TIMESTAMP,
    duration INTEGER DEFAULT 0,
    log_path TEXT,
    artifacts TEXT,
    failure_reason TEXT NOT NULL DEFAULT '',
    FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE,
    UNIQUE(project_id, build_number)
);

-- Nodes table
CREATE TABLE IF NOT EXISTS nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname VARCHAR(255) UNIQUE NOT NULL,
    ip_address VARCHAR(45),
    port INTEGER DEFAULT 8080,
    architecture VARCHAR(50),
    os VARCHAR(50),
    role VARCHAR(50),
    capacity TEXT,
    labels TEXT,
    last_heartbeat TIMESTAMP,
    status VARCHAR(50) DEFAULT 'offline'
);

CREATE TABLE IF NOT EXISTS managed_agents (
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
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_managed_agents_owner_name
    ON managed_agents(owner_type, owner_id, LOWER(name));

CREATE TABLE IF NOT EXISTS managed_agent_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    collected_at INTEGER NOT NULL,
    metrics_json TEXT NOT NULL,
    recorded_at TEXT,
    custom_metrics TEXT,
    FOREIGN KEY(agent_id) REFERENCES managed_agents(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cloud_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    provider VARCHAR(50) NOT NULL,
    account_name VARCHAR(255) NOT NULL,
    credentials_encrypted TEXT NOT NULL,
    monthly_budget DECIMAL(14,2),
    current_spend DECIMAL(14,2),
    UNIQUE(user_id, provider, account_name)
);

CREATE TABLE IF NOT EXISTS user_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    connection_type VARCHAR(50) NOT NULL,
    connection_details_encrypted TEXT NOT NULL,
    architecture VARCHAR(50),
    exclusive BOOLEAN DEFAULT TRUE,
    UNIQUE(user_id, name)
);

CREATE TABLE IF NOT EXISTS user_budgets (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider TEXT NOT NULL DEFAULT '',
    monthly_budget DECIMAL(14,2),
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(user_id, provider)
);

-- Server settings table
CREATE TABLE IF NOT EXISTS server_settings (
    key VARCHAR(255) PRIMARY KEY,
    value TEXT,
    type VARCHAR(50),
    category VARCHAR(50),
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS server_request_hours (
    hour_start BIGINT PRIMARY KEY,
    request_count BIGINT NOT NULL DEFAULT 0
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_builds_project_id ON builds(project_id);
CREATE INDEX IF NOT EXISTS idx_builds_status ON builds(status);
CREATE INDEX IF NOT EXISTS idx_builds_created_at ON builds(started_at);
CREATE INDEX IF NOT EXISTS idx_projects_user_id ON projects(user_id);
CREATE INDEX IF NOT EXISTS idx_nodes_status ON nodes(status);

CREATE TABLE IF NOT EXISTS user_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    read_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_user_notifications_owner_created ON user_notifications(user_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS admin_notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    read_at TIMESTAMP,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_admin_notifications_owner_created ON admin_notifications(admin_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS admin_notification_preferences (
    admin_id INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
    preferences TEXT NOT NULL DEFAULT '{}',
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS admin_ui_preferences (
    admin_id INTEGER PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
    preferences TEXT NOT NULL DEFAULT '{}',
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS privacy_requests (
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
);

CREATE INDEX IF NOT EXISTS idx_privacy_requests_user ON privacy_requests(user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_privacy_requests_claim ON privacy_requests(status, run_after);

CREATE TABLE IF NOT EXISTS privacy_subjects (
    subject_ref TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS privacy_cleanup_outbox (
    id              TEXT PRIMARY KEY,
    request_id      TEXT NOT NULL,
    subject_ref     TEXT NOT NULL,
    target_kind     TEXT NOT NULL CHECK (target_kind IN ('database', 'file', 'provider')),
    target          TEXT NOT NULL,
    action          TEXT NOT NULL,
    reference_enc   TEXT NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL,
    last_error_code TEXT,
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_due ON privacy_cleanup_outbox(next_attempt_at);
CREATE INDEX IF NOT EXISTS idx_privacy_cleanup_outbox_request ON privacy_cleanup_outbox(request_id);

CREATE TABLE IF NOT EXISTS user_avatar_settings (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    avatar_type VARCHAR(16) NOT NULL DEFAULT 'gravatar',
    avatar_url TEXT NOT NULL DEFAULT '',
    updated_at BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS user_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    result TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_activity_user ON user_activity(user_id, event_type, created_at DESC);

CREATE TABLE IF NOT EXISTS user_api_daily_counts (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    activity_date DATE NOT NULL,
    request_count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(user_id, activity_date)
);

CREATE TABLE IF NOT EXISTS learned_origins (
    host TEXT PRIMARY KEY,
    scheme TEXT NOT NULL DEFAULT 'https' CHECK (scheme IN ('http', 'https')),
    first_seen INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    observed_at INTEGER NOT NULL DEFAULT (strftime('%s', 'now')),
    source TEXT NOT NULL DEFAULT 'trusted_proxy'
);

CREATE INDEX IF NOT EXISTS idx_learned_origins_observed ON learned_origins(observed_at);
