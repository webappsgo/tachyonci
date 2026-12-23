# Configuration

TachyonCI reads configuration from the directory selected by `--config`, then
`CONFIG_DIR`, then the platform default.

## Files

| File | Purpose |
|------|---------|
| `{config_dir}/server.yml` | Base configuration, created on first run |
| `{config_dir}/server.d/*.yml` and `*.yaml` | Optional overrides, merged in byte-wise filename order |
| `{config_dir}/secrets.yml` | Credentials, including database and SMTP secrets |

The default `{config_dir}` is `/etc/casapps/tachyonci` for privileged Linux and
BSD services, `/usr/local/etc/casapps/tachyonci` for privileged FreeBSD/OpenBSD/
NetBSD services, `~/Library/Application Support/casapps/tachyonci` for an
unprivileged macOS process, `/Library/Application Support/casapps/tachyonci` for
a privileged macOS service, `%APPDATA%\casapps\tachyonci` for an unprivileged
Windows process, and `%PROGRAMDATA%\casapps\tachyonci` for a privileged Windows
service. Unprivileged Linux and BSD processes use
`~/.config/casapps/tachyonci`. The shipped container entrypoint sets
`CONFIG_DIR=/config/tachyonci`.

Only regular `.yml` and `.yaml` files directly inside `server.d/` are loaded.
Names are sorted byte-wise. Hidden files, subdirectories, and backup files
such as `.bak`, `~`, and `.orig` are ignored. A symlinked drop-in is read
through its link without being modified, and `server.d/` itself may be a
symlink.
`yaml.d/` is the legacy directory name; see [Upgrading](#upgrading).

## Precedence (lowest to highest)

Built-in defaults → `server.yml` → `server.d/` drop-ins in byte-wise filename
order → `server.d/cluster.yml` in Cluster Mode → `secrets.yml` → every-start
environment variables → command-line flags. Maps merge recursively; a scalar
or list replaces the lower value. In Cluster Mode, the database is authoritative
for shared settings and each node materializes them in the generated
`server.d/cluster.yml`; local edits to shared keys have no effect.

For example, if `server.yml` sets `server.port: 64580`, a later
`server.d/ports.yml` sets `server.port: 64581`, and the process has
`PORT=64582`, port `64582` wins. An explicit `--port 64583` wins over all
three.

## Missing, empty and invalid values

Missing and `null` values do not set a layer, so the next lower layer applies.
An empty string, list, or map does the same unless the key below defines an
empty value. Those keys accept the empty value as a real setting:

| Key | Meaning when empty |
|-----|--------------------|
| `server.port` | Choose and save an available port on first run. |
| `server.public_origin` | Use the first valid `DOMAIN` entry. |
| `server.baseurl` | Serve from the root path. |
| `server.token` | Generate the operator token on first run. |
| `db.driver` | Keep the SQLite default. |
| `db.url` | Use SQLite at `{db_dir}/server.db`. |
| `db.port` | Use the selected driver's default port. |
| `db.sslmode` | Enable TLS only when requested by the connection URL. |
| `log.level` | Follow the current application mode. |
| `log.custom` | Fall back to `log.access.custom`, then the Apache access-log layout with one warning. |
| `log.access.custom` | Fall back to `log.custom`, then the Apache access-log layout with one warning. |
| `log.audit.compress` | Follow `log.compress`. |
| `log.syslog.address` | Disable syslog forwarding. |
| `log.audit.group` | Do not grant a separate group read access. |
| `metrics.loki.url` | Disable Loki forwarding. |
| `ssl.key` | Use the private key in `ssl.cert`. |
| `ssl.letsencrypt.email` | Use `contact.admin.email`. |
| `web.headers.dns_prefetch_control` | Omit the header and keep the browser default. |
| `web.cors` | Send no CORS headers. |
| `web.security.policy` | Use the built-in safe-harbor text. |
| `web.ui.accent` | Use the built-in accent color. |
| `security.encryption_key` | Generate the key on first run. |
| `security.encryption_key_rotated_at` | Keep the value empty until the first rotation. |
| `security.blocklists.reject_message` | Use the translated forbidden message. |
| `user.preferences.use_tor_network` | Inherit `tor.use_network`. |
| `user.registration.allowed_domains` | Allow all e-mail domains. |
| `notify.email.smtp_host` | Auto-detect a local SMTP server. |
| `notify.email.from_name` | Use the application title. |
| `notify.email.from_email` | Use `no-reply@{fqdn}`. |
| `contact.admin.email` | Treat it as unset. |
| `contact.abuse.email` | Publish no abuse e-mail address; the standard role mailbox is opt-in. |
| `contact.general.email` | Publish no general contact address; delivery to the general recipient still uses `contact.admin.email`. |
| `backup.encryption.password` | Leave scheduled backup encryption disabled. |
| `update.cli_min_version`, `update.agent_min_version` | Enforce no minimum version. |
| `tor.contact_email` | Publish no contact e-mail. |
| `tor.binary`, `i2p.binary` | Detect the executable automatically. |
| `branding.content.{name}.body` | Add no custom content for that name; built-in content remains. |

`ssl.letsencrypt.domains: []` uses the resolved domain names. An empty
`security.mfa.methods` list is invalid because at least one method is required.
For a non-empty invalid value (wrong type, range, validation, or a duplicate
scalar key within one file), the server logs one warning naming the file, line,
and key, then uses the next lower layer. A file value shadowed by an every-start
environment variable or flag is not validated until that override is removed.
A file that cannot be parsed is skipped at startup; on reload its last good
copy remains active. The parse error is logged. Invalid values do not stop
startup; an unusable `server.yml` or `secrets.yml` permissions state is the
exception. A malformed `server.token` starts in degraded health with operator
authentication failing closed.

## Where changes are saved

The administrator panel, CLI, and setup write each changed setting to its
supplying source: `server.yml` when only the built-in default applies, the
drop-in that currently supplies an override, or `secrets.yml` for a
credential. They preserve other values and comments in that file. A read-only
source rejects the change instead of saving it elsewhere. In Cluster Mode,
shared settings are written to the database and nodes regenerate
`server.d/cluster.yml`; node-local settings stay in their local files. The
server does not move settings between files, except that credentials are
stored in `secrets.yml`.

Current implementation gap: source-aware persistence is wired for database
and logging settings (`src/config/database_settings.go` and
`src/config/logging.go`); other administrator/API save paths still need to be
aligned with this contract. Database-backed shared-setting synchronization
is also not implemented in the current configuration code.

## Environment Variables

Directory, listener, domain, mode, timezone, and terminal variables apply on
every start and are never persisted. Init-only variables seed first-run
configuration and are ignored after setup. Cluster join variables remain
available until the node joins. Command-scoped backup passwords are read only
by the named maintenance command and are never logged.

### Every-start variables

| Variable | Effect |
|----------|--------|
| `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`, `DATABASE_DIR`, `BACKUP_DIR` | Select directories; the corresponding supported flags take precedence |
| `PORT` | Overrides the configured listener port unless `--port` is set |
| `LISTEN` | Overrides the configured listener address unless `--address` is set |
| `DOMAIN` | Supplies the public domain name or comma-separated domain allowlist |
| `HOSTNAME` | Operating-system/container hostname fallback for startup URLs; never saved |
| `MODE`, `DEBUG` | Select the run mode and debug behavior; explicit flags take precedence |
| `PID_FILE` | Selects the PID file unless `--pid` is set |
| `TZ` | Selects the server timezone |
| `NO_COLOR`, `TERM` | Control terminal color, emoji, and display behavior |
| `TACHYONCI_OUTPUT_COLOR`, `TACHYONCI_OUTPUT_EMOJI` | Override each binary's `output.color` and `output.emoji` settings |

`server.fqdn` records the hostname detected during first run for operator
reference; it is not a public URL origin. `DOMAIN` is the explicit public domain
allowlist and its first valid entry is primary. If `DOMAIN` is unset, request
URLs may use a valid request domain. Each entry is normalized before validation:
`http://` or `https://`, path, query, fragment, port, and trailing dot are
removed, then the domain is lowercased. Other schemes and userinfo are rejected;
duplicates after normalization collapse into one entry. Changed values are
logged at info level, and invalid entries are skipped with a warning.
`server.public_origin` supplies a fixed HTTP or HTTPS origin for direct account
activation links. It does not replace request-based origins for page links.
HTTPS is required for public domains; HTTP is accepted only for loopback, private,
or overlay addresses. The origin must not include a path, query, fragment, or
userinfo.
Set it in the admin URL Detection page or in `server.yml` / a `server.d/`
drop-in; there is no environment variable for this setting.
Request-scoped URLs use trusted proxy data, an allowed request domain, or the
configured URL resolver. If no domain resolves, link helpers return a relative
path; consumers that require an absolute URL omit the URL or report that the
origin is unavailable. Startup URLs use configured domain and listener settings
and are omitted when no safe domain resolves. Saving URL Detection settings
refreshes the process resolver without restarting. The `live_reload` option
controls learned-domain updates: enabled nodes refresh from shared database state
as domains are learned; disabled nodes keep the last settings-reload snapshot.
Learned domains stop being used after the configured sample window expires.

### Init-only variables

| Variable | Seeds on first run |
|----------|--------------------|
| `APPLICATION_NAME`, `APPLICATION_TAGLINE` | Server branding |
| `DATABASE_DRIVER`, `DATABASE_URL`, `DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_TOKEN` | Database connection; credentials are stored in `secrets.yml` |
| `CACHE_URL`, `CACHE_TYPE`, `CACHE_HOST`, `CACHE_PORT`, `CACHE_DB`, `CACHE_USER`, `CACHE_PASSWORD` | Cache connection; credentials are stored in `secrets.yml` |
| `I2P_ENABLED` | Seeds `server.i2p.enabled` on first run; `--i2p` remains an every-start flag |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_TLS`, `SMTP_FROM_NAME`, `SMTP_FROM_EMAIL` | SMTP settings in `server.yml` |
| `SMTP_PASSWORD` | SMTP credential in `secrets.yml` |
| `CLUSTER_API_KEY`, `CLUSTER_API_SERVER` | Automation-only cluster initialization/join values; read until the node joins |

`TACHYONCI_BACKUP_PASSWORD` and `TACHYONCI_BACKUP_PASSWORD_NEW` are
command-scoped, not configuration values. The previous `CASCI_*` names remain
fallback aliases for project-prefixed token, output, and backup-password
variables during upgrades. Agent and CLI settings are documented in
[Agent management](agents.md) and [CLI reference](cli.md).

## Cluster Mode

Cluster join and bootstrap support is partial; shared configuration sync is
not implemented. The AI.md contract assigns these canonical settings to each
node: `server.port`, `server.address`, `server.fqdn`, `server.mode`,
`server.api_version`, `server.baseurl`, `server.pid`, `server.daemonize`,
`debug.*`, `database`, `cache`, `ssl`, `trusted_proxies`, and every `cluster.*`
setting except `cluster.prune_after`. The contract assigns other settings,
including project-specific settings and `cluster.prune_after`, to the shared
cluster configuration. It specifies that shared values come from the remote
database and are materialized in generated `server.d/cluster.yml`; this
database-backed sync and the separate encrypted `srv_secrets` propagation
are not implemented. Do not rely on cross-node configuration or secret
updates. `security.encryption_key` is the exception to `srv_secrets`: AI.md
specifies it is never stored in the database and is delivered to joining nodes
through the bootstrap payload and key-rotation flow.

## Upgrading

Older installations may have `{config_dir}/yaml.d/`. On startup, it is renamed
to `server.d/` when that directory does not already exist; if both exist,
`server.d/` takes precedence. If the config directory is read-only, the old
directory remains readable as a fallback. Legacy key renames are applied
in-place in their original file and retain a `.bak` copy. After the explicit
repository rename from `casci` to `tachyonci`, startup also moves each default
`casapps/casci` config, data, cache, log, or backup directory to its matching
`casapps/tachyonci` path before loading configuration. It refuses to merge when
both old and new directories exist or when the old path is a symlink. An
explicit path environment override disables migration for that path. Resolve
any reported conflict by backing up and reconciling the directories before
starting the server again.

## Reference

The schema example and topic sections below describe supported settings.
The reference below lists canonical server configuration keys with their
defaults, meanings, and restart requirements from AI.md PART 5.

### Configuration structure

Configuration keys use the canonical dotted paths below. Top-level sections
such as `db`, `ssl`, `tor`, and `web` are not nested under `server`; `server`
contains process identity and listener settings. The example is intentionally
small; defaults make the other keys optional.

```yaml
server:
  address: "[::]"
  mode: production
  admin_path: administration
  api_version: v1
  baseurl: /
config:
  dir: /etc/casapps/tachyonci
db:
  driver: sqlite
ssl:
  enabled: false
tor:
  enabled: true
web:
  cors: "*"
output:
  color: auto
```

Terminal output preferences live at the root of the server's configuration as
`output.color` and `output.emoji`; they do not control logs. `NO_COLOR` disables
color and emoji when non-empty, and `TERM=dumb` disables them. The documented
truthy and falsey forms are described in AI.md PART 5, “Boolean Handling.”

### Configuration key reference

This catalog follows the canonical keys, defaults, and descriptions in AI.md
PART 5. Data types are apparent from the default value. “Restart required” is
“Yes” only for settings listed by PART 5 “Smart Config Reload”; all other
settings apply through live reload when the runtime supports that setting.
Credential keys are marked “secret” and belong in `secrets.yml`. The database
and cache key tables apply when those backends are configured. Organization
and custom-domain settings are defined by the template but inactive here:
SPEC.md enables PART 34 and disables PARTS 35 and 36. IDEA.md defines no
additional project-specific server configuration keys.

#### `server.*`: Server identity

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `server.port` | `{random}` | Listen port; empty picks a free port in the 64xxx range at first run, then keeps it | Yes |
| `server.address` | `"[::]"` | Listen address; quote it, a bare `[::]` is a YAML list (default dual-stack) | Yes |
| `server.mode` | `production` | `production`, `development` or `debug` (explicit opt-in; fixed at start) | Yes |
| `server.fqdn` | `{hostname}` | Host name detected at first run, informational: `DOMAIN` fixes the public host | No |
| `server.public_origin` | `""` | Fixed origin for links that must not follow the request host; empty uses the first `DOMAIN` host | No |
| `server.admin_path` | `administration` | URL path of the admin panel | No |
| `server.api_version` | `v1` | API version prefix of `/api/{api_version}/` routes | No |
| `server.pid` | `true` | Create and check the PID file at start (false: none outside containers) | Yes |
| `server.daemonize` | `false` | Detach from the terminal at start (a service manager is the normal way) | Yes |
| `server.baseurl` | `/` | Path prefix when served below a sub-path; empty or `/` serves from the root | No |
| `server.token` | (generated) | Operator token (secret): generated at first run when empty, kept in `secrets.yml` | No |

#### `config.*`: Directories

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `config.dir` | `{config_dir}` | Configuration directory (`--config`, then `CONFIG_DIR`, then the platform default; the file locates itself through these, so the app never writes this key to the file, and a value an operator writes here is accepted but informational and never used to find the file) | Yes |

#### `data.*`: Directories

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `data.dir` | `{data_dir}` | Data directory (`--data`, then `DATA_DIR`, then this key) | Yes |
| `data.cve.source` | `"https://services.nvd.nist.gov/rest/json/cves/2.0"` | NVD (NIST National Vulnerability Database) | No |
| `data.cve.api_key` | `""` | Optional NVD API key (secret) | No |
| `data.trivy.enabled` | `false` | Aqua Trivy vulnerability database (optional, for container scanning) | No |
| `data.trivy.source` | `"ghcr.io/aquasecurity/trivy-db:2"` | Trivy database source (OCI layer, schema version 2) | No |

#### `cache.*`: Cache

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `cache.dir` | `{cache_dir}` | Cache directory (`--cache`, then `CACHE_DIR`, then this key) | Yes |
| `cache.type` | `memory` | `none`, `memory`, `valkey` or `redis` (use valkey or redis for cluster mode) | No |
| `cache.url` | `""` | Connection URL; when set it wins over host, port, password and db | No |
| `cache.host` | `localhost` | Individual connection settings (alternative to url) | No |
| `cache.port` | `6379` | Cache port | No |
| `cache.username` | `""` | ACL username (Redis 6+) | No |
| `cache.password` | `""` | Cache password (secret) | No |
| `cache.db` | `0` | Cache database number | No |
| `cache.tls` | `false` | TLS settings (for secure connections) | No |
| `cache.tls_skip_verify` | `true` | true = accept any certificate (self-signed); a set `cache.tls_ca` with no mode stated verifies the certificate instead ("TLS", `verify-full`) | No |
| `cache.tls_ca` | `""` | Private CA and client certificate | No |
| `cache.tls_cert` | `""` | Client certificate for TLS | No |
| `cache.tls_key` | `""` | Client key for TLS | No |
| `cache.pool_size` | `10` | Connection pool | No |
| `cache.min_idle` | `2` | Minimum idle connections | No |
| `cache.timeout` | `5s` | Operation timeout | No |
| `cache.prefix` | `"{project_name}:"` | Key prefix to avoid collisions (use unique prefix per app) | No |
| `cache.ttl` | `1h` | Default TTL | No |
| `cache.cluster` | `false` | Cluster settings (when using Valkey/Redis Cluster) | No |
| `cache.cluster_nodes` | `[]` | e.g., ["node1:6379", "node2:6379", "node3:6379"] | No |

#### `db.*`: Database

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `db.driver` | `sqlite` | `sqlite`, `libsql`, `postgres`, `mysql` (`mariadb`) or `mssql`; empty keeps the SQLite default (MongoDB is only a project-specific block, never `db.driver`) | Yes |
| `db.url` | `""` | Full connection URL; empty uses SQLite at `{db_dir}/server.db`; when set it wins over host, port, name, username and password; `${DATABASE_URL}` ties it to the environment | Yes |
| `db.token` | `""` | libSQL auth token (secret, kept in `secrets.yml`; "Secrets File") | Yes |
| `db.host` | `localhost` | Database host (remote drivers) | Yes |
| `db.port` | `""` | Database port; empty uses the driver default (PostgreSQL `5432`, MySQL and MariaDB `3306`, SQL Server `1433`) | Yes |
| `db.name` | `{project_name}` | Database name | Yes |
| `db.username` | `{project_name}` | Database user | Yes |
| `db.password` | `""` | Database password (secret); `${DB_PASSWORD}` ties it to the environment | Yes |
| `db.sslmode` | `""` | `disable`, `prefer`, `require`, `verify-ca` or `verify-full`; empty: TLS only when the connection string asks for it ("TLS") | Yes |
| `db.cache.path` | `{data_dir}/db/cache.db` | Local SQLite mirror file kept beside a remote primary database | Yes |
| `db.cache.sync_interval` | `30s` | How often the mirror pulls changes from the remote | Yes |
| `db.cache.max_age` | `1h` | Mirror age after which a read goes to the remote while it is reachable | Yes |
| `db.replicas` | `[]` | Downstream replicas (optional) | Yes |
| `db.sync.enabled` | `true` | Auto-sync between all databases | Yes |
| `db.sync.interval` | `5s` | Sync check interval | Yes |
| `db.pool.max_open` | `25` | Max open connections | Yes |
| `db.pool.max_idle` | `5` | Max idle connections | Yes |
| `db.pool.max_lifetime` | `5m` | Max connection lifetime | Yes |
| `db.pool.max_idle_time` | `1m` | Max idle time before close | Yes |
| `db.ssl_ca` | `""` | Private CA bundle used to verify the remote database server certificate (not used by `libsql`) | Yes |
| `db.ssl_cert` | `""` | Client certificate path for mutual TLS (not used by `libsql`) | Yes |
| `db.ssl_key` | `""` | Client key path for mutual TLS (not used by `libsql`) | Yes |

#### `log.*`: Logging

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `log.dir` | `{log_dir}` | Log directory (`--log`, then `LOG_DIR`, then this key) | Yes |
| `log.level` | `""` | `debug`, `info`, `warn` or `error`; empty follows the mode | No |
| `log.access.type` | `apache` | Access log layout: `apache`, `nginx`, `json` or `custom` | No |
| `log.access.file` | `access.log` | Access log file name inside `log.dir` | No |
| `log.error.file` | `error.log` | Error log file name inside `log.dir` | No |
| `log.custom` | `""` | Fallback format for the access log when `log.access.type` is `custom`; `log.access.custom` takes precedence | No |
| `log.access.custom` | `""` | Access log format used when `log.access.type` is `custom`; falls back to `log.custom`, then to Apache format with one warning | No |
| `log.rotate` | `weekly,50MB` | Rotation policy for every log: `{daily\|weekly\|monthly}[,{size}]` | No |
| `log.keep` | `none` | Rotated files kept; `none` keeps what the rotation policy leaves | No |
| `log.compress` | `false` | Compress rotated files of every log kind with gzip (only useful when `log.keep` is not `none`); `log.audit.compress` is the only per-kind override | No |
| `log.access.rotate` | `monthly` | Rotation policy of the access log, overriding `log.rotate` | No |
| `log.server.type` | `text` | Server log format | No |
| `log.error.type` | `text` | Error log format | No |
| `log.audit.enabled` | `true` | Write the audit log | No |
| `log.audit.type` | `json` | Audit log format | No |
| `log.audit.rotate` | `daily` | Rotation policy of the audit log | No |
| `log.audit.compress` | `""` | `true` or `false` for the audit log; empty follows `log.compress` (only useful when `log.audit.keep` is not `none`) | No |
| `log.security.type` | `fail2ban` | Security log format | No |
| `log.debug.enabled` | `false` | Debug log has an enabled flag since it's for troubleshooting only | No |
| `log.debug.type` | `text` | Debug log format | No |
| `log.syslog.enabled` | `false` | requires a valid address when enabled | No |
| `log.syslog.forward_debug` | `false` | true also forwards the debug stream to this sink only | No |
| `log.syslog.address` | `""` | Syslog target `host:port` or Unix socket path; empty = no syslog | No |
| `log.syslog.transport` | `udp` | `udp`, `tcp` or `tls` | No |
| `log.syslog.app_name` | `"{project_name}"` | Syslog APP-NAME | No |
| `log.syslog.facility` | `user` | Syslog facility | No |
| `log.syslog.tls_verify_peer` | `true` | Verify the syslog server certificate (TLS only) | No |
| `log.syslog.tls_ca_file` | `""` | CA bundle for the syslog server | No |
| `log.syslog.tls_client_cert_file` | `""` | Client certificate for mutual TLS to syslog | No |
| `log.syslog.tls_client_key_file` | `""` | Client key for mutual TLS to syslog | No |
| `log.audit.file` | `audit.log` | Audit log file name inside `log.dir` | Yes |
| `log.audit.keep` | `none` | none, N, Nd, Nw, Nm | No |
| `log.audit.group` | `""` | System mode: an existing group that may read the audit log; empty = none | Yes |
| `log.audit.mask_usernames` | `false` | Mask user names in logs (e-mail addresses are always masked) | No |
| `log.audit.include_user_agent` | `true` | Add the User-Agent to audit entries | No |

#### `output.*`: Terminal output

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `output.color` | `auto` | Color of the server's own terminal output: `auto`, or any truthy or falsey value (`--color`, `{PROJECT_NAME}_OUTPUT_COLOR`); a non-empty `NO_COLOR` overrides it (PART 8) | No |
| `output.emoji` | unset | Truthy or falsey forces emojis on or off; unset is automatic (`{PROJECT_NAME}_OUTPUT_EMOJI`); a non-empty `NO_COLOR` overrides it (PART 8) | No |

#### `metrics.*`: Metrics and Loki

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `metrics.loki.url` | `""` | Loki push URL; empty = no Loki forwarding | No |
| `metrics.loki.token.push` | `""` | Bearer token sent to Loki on every push (secret, set by the operator, never generated) | No |
| `metrics.loki.token.pull` | `""` | Token that protects `/server/metrics/loki` (secret, generated into `secrets.yml` when unset) | No |
| `metrics.loki.enabled` | `false` | Forward logs to Loki; requires a valid `metrics.loki.url` | No |
| `metrics.loki.debug` | `false` | true also forwards the debug stream to this sink only | No |
| `metrics.loki.tenant` | `""` | Loki tenant ID (`X-Scope-OrgID`) | No |
| `metrics.loki.username` | `""` | secret for Basic authentication | No |
| `metrics.loki.password` | `""` | secret for Basic authentication | No |
| `metrics.loki.environment` | `""` | Value of the `environment` label | No |
| `metrics.enabled` | `true` | Serve the metrics endpoint | No |
| `metrics.root.enabled` | `true` | Also serve metrics at the root path | No |
| `metrics.allow_unauthenticated` | `false` | Skip metrics token checks, for firewalled internal networks only | No |
| `metrics.prometheus.token` | `""` | Per-service bearer tokens - generated into secrets.yml when unset | No |
| `metrics.grafana.token` | `""` | Bearer token for Grafana scrapes (secret) | No |
| `metrics.include_system` | `true` | Include system metrics (CPU, memory, disk) | No |
| `metrics.include_runtime` | `true` | Include runtime metrics | No |
| `metrics.duration_buckets` | `[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10]` | Histogram buckets for request duration (seconds) | No |
| `metrics.size_buckets` | `[100, 1000, 10000, 100000, 1000000, 10000000]` | Histogram buckets for request size (bytes) | No |

#### `ssl.*`: TLS

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `ssl.enabled` | `false` | Serve HTTPS directly (false: plain HTTP behind a reverse proxy) | Yes |
| `ssl.letsencrypt.enabled` | `false` | Obtain and renew certificates from Let's Encrypt | No |
| `ssl.cert` | `""` | Manual certificate path (PEM, full chain; user managed, no auto-renewal); when set and loadable the pair is used INSTEAD of auto-detection | Yes |
| `ssl.key` | `""` | Manual private-key path (PEM); empty means the key is in the `ssl.cert` file; a key without `ssl.cert` is ignored with ONE warning; a pair that cannot be loaded is ONE warning and auto-detection applies ("Startup Never Fails") | Yes |
| `ssl.min_version` | `"TLS1.2"` | TLS1.2, TLS1.3 | Yes |
| `ssl.letsencrypt.email` | `""` | ACME account e-mail; empty uses `contact.admin.email` | No |
| `ssl.letsencrypt.challenge` | `http-01` | http-01, tls-alpn-01, dns-01 | No |
| `ssl.letsencrypt.staging` | `false` | Use staging server for testing | No |
| `ssl.letsencrypt.domains` | `[]` | Certificate domains | No |
| `ssl.letsencrypt.dns_provider` | `""` | DNS provider ID; used by the `dns-01` challenge only | No |
| `ssl.letsencrypt.dns_credentials` | `{}` | ONE flat map of the provider's lego environment variable names to string values (secrets, kept in `secrets.yml`), for example `DNSUPDATE_TSIG_KEY: "acme"` | No |

#### `limit.*`: Limits

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `limit.read.requests` | `120` | per minute per IP (per token when authenticated) | No |
| `limit.read.window` | `60` | Window in seconds of the `read` class | No |
| `limit.write.requests` | `10` | per minute per IP (per token when authenticated) | No |
| `limit.write.window` | `60` | Window in seconds of the `write` class | No |
| `limit.health.requests` | `120` | per minute per IP (per token when authenticated) (health/status endpoints) | No |
| `limit.health.window` | `60` | Window in seconds of the `health` class | No |
| `limit.strict.requests` | `10` | Token issue, reveal, rotate and revoke: requests per window | No |
| `limit.strict.window` | `900` | Window in seconds of the `strict` class | No |
| `limit.auth_failures.requests` | `5` | Failed authentications per IP before lockout | No |
| `limit.auth_failures.window` | `900` | Window in seconds of the `auth_failures` class | No |
| `limit.auth_failures.prefix_requests` | `20` | Failed comparisons against one token prefix, all IPs together | No |
| `limit.auth_failures.global_requests` | `1000` | failed attempts server-wide | No |
| `limit.file_upload.requests` | `10` | per hour per IP (per authenticated principal and client IP) | No |
| `limit.file_upload.window` | `3600` | Window in seconds of the `file_upload` class | No |
| `limit.global_burst` | `240` | per minute per IP (per token when authenticated) (absolute ceiling across all endpoint types) | No |
| `limit.max_body_size` | `10MB` | Largest accepted request body | No |
| `limit.max_active_requests` | `CPU-scaled` | Optional override; omitted, it is `max(32, min(4096, logical CPUs × 64))` | No |
| `limit.read_timeout` | `30s` | HTTP read timeout | No |
| `limit.write_timeout` | `30s` | HTTP write timeout | No |
| `limit.idle_timeout` | `120s` | HTTP keep-alive idle timeout | No |

#### `compression.*`: Compression

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `compression.enabled` | `true` | Compress responses (gzip, brotli) when the client accepts it | No |
| `compression.level` | `5` | Compression level 1-9 | No |
| `compression.types` | `[text/html, text/css, text/javascript, application/json, application/xml]` | MIME types to compress | No |

#### `web.*`: Web

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `web.cors` | `"*"` | `*` (default: origin resolution continues), `fqdn`, `remote`, an origin list or a mix; empty = no CORS | No |
| `web.hsts.enabled` | `true` | Send the `Strict-Transport-Security` header | No |
| `web.hsts.max_age_seconds` | `63072000` | HSTS lifetime in seconds (2 years, preload-list eligible) | No |
| `web.hsts.include_subdomains` | `true` | Add `includeSubDomains` to the HSTS header | No |
| `web.hsts.preload` | `true` | Add `preload` to the HSTS header | No |
| `web.reports.rate_limit_per_minute` | `60` | Public reports endpoints: refill rate per IP | No |
| `web.reports.rate_limit_per_ip_burst` | `10` | Token-bucket capacity per IP | No |
| `web.headers.coop` | `"unsafe-none"` | Modern / privacy / cross-origin headers — see subsections below | No |
| `web.headers.coep` | `"unsafe-none"` | Cross-Origin-Embedder-Policy | No |
| `web.headers.corp` | `"cross-origin"` | Cross-Origin-Resource-Policy | No |
| `web.headers.origin_agent_cluster` | `true` | Send the `Origin-Agent-Cluster` header | No |
| `web.headers.cross_domain_policies` | `"none"` | X-Permitted-Cross-Domain-Policies | No |
| `web.headers.dns_prefetch_control` | `""` | "" = omit (browser default) | No |
| `web.headers.honor_sec_gpc` | `true` | Treat a `Sec-GPC: 1` request as an opt-out of sale and sharing | No |
| `web.headers.honor_dnt` | `false` | DNT is dead in modern browsers — off by default | No |
| `web.headers.sec_fetch_validation` | `true` | Reject cross-site state-changing requests on frontend routes only (a CSRF defense layer) | No |
| `web.headers.server_timing_in_debug_only` | `true` | never emit Server-Timing in production | No |
| `web.headers.clear_site_data_on_logout` | `true` | Send `Clear-Site-Data` on logout | No |
| `web.headers.clear_site_data_on_account_delete` | `true` | Send `Clear-Site-Data` on account deletion | No |
| `web.headers.clear_site_data_on_consent_withdrawal` | `true` | Send `Clear-Site-Data` when consent is withdrawn | No |
| `web.headers.clear_site_data_execution_contexts` | `false` | `true`: token-revocation responses also send `executionContexts`, which reloads open SPA tabs (Forget, which revokes nothing, never does) | No |
| `web.headers.nel_enabled` | `true` | Send Network Error Logging headers | No |
| `web.headers.nel_max_age_seconds` | `2592000` | NEL `max_age` in seconds (30 days) | No |
| `web.headers.nel_include_subdomains` | `true` | NEL covers subdomains | No |
| `web.headers.nel_sample_rate` | `1.0` | 0.0..1.0 — sample failures to control volume | No |
| `web.csp.enabled` | `true` | Send the `Content-Security-Policy` header | No |
| `web.csp.mode` | `enforce` | enforce \| report-only | No |
| `web.csp.reports_enabled` | `true` | Accept and store CSP violation reports | No |
| `web.csp.reports_sample_rate` | `1.0` | Share of CSP violation reports that are stored, `0.0` to `1.0` | No |
| `web.robots.allow` | `- / - /api` | `robots.txt` Allow lines | No |
| `web.robots.deny` | `- /server/{admin_path}` | `robots.txt` Disallow lines | No |
| `web.security.report_url` | `"https://github.com/{project_org}/{project_name}/security/advisories/new"` | Primary contact — GitHub private vulnerability reporting | No |
| `web.security.keyservers` | `- keys.openpgp.org` | PGP keyservers the security key is published to | No |
| `web.security.expires` | `"{1year}"` | Auto-calculated 1 year from generation | No |
| `web.security.policy` | `""` | Coordinated-disclosure policy Markdown; empty or whitespace uses the built-in safe-harbor text; at most 65,536 UTF-8 bytes | No |
| `web.llms.include_endpoints` | `true` | Auto-generate endpoint list from routes | No |
| `web.llms.include_schemas` | `false` | Include request/response schemas (verbose) | No |
| `web.llms.custom_sections` | `[]` | Sections appended after the generated ones, in this order | No |
| `web.ui.theme` | `dark` | Default theme for visitors without a theme cookie | No |
| `web.ui.accent` | `""` | Brand color `#RRGGBB`; empty = built-in | No |
| `web.announcements.enabled` | `true` | Show announcement banners | No |
| `web.announcements.messages` | `[]` | List of announcement messages | No |
| `web.csrf.enabled` | `true` | CSRF protection; disable only for an API-only deployment with no browser forms | No |
| `web.csrf.secure` | `auto` | `Secure` flag of the CSRF cookie: `auto` follows the scheme | No |
| `web.csrf.exempt_paths` | `[]` | Frontend paths exempt from CSRF (globs); `/api/**` never needs one | No |

#### `session.*`: Sessions

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `session.admin.cookie_name` | `admin_session` | Admin session cookie name | No |
| `session.admin.max_age` | `30d` | Absolute admin session lifetime | No |
| `session.admin.idle_timeout` | `24h` | Admin session idle expiry | No |
| `session.user.cookie_name` | `user_session` | User session cookie name | No |
| `session.user.max_age` | `7d` | Absolute user session lifetime | No |
| `session.user.idle_timeout` | `24h` | User session idle expiry | No |
| `session.extend_on_activity` | `true` | Reset the idle timeout on each request | No |
| `session.secure` | `auto` | `Secure` flag: `auto` follows the request scheme | No |
| `session.http_only` | `true` | `HttpOnly` flag of the session cookies | No |
| `session.same_site` | `strict` | `strict`, `lax` or `none` | No |

#### `security.*`: Security

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `security.blocklists.enabled` | `true` | Master enable/disable for all blocklist enforcement | No |
| `security.blocklists.extra_sources` | `[]` | Blocklist sources the operator adds (the built-in firehol_level1 is always on) | No |
| `security.encryption_key` | `""` | Base64 key (32 bytes) for data at rest; empty = generated at first run (secret) | No |
| `security.encryption_key_version` | `1` | Version of the at-rest key, raised by each rotation; kept in `secrets.yml` next to the key (not a secret itself) | No |
| `security.encryption_key_rotated_at` | `""` | RFC 3339 UTC time of the last key rotation, stored with the version in `secrets.yml`; empty until the first rotation | No |
| `security.account_lockout.soft_lock_attempts` | `5` | Failed attempts that start a soft lock | No |
| `security.account_lockout.soft_lock_window` | `15m` | Window in which failures count toward a soft lock | No |
| `security.account_lockout.soft_lock_duration` | `15m` | Soft lock length | No |
| `security.account_lockout.hard_lock_attempts` | `10` | Failed attempts that start a hard lock | No |
| `security.account_lockout.hard_lock_window` | `1h` | Window in which failures count toward a hard lock | No |
| `security.account_lockout.hard_lock_duration` | `1h` | Hard lock length | No |
| `security.account_lockout.permanent_lock_attempts` | `15` | Failed attempts that lead to a permanent lock | No |
| `security.account_lockout.permanent_lock_window` | `24h` | Window in which failures lead to a permanent lock | No |
| `security.password.min_length` | `8` | Minimum 8 chars (auto-upgrades to 12 if HIPAA/SOC2 enabled) | No |
| `security.password.require_uppercase` | `false` | Complexity requirements (auto-enabled if compliance standards active) | No |
| `security.password.require_lowercase` | `false` | Require a lowercase letter | No |
| `security.password.require_number` | `false` | Require a digit | No |
| `security.password.require_special` | `false` | Require a symbol | No |
| `security.password.max_age_days` | `0` | Password expiry (0 = never, auto-sets to 90 if compliance) | No |
| `security.password.history_count` | `0` | Password history (0 = none, auto-sets to 12 if compliance) | No |
| `security.tokens.default_expiry` | `0` | Expiry given to a new token; `0` = never expires (allowed, and the default) | No |
| `security.tokens.max_expiry` | `365d` | Longest expiry a token may be given when it has one; a token with no expiry (`0`) is not capped | No |
| `security.tokens.rotation_reminder` | `90d` | Remind admin to rotate after 90 days | No |
| `security.allowlist` | `[]` | IPs and CIDR ranges that bypass blocklists and country blocking | No |
| `security.blocklists.auto_update` | `true` | Auto-update all enabled blocklists on schedule | No |
| `security.blocklists.action` | `reject` | Action when a blocked IP connects reject = return 403 Forbidden drop = close connection silently (no response) | No |
| `security.blocklists.log_blocked` | `true` | Log blocked requests | No |
| `security.blocklists.reject_message` | `""` | Custom 403 text; empty uses the translated `errors.forbidden` | No |
| `security.ip_block.enabled` | `true` | Block abusive IPs | No |
| `security.ip_block.escalation` | `true` | Lengthen the block of a repeat offender | No |
| `security.ip_block.first_duration` | `1h` | First block length | No |
| `security.ip_block.max_duration` | `7d` | Longest block | No |
| `security.ip_block.history_retention_days` | `90` | Days released and expired blocks stay in the history (1-3650) | No |
| `security.reports.retention_days` | `365` | Days closed security reports are kept | No |
| `security.mfa.enabled` | `false` | Require two-factor authentication for administrators | No |
| `security.mfa.methods` | `[totp, passkey]` | Allowed two-factor methods | No |

#### `import.*`: Archive import

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `import.max_archive_size` | `1G` | Largest archive accepted by a user-facing import (only when IDEA.md declares one) | No |
| `import.max_expanded_size` | `4G` | Largest total expanded size of an import | No |
| `import.max_files` | `10000` | Most files in an import archive | No |
| `import.max_file_size` | `512M` | Largest single extracted file | No |
| `import.max_ratio` | `100` | Largest expanded-to-compressed ratio (100 = 100:1) | No |

#### `restore.*`: Restore

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `restore.max_archive_size` | `20GB` | Largest disaster-recovery archive file | No |
| `restore.max_expanded_size` | `50GB` | Largest total size of the expanded base plus incremental | No |
| `restore.max_files` | `1000000` | Most entries in the expansion | No |
| `restore.max_path_length` | `4096` | Longest entry path in bytes | No |

#### `proxy.*`: Proxy

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `proxy.trusted` | `[]` | Additional IPs/CIDRs to trust (the always-trusted ranges are never listed here) | No |
| `proxy.ip_header` | `auto` | Header that carries the client IP | No |

#### `url_detection.*`: URL detection

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `url_detection.learning` | `true` | Enable smart domain learning | No |
| `url_detection.min_samples` | `3` | Trusted-proxy requests before a learned host counts | No |
| `url_detection.sample_window` | `5m` | Time window for pattern analysis (duration) | No |
| `url_detection.log_changes` | `true` | Log domain changes to application log | No |
| `url_detection.live_reload` | `true` | Allow live reload without restart | No |

#### `user.*`: Users

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `user.preferences.use_tor_network` | `null` | Per-user Tor outbound: empty inherits `tor.use_network` | No |
| `user.registration.mode` | `open` | `open` (self-registration) or `private` (admin adds users) | No |
| `user.registration.require_email_verification` | `true` | Require a verified e-mail; automatic when SMTP is unavailable | No |
| `user.registration.email_verify_ttl` | `48h` | Verification link lifetime, 1h to 7d | No |
| `user.registration.allowed_domains` | `[]` | Email domain restrictions (applies to open mode) Empty = all domains allowed | No |
| `user.registration.blocked_domains` | `[]` | Block specific domains | No |
| `user.registration.invite_expiration` | `7d` | Invitation link lifetime: 1h, 6h, 24h, 48h or 7d | No |
| `user.password_reset_ttl` | `1h` | Lifetime of a password reset link | No |
| `user.roles.available` | `- admin - moderator - user` | Lowercase role slugs offered for regular-user assignment; custom slugs require a matching `permissions_{role}` entry | No |
| `user.roles.default` | `user` | Role of a new user | No |
| `user.tokens.enabled` | `true` | Allow users to generate API tokens | No |
| `user.tokens.max_per_user` | `5` | Maximum tokens per user | No |
| `user.tokens.expiration_days` | `0` | Token expiration (0 = never) | No |
| `user.profile.allow_avatar` | `true` | Allow users to upload avatars | No |
| `user.profile.allow_display_name` | `true` | Allow users to set display name | No |
| `user.profile.allow_bio` | `true` | Allow users to set bio | No |
| `user.auth.require_2fa` | `false` | Require 2FA for all users | No |
| `user.auth.allow_2fa` | `true` | Allow 2FA (user choice) | No |
| `user.roles.permissions_{role}` | `- read` | Permissions for the custom role named by `{role}`; only `read`, `write`, `delete` and `moderate` are accepted. Built-in permissions are fixed and ignore custom mappings | No |
| `user.roles.permissions_readonly` | `- read` | Permissions assigned to the read-only role | No |
| `user.username_blocklist_extra` | `[]` | Extra reserved user names (list) | No |
| `user.auth.partial_session_ttl` | `5m` | Lifetime of the mid-login cookie before two-factor completes (1m-15m) | No |

#### `auth.*`: External authentication

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `auth.oidc.enabled` | `false` | OIDC family switch; each provider also has `enabled` | No |
| `auth.oidc.providers` | `[]` | OIDC providers (list) | No |
| `auth.ldap.enabled` | `false` | LDAP family switch; each provider also has `enabled` | No |
| `auth.ldap.providers` | `[]` | LDAP providers (list) | No |
| `auth.saml.enabled` | `false` | SAML family switch; each provider also has `enabled` | No |
| `auth.saml.providers` | `[]` | SAML providers (list) | No |

#### `notify.*`: Notifications

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `notify.email.smtp_host` | `""` | SMTP host; empty autodetects a local server | No |
| `notify.email.smtp_port` | `587` | SMTP port | No |
| `notify.email.smtp_username` | `""` | SMTP user | No |
| `notify.email.smtp_password` | `""` | SMTP password (secret) | No |
| `notify.email.smtp_tls` | `auto` | `auto`, `starttls`, `tls` or `none` | No |
| `notify.email.from_name` | `""` | Sender name; empty = the application title | No |
| `notify.email.from_email` | `""` | Sender address; empty = `no-reply@{fqdn}` | No |
| `notify.database_error.enabled` | `true` | Notify on repeated database errors | No |
| `notify.database_error.failures` | `3` | Failures before notifying | No |
| `notify.database_error.repeat` | `24h` | Minimum time between repeats | No |
| `notify.disk_low.enabled` | `true` | Notify when free disk space is low | No |
| `notify.disk_low.threshold_percent` | `85` | Used-space percent that triggers it | No |
| `notify.disk_low.repeat` | `24h` | Minimum time between repeats | No |
| `notify.webui.position` | `top-right` | Toast position | No |
| `notify.webui.duration` | `3` | Success and info toast seconds (0 = manual) | No |
| `notify.webui.warning_duration` | `5` | Warning toast seconds (0 = manual) | No |
| `notify.email.events_startup` | `false` | E-mail on startup | No |
| `notify.email.events_shutdown` | `false` | E-mail on shutdown | No |
| `notify.email.events_backup_complete` | `false` | E-mail on backup complete | No |
| `notify.email.events_backup_failed` | `true` | E-mail on backup failed | No |
| `notify.email.events_ssl_expiring` | `true` | E-mail on ssl expiring | No |
| `notify.email.events_ssl_renewed` | `false` | E-mail on ssl renewed | No |
| `notify.email.events_ssl_renewal_failed` | `true` | E-mail on ssl renewal failed | No |
| `notify.email.events_login_alert` | `true` | E-mail on login alert | No |
| `notify.email.events_security_alert` | `true` | E-mail on security alert | No |
| `notify.email.events_scheduler_error` | `true` | E-mail on scheduler error | No |
| `notify.email.events_password_changed` | `true` | E-mail on password changed | No |
| `notify.email.events_token_regenerated` | `true` | E-mail on token regenerated | No |
| `notify.email.events_update_available` | `false` | E-mail on update available | No |
| `notify.email.events_update_installed` | `true` | E-mail on update installed | No |
| `notify.email.events_update_failed` | `true` | E-mail on update failed | No |
| `notify.email.events_update_staged` | `true` | E-mail on update staged | No |
| `notify.email.events_welcome` | `true` | E-mail on welcome | No |
| `notify.retention_days` | `30` | Days a notification stays in the center (1-3650) | No |
| `notify.email.ssl_expiring_days` | `7` | Largest urgent rung that is e-mailed: 7, 3 or 1 | No |

#### `contact.*`: Contacts

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `contact.admin.email` | `"webmaster@{fqdn}"` | Server-internal recipient (RFC 2142 role mailbox, never public); empty is the same as unset. The first Server Admin's e-mail replaces it on first install. | No |
| `contact.admin.webhooks_telegram` | `""` | Telegram webhook URL for admin contact messages | No |
| `contact.admin.webhooks_discord` | `""` | Discord webhook URL for admin contact messages | No |
| `contact.admin.webhooks_slack` | `""` | Slack webhook URL for admin contact messages | No |
| `contact.admin.webhooks_generic` | `""` | Generic webhook URL for admin contact messages | No |
| `contact.security.email` | `"security@{fqdn}"` | RFC 2142 standard role mailbox | No |
| `contact.security.webhooks_telegram` | `""` | Telegram webhook URL for security contact messages | No |
| `contact.security.webhooks_discord` | `""` | Discord webhook URL for security contact messages | No |
| `contact.security.webhooks_slack` | `""` | Slack webhook URL for security contact messages | No |
| `contact.security.webhooks_generic` | `""` | Generic webhook URL for security contact messages | No |
| `contact.abuse.email` | `""` | RFC 2142 standard role mailbox is abuse@{fqdn} — opt in explicitly | No |
| `contact.abuse.webhooks_telegram` | `""` | Telegram webhook URL for abuse contact messages | No |
| `contact.abuse.webhooks_discord` | `""` | Discord webhook URL for abuse contact messages | No |
| `contact.abuse.webhooks_slack` | `""` | Slack webhook URL for abuse contact messages | No |
| `contact.abuse.webhooks_generic` | `""` | Generic webhook URL for abuse contact messages | No |
| `contact.dpo.name` | `""` | Data protection officer name | No |
| `contact.dpo.email` | `""` | Data protection officer e-mail | No |
| `contact.general.email` | `""` | General contact e-mail; empty = none | No |
| `contact.general.webhooks_telegram` | `""` | Telegram webhook URL for general contact messages | No |
| `contact.general.webhooks_discord` | `""` | Discord webhook URL for general contact messages | No |
| `contact.general.webhooks_slack` | `""` | Slack webhook URL for general contact messages | No |
| `contact.general.webhooks_generic` | `""` | Generic webhook URL for general contact messages | No |

#### `scheduler.*`: Scheduler

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `scheduler.geoip_update.enabled` | `true` | Run the geoip update task | No |
| `scheduler.geoip_update.schedule` | `"0 3 * * 0"` | Cron expression or `@every {duration}` | No |
| `scheduler.geoip_update.retry_on_fail` | `true` | Retry the geoip update task after a failure | No |
| `scheduler.geoip_update.retry_delay` | `1h` | Wait before the retry | No |
| `scheduler.blocklist_update.enabled` | `true` | Run the blocklist update task | No |
| `scheduler.blocklist_update.schedule` | `"0 4 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.blocklist_update.retry_on_fail` | `true` | Retry the blocklist update task after a failure | No |
| `scheduler.blocklist_update.retry_delay` | `1h` | Wait before the retry | No |
| `scheduler.cve_update.enabled` | `true` | Run the cve update task | No |
| `scheduler.cve_update.schedule` | `"0 5 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.cve_update.retry_on_fail` | `true` | Retry the cve update task after a failure | No |
| `scheduler.cve_update.retry_delay` | `5m` | Wait before the retry | No |
| `scheduler.log_rotation.enabled` | `true` | Run the log rotation task | No |
| `scheduler.log_rotation.schedule` | `"0 0 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.session_cleanup.enabled` | `true` | Run the session cleanup task | No |
| `scheduler.session_cleanup.schedule` | `"@every 15m"` | Cron expression or `@every {duration}` | No |
| `scheduler.token_cleanup.enabled` | `true` | Run the token cleanup task | No |
| `scheduler.token_cleanup.schedule` | `"@every 15m"` | Cron expression or `@every {duration}` | No |
| `scheduler.backup_daily.enabled` | `true` | Run the backup daily task | No |
| `scheduler.backup_daily.schedule` | `"0 2 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.ssl_renewal.enabled` | `true` | Run the ssl renewal task | No |
| `scheduler.ssl_renewal.schedule` | `"0 3 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.cookie_key_rotation.schedule` | `"20 3 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.healthcheck_self.enabled` | `true` | Run the healthcheck self task | No |
| `scheduler.healthcheck_self.schedule` | `"@every 5m"` | Cron expression or `@every {duration}` | No |
| `scheduler.tor_health.enabled` | `true` | Run the tor health task | No |
| `scheduler.tor_health.schedule` | `"@every 10m"` | Cron expression or `@every {duration}` | No |
| `scheduler.timezone` | `America/New_York` | Timezone of scheduled tasks | No |
| `scheduler.catch_up_window` | `1h` | Catch-up window | No |
| `scheduler.{task}.timeout` | `1h` | Maximum task run time; the cluster lock lease is twice this duration, with a 10-minute minimum | No |
| `scheduler.update_check.schedule` | `"0 6 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.update_check.enabled` | `true` | Run the update check task | No |
| `scheduler.public_ip_refresh.schedule` | `"@every 12h"` | Cron expression or `@every {duration}` | No |
| `scheduler.public_ip_refresh.enabled` | `true` | Run the public ip refresh task | No |
| `scheduler.keyserver_retry.schedule` | `"@every 15m"` | Cron expression or `@every {duration}` | No |
| `scheduler.keyserver_retry.enabled` | `true` | Run the keyserver retry task | No |
| `scheduler.backup_hourly.schedule` | `"@hourly"` | Cron expression or `@every {duration}` | No |
| `scheduler.backup_hourly.enabled` | `false` | Run the backup hourly task | No |
| `scheduler.database_check.enabled` | `true` | Run the database check task | No |
| `scheduler.database_check.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` | No |
| `scheduler.disk_check.enabled` | `true` | Run the disk check task | No |
| `scheduler.disk_check.schedule` | `"@every 5m"` | Cron expression or `@every {duration}` | No |
| `scheduler.security_cleanup.enabled` | `true` | Run the security cleanup task | No |
| `scheduler.security_cleanup.schedule` | `"30 3 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.ip_block_cleanup.enabled` | `true` | Run the ip block cleanup task | No |
| `scheduler.ip_block_cleanup.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` | No |
| `scheduler.health_probe.enabled` | `true` | Run the health probe task | No |
| `scheduler.health_probe.schedule` | `"@every 30s"` | Cron expression or `@every {duration}` | No |
| `scheduler.i2p_health.enabled` | `true` | Run the i2p health task | No |
| `scheduler.i2p_health.schedule` | `"@every 10m"` | Cron expression or `@every {duration}` | No |
| `scheduler.privacy_request_worker.enabled` | `true` | Run the privacy request worker task | No |
| `scheduler.privacy_request_worker.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` | No |
| `scheduler.privacy_request_cleanup.enabled` | `true` | Run the privacy request cleanup task | No |
| `scheduler.privacy_request_cleanup.schedule` | `"45 3 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.cluster_heartbeat.enabled` | `true` | Run the cluster heartbeat task (cluster mode only) | No |
| `scheduler.cluster_heartbeat.schedule` | `"@every 30s"` | Cron expression or `@every {duration}` | No |
| `scheduler.cluster_prune.enabled` | `true` | Run the cluster prune task (cluster mode only) | No |
| `scheduler.cluster_prune.schedule` | `"@every 1m"` | Cron expression or `@every {duration}` | No |
| `scheduler.saml_cert_rotation.enabled` | `true` | Run the saml cert rotation task (only with a SAML provider) | No |
| `scheduler.saml_cert_rotation.schedule` | `"30 3 * * *"` | Cron expression or `@every {duration}` | No |

#### `maintenance.*`: Maintenance

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `maintenance.self_healing.retry_interval` | `30s` | Time between recovery attempts | No |
| `maintenance.self_healing.max_attempts` | `0` | Attempts before giving up; 0 = unlimited | No |
| `maintenance.cleanup.disk_threshold` | `90` | Start cleanup above this used-disk percent; scheduled backups also skip when usage exceeds it or free space is below twice the most recent backup size | No |
| `maintenance.cleanup.log_retention_days` | `7` | Days of logs kept by cleanup | No |
| `maintenance.notify.on_enter` | `true` | Email `contact.admin.email` with the `maintenance_entered` template when maintenance mode starts, when SMTP is configured | No |
| `maintenance.notify.on_exit` | `true` | Email the configured operator contact with `maintenance_recovered` when maintenance ends; the cause identifies self-healing or an operator restart | No |

#### `backup.*`: Backup

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `backup.dir` | `{backup_dir}` | Backup directory (`--backup`, then `BACKUP_DIR`, then this key) | Yes |
| `backup.encryption.enabled` | `false` | Derived and read-only: `true` exactly when a backup password is set, so it is `false` until the operator sets one | No |
| `backup.retention.max_backups` | `1` | Most backups kept (1-365) | No |
| `backup.retention.keep_weekly` | `0` | Weekly backups kept (0-52) | No |
| `backup.retention.keep_monthly` | `0` | Monthly backups kept (0-12) | No |
| `backup.retention.keep_yearly` | `0` | Yearly backups kept (0-10) | No |
| `backup.retention.max_total_size` | `"10%"` | Hard cap on the total size of all backups | No |
| `backup.encryption.password` | `""` | Backup encryption password (secret); setting it turns encryption on | No |

#### `cli.*`: CLI distribution

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `cli.binary_download.dir` | `{data_dir}/cli` | Directory holding the release files the server distributes (a directory: a change needs a restart) | Yes |
| `cli.binary_download.require_auth` | `false` | `true`: the CLI binary download needs an `Authorization: Bearer` token; `false`: it is public | No |

#### `update.*`: Updates

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `update.branch` | `stable` | Release channel | No |
| `update.auto_install` | `false` | Install updates the update check finds (false: notify only) | No |
| `update.defer_days` | `0` | Adopt a release only after it is this many days old (0-365) | No |
| `update.cli_min_version` | `""` | Lowest CLI version the server accepts; empty = no minimum | No |
| `update.agent_min_version` | `""` | Lowest agent version the server accepts; empty = no minimum | No |

#### `tor.*`: Tor

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `tor.enabled` | `true` | Truthy or falsy: start the hidden service when the `tor` binary exists; false never starts Tor | No |
| `tor.contact_email` | `""` | E-mail shown on Tor responses; empty = none | No |
| `tor.binary` | `""` | Path to Tor binary (auto-detected if empty) Leave empty for auto-detection (recommended) | No |
| `tor.expose` | `false` | Publish the `.onion` address in `/api/autodiscover` | No |
| `tor.use_network` | `false` | Send outbound requests through Tor | No |
| `tor.allow_user_preference` | `true` | Allow users to set their own Tor network preference | No |

#### `i2p.*`: I2P

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `i2p.enabled` | `false` | Truthy or falsy; the default is true in an application container and false elsewhere | No |
| `i2p.expose` | `false` | Publish the `.b32.i2p` address in `/api/autodiscover` | No |
| `i2p.binary` | `""` | Path of `i2pd`; empty = detect | No |
| `i2p.sam_address` | `""` | External SAM bridge `host:port`, used only when no `i2pd` binary exists | No |

#### `geoip.*`: GeoIP

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `geoip.deny_countries` | `[]` | Block these ISO country codes | No |
| `geoip.allow_countries` | `[]` | Allow only these ISO country codes (wins over deny) | No |
| `geoip.unknown_behavior` | `allow` | `allow` or `block` a request whose successful lookup finds no country | No |
| `geoip.tor_behavior` | `allow` | `allow` or `block` requests addressed to the active Tor onion hostname | No |
| `geoip.content_restrictions` | `{}` | Map country codes or `UNKNOWN`/`TOR` to stable `resource_type:canonical_id` values | No |
| `geoip.presets` | `{}` | Operator-authored country lists; preset names match `[a-z0-9_-]{1,64}`, with at most 250 codes each | No |

#### `privacy.*`: Privacy

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `privacy.data.sold` | `false` | Declare that user data is sold (true selects the sale notice) | No |
| `privacy.data.stored_on_server` | `true` | Where is user data stored? All data on this server (not third-party cloud) | No |
| `privacy.data.sharing` | `[{condition: analytics, when: "Tracking configured (tracking.type set) AND user consents", data: "Page views, browser type, country; the provider also receives the visitor's IP address, because the visitor's browser contacts it"}, {condition: email, when: "SMTP configured for sending emails", data: "Email address, message content"}, {condition: user_initiated, when: "User explicitly shares content (social buttons, exports)", data: "Whatever user chooses to share"}]` | When data MAY be shared with third parties | No |
| `privacy.retention.period` | `"Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months."` | How long user data is kept (shown on privacy page) | No |
| `privacy.retention.export_available` | `true` | Can users export their data? | No |
| `privacy.retention.deletion_available` | `true` | Can users delete their account? | No |
| `privacy.consent.show_until_acknowledged` | `true` | Show the banner until the visitor acts | No |
| `privacy.consent.message` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data is stored on our servers and is never sold."` | Non-essential cookies and tracking are OPT-IN | No |
| `privacy.consent.message_if_sold` | `"In accordance with the EU GDPR law this message is being displayed. We use cookies for essential site functionality and, with your consent, for preferences and analytics. Your data may be shared with or sold to third parties as described in our Privacy Policy."` | Banner message when `privacy.data.sold` is `true` (dynamic) | No |
| `privacy.consent.policy_text` | `"Privacy Policy"` | Privacy policy link | No |
| `privacy.consent.policy_url` | `"/server/privacy"` | Privacy policy URL | No |
| `privacy.consent.policy_version` | `"1"` | Policy version recorded with every consent event | No |
| `privacy.consent.buttons_decline` | `"Decline"` | Decline button text | No |
| `privacy.consent.buttons_accept` | `"I Agree"` | Accept button text | No |
| `privacy.consent.show_preferences` | `true` | Show "Manage Preferences" link for granular control | No |
| `privacy.consent.preferences_text` | `"Manage Preferences"` | Preferences link text | No |
| `privacy.cookies.preferences_enabled` | `true` | Offer the preferences cookie category | No |
| `privacy.cookies.analytics_enabled` | `true` | Offer the analytics cookie category | No |
| `privacy.third_party.services` | `[]` | Third-party services declared to visitors (list) | No |

#### `compliance.*`: Compliance

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `compliance.gdpr` | `false` | All disabled by default - enable individually | No |
| `compliance.ccpa` | `false` | Declare CCPA compliance | No |
| `compliance.hipaa` | `false` | Declare HIPAA compliance | No |
| `compliance.soc2` | `false` | Declare SOC2 compliance | No |
| `compliance.pci_dss` | `false` | Declare PCI_DSS compliance | No |
| `compliance.iso27001` | `false` | Declare ISO27001 compliance | No |
| `compliance.fedramp` | `false` | Declare FEDRAMP compliance | No |
| `compliance.lgpd` | `false` | Declare LGPD compliance | No |
| `compliance.pipeda` | `false` | Declare PIPEDA compliance | No |
| `compliance.appi` | `false` | Declare APPI compliance | No |
| `compliance.pdpa` | `false` | Declare PDPA compliance | No |

#### `tracking.*`: Tracking

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `tracking.type` | `""` | `google`, `matomo`, `piwik`, `owa`, `fathom`, `plausible`, `umami`, `simple`, `cloudflare` or `none` | No |
| `tracking.id` | `""` | Tracking/Site ID (format depends on type) | No |
| `tracking.url` | `""` | Self-hosted analytics URL (required for matomo, piwik, owa, umami) | No |

#### `third_party.*`: Third-party services

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `third_party.maps.enabled` | `false` | The project's source sets the default | No |
| `third_party.maps.provider` | `openstreetmap` | openstreetmap or custom | No |
| `third_party.maps.tile_url` | `"https://tile.openstreetmap.org/{z}/{x}/{y}.png"` | Map tile URL template | No |
| `third_party.maps.attribution` | `"© OpenStreetMap contributors"` | Map attribution text | No |
| `third_party.maps.proxy` | `false` | `true`: the server fetches the tiles and no browser contacts the provider (required for Tor and I2P visitors) | No |
| `third_party.maps.geocoder_url` | `"https://nominatim.openstreetmap.org"` | Geocoder URL | No |

#### `branding.*`: Branding

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `branding.title` | `{app_name}` | Display name (e.g., "Jokes API") | No |
| `branding.tagline` | `""` | Short slogan: one string, or a map of language tag to string | No |
| `branding.description` | `""` | Longer description for SEO/about | No |
| `branding.favicon` | `""` | https URL, data | No |
| `branding.logo` | `""` | https URL, data | No |
| `branding.content.{name}.format` | `md` | `md` (default), `html` or `txt`; `header` and `footer` are `html` only. `{name}` is `header`, `about`, `privacy`, `terms` or `footer` ("Page Content") | No |
| `branding.content.{name}.body` | (empty) | One string for every language, or a map from language code to string with an optional `default` key (`{ default: ..., fr: ... }`); empty or absent means no entry: the built-in content alone | No |

#### `seo.*`: SEO

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `seo.keywords` | `[]` | Meta keywords (list) | No |
| `seo.author` | `""` | Author/organization name | No |
| `seo.og_image` | `""` | OpenGraph image URL for social sharing | No |
| `seo.twitter_handle` | `""` | Twitter @handle for cards | No |
| `seo.title_separator` | `" - "` | Separator between the title and the tagline in <title> | No |
| `seo.meta_tags` | `{}` | Extra <meta name="..." content="..."> tags | No |
| `seo.canonical` | `""` | Absolute https URL that replaces the request origin in canonical and og:url links | No |
| `seo.noindex` | `false` | true = every page is marked noindex,nofollow (a private instance) | No |
| `seo.opengraph.enabled` | `true` | false = no og:* tags | No |
| `seo.opengraph.type` | `website` | og:type | No |
| `seo.opengraph.site_name` | `""` | og:site_name | No |
| `seo.twitter.enabled` | `true` | false = no twitter:* tags | No |
| `seo.twitter.card` | `summary_large_image` | summary or summary_large_image | No |
| `seo.twitter.creator` | `""` | @handle of the content creator | No |
| `seo.verification.google` | `""` | Google Search Console verification code | No |
| `seo.verification.bing` | `""` | Bing Webmaster Tools | No |
| `seo.verification.yandex` | `""` | Yandex Webmaster | No |
| `seo.verification.baidu` | `""` | Baidu Webmaster | No |
| `seo.verification.pinterest` | `""` | Pinterest verification | No |
| `seo.verification.facebook` | `""` | Facebook domain verification | No |
| `seo.verification.custom` | `[]` | Custom meta tags (see below) | No |
| `seo.sitemap.max_urls` | `50000` | Sitemap protocol limit | No |
| `seo.sitemap.include_images` | `false` | Add <image:image> entries for each page's images (see "Sitemap images") | No |
| `seo.feed.max_items` | `50` | Entries per feed | No |
| `seo.feed.title` | `""` | Channel/feed title | No |

#### `page.*`: Pages

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `page.contact.enabled` | `true` | Enable the report form (security, abuse, DMCA, privacy) | No |
| `page.contact.captcha` | `simple` | Captcha type: `simple`, `recaptcha` or `hcaptcha` | No |
| `page.contact.captcha_site_key` | `""` | Provider keys, required only for recaptcha and hcaptcha (ignored for simple) | No |
| `page.contact.captcha_secret_key` | `""` | Captcha secret (secret) | No |
| `page.contact.success_message` | `"Thank you for your message. We'll respond soon."` | Success message after form submission | No |
| `page.help.content` | `""` | Help page content (markdown supported) Project-specific - must be defined per application | No |
| `page.help.mcp` | `""` | MCP help section (#project), appended after the base MCP help sections | No |

#### `i18n.*`: Languages

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `i18n.default_language` | `en` | Language used when the visitor has no preference | No |
| `i18n.available_languages` | `[en, es, fr, de, it, ar]` | Languages offered in the language picker (enabled languages); the shown default is the required minimum, and every extra locale the project embeds and registers is added to it | No |

#### `debug.*`: Debug

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `debug.pprof` | `true` | Serve pprof under `/debug/pprof/` in debug mode | No |
| `debug.log_queries` | `true` | Log SQL queries in debug mode | No |
| `debug.log_cache` | `true` | Log cache operations in debug mode | No |
| `debug.log_bodies` | `false` | Log request and response bodies in debug mode | No |
| `debug.max_body_log_size` | `10KB` | Largest body logged | No |
| `debug.block_profile_rate` | `1` | Block profile rate (0 = off) | No |
| `debug.mutex_profile_fraction` | `1` | Mutex profile fraction (0 = off) | No |
| `debug.runtime_endpoints` | `true` | Serve runtime endpoints in debug mode | No |

#### `healthz.*`: Health

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `healthz.root.enabled` | `false` | Also mount `/healthz` on the same handler as `/server/healthz` | No |

#### `cluster.*`: Cluster

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `cluster.prune_after` | `1h` | The primary removes nodes with no heartbeat for this long; `0` disables automatic pruning | No |

#### `org.*`: Organization policy (inactive; PART 35 is disabled)

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `org.creation.mode` | `open` | Organization creation policy: `open`, `invite`, `admin_only`, or `disabled` | No |
| `org.profile.default_visibility` | `public` | Default visibility for new organization profiles | No |
| `org.members.default_role` | `member` | Default role assigned to new organization members | No |
| `org.members.require_2fa` | `false` | Require two-factor authentication for organization members | No |
| `org.members.allow_invites` | `true` | Allow organization members to invite others | No |
| `org.tokens.max_expiry_days` | `365` | Maximum organization token lifetime in days | No |
| `org.tokens.expiration_days` | `90` | Default organization token lifetime in days | No |
| `org.invites.expiration_days` | `7` | Default organization invitation lifetime in days | No |

#### `features.custom_domains.*`: Custom domains (inactive; PART 36 is disabled)

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `features.custom_domains.max_domains_per_user` | `5` | Maximum custom domains per user; `0` means unlimited | No |
| `features.custom_domains.max_domains_per_org` | `20` | Maximum custom domains per organization; `0` means unlimited | No |
| `features.custom_domains.require_ssl` | `true` | Require TLS for every custom domain | No |
| `features.custom_domains.allow_apex` | `true` | Allow apex domains | No |
| `features.custom_domains.allow_subdomain` | `true` | Allow subdomains | No |
| `features.custom_domains.allow_wildcard` | `false` | Allow wildcard domains | No |
| `features.custom_domains.verification_ttl` | `24h` | Custom-domain verification token lifetime | No |
| `features.custom_domains.reserved` | `["localhost", "*.local", "*.test", "*.example", "*.invalid"]` | Domain names that cannot be registered | No |
| `features.custom_domains.blocked_patterns` | `[".*\\.(gov\\|mil\\|edu)$"]` | Regular expressions for domains that cannot be registered | No |

#### `scheduler.*`: Custom-domain tasks (inactive; PART 36 is disabled)

| Key | Default | Description | Restart required |
|-----|---------|-------------|------------------|
| `scheduler.custom_domain_verification.enabled` | `true` | Run custom-domain verification | No |
| `scheduler.custom_domain_verification.schedule` | `"*/15 * * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.custom_domain_ssl_renewal.enabled` | `true` | Run custom-domain TLS renewal | No |
| `scheduler.custom_domain_ssl_renewal.schedule` | `"0 4 * * *"` | Cron expression or `@every {duration}` | No |
| `scheduler.custom_domain_cleanup.enabled` | `true` | Run custom-domain cleanup | No |
| `scheduler.custom_domain_cleanup.schedule` | `"0 5 * * *"` | Cron expression or `@every {duration}` | No |

### Legacy keys and upgrades



| Legacy key | Becomes |
|------------|---------|
| `ssl.letsencrypt.dns_credentials_{NAME}` (one flat key per credential) | the entry `NAME` of the `ssl.letsencrypt.dns_credentials` map; when both define the same `NAME` the map entry wins and the flat key is dropped with one warning that names it |
| `server.{section}.…` (every key of the previous layout) | the new key: `{section}.…` for every section except the process identity keys, which stay `server.{key}` (`server.tor.enabled` → `tor.enabled`); renamed sections `logs` → `log`, `database` → `db`, `rate_limit` and `limits` → `limit`, `notifications` → `notify`, `users` → `user`, `orgs` → `org`, `pages` → `page`, `tokens` → `token`, `trusted_proxies` → `proxy`; `{kind}.format` → `{kind}.type` and `{kind}.filename` → `{kind}.file` under `log`; `logs.loki.*` → `metrics.loki.*` (`push_url` → `url`, `tenant_id` → `tenant`, `auth_bearer_token` → `token.push`); `metrics.auth.tokens.{service}` → `metrics.{service}.token` (`metrics.loki.token.pull` for `loki`); `server.pidfile` → `server.pid`; `server.cors` → `web.cors`; `server.csrf.*` → `web.csrf.*`; a key of more than three levels joins its tail with underscores |
| `metrics.loki.token` (the earlier single token) | `metrics.loki.token.push`; a `metrics.loki.token.pull` is generated when none is set |
| `server.logging.*` | `log.*` (`access_format` becomes `log.access.type`, `level` becomes `log.level`; the per-kind `filename` becomes `file` and `format` becomes `type`, as in the `{kind}` row above, while `rotate` and `keep` keep their names) |
| `server.schedule.{id}` scalar schedule | `scheduler.{id}.schedule`; preserve the exact schedule value and all other task fields. A canonical destination value wins; otherwise copy the legacy value. Unknown IDs or malformed values remain in the `.bak` of their file, are not silently discarded, and produce one warning. |
| `server.auth.email_verify_ttl`, `auth.email_verify_ttl` | `user.registration.email_verify_ttl` (the value is kept; a canonical destination value wins) |
| `server.auth.password_reset_ttl`, `auth.password_reset_ttl` | `user.password_reset_ttl` (the value is kept; a canonical destination value wins) |
| `server.web.*` | `web.*` |
| `server.web.cookie_consent.message`, `.policy_url` | `privacy.consent.message`, `privacy.consent.policy_url` (`cookie_consent.enabled` is removed) |
| `server.security_headers.hsts`, `.hsts_max_age` | `web.hsts.enabled`, `web.hsts.max_age_seconds` (the other `security_headers.*` keys are removed: the spec fixes them) |
| `server.security.hsts.*` | `web.hsts.*` |
| `server.security.nel.*` | `web.headers.nel_*` |
| `server.security.headers.clear_site_data.*` | `web.headers.clear_site_data_*`; this retained compatibility alias is normalized to the canonical path before hot-reload classification (the other `server.security.headers.*` keys are removed) |
| `server.security.csrf.*`, `web.csrf.*` | `web.csrf.*` |
| top-level `db.*` | `db.*` (`type` becomes `driver`; the keys under `primary` move up one level) |
| `server.title`, `server.description` | `branding.title`, `branding.description` |
| `server.seo.default_title`, `.default_description` | `branding.title`, `branding.description` (only when that key is unset or empty) |
| `server.seo.opengraph.image`, `.opengraph.description` | `seo.og_image` (when unset), the description is removed |
| `server.seo.twitter.site` | `seo.twitter_handle` (when unset) |
| `server.seo.enabled`, `.sitemap.enabled`, `.feed.enabled` | removed (the tags, the sitemap and the feeds are always on) |
| `server.branding.logo_url`, `.favicon_url`, `.primary_color` | `branding.logo`, `branding.favicon`, `web.ui.accent` |
| `server.branding.footer_text` | `branding.content.footer` (format `html`, body: the text HTML-escaped inside a `<p>`) |
| `server.branding.theme_color`, `.source_code_url` | removed |
| `web.favicon_url`, `web.ui.favicon`, `web.ui.logo` | `branding.favicon`, `branding.favicon`, `branding.logo` |
| `web.footer.custom_html` | `branding.content.footer` (format `html`, body: the old value) |
| `server.pages.about.content`, `.privacy.content`, `.terms.content` | `branding.content.about`, `.privacy`, `.terms` (format `md`, body: the old value) |
| `server.admin.email`, `server.admin.path` (legacy keys; `server.admin_path` is the only canonical key) | `contact.admin.email`, `server.admin_path` |
| `server.admin.password`, `.token`, `.username`, `.two_factor.*` | removed (the operator token is `server.token`; there is no shared admin password in configuration, while each administrator account has its own password in the database) |
| `server.https_port` | when `server.port` is a single number and `https_port` is greater than 0, folded into `server.port` as the quoted string `"{port},{https_port}"` ("Dual Port Support"); otherwise removed. An already-dual `server.port` is kept as written, and `ssl.enabled` is never changed by the migration |
| `server.ssl.dns01.provider`, `server.ssl.letsencrypt.provider` | `ssl.letsencrypt.dns_provider` (canonical provider ID); if both aliases are present and differ while the canonical key is absent, preserve both and skip their migration with degraded configuration health; equal aliases migrate once. An existing canonical value wins and both aliases are removed. |
| `server.ssl.dns01.credentials_encrypted`, `server.ssl.letsencrypt.credentials_encrypted` | decrypt `enc:v1:` using the existing `security.encryption_key`, parse a JSON object whose keys are lego environment-variable names and values are strings, then merge them into the single flat `ssl.letsencrypt.dns_credentials` map. Store the provider separately in `dns_provider`; never nest credentials under a provider key. Reject collisions with existing credential names. Never write plaintext to disk or logs. If provider, decryption, JSON validation, or merge validation fails, preserve the legacy value in the original source file and its `.bak`, leave that path unmigrated, log an error, and mark configuration health degraded; never write plaintext or silently delete the value. |
| `server.security.installation_secret`, `.installation_secret_previous`, `.installation_secret_previous_expires`, `.encryption_key_previous`, `.encryption_key_previous_expires` | imported into the database `app_secrets` row of the same name when that row is missing (the legacy `..._previous_expires` keys become the canonical `{name}_previous_until` rows), then removed from the file (PART 11 → "Rotation contract") |
| Settings that no longer exist | removed: `web.llms.enabled`, `privacy.content.*`, `mcp`, `limit.enabled` and the old flat `limit.requests` and `limit.window` (directly under `rate_limit`; the per-class `limit.{class}.requests` and `.window` are current keys and stay), the old `rate_limit.auth.*` and `limits.auth.*` keys (there is no `limit.auth.*`: the login, password-reset and registration limits are `limit.auth_failures` and the endpoint classes; the value stays in that file's `.bak`), `scheduler.enabled`, `server.maintenance_mode`, `i18n.auto_detect`, `.rtl_languages`, `.show_selector`, `.translations_dir`, `geoip.enabled`, `.dir`, `.databases`, `.country_mode`, `db.sqlite`, `db.cache.enabled`, `db.cache.offline_mode` (the mirror is always on with a remote primary), `metrics.endpoint`, `notify.email_enabled`, `.webhook_enabled`, `server.secret_key`, `web.permissions_policy`, `web.honor_dnt`, `web.robots.ai_bots` |

The server backs up the affected file as a byte-for-byte `.bak` before an
in-place migration, then rewrites only the affected keys atomically. The
original file keeps its other values and comments. A `.bak` is never loaded.
When a read-only file cannot be rewritten, supported legacy values are still
read as their canonical keys for that run and a warning is logged. The canonical
value wins when both old and new keys exist, except for the explicit conflict
rules in the table. Conflicting aliases are preserved and configuration health
is degraded rather than silently choosing a value.

### Secrets and environment references

Credentials are stored at rest in `{config_dir}/secrets.yml`, using the same
dotted paths as `server.yml`. That file is merged after `server.yml` and the
ordered drop-ins. Secrets include the operator token, encryption key, database
and cache credentials, SMTP password, TLS DNS credentials, contact CAPTCHA
secret, webhook secrets, and other server-level credentials defined by AI.md.
Credentials belonging to a regular user remain in the database, encrypted at
rest. Secret values are never returned by APIs or displayed in plaintext in
the admin UI or `--maintenance config show`.

When a server-level secret is supplied in `server.yml` or a drop-in, startup
moves it to `secrets.yml` after retaining a `.bak` copy. Plaintext DNS
credentials are encrypted during that move. Generated secrets include
`server.token`, `security.encryption_key`, metrics service tokens, outbound
notification webhook secrets when their URLs are configured, and a separate
inbound webhook secret for each supported provider. External credentials such as SMTP,
database, cache, provider, and DNS credentials are not generated. Blank a
supported generated secret and restart to request regeneration; only the
rotation commands explicitly defined in AI.md are supported for manual
rotation.

On startup, the legacy shared `server.security.webhook_secret` is copied to
each provider's `webhooks.{provider}.secret` only when that provider has no
secret already. A provider-specific value wins. The shared key is then removed
from its source after a `.bak` copy; an empty shared value is discarded so
missing provider secrets are generated normally. The migration audit event
records key names only.

Within a configuration string, `${NAME}` and `${NAME:-default}` are expanded
from the environment after files are merged. An unset name without a default
becomes an empty string. These references are evaluated at configuration load
and are not written back to the file.

## Listener ports and protocols

`server.port`, the `--port` flag, and `PORT` accept either one port or two
comma-separated ports. With one port, TachyonCI serves HTTP by default; port `443`
is HTTPS-only. Setting `ssl.enabled: true` enables HTTPS on a single
configured port, including a non-standard port. With two ports, the first is
the HTTP port and the second is the HTTPS port. Both listeners run at the same
time, and `ssl.enabled: true` is required for the dual-port form.

```yaml
# One HTTP listener
server:
  port: 8090

# One HTTPS listener on a non-standard port
server:
  port: 8443

ssl:
  enabled: true

# HTTP on 8090 and HTTPS on 8443
server:
  port: "8090,8443"

ssl:
  enabled: true

# Standard HTTP/HTTPS ports with app-managed certificate issuance
server:
  port: "80,443"

ssl:
  enabled: true
    letsencrypt:
      enabled: true
```

Outside an application container, the first-run default is a random port in
`64000–64999`, which is saved to configuration. An application container
defaults to port `80`. Listener selection follows this precedence: `--port`,
`PORT`, the early `server.port` configuration value, then the context default.
`PORT` uses the same single- or dual-port syntax as `server.port` and overrides
the configured listener set as a whole.

Analytics configuration lives in `tracking` in `server.yml` or a
`server.d/privacy.yml` drop-in. The Tracking page edits and previews it. Self-
hosted URLs must use HTTPS; the Test Connection action rejects private or
reserved DNS results, pins its request to the resolved public addresses,
blocks redirects, and stops after five seconds. Provider scripts and CSP
origins appear only after analytics consent. GPC, honored DNT, and Tor/I2P
requests suppress tracking. `/server/tracking.js` is not cached and returns
404 when tracking is disabled or analytics consent is absent.

`security.allowlist` accepts IP addresses and CIDR ranges. Entries with
empty descriptions display as `(no description)`. Invalid addresses and
overly broad IPv4 prefixes (`/0` through `/7`) or IPv6 prefixes (`/0` through
`/15`) are skipped with a warning. Duplicate and overlapping entries are
preserved. The admin allowlist page manages entries stored in the database;
YAML entries are refreshed from configuration at startup while administrator
entries remain intact.

`proxy.trusted` accepts proxy IP addresses, CIDR ranges, or
DNS names. Loopback, private, link-local, and the configured listen-address
subnet are trusted automatically. DNS proxy names are resolved at startup and
refreshed after five minutes. `client_ip_header` may be `auto` or one of
`X-Forwarded-For`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`,
`X-Real-IP`, or `X-Client-IP`. In production, pin this to the header your
front proxy overwrites or appends. The resolver preserves the original TCP peer
for trust checks and walks multi-hop chains from right to left.

GeoIP lookups are always active; there is no `server.geoip.enabled` setting.
The ASN, country, and IPv4/IPv6 city MMDB files download on first run and update
weekly from ip-location-db. Older `server.geoip.enabled` values are removed at
startup. Country policy uses ISO 3166-1 alpha-2 codes: `deny_countries` blocks
listed countries. A non-empty `allow_countries` list takes precedence and allows
only those codes. Both lists default to empty, so no country is blocked by
default. Named country presets are operator-authored and start empty.
`unknown_behavior` and `tor_behavior` default to `allow`; country lookups that succeed without a
country use the unknown behavior, while a database or lookup error fails open.
Tor behavior applies only when the request Host matches the active onion
address; a Tor exit-node address does not classify a clearnet request as Tor.
Content restriction keys may be a country code, `UNKNOWN`, or `TOR`; their
values use stable `resource_type:canonical_id` identifiers, never URLs or
mutable slugs. Missing or stale data does not replace authentication or
authorization checks.

`security.blocklists` defaults to enabled with daily automatic updates.
The built-in `firehol_level1` IP feed is always active while the feature is
enabled. Add HTTPS feeds under `extra_sources` with an `id`, `type` (`ip` or
`domain`), `url`, and `enabled` flag. Each source is stored separately in
`{data_dir}/security/blocklists/`; its last successful update is tracked
independently. Feeds are bounded to 64 MiB, parsed atomically, and retain their
last good copy on download or validation errors. Data older than 72 hours is
reported degraded and remains in use. IP rules exclude local/private ranges.
Domain rules inspect Origin or Referer, submitted email addresses, and URL
fields, never the request Host. Allowlisted requests bypass blocklist checks
without bypassing authentication. Set `action` to `reject` for a translated
403 response or `drop` to close the connection; `reject_message` overrides the
translated message, and `log_blocked` controls security event logging. The
admin network blocklists page manages settings and sources, reports feed
health, triggers updates, and checks IP addresses.

`maintenance.self_healing.retry_interval` controls the delay between
database recovery attempts and defaults to `30s`; values shorter than one
second are rejected. `max_attempts: 0` retries without a limit. A positive
value limits failed retries, after which the server remains in maintenance
mode until an operator restarts it. During database startup failures, the
server keeps its listener available for `https://YOUR_SERVER/server/healthz` and the configured
`https://YOUR_SERVER/server/{admin_path}` guidance page; other routes receive a canonical 503
maintenance response. Health responses report the current retry state without
exposing database connection details. A successful `database.New` retry has
already pinged the database and applied startup migrations before the server
switches to its full handler.

Disk cleanup runs only when the filesystem used by a cleanup target exceeds
`disk_threshold`. It removes non-audit log files older than
`log_retention_days`, stale regular files in TachyonCI-owned temporary paths after
24 hours, and backups according to the configured `backup.retention`
policy. Audit-ledger files and unrelated temporary paths are preserved.
Scheduled backup runs also stop before creating an archive when free space is
below twice the most recent backup size or disk usage exceeds the same
threshold. Backup skips, daily incremental updates, and retention deletions are
recorded in the audit log when audit logging is enabled.
Maintenance entry and recovery are recorded in the append-only audit ledger
when audit logging is enabled. Entry and recovery email notifications respect
`notify.on_enter` and `notify.on_exit`; exhaustion also sends an operator
message when SMTP and an admin or general contact address are configured.

## Page content and contact CAPTCHA

Application title, tagline, description, favicon, logo, and operator page
content live under `branding` in `server.d/branding.yml`. The page shell
uses the configured description for its SEO description metadata and falls
back to the tagline when it is empty. Branding updates preserve existing page
content.

`seo` in `server.d/branding.yml` supports keywords, author, social image and
creator metadata, a title separator, up to 20 custom meta tags, a canonical
base URL, and page-wide `noindex`. The canonical base must be an absolute
HTTPS URL; the request path is appended to it. When it is empty, links use the
request origin resolved through the configured host and trusted-proxy rules.
`noindex: true` emits `noindex,nofollow` on pages and sets `X-Robots-Tag` on
every response. Otherwise, only registered public pages explicitly included in
the sitemap and allowed by `robots.txt` receive `index,follow`; all other routes receive
`noindex,nofollow` in page metadata and `X-Robots-Tag`. Custom meta tag names use lowercase letters, digits, `:`, `_`,
`.` or `-`; generated names such as `description`, `keywords`, and `robots` are
reserved. Open Graph and Twitter card groups are enabled by default and can be
disabled independently. The `verification` group validates supported search
engine and service codes and custom meta tags before rendering them. The page
head includes `twitter:site` when
`twitter_handle` is set and emits JSON-LD `WebSite` structured data using the
validated page URL, application name, and description.

The sitemap is always served. `seo.sitemap.max_urls` controls the URL
count in each sitemap file (default `50000`, maximum `50000`); sites that exceed
the configured count receive a sitemap index at `/sitemap.xml` and numbered
`/sitemap-{n}.xml` files. It includes active, non-admin user profiles only when
each owner's profile visibility is public; private profiles are omitted. The
same robots allow/deny rules apply to static pages and profile URLs. Absolute
URLs use the request's validated host and scheme and include the configured
base URL prefix when set. `include_images` defaults to `false`.
`seo.feed.max_items` defaults to `50` and accepts `1` through `200`;
`seo.feed.title` defaults to the application name. TachyonCI currently has no
anonymous public per-item resource, so both feeds are valid empty feeds. The
empty Atom feed uses its generation time for `updated`; the empty RSS feed omits
`lastBuildDate`.

Verification codes are optional. Google accepts up to 43 alphanumeric,
underscore, or hyphen characters; Bing accepts up to 32 uppercase hexadecimal
characters; Yandex and Pinterest accept up to 32 lowercase hexadecimal
characters; Baidu accepts up to 32 alphanumeric characters; Facebook accepts
up to 64 lowercase alphanumeric characters. Custom verification entries need
exactly one `name` or `property` and nonempty content up to 256 characters.
Invalid entries are ignored. For example:

```yaml
server:
  seo:
    verification:
      google: "your-search-console-code"
      custom:
        - name: "norton-safeweb-site-verification"
          content: "your-verification-code"
        - property: "fb:app_id"
          content: "123456789"
```

The server rendered Branding page at `/server/{admin_path}/branding` edits site
verification provider codes and custom tags alongside the other branding
settings. It validates codes and custom tags before writing
`seo.verification` to `server.d/branding.yml`.

The Branding page also saves the default visitor theme (`dark`, `light`, or
`auto`) and an optional six-digit `web.ui.accent` color to the same file. Enable
the custom accent checkbox to use the color picker; disabling it restores the
built-in palette.
Without a valid accent, the built-in palette is used. With one configured,
`/static/css/runtime.css` derives colors that meet 4.5:1 contrast against the
dark and light page backgrounds and is linked after the application
stylesheet. Visitor theme preferences override the configured default only
when the visitor has granted preferences consent.

The `favicon`, `logo`, and `og_image` values accept an HTTPS URL, an image
data URI up to 256 KiB decoded (`image/png`, `image/jpeg`, `image/webp`,
`image/x-icon`, or `image/svg+xml`), or an image filename in
`{data_dir}/assets/`. Remote images are fetched with DNS/IP checks, redirect
validation, a 30-second timeout, and a 256 KiB limit; SVG is not accepted from
remote hosts. The fetched copy is cached privately and refreshed after 24
hours. Supported local asset extensions are ICO, JPG, PNG, SVG, and WebP; each
file is limited to 256 KiB. The assets directory must have mode `0700` and
image files mode `0600`. Files are served from `/assets/{filename}` with a
restrictive content security policy. Existing `{config_dir}/assets/` files
are moved to the data directory at startup; same-name destination files are
kept and the legacy copy is left in place with a warning. The admin Branding
form accepts optional multipart `logo_file`, `favicon_file`, and
`og_image_file` uploads; each is content-checked, stored under a content hash,
and referenced by filename from `server.d/branding.yml`. A rejected upload does
not write an asset when its size or content is invalid.

The server rendered Pages editor stores About, Privacy, Terms, and Footer
content under `branding.content` in `server.d/branding.yml`. Help content
and Contact settings live under `page` in `server.d/pages.yml`. Footer
content must use `format: html`; its editor sanitizes the fragment before
preview and display. The older `server.footer.custom_html` value remains a
fallback when there is no `branding.content.footer` entry.

Contact CAPTCHA defaults to the built in simple challenge. `recaptcha` and
`hcaptcha` require both `captcha_site_key` and `captcha_secret_key`; invalid or
incomplete provider settings log a warning and use the simple challenge. The
site key is stored in `pages.yml`. The secret is encrypted in `secrets.yml`,
and the admin API and page never return it.

```yaml
# server.d/branding.yml
branding:
  content:
    footer:
      format: html
      body: '<p>Powered by <strong>Example</strong></p>'
```

```yaml
# server.d/pages.yml
page:
  contact:
      captcha: hcaptcha
      captcha_site_key: public-site-key
      antispam:
        honeypot: true
        min_fill_seconds: 3
        max_age_seconds: 43200
        per_ip: 5
        per_email: 3
        global: 60
        window: 1h
        max_links: 10
        reject_markup: true
        blocked_words: []
        blocked_email_domains: []
        strikes: 3
        ban_hours: 24
        review_min_seconds: 2
        review_max_seconds: 900
        duplicate_window_hours: 24
```

Contact recipients are configured under `contact` in `server.yml`.
Security defaults to `security@{fqdn}` when omitted; explicitly setting it to
an empty string suppresses the public security mailbox. Abuse falls back to
the general address for public display; the admin address is never published.
DPO display falls back to the general address, while internal report routing
can fall back to the admin recipient. Webhook URLs are private and must not be
exposed in public responses.

Abuse, DMCA, and privacy submissions are reviewed and confirmed before
delivery. Configure outbound SMTP under `notify.email` for delivery; each
accepted submission sends one plain-text notification, with the submitter's
address in `Reply-To` and no automatic reply. Abuse and DMCA route to the abuse
role, then general, then admin. Privacy requests route to DPO, then general,
then admin. The security form follows the encrypted security-report workflow
and requires a valid rotating `security_id` when opened from the security
policy page.

The contact antispam settings shown above default to a three-second minimum
fill time, 12-hour form-token lifetime, limits of 5 per IP, 3 per email, and
60 total per hour, a ten-link maximum, markup rejection, a three-strike
24-hour ban, a two-second to 15-minute review window, and a 24-hour duplicate
window. Settings are enforced server-side. Tor and I2P requests skip the
per-IP limit and strike bans; per-email and global limits still apply, and
those requests use the built-in simple CAPTCHA.

## External identity providers

Provider definitions live in `server.auth.oidc.providers`,
`server.auth.ldap.providers`, or `server.auth.saml.providers` in
`server.yml`. Each entry has a unique `name`, `display_name`, and
`enabled` flag. Provider secrets are moved to encrypted, name-keyed entries
in `secrets.yml` and merged at startup; do not put secret values in source
control.

An OIDC provider needs an issuer, client ID, and client secret. It uses
authorization code flow with PKCE and the configured `openid`, `profile`,
and `email` scopes by default. `rp_initiated_logout` and
`backchannel_logout` are disabled by default. Back-channel logout must be
enabled per OIDC provider and requires a publicly reachable receiver. LDAP
needs a server, bind DN, bind password,
base DN, user filter, and explicit TLS settings. SAML needs IdP metadata and
SP entity/ACS settings. With `auto_generate_cert: true`, the server generates
the SP certificate and private key and stores the private key encrypted. With
`auto_generate_cert: false`, configure `sp_cert_path` and `sp_key_path` for the
operator-managed PEM files. Generated certificates rotate when they enter the
30-day expiry window (or the shorter 10% of configured validity window). The
active certificate is `sp_certificate_pem`; its private key is encrypted in
`secrets.yml`. During rotation, `sp_private_key_pem_next` is encrypted in
`secrets.yml`, while `sp_certificate_pem_next` and `sp_promote_at` are shared
configuration fields managed by the server. SP metadata publishes both
certificates during the seven-day overlap, while signing continues with the
active key. Promotion is recovered at startup and runs once per cluster; the
daily `saml_cert_rotation` task defaults to 03:30 and is registered when a
SAML provider exists.
Relative paths resolve under `{config_dir}/ssl`; an
absolute path is used as given. Symlinks and non-regular files are rejected.
The private-key file is repaired to mode `0600` and owned by the service user
at startup. Its key material is not copied into `secrets.yml`. If either file is
missing or unreadable, or the certificate does not match the key, only that
provider is disabled; the server and other sign-in methods continue, and the
admin identity-provider page shows the path-specific warning.
Admin group and role mappings are provider settings and should be configured
explicitly before granting external users administrator access. The admin
panel has provider-specific list, edit, test, and delete forms; its
configuration editor accepts the provider JSON structure.

See [Integrations](integrations.md) for sign-in routes and protocol behavior.
Secrets are never included in provider list/read responses.

SMTP passwords are stored encrypted in `secrets.yml`; they are omitted from
`server.yml`. `SMTP_*` environment variables override file values at startup,
including the sender name and address. The defaults are port 587, automatic TLS
mode, the application name as the sender name, and `no-reply@{fqdn}` as the
sender address when a public FQDN is configured. At startup, the server tests
configured SMTP or autodetects a local SMTP endpoint with an eight-second total
bound. Email-dependent features remain disabled unless the connection check
succeeds. Admins can update and test SMTP settings at
`https://YOUR_SERVER/server/{admin_path}/email`.

The canonical `limit` section defines the read, write, health, strict,
failed-authentication, file-upload, and global budgets. Each class has
`requests` and `window` values; `auth_failures` also has `prefix_requests` and
`global_requests`. Counts and budgets accept 1 through 1,000,000; windows
accept 1 through 86,400 seconds. Defaults are 120 reads, 10 writes, and 120
health requests per minute; 10 strict requests per 15 minutes; 5 failed
authentication attempts per IP per 15 minutes; and 10 uploads per hour. The
failed-authentication prefix and global budgets default to 20 and 1,000;
`global_burst` defaults to 240 per minute. The request middleware enforces
read, write, health, strict token/restore actions, multipart uploads, and
global budgets. Request-class counters flush to `server.db` every 30 seconds
and at shutdown, then reload at startup. Login/MFA enforce the configured
per-IP failed-authentication threshold. With `cache.type: valkey` or `redis`,
request, failed-token prefix/global, login IP/identifier, and auth-failure
counters are shared across instances. Password-reset and registration budgets
use the same cache and local fallback. If the cache fails, the server switches
to local counters and reports degraded cache health. Request and login
counters are flushed together to `server.db` every 30 seconds and at shutdown,
then reloaded at startup. A valid Bearer token has
a SHA-256-derived token-scoped identity across client IPs; invalid credentials and requests
without a credential use the trusted client IP. Authenticated browser sessions
share one request bucket per account across sessions, separately from token
buckets. Exceeded
enforced limits return `429` with a `Retry-After` header. The administrator
Security Settings page and Rate Limiting page/API read and write the same
`limit.*` values.

The administrator Security Settings page at
`/server/{admin_path}/security/settings` updates the request limits, account
lockout thresholds and windows, IP-block policy, CORS origins, CSP toggle, and
HSTS policy. Updates are validated and written to the `server.d/` drop-in
directory. The administrator path itself takes effect after a server reload.
HSTS is emitted only for TLS requests outside Tor/I2P overlays; setting its
max age to zero disables the header. The preload directive is emitted only
when subdomains are included and max age is at least one year.

TLS mode `auto` uses implicit TLS on port 465 and otherwise starts in plain SMTP
and upgrades with STARTTLS when the server offers it. `starttls` requires that
upgrade; `tls` uses implicit TLS on any port; `none` explicitly uses plaintext.
Authentication is never sent without TLS. Certificates are verified normally
for hostnames and public IPs; only configured private IP literals use the
documented relaxed certificate policy. `web.reports.rate_limit_per_minute`
defaults to 60 per client IP, `web.reports.rate_limit_per_ip_burst` defaults to
10, and `web.csp.reports_sample_rate` defaults to 1.0. Report IP hashing is
enabled by default and can be changed with `server.privacy.hash_report_ips`.

`server.privacy.consent.policy.version` identifies the policy version stamped onto
authenticated consent history entries. It defaults to `1` when omitted.
`server.privacy.consent.show_until_acknowledged` defaults to `true`. When false,
the public consent banner is suppressed; non-essential consent remains off, and
the preferences page remains available. The banner is fixed to the viewport
bottom and posts to `/server/consent`; the preferences form also saves granular
preferences through `/server/preferences`. Empty consent text and button labels
use the visitor's selected language; configured text is displayed as written.
Consent messages are limited to 2,000 characters, policy text to 80, labels and
preferences text to 40, and policy versions to 1–32 characters from
`[A-Za-z0-9._-]`. A relative policy URL must start with one `/`; external policy
URLs must use HTTPS. Invalid values fall back to defaults with a warning naming
the setting. Essential
cookies remain enabled, while theme and language cookies are removed when
preferences consent is withdrawn. `server.privacy.data.sold` defaults to
`false`; when enabled, the Privacy and Preferences pages expose the sale or
sharing opt-out and store its choice in the `ccpa_opt_out` cookie. When disabled,
the Privacy page displays the CCPA no-sale notice without an opt-out form. Requests
with `Sec-GPC: 1` force non-essential consent off, clear theme and language
cookies, and record the same sale or sharing opt-out when that feature is
enabled. `web.headers.honor_sec_gpc` defaults to `true`. Set
`web.headers.honor_dnt: true` to honor `DNT: 1` the same way for consent and
personalization; DNT does not create a CCPA sale/share opt-out.

## Build execution

Build limits are configured under `server.builds` in `server.yml` or a
`server.d/` drop-in:

```yaml
server:
  builds:
    builder_image: docker.io/library/ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
    memory: 2g
    cpu: 1
    disk: 4g
    processes: 512
    timeout: 15m
    egress_proxy: ""
```

The builder image must be pinned by a SHA-256 digest. Memory defaults to `2g`,
CPU to `1`, scratch disk to `4g`, process count to `512`, and timeout to
`15m`. Size values accept binary suffixes such as `g`/`GiB` and decimal
suffixes such as `GB`. CPU accepts `0.1` through `64`, process count accepts
`1` through `65536`, and timeout accepts `1s` through `24h`. The timeout covers
repository checkout, image pulling, container execution, and security scanning.

The disk limit is enforced on the build container's writable layer. The host
must use Docker Engine with `overlay2` on XFS mounted with `pquota`; TachyonCI
probes this at startup and refuses builds if writes are not limited. Checkout
response bytes and the resulting workspace are each capped at the configured
disk size. The executor still clones into a server workspace before copying
the repository into the bounded container, so transient checkout storage is
outside the container disk quota.

Build repositories must use public HTTPS on port 443; private/local/special-use
destinations, embedded credentials, query strings, and fragments are rejected.
The server rechecks DNS results at connection time and applies the same policy
to redirects. See [Repository checkout](integrations.md#repository-checkout).

With an empty `egress_proxy`, build containers have no network. When configured,
the value must be an HTTP(S) upstream proxy URL; each build receives an
isolated network that can reach only that proxy. The proxy token is stored
encrypted in `secrets.yml` as `server.builds.egress_proxy_token` and is sent in
the `Proxy-Authorization` header.

Operators can edit the documented privacy settings at
`/server/{admin_path}/privacy`, including data-sharing and third-party service
lists in JSON format. The CSRF-protected form and authenticated
`GET`/`PATCH /api/{api_version}/server/{admin_path}/privacy` endpoint persist
validated changes to `server.d/privacy.yml`; API patches preserve omitted fields
and audit changed key names without recording configured text. Saves apply to
the running server immediately. Direct file edits do not have an automatic
reload watcher yet.

The example omits generated key material. Protect the config directory and
keep `secrets.yml` private; encryption keys, operator credentials, webhook
secrets, and service credentials belong there rather than in `server.yml`.
Do not commit real configuration or credentials.

## Logging

log.level accepts debug, info, warn, or error; when empty it follows
the mode (info in production and debug in development/debug).
log.defaults.rotate and log.defaults.keep apply to each log
kind unless that kind overrides them. Rotation accepts a time interval, a size
limit such as 50MB, or both (for example weekly,50MB). Retention accepts none,
an archive count, a duration such as 14d, or forever.

The supported file kinds are access, server, error, audit, security, and
debug. Each has an enabled switch, format, rotation, and retention. audit
supports JSON only and can optionally compress retained archives. debug is
disabled by default. Access formats are Apache, Nginx, JSON, or custom;
server/error/debug formats are text or JSON; security formats are fail2ban,
syslog, CEF, JSON, or text. custom access output uses the format string from
log.defaults.custom or log.access.custom.

Server log files use ASCII output. Successful health checks and successful
--status polls are omitted from request logs. Audit records are written to the
authoritative audit.log; database rows are its best-effort query mirror.

PART 34 Multi-User is active for this project. `user.registration.mode`
accepts `open` or `private` and defaults to `open`; it controls public
self-registration, not whether regular-user accounts are enabled. In open
mode, `https://YOUR_SERVER/server/auth/register` renders the public
registration form and creates a signed-in account after successful submission.
In private mode, public self-registration is unavailable; the admin can invite
a username or directly create a pending record from the Users page, and
existing users can still sign in. Both paths let the user set their own
password from a single-use activation link. The `user.enabled` moderation
field belongs to each account and is not a global `server.yml` setting.
`invite_expiration`
accepts `1h`, `6h`, `24h`, `48h`, or `7d` and defaults to `7d`.
`require_email_verification` defaults to true; it gates
registration only when working SMTP is enabled and sends a one-time link before
the new account can sign in. `user.auth.partial_session_ttl` controls
the one-time browser/API credential lifetime between password and second-factor
verification. It defaults to `5m` and accepts values from `1m` through `15m`.

## Directories and environment

The path resolver supports `CONFIG_DIR`, `DATA_DIR`, `CACHE_DIR`, `LOG_DIR`,
`DATABASE_DIR`, and `BACKUP_DIR`. Defaults vary by operating system and
privilege level. The flags `--config`, `--data`, `--cache`, `--log`, and
`--backup` are also accepted by the CLI.

Current configuration-related environment variables:

| Variable | Effect |
|----------|--------|
| `LISTEN` | Overrides the configured listen address at every startup, unless `--address` is set |
| `PORT` | Overrides the configured listen port at every startup, unless `--port` is set |
| `APPLICATION_NAME` | First run only: seeds `branding.title` in `server.yml` |
| `APPLICATION_TAGLINE` | First run only: seeds `branding.tagline` in `server.yml` |
| `MODE` | Overrides the configured mode at startup |
| `DEBUG` | Truthy values enable debug profiling and detailed logging; `DEBUG=false` overrides the `debug` mode default |
| `DOMAIN` | Supplies the public hostname allowlist; values are normalized before validation |
| `DATABASE_DRIVER` | Seeds the database driver on first run, when `DATABASE_URL` is unset; ignored after setup |
| `DATABASE_URL` | Seeds the database connection on first run; ignored after setup |
| `CACHE_URL` | Seeds the cache connection on first run; ignored after setup |
| `CLUSTER_API_KEY` | Automation only: initialized into the shared database by the primary, or read until this node joins |
| `CLUSTER_API_SERVER` | Optional primary base URL; read until this node joins |
| `PID_FILE` | Sets the PID file path unless `--pid` is set |
| `I2P_ENABLED` | First run only: seeds `i2p.enabled` in `server.yml`; `--i2p` remains an every-start flag |
| `TACHYONCI_BACKUP_PASSWORD` | Supplies the backup password to supported backup and restore operations; never log it |
| `TACHYONCI_BACKUP_PASSWORD_NEW` | Supplies the new scheduled-backup password during non-interactive encrypted restore; never log it |
| `TACHYONCI_OUTPUT_COLOR` | Overrides `output.color` in the server, agent, or CLI configuration |
| `TACHYONCI_OUTPUT_EMOJI` | Overrides `output.emoji` in the server, agent, or CLI configuration |
| `SMTP_HOST` | First run only: seeds the SMTP host in `server.yml` |
| `SMTP_PORT` | First run only: seeds the SMTP port in `server.yml` (default `587`) |
| `SMTP_USERNAME` | First run only: seeds the SMTP username in `server.yml` |
| `SMTP_PASSWORD` | First run only: seeds the SMTP password in `secrets.yml` |
| `SMTP_TLS` | First run only: seeds TLS mode (`auto`, `starttls`, `tls`, or `none`) in `server.yml` |
| `SMTP_FROM_NAME` | First run only: seeds the sender display name in `server.yml` |
| `SMTP_FROM_EMAIL` | First run only: seeds the sender address in `server.yml` |
| `NO_COLOR` | Disables color and emoji output when non-empty |
| `TERM` | `dumb` disables ANSI and emoji output |

The CLI also accepts `--address`, `--port`, `--baseurl`, `--mode`, `--debug`,
and `--color`. `--baseurl` overrides `server.baseurl` for that process and
accepts `/` or lowercase path segments made from letters, digits, `_`, and
`-`. See [CLI Reference](cli.md). An explicit `--debug` value, including
`--debug=false`, overrides `DEBUG`; a non-empty `DEBUG` value overrides the
default selected by `MODE=debug`.

`APPLICATION_NAME`, `APPLICATION_TAGLINE`, database connection variables,
`CACHE_URL`, `I2P_ENABLED`, and `SMTP_*` are init-only: they seed the named
configuration files on first run and are ignored after setup. `CLUSTER_API_KEY`
and `CLUSTER_API_SERVER` are read until the node joins a cluster, then ignored.
`TACHYONCI_BACKUP_PASSWORD` and `TACHYONCI_BACKUP_PASSWORD_NEW` are command-scoped.

## Database drivers

The config loader accepts SQLite, remote libSQL/Turso, PostgreSQL, MySQL/MariaDB,
and Microsoft SQL Server (MSSQL) drivers, including their documented aliases.
SQLite is the default. A libSQL
connection requires a remote `libsql://`, `https://`, or private-network-only
`http://` URL. Put its token in `db.token`; URL query credentials
are moved to `secrets.yml` during configuration loading, and the driver rejects
token and `tls` query parameters. Plain HTTP is accepted only for loopback or
private-network hosts, and hostnames must resolve exclusively to those
addresses. `libsql://` and `https://` use normal certificate verification.
Private CA certificates must be installed in the host's system trust store;
`db.ssl_ca` is ignored for libSQL and produces one warning.

Local SQLite uses `{db_dir}/server.db` for server state and `{db_dir}/users.db`
for accounts and user-owned records. `{db_dir}` is `DATABASE_DIR` when set,
otherwise `{data_dir}/db`. Existing single-file installations migrate
registered user tables to `users.db` during startup and retain audit subjects
as opaque IDs in `server.db`. SQLite backups include both files when present,
and restore validates each database file before installing it.

`db.url` may name a local SQLite path or use a `file:` or `sqlite:`
URL. The application resolves it to one absolute path before opening SQLite;
relative paths are based under `{db_dir}`, and percent escapes are decoded.
Query strings are rejected with a configuration error because the SQLite store
sets its own journal, synchronization, busy timeout, and transaction options.

The libSQL driver is remote-only. The AI.md-required local SQLite cache and
remote restore seeding are not implemented yet. Connection pooling and replica
fields are part of the config model; cluster mode and database-backed
configuration are also not implemented as a complete system.

Use a credential-safe DSN format for your selected driver. Do not place real
passwords or tokens in source-controlled YAML or documentation examples.

## CORS

`web.cors` accepts one origin, a comma-separated origin list, or `*`. The
first-run default is `*`; restrict it to trusted origins before exposing the
instance. MCP performs its own Origin check and does not treat `*` as permission
for arbitrary MCP origins. The Web Settings page edits `web.cors`,
`web.headers.honor_sec_gpc`, `web.headers.honor_dnt`,
`web.csp.reports_sample_rate`, `web.reports.rate_limit_per_minute`, and
`web.reports.rate_limit_per_ip_burst`. CORS entries must be HTTP or HTTPS
origins without paths; an empty value disables configured origins. The
authenticated `/api/{api_version}/server/{admin_path}/web` GET/PATCH pair
exposes the same values, with PATCH preserving fields it omits.

## TLS

`ssl.enabled` enables TLS on the HTTPS listener using `cert` and `key`.
For a single listener, this makes that port HTTPS; for dual listeners, the
second port uses TLS and the first remains HTTP.
The minimum TLS version is resolved from `ssl.min_version`; unsupported
or empty values fall back to TLS 1.2. App-managed Let's Encrypt certificates
are configured with `ssl.letsencrypt.enabled`, `email`, `challenge`, and
`dns_provider`. DNS-01 credentials are encrypted in `secrets.yml`; keep their
values out of `server.yml`. The administrator SSL/TLS page supports certificate
settings, write-only DNS credential updates, certificate status, and manual
renewal. Automatic renewal runs through the configured daily scheduler task.
The Go TLS listener and outbound Go clients retain Go's default hybrid
`X25519MLKEM768` key exchange and do not set curve preferences or disable
ML-KEM; clients offering only `X25519` continue to connect.
When TLS terminates at a reverse proxy, leave direct server TLS disabled.

## Public URL resolution

The server builds public URLs from validated request hosts and the connection
scheme. If a non-empty `DOMAIN` list is configured, only listed hosts are used;
an unlisted or invalid host falls back to the first configured domain. Forwarded
host, scheme, and port headers are honored only when the immediate TCP peer is
trusted by `server.trusted_proxies`. `X-Forwarded-For` resolution uses the same
peer gate and walks the proxy chain from right to left. The URL path prefix is
resolved in this order: trusted `X-Forwarded-Prefix`, `X-Forwarded-Path`,
`X-Script-Name`, then `server.baseurl` (or `--baseurl`), then `/`. Routes,
same-origin template links, static assets, redirects, PWA manifest URLs, and
service-worker scope use that prefix. The app accepts a prefixed request path
and strips the prefix before route matching; a trusted proxy may also strip the
external prefix and forward the prefix header. Forwarded prefix headers from
untrusted peers are ignored. With `url_detection.learning` enabled,
trusted-proxy hosts are learned after the configured sample threshold and
window. They feed request host validation, CORS, and CSP from a shared resolver
snapshot. With `url_detection.live_reload` enabled, new shared learned
hosts are applied as they are detected; with it disabled, they remain unapplied
until the next URL settings reload or server restart. In either mode, learned
hosts stop being used when they age past the sample window. The URL Detection
page exposes learning, threshold, window, change logging, live reload, and
`server.public_origin`; the origin is used for direct activation links.

`https://YOUR_SERVER/robots.txt`, `https://YOUR_SERVER/sitemap.xml`, `https://YOUR_SERVER/feed.xml`, and `https://YOUR_SERVER/rss.xml` are always served under the configured base URL prefix; `https://YOUR_SERVER/favicon.ico` serves the embedded site icon. Robots allow and deny values are application paths without a host. When a base URL prefix is configured, the generated `Allow` and `Disallow` paths and the sitemap URLs include that prefix.
Robots rules come from `web.robots.allow` and `web.robots.deny`; the defaults
allow `/` and `/api` and disallow the configured admin path. Administrators can
edit these lists and preview the generated document on the Web settings page. The sitemap lists
eligible public pages and active non-admin profiles with public visibility, subject to those rules;
profile entries use weekly frequency and priority `0.6`, and entries use the generation timestamp as `lastmod`. Atom and RSS feeds are valid empty feeds
while this application has no public per-item resource. All four routes support
GET and HEAD, conditional requests, and five-minute public caching.

## Well-known files

`https://YOUR_SERVER/.well-known/security.txt` is generated from
`web.security.report_url`, `web.security.expires`, and the canonical
`contact.security.email`. Administrators can edit the email and expiry
date from the Security.txt page. The Well-known Endpoints page shows supported
entries, their source and status, and previews the served security.txt and
llms.txt documents; an available public PGP key is also previewed. Operator
files at `{data_dir}/web/.well-known/security.txt` and
`{data_dir}/web/.well-known/llms.txt` override those two generated bodies when
the directory is mode `0700` and each regular file is mode `0600` and at most
1 MiB. Symlinks are ignored.
The matching authenticated API exposes read-only well-known metadata and
previews, while its PATCH accepts only the canonical security.txt contacts and
expiry. Generated report-form contacts are read-only.
The coordinated-disclosure body is the `web.security.policy` setting. An empty
value selects the built-in text; non-empty Markdown replaces it and is limited
to 65,536 UTF-8 bytes. In single-instance SQLite mode, the authenticated policy
editor stores the value in the `server.yml` drop-in. With a remote database,
the value is shared through the database and written to the local `server.yml`
drop-in. Public HTML strips raw HTML and renders external links as text.
`https://YOUR_SERVER/.well-known/llms.txt`
and `https://YOUR_SERVER/llms.txt` are also served. Other paths under `/.well-known/` return
`404` unless implemented by a handler.

## CLI binary downloads

The server publishes only CLI binaries found in `{data_dir}/cli` whose hashes
match the colocated `sha256.txt` file. `version.txt` supplies the release
version. `https://YOUR_SERVER/api/autodiscover` includes the verified platform, version, and
SHA-256 values; `https://YOUR_SERVER/api/{api_version}/cli/binaries/{project}-cli-{os}-{arch}` streams a matching
binary. The server does not build or modify release files.

These settings belong in `{config_dir}/server.d/maintenance.yml`:

```yaml
cli:
  binary_download:
    dir: "{data_dir}/cli"
    require_auth: false
```

The same file can set disaster-recovery restore limits under `restore`:

```yaml
restore:
  max_archive_size: 20GB
    max_expanded_size: 50GB
    max_files: 1000000
    max_path_length: 4096
```

Archive sizes accept a positive byte count or a `KB`, `MB`, `GB`, or `TB`
suffix. Restore checks each archive and the combined expanded contents before
writing any live files. Invalid or non-positive values use their documented
defaults and emit a warning.

The default download is public. Set `require_auth: true` to require an
`Authorization: Bearer` token. A relative `dir` is resolved under
`{data_dir}`; the `{data_dir}` placeholder can also be used in an explicit
path.

## Built-in scheduler and retention

The scheduler always runs while the server is running. Individual task
settings are direct children of the `scheduler` section (for example,
`scheduler.health_probe.schedule` and `scheduler.health_probe.timeout`).
`scheduler.timezone` sets the IANA time zone and defaults to
`America/New_York`.

Privacy request jobs run through `privacy_request_worker` every minute.
`privacy_request_cleanup` runs daily at 03:45 to expire export files and old
request records. It also permanently removes administrator soft-deleted user
accounts after their 30-day retention period, including active sessions,
user-owned API tokens, activity records, data-request records, and export
files. Disabling an account blocks login and revokes its sessions immediately.

Older configurations using `user_data_requests` are migrated to
`privacy_request_worker` when loaded. See [Admin panel](admin.md) for the
moderation actions and [API reference](api.md) for their paired API routes.

## Admin settings

The admin settings page is mounted at `https://YOUR_SERVER/server/{admin_path}/settings` and is
read-only. It displays only fields currently carried by the server config
model; it is not a complete configuration editor.

The Update page at `/server/{admin_path}/updates` manages
`update.branch`, `auto_install`, `defer_days`, `cli_min_version`, and
`agent_min_version`. The branch is `stable`, `beta`, or `devel`; the scheduled
check defer window accepts 0–365 days. Manual checks ignore the defer window.
The CLI minimum must match the selected channel: `X.Y.Z` for stable,
`YYYYMMDDHHMMSS-beta` for beta, or a 7–40 character lowercase hexadecimal
commit ID for devel. The agent minimum accepts one of those release formats.
The authenticated API exposes the same settings through a partial `PATCH` at
`/api/{api_version}/server/{admin_path}/updates`; request fields are nested
under `update` (for example, `{ "update": { "branch": "beta" } }`). The
response returns the settings under `settings.update`, and `GET` also reports
the current version, active channel, staged version, and whether an update is
pending.

The admin Pages form is mounted at `https://YOUR_SERVER/server/{admin_path}/pages/help`. It edits
`page.help.mcp`, the Markdown project guidance shown on the public MCP
help page and in its API response. The key belongs in
`{config_dir}/server.d/pages.yml`:

```yaml
server:
  pages:
    help:
      mcp: |
        Operator-maintained Markdown shown in the MCP help page.
```

Markdown is rendered through Goldmark and the bluemonday allow-list policy
with raw HTML disabled. The value is limited to 64 KiB.
