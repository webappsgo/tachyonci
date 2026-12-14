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
or list replaces the lower value. `server.d/cluster.yml` is specified as a
generated final drop-in, but database-backed cluster configuration sync is
not implemented yet.

For example, if `server.yml` sets `server.port: 64580`, a later
`server.d/ports.yml` sets `server.port: 64581`, and the process has
`PORT=64582`, port `64582` wins. An explicit `--port 64583` wins over all
three.

## Missing, empty and invalid values

Missing, `null`, and empty values use a lower layer or built-in default unless
the setting defines an empty value with a specific meaning. Invalid values
should log one warning naming the setting and use the next lower layer. For
example, `web.cors: ""` disables configured origins, an empty security-key
publication list publishes nowhere, an empty Let's Encrypt domain list uses
the resolved host names, and an empty CLI or agent minimum version disables
that minimum. Validation and fallback behavior is still setting-specific in
the current loader; consistent fallback for every key remains unfinished.

## Where changes are saved

The configuration contract requires a change to be written to the file that
supplies the setting, preserving other values and comments; credentials go
to `secrets.yml`, and Cluster Mode shared settings go to the database. A
read-only source must reject the change instead of saving it elsewhere.
Several current administrator/API settings still write to named
`server.d/` files without identifying the supplying source or preserving
comments. Source-aware writes remain unfinished. Setup writes first-run
configuration to `server.yml` and credentials to `secrets.yml`.

## Environment Variables

Directory, listener, host, mode, timezone, and terminal variables apply on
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
| `DOMAIN` | Supplies the public host name or comma-separated host allowlist |
| `HOSTNAME` | Operating-system/container hostname fallback for startup URLs; never saved |
| `MODE`, `DEBUG` | Select the run mode and debug behavior; explicit flags take precedence |
| `PID_FILE` | Selects the PID file unless `--pid` is set |
| `TZ` | Selects the server timezone |
| `NO_COLOR`, `TERM` | Control terminal color, emoji, and display behavior |
| `TACHYONCI_OUTPUT_COLOR`, `TACHYONCI_OUTPUT_EMOJI` | Override each binary's `output.color` and `output.emoji` settings |

`server.fqdn` records the hostname detected during first run for operator
reference; it is not a public URL origin. `DOMAIN` is the explicit public host
allowlist and its first valid entry is primary. If `DOMAIN` is unset, request
URLs may use a valid request host. Each entry is normalized before validation:
`http://` or `https://`, path, query, fragment, port, and trailing dot are
removed, then the host is lowercased. Other schemes and userinfo are rejected;
duplicates after normalization collapse into one entry. Changed values are
logged at info level, and invalid entries are skipped with a warning.
`server.public_origin` supplies a fixed HTTP or HTTPS origin for direct account
activation links. It does not replace request-based origins for page links.
HTTPS is required for public hosts; HTTP is accepted only for loopback, private,
or overlay hosts. The origin must not include a path, query, fragment, or
userinfo.
Set it in the admin URL Detection page or in `server.yml` / a `server.d/`
drop-in; there is no environment variable for this setting.
Request-scoped URLs use trusted proxy data, an allowed request host, or the
configured URL resolver. If no host resolves, link helpers return a relative
path; consumers that require an absolute URL omit the URL or report that the
origin is unavailable. Startup URLs use configured host and listener settings
and are omitted when no safe host resolves. Saving URL Detection settings
refreshes the process resolver without restarting. The `live_reload` option
controls learned-host updates: enabled nodes refresh from shared database state
as hosts are learned; disabled nodes keep the last settings-reload snapshot.
Learned hosts stop being used after the configured sample window expires.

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

Cluster Mode is not implemented as a complete configuration system. The
specified node-local keys are `server.port`, `server.address`, `server.fqdn`,
`server.mode`, `server.api_version`, `server.baseurl`, `server.pidfile`,
`server.daemonize`, `server.debug.*`, `server.database`, `server.cache`,
`server.ssl`, and `server.trusted_proxies`. Every other setting, including
project-specific settings and `server.cluster.prune_after`, is shared.
Credentials are shared separately through encrypted secret synchronization;
`server.security.encryption_key` stays node-local and is delivered through
the cluster join and key-rotation flows. Shared configuration is specified
to come from the database through generated `server.d/cluster.yml`, so a
local edit of a shared key must not take effect. These synchronization flows
are not implemented; do not rely on cross-node configuration yet.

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
The exhaustive key-by-key reference (type, default, restart behavior, and
meaning) is still incomplete.

### Configuration file

The main blocks are `server`, `cluster`, and `web`. A first-run file has
defaults filled in by the config loader. This is a partial example of the
current schema:

```yaml
server:
  address: "[::]"
  port: 64580 # Example only; first run selects a random 64xxx port (80 in app containers).
  baseurl: /
  mode: production
  admin_path: administration
  api_version: v1
  rate_limit:
    read:
      requests: 120
      window: 60
    write:
      requests: 10
      window: 60
    health:
      requests: 120
      window: 60
    global_burst: 240
  users:
    enabled: false
    registration:
      mode: open
      require_email_verification: true
      invite_expiration: 7d
    auth:
      partial_session_ttl: 5m
  healthz:
    root:
      enabled: false
  ssl:
    enabled: false
    cert: ""
    key: ""
    min_version: TLS1.2
  trusted_proxies:
    additional: []
    client_ip_header: auto
  geoip:
    enabled: true
    deny_countries: []
    allow_countries: []
    presets: {}
  security:
    encryption_key: ""
    encryption_key_version: 1
    webhook_secret: ""
    password:
      min_length: 8
      require_uppercase: false
      require_lowercase: false
      require_number: false
      require_special: false
      max_age_days: 0
      history_count: 0
    allowlist:
      - cidr: 10.0.0.0/8
        description: "Internal network"
      - cidr: "2001:db8::/48"
        description: "Office IPv6 prefix"
    account_lockout:
      soft_lock_attempts: 5
      soft_lock_window: 15m
      soft_lock_duration: 15m
      hard_lock_attempts: 10
      hard_lock_window: 1h
      hard_lock_duration: 1h
      permanent_lock_attempts: 15
      permanent_lock_window: 24h
    ip_block:
      enabled: true
      escalation: true
      first_duration: 1h
      max_duration: 168h
    blocklists:
      enabled: true
      auto_update: true
      action: reject
      reject_message: ""
      log_blocked: true
      extra_sources: []
  contact:
    admin:
      email: ""
    security:
      email: "security@tachyonci.example.test"
    abuse:
      email: ""
    dpo:
      name: ""
      email: ""
    general:
      email: ""
  footer:
    custom_html: ""
  tracking:
    type: "" # google, matomo, piwik, owa, fathom, plausible, umami, simple, cloudflare, or none
    id: ""
    url: "" # Required for matomo, piwik, owa, and umami; optional for fathom and plausible
  privacy:
    hash_report_ips: true
    consent:
      show_until_acknowledged: true
      message: "" # Empty uses the visitor-language built-in message.
      message_if_sold: "" # Empty uses the visitor-language built-in sold-data message.
      policy:
        text: "" # Empty uses the visitor-language built-in label.
        url: /server/privacy
        version: "1"
      buttons:
        decline: "" # Empty uses the visitor-language built-in label.
        accept: "" # Empty uses the visitor-language built-in label.
      show_preferences: true
      preferences_text: "" # Empty uses the visitor-language built-in label.
    data:
      sold: false
  database:
    driver: sqlite
    url: ""
    max_conns: 25
    max_idle: 5
    replica_urls: []
  maintenance:
    self_healing:
      retry_interval: 30s
      max_attempts: 0
    cleanup:
      disk_threshold: 90
      log_retention_days: 7
    notify:
      on_enter: true
      on_exit: true
  notifications:
    webui:
      position: top-right
      duration: 3
      warning_duration: 5
    email:
      smtp:
        host: ""
        port: 587
        username: ""
        tls: auto
      from:
        name: TachyonCI
        email: ""
cluster:
  enabled: false
  node_id: node-one
  display_name: TachyonCI node
  public_url: https://node.example.com

web:
  cors: "*"
  robots:
    allow: ["/", "/api"]
    deny: ["/server/administration"]
  security:
    report_url: https://github.com/webappsgo/tachyonci/security/advisories/new
    expires: ""
  reports:
    rate_limit_per_minute: 60
    rate_limit_per_ip_burst: 10
  csp:
    enabled: true
    reports_sample_rate: 1.0
  hsts:
    enabled: true
    max_age_seconds: 63072000
    include_subdomains: true
    preload: true
  headers:
    honor_sec_gpc: true
    honor_dnt: false
```

Terminal output preferences are configured at the root of each binary's own
file: `output` in `server.yml`, `agent.yml`, or `cli.yml`. `color` accepts
`auto` or any documented truthy/falsey value. `emoji` accepts a boolean and
may be omitted for automatic behavior. For the server, these preferences
apply to its own foreground terminal output; log lines remain plain text.

```yaml
output:
  color: auto
  # emoji: false
```

The same settings can be overridden at every start with
`TACHYONCI_OUTPUT_COLOR` and `TACHYONCI_OUTPUT_EMOJI`. Output is enabled only when
stdout is a TTY. A non-empty `NO_COLOR` disables all color and emojis. With
`TERM=dumb`, configured color and emojis are disabled; on a TTY, only
`--color=on` can enable ANSI color sequences. These terminal settings never
enable cursor control, spinners, or a TUI.

`server.notifications.webui.position` selects a toast corner. Success and info
toasts use `duration`; warning toasts use `warning_duration`. A duration of `0`
keeps that toast open until dismissed. Error toasts always require manual
dismissal. Invalid position or negative duration values fall back individually
to the documented defaults.

## Listener ports and protocols

`server.port`, the `--port` flag, and `PORT` accept either one port or two
comma-separated ports. With one port, TachyonCI serves HTTP by default; port `443`
is HTTPS-only. Setting `server.ssl.enabled: true` enables HTTPS on a single
configured port, including a non-standard port. With two ports, the first is
the HTTP port and the second is the HTTPS port. Both listeners run at the same
time, and `server.ssl.enabled: true` is required for the dual-port form.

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

Analytics configuration lives in `server.tracking` in `server.yml` or a
`server.d/privacy.yml` drop-in. The Tracking page edits and previews it. Self-
hosted URLs must use HTTPS; the Test Connection action rejects private or
reserved DNS results, pins its request to the resolved public addresses,
blocks redirects, and stops after five seconds. Provider scripts and CSP
origins appear only after analytics consent. GPC, honored DNT, and Tor/I2P
requests suppress tracking. `/server/tracking.js` is not cached and returns
404 when tracking is disabled or analytics consent is absent.

`server.security.allowlist` accepts IP addresses and CIDR ranges. Entries with
empty descriptions display as `(no description)`. Invalid addresses and
overly broad IPv4 prefixes (`/0` through `/7`) or IPv6 prefixes (`/0` through
`/15`) are skipped with a warning. Duplicate and overlapping entries are
preserved. The admin allowlist page manages entries stored in the database;
YAML entries are refreshed from configuration at startup while administrator
entries remain intact.

`server.trusted_proxies.additional` accepts proxy IP addresses, CIDR ranges, or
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
startup. Country
policy is deny-only: `deny_countries` blocks listed ISO 3166-1 alpha-2 codes;
when `allow_countries` is non-empty, it takes precedence and allows only those
codes. Both lists default to empty, so no country is blocked by default. Named
country presets are operator-authored and start empty. Missing or stale data
fails open and does not replace authentication or authorization checks.

`server.security.blocklists` defaults to enabled with daily automatic updates.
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

`server.maintenance.self_healing.retry_interval` controls the delay between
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
24 hours, and backups according to the configured `server.backup.retention`
policy. Audit-ledger files and unrelated temporary paths are preserved.
Maintenance entry and recovery are recorded in the append-only audit ledger
when audit logging is enabled. Entry and recovery email notifications respect
`notify.on_enter` and `notify.on_exit`; exhaustion also sends an operator
message when SMTP and an admin or general contact address are configured.

## Page content and contact CAPTCHA

Application title, tagline, description, favicon, logo, and operator page
content live under `server.branding` in `server.d/branding.yml`. The page shell
uses the configured description for its SEO description metadata and falls
back to the tagline when it is empty. Branding updates preserve existing page
content.

`server.seo` in `server.d/branding.yml` supports keywords, author, social image and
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

The sitemap is always served. `server.seo.sitemap.max_urls` controls the URL
count in each sitemap file (default `50000`, maximum `50000`); sites that exceed
the configured count receive a sitemap index at `/sitemap.xml` and numbered
`/sitemap-{n}.xml` files. It includes active, non-admin user profiles only when
each owner's profile visibility is public; private profiles are omitted. The
same robots allow/deny rules apply to static pages and profile URLs. Absolute
URLs use the request's validated host and scheme and include the configured
base URL prefix when set. `include_images` defaults to `false`.
`server.seo.feed.max_items` defaults to `50` and accepts `1` through `200`;
`server.seo.feed.title` defaults to the application name. TachyonCI currently has no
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

The server rendered site verification editor is available at
`/server/{admin_path}/seo`. It validates provider codes and custom tags before
atomically writing `server.seo.verification` to `server.d/branding.yml`.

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
content under `server.branding.content` in `server.d/branding.yml`. Help content
and Contact settings live under `server.pages` in `server.d/pages.yml`. Footer
content must use `format: html`; its editor sanitizes the fragment before
preview and display. The older `server.footer.custom_html` value remains a
fallback when there is no `server.branding.content.footer` entry.

Contact CAPTCHA defaults to the built in simple challenge. `recaptcha` and
`hcaptcha` require both `captcha_site_key` and `captcha_secret_key`; invalid or
incomplete provider settings log a warning and use the simple challenge. The
site key is stored in `pages.yml`. The secret is encrypted in `secrets.yml`,
and the admin API and page never return it.

```yaml
# server.d/branding.yml
server:
  branding:
    content:
      footer:
        format: html
        body: '<p>Powered by <strong>Example</strong></p>'
```

```yaml
# server.d/pages.yml
server:
  pages:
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

Contact recipients are configured under `server.contact` in `server.yml`.
Security defaults to `security@{fqdn}` when omitted; explicitly setting it to
an empty string suppresses the public security mailbox. Abuse falls back to
the general address for public display; the admin address is never published.
DPO display falls back to the general address, while internal report routing
can fall back to the admin recipient. Webhook URLs are private and must not be
exposed in public responses.

Abuse, DMCA, and privacy submissions are reviewed and confirmed before
delivery. Configure outbound SMTP under `server.email` for delivery; each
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
and `email` scopes by default. LDAP needs a server, bind DN, bind password,
base DN, user filter, and explicit TLS settings. SAML needs IdP metadata and
SP entity/ACS settings. With `auto_generate_cert: true`, the server generates
the SP certificate and private key and stores the private key encrypted. With
`auto_generate_cert: false`, configure `sp_cert_path` and `sp_key_path` for the
operator-managed PEM files. Relative paths resolve under `{config_dir}/ssl`; an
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
sharing opt-out and store its choice in the `ccpa_opt_out` cookie. Requests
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

server.logs.level accepts debug, info, warn, or error; when empty it follows
the mode (info in production and debug in development/debug).
server.logs.defaults.rotate and server.logs.defaults.keep apply to each log
kind unless that kind overrides them. Rotation accepts a time interval, a size
limit such as 50MB, or both (for example weekly,50MB). Retention accepts none,
an archive count, a duration such as 14d, or forever.

The supported file kinds are access, server, error, audit, security, and
debug. Each has an enabled switch, format, rotation, and retention. audit
supports JSON only and can optionally compress retained archives. debug is
disabled by default. Access formats are Apache, Nginx, JSON, or custom;
server/error/debug formats are text or JSON; security formats are fail2ban,
syslog, CEF, JSON, or text. custom access output uses the format string from
server.logs.defaults.custom or server.logs.access.custom.

Server log files use ASCII output. Successful health checks and successful
--status polls are omitted from request logs. Audit records are written to the
authoritative audit.log; database rows are its best-effort query mirror.

Regular-user accounts are disabled by default. Set `server.users.enabled` to
`true` to enable them. `server.users.registration.mode` accepts `open` or
`private` and defaults to `open`. In open mode, `https://YOUR_SERVER/server/auth/register` renders
the public registration form and creates a signed-in account after successful
submission. In private mode, public self-registration is unavailable;
the admin can invite a username or directly create a pending record from the
Users page, and existing users can still sign in. Both paths let the user set
their own password from a single-use activation link. `invite_expiration`
accepts `1h`, `6h`, `24h`, `48h`, or `7d` and defaults to `7d`.
`require_email_verification` defaults to true; it gates
registration only when working SMTP is enabled and sends a one-time link before
the new account can sign in. `server.users.auth.partial_session_ttl` controls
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
| `APPLICATION_NAME` | First run only: seeds `server.branding.title` in `server.yml` |
| `APPLICATION_TAGLINE` | First run only: seeds `server.branding.tagline` in `server.yml` |
| `MODE` | Overrides the configured mode at startup |
| `DEBUG` | Truthy values enable debug profiling and detailed logging; `DEBUG=false` overrides the `debug` mode default |
| `DOMAIN` | Supplies the public hostname allowlist; values are normalized before validation |
| `DATABASE_DRIVER` | Seeds the database driver on first run, when `DATABASE_URL` is unset; ignored after setup |
| `DATABASE_URL` | Seeds the database connection on first run; ignored after setup |
| `CACHE_URL` | Seeds the cache connection on first run; ignored after setup |
| `CLUSTER_API_KEY` | Automation only: initialized into the shared database by the primary, or read until this node joins |
| `CLUSTER_API_SERVER` | Optional primary base URL; read until this node joins |
| `PID_FILE` | Sets the PID file path unless `--pid` is set |
| `I2P_ENABLED` | First run only: seeds `server.i2p.enabled` in `server.yml`; `--i2p` remains an every-start flag |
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

The config loader accepts SQLite, remote libSQL/Turso, PostgreSQL, and MySQL
drivers (including their documented aliases). SQLite is the default. A libSQL
connection requires a remote `libsql://`, `https://`, or private-network-only
`http://` URL. Put its token in `server.database.token`; URL query credentials
are moved to `secrets.yml` during configuration loading, and the driver rejects
token and `tls` query parameters. Plain HTTP is accepted only for loopback or
private-network hosts, and hostnames must resolve exclusively to those
addresses. `libsql://` and `https://` use normal certificate verification.
Private CA certificates must be installed in the host's system trust store;
`server.database.ssl_ca` is ignored for libSQL and produces one warning.

Local SQLite uses `{db_dir}/server.db` for server state and `{db_dir}/users.db`
for accounts and user-owned records. `{db_dir}` is `DATABASE_DIR` when set,
otherwise `{data_dir}/db`. Existing single-file installations migrate
registered user tables to `users.db` during startup and retain audit subjects
as opaque IDs in `server.db`. SQLite backups include both files when present,
and restore validates each database file before installing it.

`server.database.url` may name a local SQLite path or use a `file:` or `sqlite:`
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

`server.ssl.enabled` enables TLS on the HTTPS listener using `cert` and `key`.
For a single listener, this makes that port HTTPS; for dual listeners, the
second port uses TLS and the first remains HTTP.
The minimum TLS version is resolved from `server.ssl.min_version`; unsupported
or empty values fall back to TLS 1.2. App-managed Let's Encrypt certificates
are configured with `server.ssl.letsencrypt.enabled`, `email`, `challenge`, and
`dns_provider`. DNS-01 credentials are encrypted in `secrets.yml`; keep their
values out of `server.yml`. The administrator SSL/TLS page supports certificate
settings, write-only DNS credential updates, certificate status, and manual
renewal. Automatic renewal runs through the configured daily scheduler task.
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
untrusted peers are ignored. With `server.url_detection.learning` enabled,
trusted-proxy hosts are learned after the configured sample threshold and
window. They feed request host validation, CORS, and CSP from a shared resolver
snapshot. With `server.url_detection.live_reload` enabled, new shared learned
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
`server.contact.security.email`. Administrators can edit the email and expiry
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
The coordinated-disclosure body is the shared `web.security.policy` setting.
An empty value selects the built-in text; non-empty Markdown replaces it and
is limited to 65,536 UTF-8 bytes. The authenticated policy editor stores the
value in the `server.yml` drop-in and the shared cluster-state database. Public
HTML strips raw HTML and renders external links as text.
`https://YOUR_SERVER/.well-known/llms.txt`
and `https://YOUR_SERVER/llms.txt` are also served. Other paths under `/.well-known/` return
`404` unless implemented by a handler.

## CLI binary downloads

The server publishes only CLI binaries found in `{data_dir}/cli` whose hashes
match the colocated `sha256.txt` file. `version.txt` supplies the release
version. `https://YOUR_SERVER/api/autodiscover` includes the verified platform, version, and
SHA-256 values; `https://YOUR_SERVER/cli/binaries/{project}-cli-{os}-{arch}` streams a matching
binary. The server does not build or modify release files.

These settings belong in `{config_dir}/server.d/maintenance.yml`:

```yaml
cli:
  binary_download:
    dir: "{data_dir}/cli"
    require_auth: false
```

The same file can set disaster-recovery restore limits under `server.restore`:

```yaml
server:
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
schedules and enablement are configured under `server.scheduler.tasks`;
`server.scheduler.timezone` sets the IANA time zone and defaults to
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
`server.update.branch`, `auto_install`, `defer_days`, `cli_min_version`, and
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
`server.pages.help.mcp`, the Markdown project guidance shown on the public MCP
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
