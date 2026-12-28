# Admin panel

The default admin root is `https://YOUR_SERVER/server/administration`; `server.admin_path` changes
that segment. Registered admin routes include:

| Page | Default path | Purpose |
|------|-------------|---------|
| Dashboard | `https://YOUR_SERVER/server/administration` | Server overview |
| Profile | `https://YOUR_SERVER/server/administration/{admin_username}/profile` | Change the signed-in administrator's email or password, create or regenerate the profile API token, or adopt an existing token |
| Account security | `https://YOUR_SERVER/server/administration/{admin_username}/profile/security` | Enroll and manage TOTP, passkeys, sessions, and one-time recovery keys |
| Preferences | `https://YOUR_SERVER/server/administration/{admin_username}/preferences` | Save the administrator's theme, font size, reduced-motion, date-format, and time-format appearance preferences; interface language remains the visitor preference and administrators have no timezone preference |
| Personal notifications | `https://YOUR_SERVER/server/administration/{admin_username}/notifications` | Review, mark read, or clear the signed-in administrator's notifications |
| Notification delivery | `https://YOUR_SERVER/server/administration/{admin_username}/notifications/preferences` | Configure per-event WebUI and email delivery; required security notices stay enabled |
| Settings | `https://YOUR_SERVER/server/administration/settings` | Edit the port, mode, FQDN, listen address, daemonization, and PID-file settings with a CSRF-protected Save All form; restart-required changes show a warning, while application name, tagline, admin path, API version, TLS, database, and web summaries remain read-only here |
| Database | `https://YOUR_SERVER/server/administration/database` | Review the active database driver and connection fields, test a connection, and save settings for activation at the next server start; secrets are write-only |
| Announcements | `https://YOUR_SERVER/server/administration/announcements` | Enable or disable site-wide announcements, edit the complete scheduled message list, and delete messages; changes use CSRF-protected forms |
| Footer | `https://YOUR_SERVER/server/administration/footer` | Edit custom footer HTML, inspect its sanitized preview, and see the rendered result; an empty submission restores configured default content |
| Branding | `https://YOUR_SERVER/server/administration/branding` | Edit the application name, tagline, default theme, accent color, images, and validated search engine and custom verification meta tags |
| SSL/TLS | `https://YOUR_SERVER/server/administration/ssl` | Configure HTTPS and Let's Encrypt, update encrypted DNS credentials, inspect certificate status, and request renewal |
| Email | `https://YOUR_SERVER/server/administration/email` | Configure SMTP sender/connection details, send a test message, and save credentials to encrypted secrets storage |
| Email templates | `https://YOUR_SERVER/server/administration/email/templates`, `https://YOUR_SERVER/server/administration/email/templates/{name}` | Browse and edit embedded or custom templates; save and preview with CSRF-protected POST forms, send a test message, or reset by typing the exact template name |
| Logs | `https://YOUR_SERVER/server/administration/logs` | Filter recent access, error, security, or audit logs; download or clear non-audit logs |
| Fail2ban rules | `https://YOUR_SERVER/server/administration/logs/security/fail2ban` | When the security log format is `fail2ban`, view the generated filter and jail files with copy controls and download links; the page is read-only |
| Audit log | `https://YOUR_SERVER/server/administration/logs/audit` | Review, filter, paginate, and export retained audit events as JSON or CSV |
| Security overview | `https://YOUR_SERVER/server/administration/security` | Show the masked operator token and its audited regeneration form; link to authentication, API tokens, rate limits, firewall, allowlist, and the public disclosure policy |
| Security Settings | `https://YOUR_SERVER/server/administration/security/settings` | Update all six `limit.*` classes, account lockout, IP blocking, CORS, CSP, and HSTS through a CSRF-protected form; administrator path changes take effect after reload |
| Authentication | `https://YOUR_SERVER/server/administration/security/auth` | Configure admin and user session idle timeouts, activity extension, MFA policy and allowed methods, password policy, and OIDC/LDAP/SAML availability with a CSRF-protected form |
| Rate Limiting | `https://YOUR_SERVER/server/administration/security/ratelimit` | Configure request classes, failed-authentication budgets, upload limits, and the global burst; changes use the same settings as the Security Settings page and API |
| Disclosure policy | `https://YOUR_SERVER/server/administration/security/policy` | Edit the public coordinated-disclosure Markdown; Save and Reset are CSRF-protected, and rendered content removes raw HTML and external link targets |
| Locked accounts | `https://YOUR_SERVER/server/administration/security/locked-accounts` | Review user and administrator accounts locked by the shared rolling thresholds (5 failures/15 minutes, 10/hour, or 15/day) and unlock an account through a CSRF-protected form |
| Security controls | `https://YOUR_SERVER/server/administration/security/{auth,tokens,ratelimit,firewall,blocked-ips,blocked-ips/{ip},allowlist}` | Authentication and account protection, administrator API tokens, request rate limits, active and historical IP blocks, firewall controls, and trusted IP access; each block detail page shows its audit events and CSRF-protected unblock, extend, and permanent-conversion actions |
| Disclosure reports | `https://YOUR_SERVER/server/administration/security/reports` and `https://YOUR_SERVER/server/administration/security/reports/{tracking_id}` | Filter and sort encrypted researcher reports; view decrypted details in an authenticated, audited session; update status, severity, researcher comment, and expected disclosure date |
| Disclosure keypair | `https://YOUR_SERVER/server/administration/security/keypair` | Authenticated server administrators can generate and publish the project OpenPGP keypair, inspect its fingerprint and lifetime, download its public key, rotate it, export or import the private key, or delete it. Sensitive actions require a fresh password, exact typed confirmation, a reason, durable rate limits and audit records. Rotation re-encrypts retained reports before activating the new key. Import validates the project identity and presents an explicit override review when identities differ. Keyserver submissions use persisted retry state. The encrypted private key, public key, and keyserver state are included in backups. |
| At-rest encryption | `https://YOUR_SERVER/server/administration/security/encryption` | Review the active encryption-key version and rotate it with a fresh administrator password, the exact confirmation `ROTATE`, and an audited reason. Rotation preserves previous-key reads during the thirty-day grace period and re-encrypts dependent records. |
| Security acknowledgments | `https://YOUR_SERVER/server/administration/security/thanks` | Edit researcher credit and handle, control public visibility, and sort by disclosure date or severity; changes use CSRF-protected forms |
| Compliance | `https://YOUR_SERVER/server/administration/compliance` and `/compliance/breaches` | Enable or disable supported standards, review the control catalog, generate a compliance snapshot, submit a breach report, and review the breach history |
| Data requests | `https://YOUR_SERVER/server/administration/compliance/data-requests` | Review retained export and deletion request metadata, including completed deletion outcomes and `cleanup_failed` requests, using opaque subject references |
| Tracking | `https://YOUR_SERVER/server/administration/tracking` | Configure and preview the consent-gated analytics provider; test privately operated HTTPS service connectivity with private-address and redirect protections |
| Web settings | `https://YOUR_SERVER/server/administration/web` and `/web/{robots,security,well-known}` below that root | Configure CORS, privacy signals, public report limits, and the optional `/healthz` alias; robots and security.txt pages have CSRF-protected forms, while the well-known page lists implemented entries and rendered previews |
| URL Detection | `https://YOUR_SERVER/server/administration/url` | Configure trusted-proxy hostname learning and the fixed public origin used by account activation links; the form works without JavaScript and requires CSRF protection |
| Notifications | `https://YOUR_SERVER/server/administration/notifications` | Configure backup, SSL, security, and update event notifications; SMTP status is available from the Email page |
| Administrators | `https://YOUR_SERVER/server/administration/admins` | Show the aggregate administrator count and the signed-in administrator's own invitations; invite an administrator or manage another account by typing its username. No other-admin list or detail is exposed. Disable and enable actions require a 10–500 character reason; deletion requires typing the username again. |
| User moderation detail | `https://YOUR_SERVER/server/administration/moderation/users/{id}` | Show masked account details, status, active sessions, the 20 most recent login results, and daily API request counts for 30 days; CSRF-protected forms disable or enable the account, request soft deletion with the exact username and an audit reason, change its role, revoke all sessions, or disable TOTP and recovery keys after out-of-band identity verification (registered passkeys remain) |
| User roles | `https://YOUR_SERVER/server/administration/users/roles`, `https://YOUR_SERVER/server/administration/users/roles/{id}` | List and create regular-user roles, edit custom role permission sets, and delete a custom role only after selecting a replacement role; built-in roles and permissions are immutable |
| Network overview | `https://YOUR_SERVER/server/administration/network` | Review listener address, TLS state, and Tor/I2P runtime status |
| Network features | `https://YOUR_SERVER/server/administration/network/{tor,i2p,geoip,blocklists}` | GeoIP country and location behavior, content restrictions, presets, database status, external blocklist settings, update controls, and IP checks |
| Privacy settings | `https://YOUR_SERVER/server/administration/privacy` | Configure report IP hashing, data storage/sharing disclosures, retention, cookie categories, third-party services, and consent settings with a CSRF-protected form |
| User operations | `https://YOUR_SERVER/server/administration/moderation/users`, `https://YOUR_SERVER/server/administration/users/invites` | Review moderation status and create/revoke username- and regular-user-role-bound invitations with fixed expiration choices from one hour to seven days |
| Scheduler | `https://YOUR_SERVER/server/administration/scheduler` | View, edit, and trigger scheduled tasks |
| Backup | `https://YOUR_SERVER/server/administration/backup` | Configure daily and hourly schedules, retention and restore-import limits; set or remove the encrypted backup password after administrator reauthentication; create, list, download, verify the newest full plus available incrementals or a selected archive, and review each verification result; older or incomparable backup versions show a warning that must be reviewed before submitting the typed `RESTORE` confirmation again, while newer backups are refused; encrypted archives also require the archive password and a separate new scheduled-backup password; the server restarts through its supervisor |
| Maintenance | `https://YOUR_SERVER/server/administration/maintenance` | Read-only status and recovery guidance for critical errors; startup database failures keep health and maintenance guidance available while configured retries run; self-healing retry pacing is changed in `server.yml` or a drop-in |
| Updates | `https://YOUR_SERVER/server/administration/updates` | Configure the release channel, automatic installation, defer window, and minimum CLI/agent versions; check for releases, stage an eligible update with typed confirmation, dismiss the banner for the signed-in administrator, or restart the server through its supervisor |
| Cluster | `https://YOUR_SERVER/server/administration/nodes`, `https://YOUR_SERVER/server/administration/nodes/add`, `https://YOUR_SERVER/server/administration/nodes/add/join`, `https://YOUR_SERVER/server/administration/nodes/settings`, `https://YOUR_SERVER/server/administration/nodes/remove`, `https://YOUR_SERVER/server/administration/nodes/{node}` | View registered nodes and local cluster identity, edit the joining node's identity, create a hostname-bound one-use `node_` token on the primary, or join from the new node with the primary URL, admin path, and token. The join page applies the encrypted bootstrap settings and restarts the server. The global cluster API key is available only with a shared remote database; its API returns `409 Conflict` in standalone SQLite mode. API-key changes require CSRF, a typed action phrase, a reason, the current administrator password, and any enrolled second factor; only configuration status is displayed. While a key is configured, each server start logs the warning that it grants unlimited global administrator authority. The node list displays stored status, version, and heartbeat time; node detail shows uptime and the latest stored CPU, memory, disk, database, and Tor telemetry. The primary removes nodes after `cluster.prune_after` without a heartbeat; pruned nodes have their possible shared-secret versions recorded and wipe local cluster secrets when they next heartbeat. Self-removal reads data, shared settings/assets, and secrets in one serializable snapshot, verifies imported row counts, imports registered tables including `app_secrets` into standalone SQLite and re-encrypts stored credentials and shared `srv_secrets` values with a new standalone key; cluster-only tables without standalone tables are excluded. It writes the standalone database configuration, secrets, and verified asset files before changing cluster membership; if this node is primary, it compare-and-sets the next healthy node by ID (or removes the primary record when no candidate remains), then records revocations and removes its node row. Local PGP and cluster-key cleanup follows, and the node restarts in standalone SQLite mode. The JSON leave API reports each exported table's verified row count and each excluded table's file or none destination without exposing row contents or secrets; the no-JavaScript leave form redirects to the nodes page with that same report. |
| Metrics | `https://YOUR_SERVER/server/administration/metrics` | Configure metrics endpoints and service authentication; view system, build, node, security, and API measurements |
| Server info | `https://YOUR_SERVER/server/administration/info` | Runtime, version, process, and database driver details |
| Pages | `https://YOUR_SERVER/server/administration/pages` | Open the editors for the five standard pages: About, Privacy, Terms, Contact, and Help |
| Page editor | `https://YOUR_SERVER/server/administration/pages/{about,privacy,contact,help,terms}` | Edit one of the five standard public page overrides or contact form settings; CAPTCHA secrets are encrypted and write-only; preview and reset supported content overrides |
| Users | `https://YOUR_SERVER/server/administration/users` | View accounts with masked email addresses and create pending accounts with one-time activation links |
| Agents | `https://YOUR_SERVER/server/administration/agents`, `https://YOUR_SERVER/server/administration/agents/add`, `https://YOUR_SERVER/server/administration/agents/remove`, `https://YOUR_SERVER/server/administration/agents/{name}` | Create scoped agent credentials, review reports and named-agent details, rotate credentials, and confirm removals |

The administrator profile creates or regenerates a named `profile` API token and
shows a newly generated value once. It can also adopt an existing active,
non-agent `adm_` token owned by the same administrator; adoption preserves its
secret, scope, and expiry and replaces any previous profile token. Both actions
require the current password and an enrolled second factor when MFA is enabled.

The admin path segment is configurable with `server.admin_path`. Guests are
redirected to `https://YOUR_SERVER/server/auth/login`; authenticated regular users are redirected
to `https://YOUR_SERVER/users`. Administrators use a separate account table and session cookie.
The Email, Email templates, and Invitations pages use server-rendered forms with CSRF protection. Email templates use embedded defaults and store administrator overrides in `{config_dir}/template/email/` with owner-only file permissions. The editor lists account and operational messages, validates template variables, previews sample data, sends a `[TEST]` message to the required recipient through a CSRF-protected POST action, and restores a default after explicit confirmation. The template test API also accepts a required `to` address and optional unsaved `subject` and `body`; it audits successful sends and returns sanitized SMTP failures. Node identity settings are persisted in `server.yml`; a configured public URL is accepted only after public DNS validation and a pinned HTTPS health check. The Nodes settings page exposes cluster API key management only with a shared remote database; its API returns `409 Conflict` in standalone SQLite mode. In cluster mode, the key forms show only whether the key is configured, never its value or hash, and require a typed action phrase, reason, current password, and any enrolled second factor. The Add Node page displays local node identity and cluster status and provides a CSRF-protected Generate Token form when cluster mode is enabled. It displays the token once using a short-lived, one-use delivery; the token is `node_` plus 32 base62 characters, expires in 15 minutes, and only its SHA-256 hash is stored. The joining node's `/nodes/add/join` form accepts the primary URL, optional admin path, and token, then applies the encrypted cluster bootstrap response and requests a restart. Each cluster node writes its heartbeat and version data to the shared node record every 30 seconds. The node list displays status, version, and last heartbeat; the detail page reads the latest heartbeat snapshot for CPU, memory, disk, database status and latency, and Tor status and onion address without probing the remote node.

The Compliance page lists the 11 supported standards and provides CSRF-protected forms to enable or disable each standard, generate an assessment snapshot, and report breaches with severity, type, summary, details, affected-data categories, detection method, timestamps, and estimated count. Assessment reports include immutable control snapshots and scores, and are not certification claims. Report requests are queued asynchronously; the page displays a report ID that can be used to retrieve the completed JSON snapshot. Queued reports are recovered after restart. The Breach History list links to detail and investigation pages with CSRF-protected lifecycle and containment forms; records use the plural `/compliance/breaches` API family and preserve lifecycle events for timeline reads. The Data Requests page shows request metadata retained for 30 days after terminal state, completed deletion outcomes, and persistent `cleanup_failed` requests. It exposes opaque subject references and stable error codes, never account identifiers or request payloads.

The SSL/TLS page uses CSRF-protected forms for listener and ACME settings, DNS-01 credential updates, and manual renewal. Credential updates require the current administrator password. Credentials are encrypted at rest and never returned in API responses or rendered back into the form. The `/api/{api_version}/server/{admin_path}/ssl` resource exposes SSL settings; `/ssl/dns-credentials` exposes required variable status and accepts write-only updates; `/ssl/renew` requests synchronous renewal of an app-managed certificate.
The Tor page reports the managed hidden service, edits settings, imports keys, controls vanity generation, and supports restart and regeneration. Tor is managed automatically when its binary is available. The I2P page configures the eepsite, reports the selected provider, and supports restart and address regeneration. Cluster enrollment controls remain limited. The Network page edits the listener address, port, and trusted-proxy list with a CSRF-protected server-rendered form; listener address and port changes require a restart. The GeoIP page edits country deny/allow lists, unknown-location and Tor behavior, content restrictions, and operator-authored presets; it can queue a database refresh and displays database availability and freshness. GeoIP lookups remain active and fail open when the database service cannot perform a lookup. The administrator security page lists the signed-in administrator's own sessions and provides CSRF-protected forms to end other sessions. The blocklists page manages the built-in FireHOL feed and configured HTTPS IP/domain sources, toggles enforcement and scheduled updates, runs updates, and checks IP addresses. Feed status reports rule counts, last update, errors, and 72-hour freshness. The allowlist page supports adding and removing trusted IP addresses and CIDR ranges and checking an address; duplicate normalized CIDRs are shown once, configuration entries are read-only, and changes are audited. Allowlisted addresses still require authentication.

The audit log page is `https://YOUR_SERVER/server/administration/logs/audit`. It supports
category, severity, result, date, actor, and IP filters, 50-event pages,
JSON/CSV exports for the current page, all matching events, or the full log,
and displays the configured database retention period. Category and severity
are persisted and filterable in the database. Each newly logged event is also
appended as JSONL to `{log_dir}/audit.log`; the file chains entry hashes and
uses a protected tail checkpoint and rotation anchor. Its rotation interval,
size limit, retention, and compression follow log.audit; defaults are
daily rotation with no retained archives. Event-category controls are not
configurable yet. `audit.log` is authoritative; the database
table is a best-effort query mirror, and mirror failures create an
`audit.mirror_failed` file event without blocking the original audit write.
The admin viewer and exports read the database mirror. The active log stores a
tail checkpoint to detect edits to its final record.

The logs page shows access, error, and security files. A server-rendered GET
search form combines the log type, text query, page size, and optional
30-second refresh filters; its result count, empty state, and pagination work
without JavaScript. Numbered pagination keeps the active filters, shows at most
seven page links, and marks unavailable Previous or Next actions as disabled.
The page also provides downloads and CSRF-protected clearing for non-audit
files. Audit records remain append-only and link to the dedicated viewer. The
API log routes require an administrator Bearer token. Access,
error, and security log formats, enable flags, rotation intervals, size limits,
retention, and compression are read from log; access supports Apache,
Nginx, and JSON output, errors support text or JSON, and security supports
fail2ban, syslog, CEF, JSON, or text. Application events are written to
server.log and errors are also written to error.log. debug.log receives debug
events only when explicitly enabled. File-log search is bounded to the most
recent 10,000 lines.

Both the API and browser login flows record admin and user successes and
failures. Failed user events omit the attempted username; admin failures retain
the attempted admin name. Login and logout events include the request IP and
user agent, and logout records the session duration when the cookie is valid.
The Rate Limiting page configures read, write, health, strict token/restore,
failed-authentication, file-upload, and global-burst values. Defaults are 120
reads, 10 writes, and 120 health requests per minute; 10 strict actions per 15
minutes; 5 failed authentications per client IP per 15 minutes; five login
requests per normalized identifier and client IP per 15 minutes; 10 uploads
per hour; and a 240-request global burst per minute. Valid Bearer tokens use
their own shared budget across client IPs. A per-IP failed-authentication
limit blocks all requests from that IP until the window falls below its
threshold; success does not reset the window. Allowlisted IPs bypass these
limits while authentication still applies. Failed Bearer-token attempts also
use configurable token-prefix and global budgets, defaulting to 20 per token
prefix and 1,000 globally per 15-minute window. Rate-limit rejections are
recorded as security events.

Changing an administrator password updates `admins` in `users.db` and the
session record in `server.db`. The signed-in session is refreshed to the
password-change timestamp; other sessions are revoked. If session cleanup is
interrupted after the password commit, older sessions fail authentication and
the administrator signs in again with the new password.

## Sign in

The browser sign-in page is `https://YOUR_SERVER/server/auth/login`. It authenticates server
administrators first and, when regular users are enabled, regular users next.
Administrator credentials are stored in the `admins` table; regular-user
registration never grants server-administrator access. On first startup, the
server displays the one-time setup token only on an interactive operator TTY.
It never writes the plaintext token to a log, file, journal, service-manager
output, or non-interactive stdout. If no secure TTY is available, only its
hash remains pending; root can rotate it with `tachyonci --maintenance setup-token`
from an interactive TTY. The setup page is
`https://YOUR_SERVER/server/{admin_path}/setup` and stores only the token
hash in `{config_dir}/setup_token.txt`. Its no-JavaScript forms are
CSRF-protected and carry the setup token in a hidden field after the initial
token-entry form. That initial form has no CSRF field because the one-time
token is its credential. The wizard completes administrator account creation,
API-token acknowledgment, configuration, security, optional services, and
completion in order. The default administrator username is `steward`;
`administrator` is reserved. The initial `adm_` API token appears once and the
database stores only its hash.

For an installed server, root can run `tachyonci --maintenance setup` to begin
primary-administrator recovery. The command requires an interactive operator
TTY, then requires selection of `credentials` or `mfa` and a separate exact
confirmation for the chosen action. Credential recovery preserves the account
and its credentials until the one-time setup token is entered. The setup token
then allows the primary administrator to choose a new password; the
transaction replaces that administrator's profile API token and discloses its
replacement once. MFA recovery removes only the primary administrator's
TOTP, recovery codes, passkeys, and pending WebAuthn state; the existing
password and API tokens remain valid. An enabled audit log records the selected
scope without secrets. Neither action resets configuration or unrelated data.

Native setup API calls use only `Authorization: Bearer <setup-token>`; they do
not put the token in a request body, cookie, query string, or browser storage.
The API supports the same six wizard steps as the web forms. When TOTP is
selected, setup-scoped enrollment, verification, and recovery-key
acknowledgment routes use the still-valid setup token and do not require a
current password. Verification returns the recovery keys and a short-lived,
one-use acknowledgment ID; setup cannot continue until those keys are
acknowledged.

The Agents page is also available to signed-in users at `https://YOUR_SERVER/users/agents` for
their own agents. Admin and user agent management APIs are described in the
[Agent guide](agents.md). Organization agent management is not currently
registered.

Successful browser logins set role-specific HTTP-only cookies. The API login
route is `POST https://YOUR_SERVER/api/{api_version}/server/auth/login`; it returns a revocable,
role-scoped `adm_` or `usr_` bearer API token and sets no cookie. First-run
setup displays the initial administrator token once. The administrator cookie is
`admin_session` (30-day default); the regular-user cookie is `user_session`
(7-day default). Admin API routes require an administrator bearer token.

## Current settings page

The Settings page has a CSRF-protected Save All form for the server port, mode,
FQDN, listen address, daemonization, and PID-file settings. It shows when a
saved change requires a restart. It is not a full editor for application
configuration: application name, tagline, admin path, API version, TLS,
database, and web summaries remain read-only there. Other settings do not
generally hot-reload. Metrics settings take effect immediately, including
endpoint access and system or Go runtime metric selection. The metrics and
server information pages display live collector values and process metadata.
Consult [Configuration](configuration.md) for the current configuration source
and supported keys.

The five standard page editors are About, Privacy, Terms, Contact, and Help;
Footer has its own editor at `/server/{admin_path}/footer`. About, Privacy,
Terms, and Footer content are stored in `{config_dir}/server.d/branding.yml`
under `branding.content`. Help page content is stored in `page.help.content` in
`{config_dir}/server.d/pages.yml`; MCP-specific guidance remains in the sibling
`page.help.mcp` setting. Contact page settings are stored under
`page.contact` in `pages.yml`. Page bodies are limited to 256 KiB,
written atomically with owner-only permissions, and sanitized before preview
and public rendering. The editor uses standard POST forms with CSRF tokens,
so page editing and preview work without JavaScript. The API editor requires
an administrator bearer token.

SMTP settings are available at `https://YOUR_SERVER/server/{admin_path}/email` and the matching
`https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email` routes. Passwords are encrypted
in `secrets.yml` and never returned. User-registration invitations are managed at
`https://YOUR_SERVER/server/{admin_path}/users/invites`; choose the regular-user role (`user`, `moderator`, or `admin`; `admin` does not grant Server Admin access), create and revoke forms without JavaScript, redirect with `303`, and show a new code only once through a short-lived, owner-bound view cookie. The selected role is applied when the invite is accepted. Anonymous server-admin invitations are managed separately at
`https://YOUR_SERVER/server/{admin_path}/admins`, which lists only invitations created by the signed-in administrator. The create form posts to `POST /server/{admin_path}/admins/invite`; that action is POST-only and a GET receives `405 Method Not Allowed`. Each administrator can revoke only their own invitations. Invite status is `active`, `used`, `revoked`, or `expired`; the API list never includes the URL or its hash.

With multi-user mode enabled, `POST https://YOUR_SERVER/api/{api_version}/server/{admin_path}/users`
creates a pending user record from a username, required email, and optional
`user` or `moderator` role. The response contains a masked email and status;
the single-use activation URL is returned only when SMTP delivery is
unavailable or fails. The Users page provides the same flow with a
CSRF-protected form and shows the link only when it was not emailed. The
pending account has no password hash until its owner redeems the link, which
expires after 24 hours.

The moderation page shows only the user's masked email. When SMTP is available,
an administrator can request a password reset through a confirmation page and
must enter an audit reason. The reset link is emailed with a dedicated
`password_reset_admin` template and is never shown to the administrator. The
user chooses their own password from the one-time link.

The API user-management routes are also scoped below the configured admin path.
The public `https://YOUR_SERVER/api/{api_version}/users` endpoint addresses only the authenticated
caller's profile, shown on `https://YOUR_SERVER/users`.

## Admin API routes

The following API route groups apply administrator checks in the current
router:

- `https://YOUR_SERVER/api/v1/server/{admin_path}/users/**`
- `https://YOUR_SERVER/api/v1/server/{admin_path}/email` and `https://YOUR_SERVER/api/v1/server/{admin_path}/email/test`
- `https://YOUR_SERVER/api/v1/server/{admin_path}/users/invites/**`
- `https://YOUR_SERVER/api/v1/server/{admin_path}/admins/invite` and `/admins/invites/**`
- `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes` and the cluster-node detail, drain, join, and leave routes. The `{node_id}` in a `/nodes/{node_id}/...` path is always the cluster registry's `srv_nodes.id`; worker records use a separate worker route namespace.
- `POST https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/tokens`
- `GET` and `PATCH https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/settings` (persist local node identity; public URL saves verify the health endpoint)
- `GET` and `PUT https://YOUR_SERVER/api/v1/security/config`
- `https://YOUR_SERVER/api/v1/audit/status`, `https://YOUR_SERVER/api/v1/audit/config`, and
  `https://YOUR_SERVER/api/v1/audit/cleanup`
- `https://YOUR_SERVER/api/v1/compliance/**`
- `https://YOUR_SERVER/metrics[/{prometheus,grafana,loki}]`, `https://YOUR_SERVER/server/metrics[/{prometheus,grafana,loki}]`, and `https://YOUR_SERVER/api/v1/server/metrics/**`

See [API Reference](api.md) for methods and route details. API behavior and
authorization are still being completed; do not treat the presence of an admin
page or route as proof that every server-management function is implemented.

## Regular-user roles

Server administrators and regular users are separate account types. Regular-user
roles never grant Server Admin access. The immutable built-in roles are
`admin` (`read`, `write`, `delete`, `moderate`), `moderator` (`read`, `write`,
`moderate`), and `user` (`read`). Custom role definitions may use only the
canonical permission catalogue. Permissions do not bypass ownership, visibility,
or other route checks; account self-service routes remain available to every
active user regardless of role.

The role pages are available only when multi-user mode is enabled. They show all
catalogue roles, allow custom roles to be created and edited, and explain why
built-in permissions cannot be changed. Deleting a custom role requires typing
its name and selecting another role; reassignment and deletion happen in one
transaction. The matching administrator API is
`/api/{api_version}/server/{admin_path}/roles`. It returns `403` for attempts to
modify built-in roles, `409` for a duplicate name, and `422` for invalid
permissions, unknown roles, or stale role IDs.
