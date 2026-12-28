# Security

TachyonCI is under active development. This page describes current controls and
known gaps; it is not a security certification. Do not run untrusted pipelines
on a shared or sensitive machine until build isolation and tenant boundaries meet
your requirements.

## Authentication

Regular-user passwords and local administrator passwords are hashed with
Argon2id. The shared login endpoint checks administrators first and then,
when enabled, regular users. It sets an HTTP-only `admin_session` cookie for
administrators (30-day default) or `user_session` cookie for regular users
(7-day default). API login returns opaque, revocable `adm_` or `usr_` bearer
API tokens and sets no cookie. Administrator API routes use hashed `adm_` tokens; first-run setup displays the
initial token once. Administrator accounts use the separate `admins` table
and their own session issuer. The server generates a 32-byte cookie-signing
key and stores it in the database `app_secrets` table; it is not a
configuration-file setting. Regular-user and administrator login use the same
rolling account thresholds: five failures in 15 minutes lock the account for
15 minutes, ten in one hour lock it for one hour, and fifteen in 24 hours lock
it until a password reset or administrator unlock. A successful login clears
the account's failure history and lockout state. Administrators can
review locked user and administrator account IDs on the CSRF-protected locked
accounts page and unlock them there or through the locked-accounts API.
Browser and API login allow five requests per trusted client IP and per
normalized login identifier in 15 minutes. Failed login and MFA attempts also
count toward `limit.auth_failures`; reaching its threshold locks that IP and
rejects requests with otherwise valid Bearer tokens until the window expires.
The server does not trust `X-Forwarded-For` without an explicit trusted-proxy
policy. A successful login does not clear the address-level failure count.

`security.allowlist` accepts IPv4, IPv6, and CIDR entries. Allowlisted
addresses bypass network enforcement while authentication and token validation
still apply. Duplicate normalized CIDRs are listed once, while overlapping
CIDRs remain distinct; invalid and overly broad configuration entries are
skipped with a warning. Configuration entries are read-only. Administrators
can manage and check database entries on the security allowlist page and API.
Changes are recorded as security audit events.

Server administrators can enroll TOTP or multiple WebAuthn passkeys from the
profile security page. Passkey registration requires the current password;
registration and login ceremonies use expiring, single-use server-side
challenges. First-factor passkey login and passkey second-factor login both
issue the normal administrator session. Enabling the first security factor
requires acknowledging one-time recovery codes before it becomes active. The
first-run setup wizard uses setup-scoped TOTP routes instead of profile routes;
the setup token authorizes enrollment without a current-password check. The
verification response returns an opaque acknowledgment ID that expires after
15 minutes and can be consumed once to activate TOTP.
Recovery codes are stored as hashes and can be consumed only once. Regular users
can enroll TOTP and passkeys from `https://YOUR_SERVER/users/security`; registration and login use
single-use challenges, and an acknowledgment ID tied to the pending credential
must be consumed once before that factor becomes active. The ID expires after
15 minutes and is stored only as a hash. User login completes a pending TOTP challenge before
issuing the session token. `https://YOUR_SERVER/users/security/sessions` lists and revokes the
caller's active browser login sessions, including the current session. Revoking the current session
signs the user out. `https://YOUR_SERVER/users/security/recovery` shows the remaining
recovery-key count. Regeneration requires the current password and, when TOTP is enabled, a current
authenticator code; replacement keys are displayed once. Native API tokens are not JWTs.

Regular users manage account and notification addresses at
`https://YOUR_SERVER/users/settings/email`. Account-address changes require the current password
and the enrolled second factor (TOTP or passkey), and leave the previous address in use until the emailed verification link is used.
Notification-address changes leave the prior value active until verified. Verification links expire
after 48 hours and are stored only as SHA-256 digests. Removing a notification address also invalidates
its pending verification links.

Password recovery is available through `https://YOUR_SERVER/server/auth/password/forgot` and
the token-scoped page `https://YOUR_SERVER/server/auth/password/reset/{token}`, with matching API endpoints. Direct-user activation uses `https://YOUR_SERVER/server/auth/activate/{token}` and the public API mirror. GET validates either token without consuming it; POST consumes the token atomically with the password update. Recovery tokens
are one-time, time-limited, and stored only as SHA-256 digests. The flow
supports administrators and regular users. When SMTP works and email
verification is required, new regular users must verify the current account
email before login; verification codes are bound to that address.

Regular-user and administrator invitations, operator-created accounts, and
operator-set password resets mark the new password temporary. The next login
is restricted to the forced-change flow. Invite consumption and account
creation commit together, so a failed account creation leaves the invite
available.
Password-change timestamps and temporary flags are persisted for regular and
administrator accounts, including databases upgraded by startup migrations.
The configured shared password policy is parsed and upgraded to HIPAA/SOC2/PCI-DSS
minimums in runtime configuration and checked before local password hashes are
created. When max age is enabled, missing or expired timestamps place users and
administrators in the forced-change flow at login. Enabled password history
retains and prunes previous hashes per account and rejects reuse. Cookie-session
rotation commits the password, history, replacement session, and previous-session
revocation atomically. Regular-user auth also has
separate password settings in AI.md; their relationship to the shared policy is
unresolved in the SERVER template issue inbox.

Regular users can create named `usr_` API tokens from `https://YOUR_SERVER/users/tokens` or
`POST https://YOUR_SERVER/api/v1/users/tokens`. Token values are shown once; the database stores
the SHA-256 digest and display prefix. Users can list, inspect, and revoke only
their own tokens. The supported scopes are `global`, `read-write`, and `read`;
read-only tokens cannot make state-changing requests, and read-write tokens
cannot delete resources or use server administration routes. The deprecated
`X-API-Token` header is ignored. OIDC, LDAP, and SAML sign-in are supported
when an administrator configures a provider. Provider settings, browser and
API routes, account linking, onboarding, and role-mapping limits are documented
in [Integrations](integrations.md) and [Configuration](configuration.md).

## Authorization and tenant boundaries

Legacy user records with an administrator flag are migrated into the separate
administrator table, and regular-user registration never grants administrator
access. Administrator sessions are checked against the administrator record;
regular-user sessions do not authorize admin pages. Project and build handlers
are intended to scope records to their owner. The full multi-user design
requires stronger project, credential, workspace, artifact, queue, quota, and
encryption boundaries than are currently implemented. Treat user isolation as
incomplete.

## Browser protections

Server-rendered forms include CSRF tokens. The CSRF manager binds issued tokens
to a browser session identifier and expires them. State-changing form POSTs use
an in-memory in-flight guard keyed by session or resolved client address,
method, path, and body hash. A duplicate waits for the first request and gets
the same response without running the action again; the key is removed five
seconds after completion, so a later deliberate submission runs normally.
There is no hidden submit identifier or durable idempotency record.
`https://YOUR_SERVER/api/**` routes and compatibility routes use their own
authentication and idempotency contracts. Bearer-authenticated frontend
actions also skip the check because browsers do not attach Bearer credentials
automatically. API login and registration, node registration, and signed
webhooks are outside the frontend CSRF scope and use their own entry conditions.
Administrator and user session cookies are `HttpOnly`, `Secure`, and
`SameSite=Strict`. Each cookie wraps its session payload in the versioned
`base64url(payload).base64url(HMAC-SHA256(cookie_signing_key, "v1." + payload))`
format. The database stores only the opaque session ID and the unique SHA-256
hash of the complete cookie value; raw session cookies are never persisted.
Cookie refresh rotates the ID and hash in one transaction, preserving the
absolute expiry while advancing idle activity. Existing sessions without
recoverable cookie hashes are revoked during schema migration. CSRF tokens
are bound to the corresponding signed session cookie and cannot be reused
between user and administrator sessions.
Session lifetimes use `session.admin.max_age`, `session.user.max_age`, their
respective `idle_timeout` values, and the shared `extend_on_activity` setting.
Only authenticated GET requests may extend idle activity; HEAD and OPTIONS do
not. During the configured seven-day signing-key overlap, a cookie signed with
the previous key is accepted and reissued under the current key while its
persisted token hash is atomically replaced. Session source metadata from OIDC,
SAML, or LDAP sign-in is retained when MFA completes. OIDC sessions also store
the IdP `sid` and `sub` claims for back-channel logout, including across
session refresh; older sessions keep these fields null.
The daily global `security_cleanup` task checks the persisted key timestamp and
rotates the key after 90 days. It records the audit intent, previous key, and
seven-day overlap with the new key and version in one database transaction,
then writes the audit event and clears the intent. Each server reads the
current and previous key ring from its server database before cookie issue or
validation, so peers observe the committed rotation without a restart. Rotation
waits when the database is unavailable or a cluster node is degraded; cleanup
retires the previous-key rows after the overlap.

CORS is configured with `web.cors`, which accepts a single origin, a
comma-separated list, `*`, or an empty value to disable CORS headers. An
explicit origin list is combined with HTTPS origins derived from `DOMAIN` and
hosts learned from `X-Forwarded-Host` only when the immediate peer is trusted.
`server.fqdn` is reference-only and does not supply URL, CORS, or MCP origins.
The server infers a strict-subdomain wildcard only when at least two valid
`DOMAIN` hosts share an effective registrable domain and one is a subdomain.
Tor responses use only the active onion origin in their CORS allow-list; they
never expose a clearnet origin in CORS headers.
Learned hosts are lowercased, validated DNS names (IP literals are rejected),
stored for at most 30 days, updated no more than once per minute per host, and
capped at 1,000 entries. With the default `*`, an empty resolved list allows
any origin without credentials. A narrowed list can use credentials. The same
resolved origins are added to CSP `connect-src`. An empty `web.cors` value
emits no CORS headers. Preflight responses allow `GET`, `HEAD`, `POST`, `PUT`,
`PATCH`, `DELETE`, and `OPTIONS`, and list the API and MCP request headers by
name.

The server includes request security headers and a Content Security Policy.
Review the live middleware before relying on a policy value as a deployment
guarantee. URL middleware assigns a UUIDv4 request ID (accepting validated
`X-Request-ID`, `X-Correlation-ID`, or `X-Trace-ID`) and returns it in
`X-Request-ID`; access logs can include that value. The path middleware rejects
encoded or decoded traversal segments, and URL normalization collapses repeated
slashes and redirects non-root trailing-slash paths (301 for GET/HEAD, 308 for
other methods). These controls do not replace route authorization or input
validation.

## Client IP and network controls

`proxy.trusted` accepts proxy IPs, CIDRs, or DNS names, and
`proxy.ip_header` selects `auto` or one supported client
IP header. Proxy trust is based on the preserved immediate TCP peer, including
the built-in loopback, private, link-local, and listen-subnet ranges. Only a
trusted peer can supply forwarded client IP, host, scheme, or port values.
Client IP resolution normalizes IPv4 and IPv6 (including IPv4-mapped IPv6),
parses `X-Forwarded-For` and RFC 7239 `Forwarded` chains from right to left,
skips trusted proxy hops, and caps chain traversal at 32 hops. Untrusted peers'
proxy headers are ignored. Public URL hostnames are validated and, when
`DOMAIN` is configured, constrained to that list and its inferred wildcard;
invalid or unlisted request hosts fall back to the first valid configured
public domain. Forwarded scheme and host values are accepted only from trusted
peers.

The IP allowlist is loaded from `security.allowlist` and persisted
administrator entries. It supports IPv4, IPv6, CIDRs, duplicate and overlapping
entries, and an administrator page/API for add, remove, and check operations.
Allowlisted requests bypass configured network blocklists, GeoIP, the
implemented login throttling/account-lockout checks, and selected contact/report
abuse limits; authentication and token validation still run. GeoIP is always
active. Its core downloads and validates ASN, country, and IPv4/IPv6 city MMDBs,
refreshes them on startup when missing or stale and through the weekly scheduler,
and applies configured country deny/allow lists after the allowlist check. The
allow list takes precedence when both country lists are set. Successful lookups
without a country follow `geoip.unknown_behavior`; requests to the active onion
hostname follow `geoip.tor_behavior`. Database or lookup errors fail open and
are logged. The admin page edits country policy, unknown and Tor behavior,
content restrictions, and presets, displays database status, and can queue a
refresh. IP and domain feeds use independent atomic downloads,
a built-in FireHOL IP source, and 72-hour freshness status. Domain matching
examines Origin or Referer, submitted email addresses, and submitted URL fields;
it does not use the server's own Host or perform reverse DNS. The administrator
page and API manage sources, update feeds, and check IPs. The server enforces
sliding-window read, write, health, strict-action, multipart-upload, and global
burst request classes. Valid Bearer tokens have token-scoped budgets shared
across client IPs; unauthenticated and invalid-credential requests use the
trusted client IP. Request-class counters are restored from `server.db` and
flushed every 30 seconds and at shutdown. Login and MFA failures use a
per-client-IP window and a successful login does not clear it. With
`cache.type: valkey` or `redis`, request-class, failed-token prefix/global,
login IP/identifier, auth-failure, password-reset, and registration counters
are shared across instances. A cache outage switches to local counters and
reports degraded cache health.
Login and request counters are flushed to `server.db` every 30 seconds and at
shutdown, then reloaded at startup. Automatic IP blocking remains a separate
optional policy.

## Overlay network requests

When a Tor binary is available, the server can start its own Tor process and
serve the configured hidden service through a dedicated loopback backend. Tor
requests arrive with PROXY protocol metadata; the server uses the circuit
identity and does not trust client-supplied forwarding headers for those
requests. I2P support is built in and opt-in outside application containers.
It uses a managed `i2pd` process when available, or an existing SAM bridge as a
fallback, and serves the eepsite through a separate loopback backend.

Overlay addresses use HTTP (`.onion` or `.b32.i2p`), so HTTPS upgrades and HSTS
are not applied to overlay requests. Cookies are marked Secure on Tor requests
and left usable over HTTP on I2P. Use the overlay address when following links
from an overlay session; public clearnet URLs can leave that network.

## Encryption and secrets

Credential values use AES-256-GCM with a PBKDF2-HMAC-SHA256 derived key. The
master key and operator token are stored in `secrets.yml`, with the config
directory restricted to the owner and the file mode set to `0600`. Keep a
secure backup; losing the master key makes encrypted credentials unreadable.
An invalid operator token is preserved, authentication fails closed, and
health reports `server_token_invalid`; remove that token from `secrets.yml` to
generate a replacement on restart. If `secrets.yml` cannot be parsed, TachyonCI
starts with credentials unavailable, does not replace or rewrite the file, and
reports `secrets_unreadable` until the file is repaired. The current key
rotation and per-user key model do not meet all requirements in IDEA.md.

Infrastructure connection credentials are encrypted with the configured
credential encryptor and scoped to the owning user's key context. API and HTML
responses expose only whether credentials are configured; replacement
credentials are write-only. Budget limits are user scoped. Provider spend is
not synchronized and is available only if a spend value has already been
recorded locally.

S3-compatible artifact endpoints use HTTPS. The connection validates resolved
addresses and connects to those validated addresses directly, rejecting
loopback, private, link-local, carrier-grade NAT, and metadata-service
destinations.

Do not put secrets in pipeline files, documentation, source control, or build
logs. Secret injection, cleanup, and redaction are not yet complete end to end.

## Build execution

Builds run in per-build Docker containers with no network by default. When an upstream egress proxy is configured, each build uses an isolated network that can reach only that proxy; the proxy token is sent in `Proxy-Authorization`. The container also has a disk-backed writable layer capped by Docker storage options, dropped Linux capabilities, no-new-privileges, a non-root UID/GID, PID and memory limits, and a 64 MiB `/dev/shm`. The server verifies at startup that a throwaway container using the configured pinned builder image and a 1 MiB writable-layer limit fails a 2 MiB write with `ENOSPC`; it refuses builds with reason `disk_quota_unsupported` when the probe fails. The supported machine setup is Docker Engine `overlay2` on XFS mounted with `pquota`. Docker's JSON-file output is capped at 10 MiB, and the retained per-build log is capped at 10 MiB with an explicit truncation marker when needed. A detected `ENOSPC` fails the build with reason `disk_limit`, and the container is removed after the build. Repository clone responses and the resulting checkout workspace are each capped at the configured build disk size; checkout and all build stages run inside the bounded helper container. The queue resolves project owners, bounds global and per-user pending builds, allows one running build per user, and dispatches owners round-robin. It does not provide per-user CPU or memory budgets, a VM boundary, or a signed artifact chain. Pipeline commands are repository-controlled code and can alter the bounded container workspace; isolate the machine and review pipeline access accordingly.

Every build runs vulnerability, secret, license, and SBOM checks in the
pinned local build-helper image. Trivy, Gitleaks, Syft, and the Go license
checker versions and image digests are specified in `SPEC.md`; scanner database
updates refresh the pinned Trivy vulnerability and Java database sources;
both are validated before atomic installation. The server starts one restricted helper container for checkout,
build, scans, and report generation. Missing tools, malformed output, scan
failures, or report storage failures fail the build. Secret matches are not
persisted in scanner results, and Gitleaks output is redacted. Manual scans
require the caller to own the build project and an existing workspace; requests
cannot override the scan policy. Queue saturation is reported as unavailable.

## MCP

The MCP endpoint requires a bearer API token on every request, ignores browser
cookies, accepts POST only, checks the request Origin, and enforces a 1 MiB
request-body limit. It currently exposes only a subset of API operations. MCP
requests do not yet pass through a complete shared API limiter/audit pipeline,
but named token scopes do apply to MCP tools and operations: `read` permits
read-only tools, `read-write` excludes server administration and deletion, and
`global` permits the full API scope. Tool discovery and invocation both enforce
those scopes. See
[MCP help](https://YOUR_SERVER/server/help/mcp).

MCP and browser WebSocket Origin checks compare against the server's own-origin
set, which is built from `server.public_origin`, `DOMAIN`, active Tor and I2P
addresses, trusted-proxy hosts, and local node identities when no public origin
is configured. A matching request `Host` alone is never sufficient, which
blocks DNS-rebinding origins. The CORS `*` fallback does not grant MCP or
WebSocket access to arbitrary origins.

## Webhooks

The webhook route is `POST https://YOUR_SERVER/api/{api_version}/webhooks/{provider}` (default `v1`); it
requires `Content-Type: application/json`, returns `413 Payload Too Large` for
bodies over 1 MiB, and returns `415 Unsupported Media Type` otherwise. GitHub
uses `X-Hub-Signature-256`, GitLab uses `X-GitLab-Token`, Bitbucket uses
`X-Hub-Signature` with a SHA-256 HMAC, and Gitea uses `X-Gitea-Signature` with
a raw SHA-256 HMAC digest. Every provider fails closed when signature
verification cannot be completed. Keep webhook credentials private. A
failed signature receives an empty `401 Unauthorized` response. A `202
Accepted` response means a build was queued; it does not mean execution completed.
Each provider request must include its delivery id (`X-GitHub-Delivery`,
`X-Gitlab-Event-UUID`, `X-Gitea-Delivery`, `X-Forgejo-Delivery`, or Bitbucket's
`X-Request-UUID`). Missing ids receive `400`; duplicate ids are acknowledged
with `200` and are not processed again. The server records ids before queueing,
keeps them for 24 hours, and returns `503` with `Retry-After` when storage or
queueing fails.

## Public endpoints and data

The current public machine-readable endpoints include:

- `GET https://YOUR_SERVER/.well-known/security.txt`
- `GET, HEAD https://YOUR_SERVER/.well-known/pgp-key.asc` (only while a project keypair exists)
- `GET, HEAD https://YOUR_SERVER/.well-known/change-password` (redirects signed-in users to the password form and other visitors to recovery)
- `GET https://YOUR_SERVER/server/security`, `https://YOUR_SERVER/server/security/policy`, and `https://YOUR_SERVER/server/security/thanks`
- `GET https://YOUR_SERVER/api/v1/server/security`, `https://YOUR_SERVER/api/v1/server/security/policy`, and `https://YOUR_SERVER/api/v1/server/security/thanks`
- `GET https://YOUR_SERVER/.well-known/llms.txt` and `GET https://YOUR_SERVER/llms.txt`
- `GET https://YOUR_SERVER/api/autodiscover` (filters non-public hosts and publishes only binaries with matching checksums)
- `POST https://YOUR_SERVER/api/{version}/server/reports/{name}` (anonymous browser telemetry, bounded, sanitized, and rate-limited)
- `GET https://YOUR_SERVER/server/healthz`, `GET https://YOUR_SERVER/api/v1/server/healthz`, `GET https://YOUR_SERVER/api/v1/server/healthz.txt`, `GET https://YOUR_SERVER/readyz`, and `GET https://YOUR_SERVER/livez`
- Public sign-in and registration routes under `https://YOUR_SERVER/api/{version}/server/auth/`
- `POST https://YOUR_SERVER/api/{version}/server/mcp`, which still requires bearer auth

The defined root `/.well-known/` entries are `security.txt`, `llms.txt`,
`pgp-key.asc` while a keypair exists, `change-password` while user accounts
are enabled, and the dynamic ACME challenge path while HTTP-01 is active.
Unknown entries return `404`; the namespace has no directory listing. The
change-password redirect is dynamically generated and cannot be replaced by an
operator file.

The public policy uses the effective `web.security.policy` setting or the
built-in disclosure text. Only server administrators can change it through
the authenticated policy editor or admin API. The renderer strips raw HTML
and removes external link targets; the editor accepts at most 65,536 valid
UTF-8 bytes. Save and reset are audited by key and byte length, never policy
text.

The security contact link in `security.txt` carries a rotating 48-hour
`security_id`; the form accepts the current and previous window and requires a
review confirmation before storage. The form also requires a signed, single-use
fill-time token and applies the configured contact rate limits; honeypot and
rate-limit state is held in memory. A review token binds the submitted fields,
must be at least two seconds old, expires after 15 minutes, and can be consumed
once per server process. The form's arithmetic CAPTCHA answer is stored as a
hash, consumed on the first verification attempt, and expires after ten
minutes. Rejections and silent drops log a reason and client IP without the
submitted report fields. A security report body is encrypted with the project
PGP key when one exists, or AES-256-GCM otherwise. Researcher contact details
are always encrypted separately with AES-256-GCM before they enter the
database. Each report stores the canonical request locale in
`researcher_language`; existing reports default to `en`. Server administrators can
decrypt reports from the authenticated security reports page, and every report
view is audited without recording report content. The researcher status page
is available at `https://YOUR_SERVER/server/security/report/{tracking_id}` and its token is
single-use per UTC day. When SMTP is configured, the server can send a researcher acknowledgment with a status-only tracking link and can send status-change messages without including report contents. The acknowledgment can be PGP-encrypted when a valid researcher public key is configured. A configured security contact receives the already encrypted report body as an attachment; without that contact, a configured admin contact receives only a summary. The `notified` security event field is true when the encrypted security email, fallback admin summary email, or signed summary webhook was handed to its transport. Security webhooks carry only the tracking ID, severity, and sanitized component, never the report body or researcher contact. Their requests use the configured per-transport secret and standard signature and delivery headers. Operators with root access or the server token can export the stored encrypted body with `tachyonci --maintenance security export TRACKING_ID [--output FILE]`; the default file is created exclusively with mode `0600`, and `--output -` writes the ciphertext to standard output. Transient webhook failures use the bounded background retry schedule from AI.md, honor longer Retry-After values, and reuse the delivery ID; permanent and exhausted failures are rate-limited in the security log. Project-key rotation re-encrypts retained PGP report bodies before activation.

## Reporting a vulnerability

Use the repository's [GitHub private vulnerability reporting page](https://github.com/webappsgo/tachyonci/security/advisories/new)
for a source-code vulnerability. For a deployed instance, check that
instance's `https://YOUR_SERVER/server/security` page for its operator's reporting channel and
`https://YOUR_SERVER/server/security/policy` for the coordinated-disclosure terms. For instance
reports, use the security contact form linked from that page. Do not include
live credentials or user data in a report submitted over an untrusted channel.
