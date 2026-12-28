# Integrations

Integration support is partial. A declared parser, provider type, or endpoint
does not imply full compatibility or a complete production workflow.

## Repository checkout

Builds clone repositories over HTTPS on port 443. Repository URLs cannot
contain embedded credentials, query strings, or fragments, and loopback,
private, link-local, carrier-grade NAT, metadata-service, and other special-use
network destinations are rejected. DNS addresses are checked again at
connection time, and redirects must remain within the same public HTTPS
policy. Aggregate clone response bytes and the resulting checkout workspace
are limited by the configured build disk size.
Private repository servers are not supported by the current build executor.

## Pipeline file parsers

The parser detects these formats in a repository, in the order shown:

| Format | Detection path |
|--------|----------------|
| Jenkins | `Jenkinsfile` |
| GitHub Actions | `.github/workflows/` |
| GitLab CI | `.gitlab-ci.yml` |
| CircleCI | `.circleci/config.yml` |
| Travis CI | `.travis.yml` |
| Azure Pipelines | `azure-pipelines.yml` |
| Bitbucket Pipelines | `bitbucket-pipelines.yml` |
| Drone CI | `.drone.yml` |
| Buildkite | `buildkite.yml` |

These are parser implementations, not claims of complete runtime parity. For
example, the Jenkinsfile parser currently handles only a minimal declarative
shape. Unsupported syntax or provider-specific features may be ignored or fail.
The parser does not yet implement every format listed in IDEA.md.

Recognized project-detection defaults and top-level pipeline environment values
are passed to the build container in deterministic order. TachyonCI-owned variables
such as `BUILD_ID`, `PROJECT_ID`, and `COMMIT_SHA` cannot be overridden by the
repository. Job-scoped environment and provider secret expressions are not yet
resolved with their full provider-specific semantics.

## Artifact storage

Projects can select an owner-managed storage connection from the project
settings page. With no selection, artifacts use the server's private local
artifact directory. AWS S3, Google Cloud Storage, and Azure Blob Storage
connections are encrypted and scoped to the owning user; S3-compatible
connections require HTTPS and reject loopback, private, link-local,
carrier-grade NAT, and metadata-service network targets.
Each remote artifact is pinned to the connection used when it was stored.
Connections referenced by a project or retained artifact cannot be updated or
revoked until the project is unbound and its artifacts are deleted or expire.

## Inbound provider webhooks

GitHub, GitLab, Bitbucket, Gitea, and Forgejo use the versioned
`POST /api/{api_version}/webhooks/{provider}` route. Each provider has its own
32-byte signing secret at `webhooks.{provider}.secret` in `secrets.yml`.
TachyonCI creates missing secrets at startup and stores them encrypted; they
are never returned by an API or written to logs. Configure each Git provider
with the matching secret read from `secrets.yml`. A provider's secret does not
authenticate another provider. To rotate a secret, blank only that provider's
key and restart the server, then update the provider's webhook configuration.
Requests must be JSON, no larger than 1 MiB, and use the provider's documented
signature header. Unsigned, invalid, or provider-mismatched deliveries fail
closed. Provider delivery identifiers are stored in the server database for
24 hours; when a verified request omits its provider's identifier, TachyonCI
uses `sha256:` followed by the hex SHA-256 of the raw request body. A duplicate
gets `200 OK` without another build, and an unavailable record or queue returns
`503 Service Unavailable` with `Retry-After`.

## External identity providers

Administrators configure OIDC, LDAP, and SAML providers under
`https://YOUR_SERVER/server/{admin_path}/security/auth/{oidc,ldap,saml}`. The browser flows are
OIDC authorization-code with PKCE, LDAP bind/search, and signed SAML
authentication. Provider settings can also be managed under
`https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/auth/{type}/providers`;
secret fields are write-only and stored encrypted in `secrets.yml`.

Browser entry routes are `https://YOUR_SERVER/server/auth/oidc/{provider}`,
`https://YOUR_SERVER/server/auth/ldap/{provider}`, and
`https://YOUR_SERVER/server/auth/saml/{provider}`. The public provider chooser
pages are `/server/auth/ldap` and `/server/auth/saml`. Browser OIDC returns to
`GET /server/auth/oidc/{provider}/callback`; browser SAML assertions are
received by `POST /server/auth/saml/{provider}/acs`. The LDAP browser form
submits to `POST /server/auth/ldap/{provider}`.

Native-client routes use the configured API version:

| Provider | Start or list | One-time exchange |
|----------|---------------|-------------------|
| OIDC | `GET /api/{api_version}/server/auth/oidc/{provider}` | `POST /api/{api_version}/server/auth/oidc/{provider}/callback` |
| LDAP | `GET /api/{api_version}/server/auth/ldap` lists enabled providers; `POST /api/{api_version}/server/auth/ldap/{provider}` authenticates | `POST /api/{api_version}/server/auth/ldap/{provider}/exchange` |
| SAML | `GET /api/{api_version}/server/auth/saml` lists enabled providers; `GET /api/{api_version}/server/auth/saml/{provider}` starts login | `POST /api/{api_version}/server/auth/saml/{provider}/exchange` |

The API exchange requests consume the short-lived request ID created during
initiation; the ID cannot be reused. SAML publishes SP metadata at
`GET /server/auth/saml/{provider}/metadata` and the API mirror, and supports
SP-initiated logout when the IdP has configured SLO. For
auto-generated SP certificates, metadata publishes the current and staged
certificates during rotation's seven-day overlap; signing remains on the
current key until promotion. The daily rotation runs once per cluster, and
startup recovers an interrupted stage or promotion. Operator-managed
certificates remain under operator rotation.

OIDC back-channel logout is disabled unless a provider sets
`backchannel_logout: true`. When enabled, the IdP posts one
`logout_token` form field to
`https://YOUR_SERVER/server/auth/oidc/{provider}/backchannel-logout`.
The receiver verifies the token against the provider's discovery and JWKS,
rejects replayed token IDs, and revokes sessions matching the IdP `sid` (or
`sub` when no `sid` is present). The request is unauthenticated and does not
use browser cookies or CSRF tokens. Its body is limited to 8 KiB and the token
to 4 KiB; invalid tokens receive an OIDC `invalid_request` response.

Each account stores one external identity using the provider source and stable
subject, with cached groups and the last successful sync time. Every new
external account completes first-login username confirmation before creation.
With `auto_register: false` (the default), the local account must already exist
and be linked by `external_id`, or an administrator must provision it; enabling
registration allows the browser confirmation flow to create the account. New
external administrators also set and confirm a local fallback password during
that browser-only step. An account cannot hold identities from multiple
providers at once. The users and admins tables enforce uniqueness for
each non-null `(source, external_id)` pair. During an upgrade, duplicate pairs
are preserved, reported once per startup, and refused at sign-in until an
administrator resolves them; migration retries the unique index on later
starts.
Admin groups and regular-user role mappings are evaluated again at each
external login. If an identity loses every configured admin-group match, the
server audits the demotion, disables the existing admin row, clears its cached
groups, revokes its `adm_` API tokens and admin sessions, then resolves its
regular-user identity. When no user identity exists, `auto_register` controls
whether the browser first-login confirmation can begin; the prior admin
username is prefilled, and abandoning confirmation leaves admin access
revoked. If the admin group later returns, the same admin row is re-enabled.
The account's local password and MFA credentials remain stored but cannot be
used while that admin row is disabled; no admin credentials are copied to a
regular-user account.
Administrators must configure explicit group/role mappings before relying on
external group membership for administrator access. Provider deletion clears
that provider identity from matching account rows while preserving the local
account. Federation between TachyonCI instances is not implemented.

## Source-control webhooks

The receiver is `POST https://YOUR_SERVER/api/{api_version}/webhooks/{provider}`.
The API version comes from `server.api_version` (default `v1`). The provider
path must match the provider headers; a mismatch or unsupported provider
returns `404 Not Found`. GitHub push and opened/synchronized
pull request deliveries require `X-Hub-Signature-256`; GitLab push and merge
request events use `X-GitLab-Token`; Bitbucket push and pull request events use
`X-Hub-Signature: sha256=<hex>`; Gitea push and pull request events use
`X-Gitea-Signature` with the raw HMAC-SHA256 hex digest. Provider-signed events
are required. Requests must use `Content-Type: application/json`; bodies over
1 MiB receive `413 Payload Too Large`, and other media types receive
`415 Unsupported Media Type`.
Missing or invalid signatures receive an empty `401 Unauthorized` response.
GitHub, Gitea, Forgejo, and GitLab delivery identifiers use
`X-GitHub-Delivery`, `X-Gitea-Delivery`, `X-Forgejo-Delivery`, and
`X-Gitlab-Event-UUID`; Bitbucket Cloud uses `X-Request-UUID`, and Bitbucket
Data Center uses `X-Request-Id`. Only the matching provider's header is read.
If that header is missing or empty, the delivery ID is `sha256:` followed by
the hex SHA-256 of the raw body. First deliveries are recorded before build enqueue;
duplicates return `200 OK`, and database or enqueue failures return `503` with
`Retry-After` so the provider can retry. Delivery records expire after 24 hours.
Rejected signatures, provider mismatches, and unsupported providers create a
`webhook.inbound_rejected` audit event containing only the provider and a
fixed reason code.

Matching repository URLs trigger queued builds and receive `202 Accepted`.
Ping, ignored action, branch deletion, and unsupported event deliveries receive
a successful empty or small response without queuing a build. Repository
matching normalizes HTTPS, SSH, and `.git` URL spellings. A queued build does
not prove that its pipeline completed successfully. The queue applies global
and per-user pending limits, runs at most one build per user at a time, and
dispatches queued owners round-robin.

## Notifications

The notification package defines these channel identifiers. The active API
list is returned by `GET https://YOUR_SERVER/api/v1/notifications/types`; availability and
delivery behavior can vary by implementation.

| Group | Channel identifiers |
|-------|---------------------|
| Chat | `slack`, `discord`, `teams`, `telegram`, `matrix`, `irc`, `mattermost` |
| Email | `email` |
| Issue tracking | `jira`, `github_issue`, `gitlab_issue`, `linear`, `asana` |
| Commit status | `github_status`, `gitlab_status`, `bitbucket_status`, `gitea_status` |
| Incident response | `pagerduty`, `opsgenie`, `victorops` |
| Other | `webhook`, `script` |

Create and manage configurations through `https://YOUR_SERVER/api/v1/notifications`. Configure
secrets only in the instance, not in a repository. Test an owned configuration
with `POST https://YOUR_SERVER/api/v1/notifications/{notification_id}/test`.

## API and protocol endpoints

| Route | Status |
|-------|--------|
| `https://YOUR_SERVER/api/v1/server/swagger` | Generated OpenAPI JSON route |
| `https://YOUR_SERVER/server/docs/swagger` | Swagger UI |
| `https://YOUR_SERVER/api/v1/server/graphql` | Public, read-only GraphQL endpoint with REST-equivalent `health` data (maintenance and self-healing state, dynamic checks, and 64-bit stats), visibility-filtered `user`, public `security`, `securityPolicy`, and `securityThanks` queries; it has no mutations |
| `https://YOUR_SERVER/server/docs/graphql` | GraphiQL interactive query explorer |
| `https://YOUR_SERVER/api/v1/server/mcp` | Authenticated MCP Streamable HTTP endpoint; tool coverage is partial |
| `https://YOUR_SERVER/api/json` | Authenticated Jenkins discovery response; not the Jenkins REST API |

Swagger UI and GraphiQL use the server's visitor theme cookie, falling back to
the configured default theme. Their generated stylesheets use the shared
semantic palette and follow the operating system when the theme is automatic.

TachyonCI does not currently load Jenkins plugins or implement the full Jenkins
REST, Blue Ocean, CLI, or plugin API. Users can manage encrypted cloud, private-server, and storage connection metadata, and set best-effort monthly budgets. TachyonCI does not yet synchronize provider billing data or provision cloud capacity. The hourly-instance destroy-all endpoint returns `503` until a provider cleanup backend is available. External OIDC, LDAP, and SAML identity providers are supported for browser and API sign-in; see the provider setup and limitations in [Security](security.md) and [Configuration](configuration.md). Instance federation is not provided.

## Discovery

The server generates `https://YOUR_SERVER/.well-known/security.txt` and serves
`https://YOUR_SERVER/.well-known/llms.txt` plus `https://YOUR_SERVER/llms.txt`.
When a project security keypair exists, `GET` and `HEAD
https://YOUR_SERVER/.well-known/pgp-key.asc` serve its public key. With user
accounts enabled, `GET` and `HEAD
https://YOUR_SERVER/.well-known/change-password` redirect signed-in users to
the password form and other visitors to password recovery. These redirects use
`Cache-Control: no-store` and cannot be overridden by operator files.
Operator files under `{data_dir}/web/.well-known/` can replace the generated
`security.txt` and `llms.txt` bodies. It also exposes `GET
https://YOUR_SERVER/api/autodiscover`, which reports the API version, public origins, and
published CLI/agent binary versions and checksums. Private and loopback domains
are omitted from autodiscovery. Binary download authorization depends on the
binary type and the configured download policy; see [Configuration](configuration.md)
and [Agent management](agents.md).

The defined root `/.well-known/` namespace also contains `pgp-key.asc` while a
project keypair exists, `change-password` while user accounts are enabled, and
the dynamic ACME challenge path while HTTP-01 is active. Unknown entries return
`404`; the namespace does not expose a directory listing. The password redirect
is protocol-owned and cannot be replaced by an operator file.

`GET https://YOUR_SERVER/manifest.json` publishes the PWA manifest and `GET https://YOUR_SERVER/sw.js` serves the
versioned service worker. The server always serves the current `/sw.js` with
HTTP 200 and `Cache-Control: no-cache`, including a cache-clearing worker when
the application no longer ships one. Registration is limited to installed
apps and features that require push or background sync. An ordinary tab removes
any previous registration and this app's Cache API caches. Registered pages
check for updates on load, when visible, when the connection returns, and
hourly. The worker caches same-origin static assets and
successful public pages explicitly marked eligible for offline use; it does
not cache API responses. Public-page cache entries are keyed by the rendered
theme, language, and consent choices, so offline navigation uses the matching
page variant. A private or otherwise ineligible response removes cached copies
of that exact path and query across variants. A failed or timed-out navigation
is retried once before the worker serves a matching cached page or a synthesized
503 page. The fallback distinguishes a browser-reported offline state from a
site that did not respond, includes a translated link back to the requested
page, and refreshes after ten seconds.

The Help page provides static installation steps for supported browsers. The
browser-native install action appears there only after a browser signals that
it supports the prompt; the site does not show install promotion elsewhere.
Installed apps receive a translated update prompt in the shared banner dock.
After an update is accepted, the page reloads when the new worker takes control
or after a five-second fallback, including when worker readiness does not
resolve.
Ordinary browser tabs activate a waiting worker without an install-app update
prompt and reload only when the build-stamp safety check allows it.

Tor starts only when `tor.enabled` is true and the Tor binary is available. I2P starts only when `i2p.enabled` is true and a usable managed i2pd binary or external SAM bridge is available. Tor and I2P addresses are included in autodiscovery only when the corresponding `tor.expose` or `i2p.expose` setting is enabled and that provider is running. Overlay requests use the overlay hostname and HTTP semantics. Unimplemented paths under `/.well-known/` return `404`. WebFinger and mobile app associations are not enabled. OIDC provider discovery is fetched from the configured identity provider and is not published by this server.
