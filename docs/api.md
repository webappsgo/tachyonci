# API reference

This page describes the current HTTP API and its server-rendered counterparts.
The generated OpenAPI document provides the machine-readable route inventory;
authorization and handler-specific behavior are summarized here.

## Base path and authentication

The API version segment comes from `server.api_version` (default `v1`).
When `server.baseurl` is configured, prepend that prefix to API routes (for
example, `/tachyonci/api/v1/projects`). Trusted reverse-proxy prefix headers use the
same precedence and trust rules described in
[Public URL resolution](configuration.md#public-url-resolution).
`GET https://YOUR_SERVER/api/{api_version}` returns the public discovery
envelope, with the same schema and data as
`GET https://YOUR_SERVER/api/autodiscover`. The canonical API root has no
trailing slash; requests to `/api/{api_version}/` receive `301` to the
slash-free path.
Some machine routes have unversioned aliases.

## Frontend response formats

Frontend pages normally return server-rendered HTML. Requests from recognized
text browsers (Lynx, w3m, Links, ELinks, Browsh, Carbonyl, and NetSurf) receive
the same server-rendered content with script elements removed; navigation and
forms remain usable through links and standard form submissions. Requests from
recognized command-line HTTP tools, or requests that explicitly accept
`text/plain`, receive an 80-column text rendering of the page. API paths and
static assets keep their own response formats.

Native API handlers accept an account's opaque bearer API token in the
`Authorization` header:

```http
Authorization: Bearer <bearer-token>
```

Browser middleware accepts the matching TachyonCI session cookie on browser routes.
API login returns a revocable, role-scoped `adm_` or `usr_` token and does not
set a cookie. MCP accepts only the bearer header.
`POST /api/{api_version}/server/auth/refresh` refreshes exactly one valid `admin_session`
or `user_session` cookie and returns its idle `expires_at`; it rotates the
cookie and invalidates its prior value. Bearer tokens are fixed-lifetime and
are refreshed only through their token endpoints. Supplying both session
cookies returns `400 AMBIGUOUS_SESSION` without rotating either session.
Login is public. Registration is mounted when `user.registration.mode` is
`open`; in `private` mode the public registration route returns 404. There is
no separate user-enabled configuration toggle. User, admin, and node handlers
apply different checks. Bearer
tokens are opaque values, not JWTs. One-time link codes identify a single
time-limited action and are never accepted as bearer credentials.
Owner-scoped project, build, credential, and notification-configuration lookups
return the same `404` response when an ID is absent or belongs to another user,
so the API does not reveal whether another user's resource exists. Unexpected
access-check failures return a server error and do not expose the resource.
Project creation and repository URL updates accept public HTTPS URLs on port
443 without embedded credentials, queries, or fragments. Local, private,
link-local, and special-use destinations are rejected with `400`; DNS results
are checked again when the server connects, and redirects must satisfy the
same policy. Private repository servers are not supported by the current clone
path. See [Repository checkout](integrations.md#repository-checkout) for the
full policy.

## Admin page management

Announcements are managed at `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/announcements` with an administrator bearer token. `GET` returns `data.web.announcements`. `PATCH` replaces the full object with `{ "web": { "announcements": { "enabled": true, "messages": [...] } } }`; each message contains `id`, `type`, `title`, `message`, `start`, `end`, and `dismissible`. IDs must be unique, timestamps must be valid increasing UTC RFC 3339 values, and invalid settings return 422.

Page management uses `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/pages` and
requires an administrator bearer token. `GET https://YOUR_SERVER/api/{api_version}/server/{admin_path}/pages` lists the API-managed pages.
Each page can be read with `GET https://YOUR_SERVER/api/{api_version}/server/{admin_path}/pages/{page}`; supported page names are
`about`, `privacy`, `terms`, `contact`, and `help`. Footer has dedicated
`GET` and `PATCH https://YOUR_SERVER/api/{api_version}/server/{admin_path}/footer`
routes. `GET` returns the stored HTML and sanitized/rendered preview. `PATCH`
accepts `{ "html": "..." }`; an empty string restores the configured default.
Page `PATCH` updates content with `{ "format": "md", "body": "..." }`, or contact form settings
with `{ "settings": { "enabled": true, "captcha": "simple" } }`.
`DELETE https://YOUR_SERVER/api/{api_version}/server/{admin_path}/pages/{page}` removes the About, Privacy, Terms, or Help override and
restores its built-in content. Footer reset is available from its CSRF-protected
server-rendered editor; Contact settings do not have a reset operation.
`POST https://YOUR_SERVER/api/{api_version}/server/{admin_path}/pages/{page}/preview` accepts the same `format` and `body` fields and
returns the raw input, sanitized HTML, and whether sanitization changed the
content without saving it. Page bodies are limited to
256 KiB. API content updates accept the documented `md`, `html`, or `txt`
formats where enabled. About, Privacy, Terms, and Footer overrides are stored in
`server.d/branding.yml`; Help content and Contact settings are stored in
`server.d/pages.yml`. Contact captcha secrets are never returned by the API.
Contact settings may select `simple`, `recaptcha`, or `hcaptcha`. Supply a new
write-only `captcha_secret_key` in contact settings to replace the encrypted
provider secret, or set `clear_captcha_secret: true` to remove it. Reads return
only `captcha_secret_configured`. Public contact descriptors identify the
selected provider and include a `fallback` simple challenge for provider-backed
forms. API submissions may send one provider `captcha_response`, or the fallback
`captcha_id` and `captcha_answer`; CAPTCHA validation errors include a fresh
descriptor in `details.captcha`.

## Public server information APIs

The public information endpoints require no authentication:

| Method | Path | Response |
|--------|------|----------|
| GET | `https://YOUR_SERVER/api/{api_version}/server/about` | `title`, `content`, and `format`; configured About content is returned as language-resolved source text, with built-in Markdown when no usable override exists |
| GET | `https://YOUR_SERVER/api/{api_version}/server/privacy` | The privacy policy data and the sanitized operator extension in `extension` |
| GET | `https://YOUR_SERVER/api/{api_version}/server/terms` | `title`, `content`, and `format`; configured Terms content is returned as language-resolved source text, with built-in Markdown when no usable override exists |
| GET | `https://YOUR_SERVER/api/{api_version}/server/dpo` | `name`, `email`, and `privacy_url`; the URL is absolute when an origin resolves and `null` otherwise |

## Public contact submissions

`GET https://YOUR_SERVER/api/{api_version}/server/contact` returns the offered types, field
constraints, a CAPTCHA descriptor, and a signed `form_token`. Post the selected
type's fields, the token, and its CAPTCHA proof back to the same path. A valid
first post returns a review summary, `review_token`, a fresh `form_token`, and
`confirm_after_seconds`; it does not deliver an email. Confirm by posting the
same fields with `step: "confirm"`, the review token, and `confirmed: true`.
The review token binds the submitted fields and is single-use. Post
`step: "edit"` to receive the fields with a fresh token and CAPTCHA challenge.

Malformed fields and CAPTCHA failures return `VALIDATION_FAILED`; CAPTCHA
failures include a fresh descriptor in `details.captcha`, and form-token
failures include a fresh `details.form_token`. Rate-limit responses use HTTP
429 and `Retry-After`. Honeypot and duplicate submissions use the normal review
and success responses but are silently discarded. Regular contact delivery
requires configured SMTP. With a valid `security_id`, this endpoint accepts
the coordinated-disclosure fields and retains the review, CAPTCHA, form-token,
rate-limit, and confirmation steps. Confirmation stores the encrypted report
and returns a tracking ID. A researcher acknowledgment is attempted when email
delivery is configured. Reports remain available in the authenticated admin
tracker, and maintainer email delivery is attempted after encrypted storage.
With SMTP configured, the security contact receives the stored encrypted report as an
attachment; when the security contact is empty, the admin contact receives a
summary-only email. The security event records `notified: true` when the encrypted security email,
fallback admin summary email, or signed summary webhook was handed to its
transport. A webhook contains only the tracking ID, severity, and sanitized
component; it excludes report content and researcher contact. Connection failures, timeouts, 408, 429, and 5xx webhook responses are retried in the background with the documented backoff; longer `Retry-After` values delay the next attempt. Permanent failures are logged without response bodies.

## Health, help, preferences, and auth

| Method | Path | Access | Behavior |
|--------|------|--------|----------|
| GET | `https://YOUR_SERVER/api/{api_version}` | Public | API discovery envelope; same data as `https://YOUR_SERVER/api/autodiscover` |
| GET | `https://YOUR_SERVER/api/v1/server/healthz` | Public | JSON health response, including cached public IPv4/IPv6 discovery and its last successful check time |
| GET | `https://YOUR_SERVER/api/v1/server/healthz.txt` | Public | Plain-text health response with machine-readable key/value fields |
| GET, HEAD | `https://YOUR_SERVER/.well-known/change-password` | Public redirect | Sends signed-in users to the password form and other visitors to password recovery; response is not cacheable |
| GET | `https://YOUR_SERVER/api/healthz` | Public alias | Same health handler; `.txt` or `Accept: text/plain` returns the text health response |
| GET | `https://YOUR_SERVER/readyz` | Public | Readiness handler |
| GET | `https://YOUR_SERVER/livez` | Public | Liveness handler |
| GET | `https://YOUR_SERVER/api/v1/server/help` | Public | Help JSON and registered help pages |
| GET | `https://YOUR_SERVER/api/v1/server/help/mcp` | Public | MCP connection details, tools, and project text |
| GET | `https://YOUR_SERVER/api/v1/server/security` | Public | Security contact channels, policy and acknowledgment URLs, and PGP availability |
| GET, HEAD | `https://YOUR_SERVER/.well-known/pgp-key.asc` | Public | Download the ASCII-armored project public key as `application/pgp-keys`; returns `404` until a keypair has been generated |

When `status` is `degraded` because of a malformed operator token, an
unreadable secrets file, or conflicting legacy configuration aliases, health
responses include `degraded_reasons`. JSON uses an array of reason IDs; plain
text prints `degraded_reasons: a, b` after `status`, and the HTML health page
shows localized labels. Configuration keys and values are not included.
| GET | `https://YOUR_SERVER/api/v1/server/security/policy` | Public | Effective coordinated-disclosure policy in Markdown; custom text replaces the built-in default |
| GET | `https://YOUR_SERVER/api/v1/server/security/thanks` | Public | Credited researcher acknowledgments |
| GET, POST | `https://YOUR_SERVER/api/v1/server/preferences` | Public | Preference API handler |
| POST | `https://YOUR_SERVER/server/consent` | Public HTML form with CSRF token | Save accept, decline, or granular cookie consent |
| POST | `https://YOUR_SERVER/server/ccpa` | Public HTML form with CSRF token; available when `server.privacy.data.sold` is true | Set the sale or sharing opt-out |
| GET | `https://YOUR_SERVER/api/v1/server/preferences/sync` | Public | Export the current preference snapshot |
| GET | `https://YOUR_SERVER/api/v1/server/preferences/sync/import` | Public | Import preferences from the URL query parameters |
| POST | `https://YOUR_SERVER/api/v1/server/auth/register` | Public when multi-user mode is enabled and registration is open | Register a regular-user account |
| POST | `https://YOUR_SERVER/api/v1/server/auth/login` | Public | Authenticate a server administrator or enabled regular user; returns a revocable 24-hour `adm_` or `usr_` Bearer API token named `login` and sets no cookie |
| GET | `https://YOUR_SERVER/api/v1/server/auth/check` | Public; Bearer token required | Validate an administrator or user credential and return `data.kind` (`operator` or `user`) without returning the token; invalid or missing credentials return 401 |
| POST | `https://YOUR_SERVER/api/v1/server/auth/logout` | Bearer token | Revoke the login API token |
| POST | `https://YOUR_SERVER/api/v1/server/auth/2fa` | Partial login token | Complete TOTP or recovery-code verification |
| POST | `https://YOUR_SERVER/api/v1/server/auth/refresh` | Authenticated | Refresh a supported signed session token |
| POST | `https://YOUR_SERVER/api/v1/server/auth/password/forgot` | Public, rate-limited | Request password reset instructions without revealing whether the email exists |
| POST | `https://YOUR_SERVER/api/v1/server/auth/password/reset` | One-time reset token | Set a new password and consume the reset token |
| GET, POST | `https://YOUR_SERVER/api/v1/server/auth/activate/{token}` | Public one-time activation token | Validate without consuming, then set the password and consume the token; invalid tokens return the generic `404 INVALID_ACTIVATION` |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/users` | Server Admin bearer token | Create a `pending_activation` user with role `user` or `moderator`; response includes a masked email and the activation URL only when email delivery is unavailable |
| POST | `https://YOUR_SERVER/api/v1/server/auth/username/forgot` | Public, rate-limited | Request a username reminder without revealing whether the email exists |
| POST | `https://YOUR_SERVER/api/v1/server/auth/verify` | One-time verification token | Verify the account email address |
| GET, POST | `https://YOUR_SERVER/server/auth/verify/{token}` | Public one-time verification token | GET validates and displays a confirmation form without consuming the token; CSRF-protected POST consumes it |
| GET | `https://YOUR_SERVER/api/v1/server/auth/oidc/{provider}` | Public | Begin browser OIDC authorization with state, nonce, and PKCE |
| GET | `https://YOUR_SERVER/server/auth/oidc/{provider}/callback` | OIDC provider callback | Validate state/nonce, exchange the code, and establish or complete external account linking |
| POST | `https://YOUR_SERVER/api/v1/server/auth/oidc/{provider}/callback` | Public, one-time request ID | Poll an API-mode OIDC login transaction and consume its session result |
| GET, POST | `https://YOUR_SERVER/server/auth/ldap/{provider}` | Public; browser POST uses CSRF | Authenticate through a configured LDAP provider and establish or link an account |
| POST | `https://YOUR_SERVER/api/v1/server/auth/ldap/{provider}` | Public | Authenticate through a configured LDAP provider using JSON |
| GET | `https://YOUR_SERVER/server/auth/saml/{provider}` | Public | Start browser SAML sign-in |
| POST | `https://YOUR_SERVER/server/auth/saml/{provider}/acs` | SAML IdP response | Validate the signed assertion and establish or link an account |
| GET | `https://YOUR_SERVER/server/auth/saml/{provider}/metadata` | Public | Publish this provider's SAML service-provider metadata |
| GET, POST | `https://YOUR_SERVER/server/auth/saml/{provider}/slo/callback` | SAML IdP logout response | Complete service-provider initiated SAML logout |
| GET | `https://YOUR_SERVER/api/v1/server/auth/saml/{provider}` | Public | Start API-mode SAML sign-in |
| POST | `https://YOUR_SERVER/api/v1/server/auth/saml/{provider}/exchange` | Public, one-time request ID | Poll an API-mode SAML login transaction and consume its session result |
| GET, POST | `https://YOUR_SERVER/api/{api_version}/server/auth/invite/user/{token}` | One-time invite code | Validate or accept a regular-user invitation; POST atomically creates a temporary-password account and consumes the invite |
| GET, POST | `https://YOUR_SERVER/api/{api_version}/server/auth/invite/server/{token}` | One-time invite code | Validate or accept a server-administrator invitation; POST atomically creates a temporary-password account and consumes the invite |
| POST | `https://YOUR_SERVER/api/v1/server/reports/{name}` | Public, anonymous, rate-limited | Accept allow-listed browser telemetry, sanitize it, and write only to operational logs; success returns 204 |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup` | Setup-token Bearer | Report setup requirement and primary-account recovery status |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/verify` | Setup-token Bearer | Verify the one-time first-run setup token; the token is never sent in the JSON body |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/recovery` | Recovery setup-token Bearer | Replace the primary administrator password, revoke existing administrator sessions, and return a new API token once without creating a session |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/account` | Setup-token Bearer | Create the primary administrator; the API token is issued separately by the next setup step |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/token` | Setup-token Bearer | Generate or replace the one-time `adm_` API token. The token is returned only in this response; retrying before setup advances revokes the previous value and returns a replacement |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/config` | Setup-token Bearer | Save server configuration |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/settings` | Server administrator bearer token | Read the editable general server settings under `data.settings.server` |
| PATCH | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/settings` | Server administrator bearer token | Partially update general server settings; listener, mode, daemonization, and PID-file changes require restart |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/status` | Server administrator bearer token | Read version, start time, uptime, health, and sanitized check status codes |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/stats` | Server administrator bearer token | Read aggregate process, request, database, and capability-gated resource counts; unsupported metrics are null |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/security` | Setup-token Bearer | Save backup-encryption settings and choose optional TOTP enrollment |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/totp/setup` | Setup-token Bearer | Begin setup-scoped TOTP enrollment without a current-password check |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/totp/verify` | Setup-token Bearer | Verify the TOTP code and return one-time recovery keys plus an acknowledgment ID |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/totp/recovery-keys/ack` | Setup-token Bearer | Acknowledge recovery keys with `{ "acknowledgement_id", "acknowledged": true }` and activate TOTP |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/services` | Setup-token Bearer | Configure optional services |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/setup/complete` | Setup-token Bearer | Complete the first-run setup after the required steps are saved |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/{admin_username}/profile` | Administrator bearer token | Read the authenticated administrator profile |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/{admin_username}/profile` | Administrator bearer token | Update the account email after current-password verification |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/{admin_username}/profile/password` | Administrator bearer token | Change the administrator password after current-password verification |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security` | Administrator bearer token | Read TOTP, passkey, and recovery-key status |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/setup` | Administrator bearer token | Start TOTP enrollment after current-password verification; return the secret and provisioning URI |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/verify` | Administrator bearer token | Verify TOTP and return one-time recovery keys; a separate acknowledgment enables TOTP |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/disable` | Administrator bearer token | Disable TOTP after current-password verification and exactly one TOTP or recovery code |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys` | Administrator bearer token | Regenerate one-time recovery keys after current-password and the required second-factor verification |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/reauthenticate/passkey/challenge` | Administrator bearer token | Issue a five-minute, single-use WebAuthn assertion challenge bound to this administrator, credential fingerprint, origin, and RP ID |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/reauthenticate/passkey/challenge` | Administrator browser session + CSRF header | Same-origin page-script route for issuing the profile page's passkey assertion challenge; the JSON response matches the Bearer API route |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/setup` | Administrator bearer token | Verify the current password and begin WebAuthn registration |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/passkey/register` | Administrator bearer token | Finish WebAuthn registration; first enrollment returns one-time recovery keys pending acknowledgment |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/totp/setup` | Administrator session + CSRF | Start TOTP enrollment and return the secret and QR code to the page |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/totp/verify` | Administrator session + CSRF | Verify TOTP and show the one-time recovery keys with the acknowledgment form |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/totp/disable` | Administrator session + CSRF | Disable TOTP after current-password verification and exactly one TOTP or recovery code |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/totp/recovery-keys` | Administrator session + CSRF | Regenerate recovery keys after password and required second-factor verification; show the new keys once |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/recovery-keys/ack` | Administrator session + CSRF | Activate the pending TOTP or passkey credential using its one-time acknowledgment ID |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/passkey/setup` | Administrator session + CSRF | Verify the current password and return WebAuthn creation options for the browser ceremony |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/passkey/register` | Administrator session + CSRF header | Complete the browser WebAuthn ceremony; show one-time recovery keys pending acknowledgment |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/passkey/{id}/rename` | Administrator session + CSRF | Rename the selected passkey using its opaque database ID |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/passkey/{id}/delete` | Administrator session + CSRF + current password | Revoke the selected passkey |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/sessions` | Administrator bearer token | List only the authenticated administrator's active sessions, including the current-session marker and request metadata |
| DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/security/sessions/{id}` | Administrator bearer token | Revoke one of the authenticated administrator's other sessions; the current session cannot be revoked |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/security/sessions/{id}/revoke` | Administrator session + CSRF | Revoke one of the authenticated administrator's other sessions; the current session cannot be revoked |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/network` | Server administrator bearer token | Read listener, TLS, trusted-proxy, Tor, and I2P status |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/network` | Server administrator bearer token | Update listener address, port, and trusted proxies; address or port changes require a restart |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/network/geoip` | Server administrator bearer token | Read deny/allow countries, unknown and Tor behavior, content restrictions, presets, and database file/type/build/size status |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/network/geoip` | Server administrator bearer token | Partially update `deny_countries`, `allow_countries`, `unknown_behavior`, `tor_behavior`, `content_restrictions`, and `presets`; omitted fields are unchanged, unknown fields return 400, and invalid values return 422 |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/network/geoip/update` | Server administrator bearer token | Queue a single GeoIP database refresh; returns 202 while work runs |

| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/reports` | Server administrator bearer token | List filtered, paginated report metadata without report bodies; accepts `status`, `limit`, and `offset` |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/reports/{tracking_id}` | Server administrator bearer token | Read one decrypted report; access is audited |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/reports/{tracking_id}` | Server administrator bearer token | Update report status, severity, researcher comment, or disclosure date |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/policy` | Server administrator bearer token | Read the effective Markdown and whether the built-in default is active |
| PUT | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/policy` | Server administrator bearer token | Replace the policy with valid UTF-8 Markdown of at most 65,536 bytes |
| DELETE | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/policy` | Server administrator bearer token | Reset to the built-in policy |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/web` | Server administrator bearer token | Read CORS, privacy-signal, CSP sampling, public report limits, the root health alias, and read-only well-known metadata |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/web` | Server administrator bearer token | Update supplied web settings, including `healthz.root.enabled`, while preserving omitted fields |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/url/settings` | Server administrator bearer token | Read URL detection settings, configured public origin, detected domains, and the inferred explicit-domain wildcard |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/url/settings` | Server administrator bearer token | Partially update `url_detection` and `public_origin`; unknown fields return 400 and invalid values return 422 |
| GET, PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/privacy` | Server administrator bearer token | Read or partially update supported privacy and consent settings while preserving omitted fields; updates are validated, persisted to `server.d/privacy.yml`, and audited by changed key |
| GET, PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/web/robots` | Server administrator bearer token | Read or update crawler allow/deny paths and generated preview |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/web/robots/preview` | Server administrator bearer token | Read the generated robots.txt document |
| GET, PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/web/security` | Server administrator bearer token | Read or update security.txt contact projection and expiry |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/web/security/preview` | Server administrator bearer token | Read the generated security.txt document |
| GET, PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/web/well-known` | Server administrator bearer token | Read implemented well-known entry metadata, including operator-file source for the supported security.txt and llms.txt overrides, or update canonical security.txt contact and expiry inputs |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/web/well-known/preview/{name}` | Server administrator bearer token | Preview the exact served body for an implemented `security.txt`, `llms.txt`, or available `pgp-key.asc` entry; unknown names return `404` |
| POST | `https://YOUR_SERVER/api/v1/server/auth/passkey/challenge` | Public | Request a primary-login or partial-session passkey challenge |
| POST | `https://YOUR_SERVER/api/v1/server/auth/passkey/verify` | Public | Verify a passkey and issue an administrator session |
| POST | `https://YOUR_SERVER/api/v1/server/auth/2fa` | Partial administrator session | Complete login with a TOTP code |
| POST | `https://YOUR_SERVER/api/v1/server/auth/recovery/use` | Partial administrator session | Complete login with a one-time recovery code |

The GeoIP settings response has `deny_countries`, `allow_countries`,
`unknown_behavior`, `tor_behavior`, `content_restrictions`, and `presets`, plus
database metadata (`file`, `database_type`, `build_epoch`, and `size`). `PATCH`
accepts any subset of those six settings. Country lists contain ISO 3166-1
alpha-2 codes. Behavior values are `allow` or `block`. Content restriction keys
are country codes, `UNKNOWN`, or `TOR`, and values are arrays of stable
`resource_type:canonical_id` identifiers. Preset names match
`[a-z0-9_-]{1,64}` and each preset contains at most 250 codes.

Health JSON always includes `features.cache.fallback` as a boolean and includes
`features.database.fallback` only when the primary database is remote. These
fields also appear in API text responses as dotted keys. `features.geoip` is
always the literal `active`; GeoIP dataset availability is reported under
`checks.geoip_*`.

The HTML login page is `https://YOUR_SERVER/server/auth/login`; password-reset, direct-account-activation, and email-verification forms are served at `/server/auth/password/reset/{token}`, `/server/auth/activate/{token}`, and `/server/auth/verify/{token}`. Their GET requests validate tokens without consuming them; CSRF-protected POST requests consume each token atomically with the account change. The registration page is
`https://YOUR_SERVER/server/auth/register` when regular-user accounts are enabled and public
registration is open. Administrator accounts can use a passkey as a primary
credential. Accounts requiring a second factor continue
at `https://YOUR_SERVER/server/auth/2fa`, which accepts TOTP, a passkey, or a one-time recovery
code. Passkey ceremonies use short-lived, one-use server-side challenges. The
`https://YOUR_SERVER/healthz` root alias is
disabled unless `server.healthz.root.enabled` is true.
Password recovery and invitation acceptance also have no-JavaScript browser
pages at `https://YOUR_SERVER/server/auth/password/forgot`, `https://YOUR_SERVER/server/auth/password/reset/{token}`,
`https://YOUR_SERVER/server/auth/activate/{token}`, `https://YOUR_SERVER/server/auth/invite/user/{token}`, and `https://YOUR_SERVER/server/auth/invite/server/{token}`.
Recovery, activation, and invite codes are stored as hashes, expire, and are redacted from
request logs. Email-dependent actions require a working SMTP configuration.

Administrator API credentials can be managed from
`https://YOUR_SERVER/server/{admin_path}/security/tokens`. The list contains
only the signed-in administrator's tokens; it supports revocation and rotation
with CSRF-protected forms. It does not create tokens. The administrator's
`profile` token is created or regenerated from the profile page after
current-password and second-factor verification, and its value is shown once.
An existing active non-agent `adm_` token can be adopted as the profile token
without changing its value, scope, or expiry.

| Method | Path | Access | Behavior |
|--------|------|--------|----------|
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/tokens` | Administrator bearer token | List safe metadata for the authenticated administrator's API tokens; secret values are never returned |
| DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/tokens/{token_id}` | Administrator bearer token | Revoke one of the authenticated administrator's API tokens |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/tokens/{token_id}/rotate` | Administrator bearer token | Rotate one of the authenticated administrator's API tokens and return the replacement once |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Administrator bearer token | Read masked metadata for the signed-in administrator's `profile` token |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/profile/token` | Administrator bearer token | Create or regenerate the `profile` token after reauthentication; returns its value once and leaves other tokens unchanged |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/token` | Administrator session + CSRF + current password and required second factor | Create or regenerate the `profile` token; the page displays the value once |
| POST | `https://YOUR_SERVER/server/{admin_path}/{admin_username}/profile/token/existing` | Administrator session + CSRF + current password and required second factor | Adopt an active non-agent `adm_` token owned by this administrator as the `profile` token without changing its value, scope, or expiry; the secret is never returned |

## Users

| Method | Path | Access |
|--------|------|--------|
| GET, PATCH | `https://YOUR_SERVER/api/v1/users` | Authenticated user; reads or updates the caller's own profile. PATCH accepts `display_name`, `bio`, `location`, `website`, and `timezone`; unknown fields return `400`, invalid values return `422`, and `email` returns `422` because email changes require the verification flow |
| GET, PATCH | `https://YOUR_SERVER/api/v1/users/settings` | Authenticated user; read or partially update the flat account resource (`display_name`, `bio`, `location`, `website`, `timezone`) |
| GET, PATCH | `https://YOUR_SERVER/api/v1/users/settings/privacy` | Authenticated user; read or partially update profile visibility and the email-on-public-profile opt-in |
| GET, PATCH | `https://YOUR_SERVER/api/v1/users/settings/appearance` | Authenticated user; read or partially update theme, font size, date/time formats, and reduced motion |
| GET, POST | `https://YOUR_SERVER/api/v1/users/tokens` | Authenticated user; list token metadata or create a named `usr_` token (the value is returned once) |
| GET, DELETE | `https://YOUR_SERVER/api/v1/users/tokens/{token_id}` | Authenticated owner; inspect metadata or immediately revoke a token |
| POST | `https://YOUR_SERVER/api/v1/users/tokens/{token_id}/rotate` | Authenticated owner; replace the token value while preserving its ID, name, scope, and expiry; the new value is returned once and the old value stops working |
| POST | `https://YOUR_SERVER/api/v1/users/security/password` | Authenticated user; verify the current password and change the caller's password |
| GET | `https://YOUR_SERVER/api/v1/users/security/sessions` | Authenticated user; list the caller's active browser login sessions with IP, user agent, creation, activity, source, current-session marker, and pagination |
| DELETE | `https://YOUR_SERVER/api/v1/users/security/sessions/{session_id}` | Authenticated owner; revoke one login session |
| GET | `https://YOUR_SERVER/api/v1/users/security/2fa` | Authenticated user; read TOTP, passkey, and recovery-code status |
| POST | `https://YOUR_SERVER/api/v1/users/security/2fa/start` | Authenticated user; begin TOTP enrollment |
| POST | `https://YOUR_SERVER/api/v1/users/security/2fa/verify` | Authenticated user; verify the pending TOTP code and return one-time recovery keys plus an acknowledgment ID |
| POST | `https://YOUR_SERVER/api/v1/users/security/2fa/disable` | Authenticated user; provide `current_password` and exactly one of `totp_code` or `recovery_key` to disable TOTP; both proofs are checked before the recovery key is consumed |
| POST | `https://YOUR_SERVER/api/v1/users/security/recovery-keys/ack` | Authenticated user; submit `{ "acknowledgement_id": "…", "acknowledged": true }` once to activate the exact pending TOTP or passkey credential |
| GET | `https://YOUR_SERVER/api/v1/users/security/recovery` | Authenticated user; read remaining recovery-code status |
| POST | `https://YOUR_SERVER/api/v1/users/security/recovery/regenerate` | Authenticated user; `current_password` plus TOTP `totp_code` when TOTP is enabled, passkey `challenge_id` and `credential` for a passkey-only account, or password alone with no second factor; returns replacement recovery codes once |
| GET | `https://YOUR_SERVER/api/v1/users/security/passkeys` | Authenticated user; list passkeys |
| POST | `https://YOUR_SERVER/api/v1/users/security/passkeys/registration/start` | Authenticated user; verify the password and receive WebAuthn creation options plus a five-minute `challenge_id` |
| POST | `https://YOUR_SERVER/api/v1/users/security/passkeys/registration/complete` | Authenticated user; submit `{ "challenge_id", "credential": {…}, "name" }`; receive one-time recovery keys and an acknowledgment ID while the passkey remains pending |
| DELETE | `https://YOUR_SERVER/api/v1/users/security/passkeys/{passkey_id}` | Authenticated owner; revoke one passkey |
| GET, POST | `https://YOUR_SERVER/users/settings` | User session; account settings form; POST is CSRF-protected and redirects with 303 |
| GET, POST | `https://YOUR_SERVER/users/settings/privacy` | User session; profile privacy form; POST is CSRF-protected and redirects with 303 |
| GET, POST | `https://YOUR_SERVER/users/settings/appearance` | User session; appearance form; POST is CSRF-protected and redirects with 303 |
| GET | `https://YOUR_SERVER/users/settings/email` | User session; view account and notification email verification status and preferences |
| POST | `https://YOUR_SERVER/users/settings/email/account` | User session; verify the current password and enrolled second factor (TOTP or passkey), then send a 48-hour verification link; the current address remains active until the new one is verified |
| POST | `https://YOUR_SERVER/users/settings/email/notification` | User session; send a 48-hour verification link for a notification address |
| POST | `https://YOUR_SERVER/users/settings/email/notification/remove` | User session; remove the notification address and pending notification-email links |
| POST | `https://YOUR_SERVER/users/settings/email/use-account` | User session; choose the account email as the notification destination |
| GET, POST | `https://YOUR_SERVER/users/consents` | User session; POST requires CSRF and supports a standard HTML form |
| GET, PATCH | `https://YOUR_SERVER/api/v1/users/consents` | User bearer token; read append-only consent history or append consent updates |
| POST | `https://YOUR_SERVER/api/v1/users/consents/import` | User bearer token; import the caller's percent-encoded cookie consent snapshot |
| POST | `https://YOUR_SERVER/api/v1/users/reauthenticate` | Verify password and enrolled second factor; records a session-bound, 15-minute proof |
| POST | `https://YOUR_SERVER/api/v1/users/reauthenticate/passkey/challenge` | Issue a five-minute, session-bound WebAuthn challenge; cookie-authenticated requests require the CSRF header |
| POST | `https://YOUR_SERVER/api/v1/users/data/export` | Authenticated user; consume fresh identity proof and request an export; returns 202 with a request ID |
| GET, POST | `https://YOUR_SERVER/users/data/export` | User session; request an encrypted export through a CSRF-protected form after current-password and second-factor verification |
| GET | `https://YOUR_SERVER/users/data/export/{request_id}` | Authenticated owner; download a ready export before its seven-day expiry |
| GET | `https://YOUR_SERVER/api/v1/users/data/requests/{request_id}` | Authenticated owner; read export or deletion request state |
| GET | `https://YOUR_SERVER/users/data/requests/{request_id}` | User session; view request status and cancel a queued deletion during its cooling-off period |
| GET, POST | `https://YOUR_SERVER/users/data/requests/{request_id}/status` | Public one-time deletion status form; POST consumes a capability supplied in the body and displays the terminal result once |
| POST | `https://YOUR_SERVER/api/v1/users/data/delete` | Authenticated user; consume fresh identity proof and explicitly confirm deletion; returns 202 |
| GET, POST | `https://YOUR_SERVER/users/data/delete` | User session; review deletion effects and submit an explicit, CSRF-protected confirmation |
| POST | `https://YOUR_SERVER/api/v1/users/data/delete/{request_id}/cancel` | Authenticated owner; cancel a queued deletion during its cooling-off period |
| GET, POST | `https://YOUR_SERVER/users/avatar` | User session; manage Gravatar or upload an image using multipart form data; external avatar URLs are rejected |
| GET, POST, PATCH, DELETE | `https://YOUR_SERVER/api/v1/users/avatar` | Authenticated user; read or set `type` to `gravatar` or `upload`, upload an image as multipart `file`, or reset to Gravatar; external URLs are rejected |
| GET | `https://YOUR_SERVER/users/{username}` | Public profile page; private profiles return 404 unless viewed by their owner |
| GET | `https://YOUR_SERVER/api/v1/users/{username}` | Public; return only fields allowed by profile visibility and preferences |
| GET | `https://YOUR_SERVER/api/v1/users/notifications` | Authenticated user; list the caller's notification-center entries |
| GET | `https://YOUR_SERVER/api/v1/users/notifications/ws` | User bearer token; upgrade to the owner-scoped notification WebSocket |
| GET | `https://YOUR_SERVER/users/notifications/ws` | User session and same-origin `Origin`; upgrade to the owner-scoped notification WebSocket |
| DELETE | `https://YOUR_SERVER/api/v1/users/notifications` | Authenticated user; clear the caller's notification center |
| POST | `https://YOUR_SERVER/api/v1/users/notifications/read-all` | Authenticated user; mark all of the caller's notifications read |
| POST | `https://YOUR_SERVER/api/v1/users/notifications/{notification_id}/read` | Authenticated owner; mark one notification read |
| GET, PATCH | `https://YOUR_SERVER/api/v1/users/notifications/preferences` | Authenticated user; read or update event-level delivery preferences |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/notifications` | Administrator bearer token; read the server-wide notification policy |
| PATCH | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/notifications` | Administrator bearer token; update validated server-wide notification policy fields |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/notifications` | Administrator bearer token; read only the caller's notification history |
| DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/notifications` | Administrator bearer token; clear only the caller's notification center |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/notifications/read-all` | Administrator bearer token; mark all of the caller's notifications read |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/notifications/{notification_id}/read` | Administrator bearer token; mark one of the caller's notifications read |
| GET, PATCH | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/notifications/preferences` | Administrator bearer token; read or update event-level delivery preferences |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/{admin_username}/notifications/ws` | Administrator bearer token; upgrade to the owner-scoped notification WebSocket |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/users` | Administrator; lists regular users with optional `status` and `role` filters; items include only `id`, `username`, masked `email`, `status`, `role`, `two_factor_enabled`, `created_at`, and `last_login_at` |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/users` | Administrator; creates a pending user record, emails or returns its single-use activation URL, and lets the user set their password (multi-user mode) |
| GET, POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/users/invites` | Administrator; list user-registration invites with `active`, `used`, `revoked`, or `expired` status, or create a username- and role-bound, single-use invite. `role` is optional and defaults to `user`; it must name an existing regular-user role in the catalogue (`admin` is not a Server Admin). Invalid or unknown roles return `422`. `expires_at` is optional RFC 3339, defaults to `user.registration.invite_expiration`, and must be within seven days; the raw code is returned once |
| GET, DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/users/invites/{id}` | Administrator; inspect safe user-invite metadata or revoke a user invite |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/roles` | Administrator; list built-in and custom regular-user roles with their permission sets |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/roles` | Administrator; create a custom role with a unique normalized lowercase slug and permissions drawn from `read`, `write`, `delete`, and `moderate`; duplicate names return `409`, invalid names or permissions return `422` |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/roles/{id}` | Administrator; get role details (`422` for an unknown or stale role ID) |
| PATCH | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/roles/{id}` | Administrator; update a custom role; built-in roles are immutable (`403`), duplicate names return `409`, and invalid names, permissions, or stale IDs return `422` |
| DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/roles/{id}` | Administrator; delete a custom role with integer `replacement_role_id`; reassigns users and deletes the role transactionally; built-in roles return `403`, stale IDs return `422` |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/admins/invite` | Administrator; create an anonymous server-admin invite and return its one-time URL |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/admins/invites` | Administrator; list only the caller's own admin invites (`id`, `status`: `active`, `used`, `revoked`, or `expired`, `use_count`, `max_uses`, `expires_at`, `created_at`), without URLs or hashes |
| DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/admins/invites/{id}` | Administrator; revoke only the caller's own admin invite (`404` for another admin's invite) |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/admins/count` | Administrator; return only the aggregate administrator count |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/admins/{username}/disable` | Administrator; require a 10–500 character reason, disable the named account, and revoke its sessions |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/admins/{username}/enable` | Administrator; require a 10–500 character reason and enable the named account |
| DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/admins/{username}` | Administrator; require `{ "confirm": "{username}" }`; delete a non-primary administrator after exact-name confirmation |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users` | Administrator; list regular users with masked emails, status, role, two-factor state, creation time, and last login time; never exposes addresses or session details |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}` | Administrator; view masked details, the latest 20 login results, and 30 days of daily API request counts |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}/disable` | Administrator; disable login and revoke active sessions |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}/enable` | Administrator; enable the account, leaving it `pending_verification` when email verification is required but incomplete |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}/2fa/disable` | Administrator; after out-of-band identity verification, requires `confirm: true`, the exact username, and a 10–500 character reason; removes TOTP and recovery keys, preserves registered passkeys, revokes all sessions, sends a security email, and audits `user.mfa_disabled` |
| DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}` | Administrator; body requires `confirm: true`, the exact username, and a 10–500 character reason; disables login, revokes sessions, and returns `202` with the 30-day `purge_after` time |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}/sessions/revoke` | Administrator; revoke all active login sessions and return the number revoked |
| PUT | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}/role` | Administrator; assign an existing regular-user role from the role catalogue |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/moderation/users/{id}/password-reset` | Administrator; send a password-reset link without returning the link or a password |
| GET, PATCH | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email` | Administrator; read safe SMTP settings or partially update nested `smtp` and `from` settings (password is write-only) |
| GET, PATCH | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/auth` | Administrator; read or update the shared session, MFA, password-policy, and identity-provider availability settings |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email/test` | Administrator; queue a `[TEST]` message to the optional recipient (defaults to the authenticated administrator's email); returns `202` with a masked recipient, `422 RECIPIENT_REQUIRED`, or sanitized `502 EMAIL_DELIVERY_FAILED` |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email/templates` | Administrator; list template names, subjects, account classification, and default/custom status |
| GET, PUT | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email/templates/{name}` | Administrator; read or save a template's plain-text subject and body |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email/templates/{name}/preview` | Administrator; render a subject and body with sample data |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email/templates/{name}/reset` | Administrator; remove the custom file and return the embedded default |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/email/templates/{name}/test` | Administrator; send a `[TEST]` message to the required `to` address with optional unsaved `subject` and `body`; returns `sent_to`, `template`, and the prefixed `subject`; `503` if SMTP is unavailable, `422` for invalid template or recipient input, and `502` for delivery failure |

Email settings use `{ "smtp": { "host", "port", "username", "tls", "password" }, "from": { "name", "email" } }`. Both nested objects are partial on `PATCH`; omitted fields stay unchanged. The `available` and `password_configured` response fields are read-only. SMTP password values are never returned: omit or send an empty string to preserve the current password, send a non-empty string to replace it, or send `null` to clear it. Invalid values and unknown keys return `422` without saving any field.
| GET, POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers` | Administrator | List safe provider settings or create a provider |
| GET, PATCH, DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers/{name}` | Administrator | Read safe settings, update, or remove an identity provider |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/security/auth/{oidc,ldap,saml}/providers/{name}/test` | Administrator | Test provider connectivity without returning credentials |
| GET, POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/backup` | Administrator | List safe archive metadata or create and verify a full backup; the optional password is never returned |
| GET, PATCH | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/backup/settings` | Administrator | Read or partially update nested scheduled-backup settings, retention, and import limits. The encryption-enabled flag is derived and read-only; the password is never returned |
| GET, DELETE | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/backup/{id}` | Administrator | Read archive metadata or delete it when no retained incremental depends on it |
| GET | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/backup/{id}/download` | Administrator | Download a backup archive as an attachment |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/backup/test` | Administrator | Optional `backup_file` tests only that archive and its base; when omitted, tests the newest full plus present daily/hourly incrementals and their bases. Encrypted sets use one `password`; `data.results` reports each archive, its `app_version`, and any version warnings. The response also includes `data.warnings`; failures return the results and warnings with the error. Newer backups are refused |
| POST | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/backup/restore` | Administrator | Verify and restore an archive, then restart the server; all restores require `"confirm": "RESTORE"`. When verification returns version warnings, repeat the archive `app_version` in `acknowledge_version`; a mismatch returns 422. Encrypted archives also require the archive password and a separately entered scheduled-backup password |

User management routes are under the configured admin path in a running
instance. Regular users cannot use the admin API path or read another user's
profile through `https://YOUR_SERVER/api/v1/users`.

The server-rendered profile page is `https://YOUR_SERVER/users`; it uses the same self-scoped
account data and accepts a no-JavaScript form POST for email or password
updates. `https://YOUR_SERVER/users/tokens` lists the caller's tokens and
supports no-JavaScript create and revoke forms. Token values are returned once at creation and
rotation; the database stores a SHA-256 digest and the first eight characters for display. The revoke form
posts to `https://YOUR_SERVER/users/tokens/{token_id}/delete` with CSRF protection; API clients
use `DELETE https://YOUR_SERVER/api/{api_version}/users/tokens/{token_id}`.
The `https://YOUR_SERVER/users/security` page supports password changes, TOTP enrollment,
passkey management, and recovery-code acknowledgment. `https://YOUR_SERVER/users/security/sessions`
lists active browser login sessions and provides CSRF-protected revoke forms. Revoking the current
session signs the user out. Both pages
use no-store/noindex headers. The `/.well-known/change-password` redirect sends
authenticated users to `https://YOUR_SERVER/users/security/password`, which
opens the same password form.
`https://YOUR_SERVER/users/consents` accepts a CSRF-protected POST form and shows account consent history. The PATCH JSON action appends account updates; the import endpoint records an explicitly imported browser snapshot without treating it as proof of when the choice was made. Data export, deletion, and cancellation APIs require a fresh session-bound reauthentication proof, consumed by one action. The user invitation page is
`https://YOUR_SERVER/server/{admin_path}/users/invites`; its create and revoke forms work without JavaScript, redirect with `303`, and reveal a new code once through a short-lived, owner-bound view cookie. Server administrators create anonymous administrator invites at
`https://YOUR_SERVER/server/{admin_path}/admins/invite`; that page lists and revokes only the signed-in administrator's invites. SMTP settings and template editing are
available at `https://YOUR_SERVER/server/{admin_path}/email` and
`https://YOUR_SERVER/server/{admin_path}/email/templates` with CSRF-protected forms.
Data exports are JSON with `format: 1`. They include the account profile, consent history, preferences, uploaded profile assets, and owned resource rows discoverable through the ownership registry. They exclude password hashes, token values and hashes, other subjects' data, internal security or abuse reports not authored by the account, and audit-log contents. Export files are encrypted at rest with mode `0600`, expire seven days after readiness, and leave request metadata for 30 days after terminal state.
The server-admin-only `https://YOUR_SERVER/server/{admin_path}/compliance/data-requests` page lists retained export and deletion request metadata. It shows completed deletion outcomes and persistent `cleanup_failed` requests by opaque subject reference; account identifiers and request payloads are not shown.
The user notification center is `https://YOUR_SERVER/users/notifications`; its read and clear
actions use CSRF-protected no-JavaScript forms. Event-level preferences are managed at
`https://YOUR_SERVER/users/settings/notifications`. The user WebSocket accepts a session cookie
with an Origin in the server's own-origin set on the web route, or a bearer token on the API route.
The request `Host` alone does not establish an own origin, and CORS `*` does not allow arbitrary
WebSocket origins. Server-admin
personal history and preference pages live under `/server/{admin_path}/{admin_username}/notifications`;
the policy page at `/server/{admin_path}/notifications` edits server-wide event defaults. WebSocket
text frames use `notification`, `unread_count`, and JSON `ping` server messages; clients send `read`,
`read_all`, or JSON `pong`. The server permits five connections per owner, limits frames to 64 KiB,
pings every 25 seconds, and closes connections without a pong after 60 seconds. The server does not
retain a per-connection backlog; reconnecting clients should reload notification history. A deletion request remains queued for
24 hours and can be cancelled from its authenticated request-status page during that period. The
deletion submission displays a random status capability once; only its SHA-256 digest is stored,
and the capability expires after 30 days and is consumed by one CSRF-protected status check. It is
submitted in the form body and never appears in a URL.

## Projects and builds

| Method | Path | Access | Handler behavior |
|--------|------|--------|------------------|
| GET | `https://YOUR_SERVER/api/v1/projects` | Authenticated | List projects |
| POST | `https://YOUR_SERVER/api/v1/projects` | Authenticated | Create project |
| GET, PATCH, DELETE | `https://YOUR_SERVER/api/v1/projects/{id}` | Authenticated owner | Read or update one owned project; deletion cancels active builds and removes build history and stored artifacts |
| GET | `https://YOUR_SERVER/api/v1/projects/{id}/pipelines` | Authenticated owner | List configured pipelines or detect workflows from an HTTPS repository |
| GET | `https://YOUR_SERVER/api/v1/projects/{id}/pipelines/{pipeline_id}` | Authenticated owner | Read one configured pipeline or detected workflow definition |
| GET, POST | `https://YOUR_SERVER/api/v1/projects/{id}/builds` | Authenticated | List or trigger builds |
| GET | `https://YOUR_SERVER/api/v1/projects/{id}/builds/stats` | Authenticated | Project build statistics |
| GET | `https://YOUR_SERVER/api/v1/projects/{id}/notifications` | Authenticated | Project notification configurations |
| GET, POST | `https://YOUR_SERVER/api/v1/projects/{id}/credentials` | Authenticated | List or create project credentials |
| GET | `https://YOUR_SERVER/api/v1/builds/{id}` | Authenticated | Read a build |
| GET | `https://YOUR_SERVER/api/v1/builds/{id}/logs` | Authenticated | Read a build log |
| POST | `https://YOUR_SERVER/api/v1/builds/{id}/cancel` | Authenticated | Cancel a build |
| GET | `https://YOUR_SERVER/api/v1/builds/{id}/artifacts` | Authenticated owner | List safe metadata for the build's artifacts |
| GET | `https://YOUR_SERVER/api/v1/builds/{id}/artifacts/{artifact_id}` | Authenticated owner | Download an owned artifact with attachment and `nosniff` headers |
| GET | `https://YOUR_SERVER/api/v1/builds/{id}/security` | Authenticated | Read build security reports |
| POST | `https://YOUR_SERVER/api/v1/builds/{id}/security/scan` | Owning user | Queue a scan for an existing workspace; request overrides are rejected |
| GET | `https://YOUR_SERVER/api/v1/builds/{id}/notifications` | Authenticated | Read build notification data |

Signed-in users can also manage these resources through the server-rendered browser pages:
`/projects` lists and creates owned projects; `/projects/{project_id}` displays and updates a
project, accepts an explicit project deletion confirmation, and queues builds; and
`/builds/{build_id}` displays build status, recent logs, and artifacts and provides a cancel form
while the build is active. The project page also lists that project's credential metadata and
provides CSRF-protected create, replace, and delete forms. Secret values are write-only and never
rendered in the page. State-changing forms use CSRF tokens, and project/build pages return `404`
when the resource is missing or belongs to another user.

Build API responses include `failure_reason: "disk_limit"` when the configured build workspace
or temporary-storage limit ends execution with `ENOSPC`; other build failures leave that field
empty.

Authorization and ownership checks are in the handlers/services and are not
fully represented by the routing table. Review the current source before
exposing these operations to users.

## Infrastructure connections and budgets

These endpoints require an authenticated regular-user account and operate
only on that account's records. Successful JSON responses use the standard
`ok`/`data` envelope. Connection secrets are accepted during create or update,
encrypted at rest, and never included in responses. Budget enforcement is
best effort; provider spend is returned only when a value has been recorded in
TachyonCI, because provider billing synchronization is not currently available.

| Method | Path | Handler behavior |
|--------|------|------------------|
| GET, POST | `https://YOUR_SERVER/api/v1/infrastructure/connections` | List or create cloud, private-server, or storage connection metadata |
| GET, PATCH, DELETE | `https://YOUR_SERVER/api/v1/infrastructure/connections/{connection_id}` | Read, update, or delete one caller-owned connection |
| GET, PUT | `https://YOUR_SERVER/api/v1/budgets` | Read or replace the caller's monthly and per-provider budget limits and available spend data |
| POST | `https://YOUR_SERVER/api/v1/infrastructure/hourly-instances/destroy-all` | Returns `503 MAINTENANCE` while no provider cleanup backend is configured |

The corresponding no-JavaScript pages are `https://YOUR_SERVER/users/infrastructure` and
`https://YOUR_SERVER/users/budgets`. Their state-changing forms use CSRF tokens.

## Nodes

| Method | Path | Access |
|--------|------|--------|
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes` | Server administrator; returns `{ "nodes": [...] }` with public node identity, version, status, heartbeat, join time, and uptime fields; `last_heartbeat` is null before the first heartbeat and private IP addresses are omitted |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/tokens` | Server administrator; accepts a required RFC 1123 `hostname` and optional `label`, then returns the hostname-bound one-use join token once; only its SHA-256 hash is stored |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/join` | New node over HTTPS; accepts `{ "token", "version", "hostname" }`; consumes the hostname-bound token atomically and returns encrypted cluster bootstrap data |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/leave` | Server administrator; requires `{ "confirm": "LEAVE" }`; copies and verifies registered shared tables, including `app_secrets`, into local SQLite databases, re-encrypts stored credentials and ready privacy exports with a new standalone key, exports re-encrypted shared `srv_secrets` values to `secrets.yml`, writes shared settings and verified asset rows to files while skipping tombstones, and removes remote database credentials before switching to standalone mode; success returns the node ID, `mode: standalone`, per-table exported row counts, and excluded-table destinations; `409 NOT_CLUSTERED` if already standalone or `409 LEAVE_IN_PROGRESS` during removal; fails closed if data cannot be represented or verified |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/{node_id}` | Server administrator; returns public node identity and latest-heartbeat `system`, `database`, and `tor` sections; missing or older-than-90-second heartbeat data is null and marked degraded/unavailable without probing the remote node |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/{node_id}/drain` | Server administrator; `{node_id}` is the cluster node's `srv_nodes.id`; marks that node as draining from new work without changing heartbeat health; returns `data.status: draining`; `404` for an unknown node and `409` when shared remote cluster storage is unavailable |
| GET, PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/settings` | Server administrator; reads or updates local cluster identity settings |
| PUT, DELETE | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes/api-key` | Server administrator; set/replace or remove the shared cluster API key; the secret is never returned |
| GET | `https://YOUR_SERVER/api/v1/server/cluster/identity` | Cluster API key; returns this node's identity, shared `cluster_id`, recorded `primary`/`member`/`standalone` role, primary URL, and join URL when this node is primary |
| POST | `https://YOUR_SERVER/api/v1/nodes/register` | Worker registration token |
| POST | `https://YOUR_SERVER/api/v1/nodes/{node_id}/heartbeat` | Registered cluster node (`srv_nodes.id`) |

Successful node list and detail responses use the standard `{ "ok": true,
"data": ... }` envelope. The detail response's system section contains CPU
percentage and memory/disk used and total bytes. Its database section contains
`healthy`, `degraded`, or `unavailable` status and nullable query latency; its
Tor section contains `enabled`, `disabled`, or `unavailable` status and a
public onion address when enabled.

The Add Node page accepts a CSRF-protected `POST` with a required joining-node
`hostname` and optional `label`, then displays the hostname-bound token once
through a short-lived, one-use browser delivery. Token generation from that
page returns `409` while cluster mode is not enabled. On the joining node, the
`/nodes/add/join` form accepts `primary_url`, optional `primary_admin_path`,
and `join_token`. It sends `{ "token", "version", "hostname" }` over HTTPS to
the primary node's `/nodes/join` route. The primary checks the token expiry,
use state, hostname binding, and application version before consuming it. A
successful response includes the cluster identity, database and cache
connection settings, encrypted connection credentials or URLs, the encrypted
encryption key and shared secrets, encrypted connection TLS files, and the
consumed `token_id`. Sensitive fields use token-derived AES-256-GCM encryption
with a per-field nonce and associated data bound to the cluster, hostname, and
field path. The joining node decrypts the response, writes its node-local
configuration and secrets atomically, and restarts to apply the joined
configuration. The `node_` token endpoint is distinct from the legacy worker
registration route. Cluster heartbeats update the shared node record every 30 seconds. The authenticated node list returns public identity, status, version, heartbeat time, and uptime; node detail separates latest-heartbeat CPU, memory, disk, database, and Tor values into the documented sections. Missing or stale telemetry is nullable and degraded, and the GET does not probe remote nodes.
Self-removal copies every registered `usr_` and `srv_` table, including
`app_secrets`, into staged local SQLite databases and verifies imported row counts.
Cluster-only tables with no standalone table are excluded; shared settings, assets,
and `srv_secrets` become local files. Secret values are re-encrypted under the new
standalone key. After writing and verifying these local copies, the node removes
itself from the shared cluster and switches to standalone mode.
The successful leave response uses the standard JSON envelope. Its `data` object
contains `node_id`, `mode: "standalone"`, `exported` entries with each SQLite
table name and verified row count, and `excluded` entries with each non-row
destination (`file` or `none`). It contains no row contents or secrets.

The cluster API key is a 64–512 character printable ASCII bearer credential.
Only its SHA-256 hash is stored in the shared database. It grants Server Admin
authority and is accepted by admin middleware after catalogued administrator
tokens; treat it as a full administrative secret. `PUT` accepts `{"key":"…"}`
and returns only `{"configured":true}`. `DELETE` returns
`{"configured":false}`. The identity endpoint returns node and cluster
identity, role, primary URL, and join URL; it never returns the key.

The Nodes settings page also provides no-JavaScript forms to set, replace, or
remove the key. The page exposes only whether a key is configured and shows the
`CLUSTER_API_KEY` warning while one is stored. A browser change requires CSRF,
the matching typed action phrase, a 10–500 character audit reason, the current
administrator password, and any enrolled second factor.

## Agents

Agent management is available to administrators under the configured admin
path and to signed-in users under `https://YOUR_SERVER/api/v1/users/agents`. Management requests
require the matching account credential; user routes require a user bearer token.
Machine registration, heartbeat, report, and binary download requests require
an agent-scoped `adm_` or `usr_` bearer token. The full route behavior and
payload examples are in the [Agent guide](agents.md).

| Method | Path | Access |
|--------|------|--------|
| GET, POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/agents` | Administrator |
| GET, PATCH, DELETE | `https://YOUR_SERVER/api/v1/server/{admin_path}/agents/{name}` | Administrator |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/agents/{name}/token` | Administrator |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/agents/{name}/metrics` | Administrator |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/agents/{register,heartbeat,report}` | Admin-scoped agent token |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/agents/policy?after_seq={n}` | Admin-scoped agent token; currently returns an empty instruction list |
| GET, POST | `https://YOUR_SERVER/api/v1/users/agents` | Authenticated user |
| GET, PATCH, DELETE | `https://YOUR_SERVER/api/v1/users/agents/{name}` | Authenticated user; owner scoped |
| POST | `https://YOUR_SERVER/api/v1/users/agents/{name}/token` | Authenticated user; owner scoped |
| GET | `https://YOUR_SERVER/api/v1/users/agents/{name}/metrics` | Authenticated user; owner scoped |
| POST | `https://YOUR_SERVER/api/v1/users/agents/{register,heartbeat,report}` | User-scoped agent token |
| GET | `https://YOUR_SERVER/api/v1/users/agents/policy?after_seq={n}` | User-scoped agent token; currently returns an empty instruction list |
| GET, HEAD | `https://YOUR_SERVER/api/{api_version}/server/{admin_path}/agents/agent/binaries/{project_name}-agent-{os}-{arch}` | Admin agent's own bearer token |
| GET, HEAD | `https://YOUR_SERVER/api/{api_version}/users/agents/agent/binaries/{project_name}-agent-{os}-{arch}` | User agent's own bearer token |

Agent management API paths return a JSON `ok`/`data` envelope. Agent tokens
are stored as SHA-256 hashes and are shown only when created or rotated.
Organization-scoped agent routes are not currently implemented.

The agent policy route accepts a non-negative `after_seq` and returns an empty
list in this project. IDEA.md defines no server-to-agent instruction types, so
the send-only agent does not receive or execute instructions.

## Credentials and notifications

| Method | Path | Access |
|--------|------|--------|
| GET, POST | `https://YOUR_SERVER/api/v1/credentials/user` | Authenticated |
| GET, PUT, PATCH, DELETE | `https://YOUR_SERVER/api/v1/credentials/user/{id}` | Authenticated |
| GET, PUT, PATCH, DELETE | `https://YOUR_SERVER/api/v1/credentials/project/{id}` | Authenticated |
| GET, POST | `https://YOUR_SERVER/api/v1/notifications` | Authenticated |
| GET, PUT, PATCH, DELETE | `https://YOUR_SERVER/api/v1/notifications/{id}` | Authenticated |
| POST | `https://YOUR_SERVER/api/v1/notifications/{notification_id}/test` | Owning user |
| GET | `https://YOUR_SERVER/api/v1/notifications/types` | Authenticated |
| GET | `https://YOUR_SERVER/api/v1/notifications/events` | Authenticated |

The credential endpoints are sensitive. Project credential metadata is also available on the
owning project's page; user cryptographic credential management remains API-only. Secret values
are write-only and must never be exposed to untrusted clients or model contexts.

## Security, audit, compliance, and metrics

### Rate limiting

The server applies sliding-window limits of 120 reads/minute, 10 writes/minute,
120 health requests/minute, 10 strict token/restore actions per 15 minutes, 10
multipart uploads/hour, and a 240-request/minute global burst. Valid Bearer
tokens share a token-scoped budget across client IPs; unauthenticated and
invalid-credential requests use the trusted client IP. Login requests are
limited per client IP and per normalized identifier. Failed login and MFA
attempts count toward the per-IP failed-authentication budget. A successful
login does not clear that failure window. At the threshold, the IP lockout also
blocks otherwise valid Bearer requests until the window passes. Explicitly allowlisted IPs bypass request
limits and lockouts, while authentication still applies. A limited request
returns `429` with `Retry-After` and the canonical
body `{"ok":false,"error":"RATE_LIMITED","message":"Too many requests"}`.
Request-class counters reload from `server.db` at startup and flush every 30
seconds and at shutdown. With `cache.type` set to `valkey` or `redis`, request,
failed-token prefix/global, login IP/identifier, and failed-authentication
counters are shared across instances. A cache outage falls back to local
counters and reports `checks.cache: error` and `features.cache.fallback: true`.
Password-reset and registration counters use the same shared backend and local
fallback.

### Administrator Server Settings

The general Server Settings API reads and partially updates the six fields on
the Server Settings page. JSON uses the YAML tree under `server`; `port` is a
string and accepts one listener port or an HTTP,HTTPS pair. `mode` accepts
`production`, `development`, or `debug`. `address` accepts an IP address or
host name, and `fqdn` accepts a host name or an empty string. `daemonize` and
`pid` are booleans. Unknown fields return `400`; invalid values return `422`.
Changing `fqdn` applies immediately. A changed port, address, mode,
daemonization, or PID-file setting returns `restart_required: true` and takes
effect after restart.

```json
{
  "server": {
    "port": "64580",
    "mode": "production",
    "fqdn": "ci.example.test",
    "address": "[::]",
    "daemonize": false,
    "pid": true
  }
}
```

| Method | Path | Access |
|--------|------|--------|
| GET | `/api/{api_version}/server/{admin_path}/settings` | Server administrator |
| PATCH | `/api/{api_version}/server/{admin_path}/settings` | Server administrator |

### Administrator Security Settings

The server administrator Security Settings API uses the standard response
envelope. `GET` returns every setting currently exposed by the corresponding
page under `data.settings`, using the YAML tree (`limit`, `server`, and `web`). `PATCH`
accepts partial nested objects; omitted values stay unchanged, unknown keys
return `400`, and invalid values return `422`. Rate-limit windows and duration
controls use integer seconds. The page's native form posts to the matching
server-rendered route and uses CSRF protection. The writable groups are
`server.admin_path`, `limit` (`read`, `write`, `health`, `strict`,
`auth_failures`, `file_upload`, and `global_burst`), `security.account_lockout`,
`security.ip_block`, `web.cors`, `web.csp.enabled`, and
`web.hsts` (`enabled`, `max_age_seconds`, `include_subdomains`, and `preload`).
Rate-limit request counts and budgets are from 1 to 1,000,000 and windows are
from 1 to 86,400 seconds. `auth_failures` also exposes `prefix_requests` and
`global_requests`. A partial update can combine the configuration branches:

```json
{
  "limit": {"read": {"requests": 240}},
  "server": {"admin_path": "admin"},
  "web": {"hsts": {"enabled": false}}
}
```

| Method | Path | Access |
|--------|------|--------|
| GET | `/api/{api_version}/server/{admin_path}/security/settings` | Server administrator |
| PATCH | `/api/{api_version}/server/{admin_path}/security/settings` | Server administrator |

`GET` and `PATCH` `/api/{api_version}/server/{admin_path}/security/ratelimit`
read or update only the same `limit.*` settings. The request and response
`settings` object is the `limit` subtree; other keys are rejected.

| Method | Path | Access |
|--------|------|--------|
| GET | `/api/{api_version}/server/{admin_path}/security/ratelimit` | Server administrator |
| PATCH | `/api/{api_version}/server/{admin_path}/security/ratelimit` | Server administrator |

### Administrator update management

The update endpoints require an administrator bearer token. `PATCH` accepts a
partial object nested under `update`; unknown keys return `400`, and invalid
values return `422`. The accepted keys are `branch` (`stable`, `beta`, or
`devel`), `auto_install`, `defer_days` (0–365), `cli_min_version`, and
`agent_min_version`. Settings are returned under `settings.update` using the
standard response envelope.

| Method | Path | Behavior |
|--------|------|----------|
| GET | `/api/{api_version}/server/{admin_path}/updates` | Return current version, channel, staged version (`null` when absent), pending state, and nested update settings |
| PATCH | `/api/{api_version}/server/{admin_path}/updates` | Accept a partial `{ "update": { ... } }` policy and return the nested settings |
| POST | `/api/{api_version}/server/{admin_path}/updates/check` | Check the configured release channel and return current/latest/channel/update_available |
| POST | `/api/{api_version}/server/{admin_path}/updates/apply` | Requires `{"confirm":"UPDATE"}`; stages the verified release and requests a supervisor restart. Returns `409 NOT_ELEVATED` with the manual update command when the server lacks install privileges |
| POST | `/api/{api_version}/server/{admin_path}/updates/dismiss` | Accept `{"version":"x.y.z"}` and hide that version's banner for the current administrator |
| POST | `/api/{api_version}/server/{admin_path}/restart` | Requires `{"confirm":"RESTART"}` and asks the supervisor to restart the server |

The blocked-IP API supports list, create, detail, unblock, extension or
permanent conversion, batch unblock, export, and expired-entry purge at
`/api/{api_version}/server/{admin_path}/security/blocked-ips`. `GET
/api/{api_version}/server/{admin_path}/security/blocked-ips/{ip}` returns one
block; a CIDR path replaces `/` with `_`. Extension
accepts `{"extend":"24h"}` for durations from one minute through 365 days;
permanent conversion accepts `{"permanent":true}`. Batch unblock accepts
1–500 addresses or CIDRs and reports unknown entries in `not_found`. The
create action accepts a required `ip`, optional `reason` (default `manual`),
and optional `duration` from one minute through 365 days (`m`, `h`, or `d`);
omitting duration creates a permanent block. An active duplicate returns 409.
The `/export` route downloads CSV by default or JSON with `?format=json`.

The project keypair is managed through the authenticated server-rendered admin
page at `/server/{admin_path}/security/keypair`. CSRF-protected POST forms
generate, publish, rotate, export, import, and delete key material. Generate
requires the configured application name and security contact email. Sensitive
actions require a fresh administrator password, an exact typed confirmation,
and a 10–500 character reason; attempts are audited and durably rate-limited.
Rotation re-encrypts retained PGP report bodies and commits the new fingerprint
in one database transaction before staged key files are activated. Import
validates the configured identity and presents an explicit override review on
mismatch. Keyserver submissions use durable retry state. The encrypted private
key, public key, and keyserver state are included in backups. The public key is
also available without authentication at `/.well-known/pgp-key.asc`; the
endpoint returns `404` when no public key is present.

| Method | Path | Access |
|--------|------|--------|
| GET | `https://YOUR_SERVER/api/v1/security/reports` | Owning user; administrators see all reports |
| GET | `https://YOUR_SERVER/api/v1/security/reports/{id}` | Owning user; administrators may read all reports |
| GET | `https://YOUR_SERVER/api/v1/security/statistics` | Server administrator |
| GET, PUT | `https://YOUR_SERVER/api/v1/security/config` | Administrator |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/locked-accounts` | Administrator Bearer token; list locked user and administrator accounts with `kind`, `id`, and `locked_until` |
| DELETE | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/locked-accounts/{kind}/{id}` | Administrator Bearer token; unlock a `user` or `admin` account |
| GET, POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/allowlist` | Administrator Bearer token; list entries or add an IP/CIDR with an optional description. Each `id` is unpadded base64url of the normalized CIDR; duplicate normalized CIDRs return `409 CONFLICT` |
| DELETE | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/allowlist/{id}` | Administrator Bearer token; decode and normalize the ID to remove the exact database entry. Configuration entries are read-only and return `409 CONFLICT` |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/security/allowlist/check/{ip}` | Administrator Bearer token; check an IPv4 or IPv6 address; return `allowlisted` and, when matched, `cidr` and `description` |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/logs` | Administrator Bearer token; list log files |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/logs/{type}` | Administrator Bearer token; read newest-first entries with `limit` (default 100, maximum 500), opaque `cursor`, literal-substring `q`, and optional UTC RFC 3339 `since`/`until` filters; response includes `entries` and `next_cursor` |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/logs/{type}/download` | Administrator Bearer token; download a log file |
| GET, PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/logs/settings` | Administrator Bearer token; read or partially update local log formats and optional remote syslog settings; updates validate all supplied keys, hot-reload, and audit changed key names only |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/logs/{type}/export` | Administrator Bearer token; filtered UTC time range, substring, and bounded line export as text, CEF, or NDJSON without changing stored lines |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/logs/security/fail2ban` | Administrator Bearer token; generate Fail2ban filter and jail text for an operator to install; the server never changes Fail2ban or firewall settings |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/logs/test-format` | Administrator Bearer token; render one synthetic sample in a supported format without writing a log or contacting a sink |
| PUT | `https://YOUR_SERVER/api/v1/server/{admin_path}/settings/database` | Administrator Bearer token; replace database connection settings for the next restart; secrets are write-only, omitted or empty secrets remain unchanged, and `null` clears them |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/settings/database/test` | Administrator Bearer token; test submitted database settings without saving, migrating, or creating a SQLite file |
| GET | `https://YOUR_SERVER/api/v1/audit/events` | Authenticated |
| GET | `https://YOUR_SERVER/api/v1/audit/status` | Administrator |
| PUT, PATCH | `https://YOUR_SERVER/api/v1/audit/config` | Administrator |
| POST | `https://YOUR_SERVER/api/v1/audit/cleanup` | Administrator |
| GET, PUT, PATCH | `https://YOUR_SERVER/api/v1/compliance/config` | Administrator |
| GET | `https://YOUR_SERVER/api/v1/compliance/modes` | Administrator |
| GET | `https://YOUR_SERVER/api/v1/compliance/preset` | Administrator |
| POST, PUT | `https://YOUR_SERVER/api/v1/compliance/mode` | Administrator |
| POST | `https://YOUR_SERVER/api/v1/compliance/check` | Administrator |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance` | Server administrator; returns enabled-standard control assessments. Server-enforced controls use `pass`, `partial`, or `fail`; operator-owned controls use `operator` and are excluded from scores. Assessments are not certification results |
| GET, PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/standards` | Server administrator; list the 11 supported standards or enable/disable one with `{"standard":"gdpr","enabled":true}`; changes persist in `server.d/privacy.yml` and are audited |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/report` | Server administrator; queue an immutable assessment snapshot, optionally limited to one enabled `standard`; returns `202` with a report ID |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/report/{report_id}` | Server administrator; returns `202` with `Retry-After` and no body while queued, then downloads the completed JSON snapshot as an attachment; unknown IDs return `404` |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches` | Server administrator; list breach records with `limit` from 1 to 100 |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches` | Server administrator; create a breach with UTC timestamps, severity, type, summary, description, `affected_data`, detection method, optional `affected_count` (defaults to 0), and optional containment notes |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}` | Server administrator; read one breach record |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}` | Server administrator; advance status or update containment, root-cause, and remediation notes (optional, at most 4,000 characters each) |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/investigate` | Server administrator; start the investigation |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/contain` | Server administrator; mark the breach contained |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/notify` | Server administrator; advance the breach to notification |
| POST | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/resolve` | Server administrator; resolve the breach and optionally submit `root_cause` and `remediation` notes |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/affected` | Server administrator; read the estimated count, affected categories, and queued/sent/failed notification aggregates without user identities |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/timeline` | Server administrator; read persisted lifecycle events |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/breaches/{breach_id}/report?authority=gdpr&format=json` | Server administrator; downloads an audited JSON or Markdown authority report for an enabled standard; `format` defaults to `json`, unsupported or disabled standards return `422 AUTHORITY_NOT_ENABLED` |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/compliance/audit` | Server administrator; read compliance audit events with `limit`, numeric offset-style `cursor`, `event_type`, `from`, and `to` filters |
| GET | `https://YOUR_SERVER/server/metrics/{prometheus,grafana,loki}` | Per-service bearer token; internal Prometheus, Grafana-compatible dashboard, or Loki delivery status |
| GET | `https://YOUR_SERVER/api/v1/server/metrics/{prometheus,grafana,loki}` | Per-service bearer token; versioned alias |
| GET | `https://YOUR_SERVER/api/metrics/{service}` | Per-service bearer token; unversioned API alias |
| GET | `https://YOUR_SERVER/metrics/{prometheus,grafana,loki}` | Per-service bearer token; optional root alias |
| GET | `https://YOUR_SERVER/api/v1/server/{admin_path}/metrics` | Server administrator; returns metrics settings and masks all service tokens as `xxxxx` |
| PATCH | `https://YOUR_SERVER/api/v1/server/{admin_path}/metrics` | Server administrator; updates `enabled`, `root.enabled`, `include_system`, `include_runtime`, `auth.allow_unauthenticated`, and supplied service tokens; each token must be `mtr_` plus 32 base62 characters, while an empty token rotates it; validation errors return `400 VALIDATION_FAILED` |

The Metrics page uses the same settings and posts a CSRF-protected form to
`/server/{admin_path}/metrics`. Tokens are encrypted in `secrets.yml`; the API
never returns their values. A token omitted from a PATCH remains unchanged.

## MCP

The canonical endpoint is `POST https://YOUR_SERVER/api/v1/server/mcp`; direct aliases are
`POST https://YOUR_SERVER/api/mcp` and `POST https://YOUR_SERVER/mcp`. Requests require a bearer token and the MCP
protocol headers. This implementation currently exposes a subset of the API
operation list as tools. See [MCP help](https://YOUR_SERVER/server/help/mcp)
for the current tool list and request format. Requests with an Origin must match
the server's own-origin set or an explicit CORS origin; a `*` CORS setting does
not allow arbitrary MCP origins.

The public `GET /api/v1/server/help/mcp` response includes its OpenAPI response
schema. The same public connection metadata, tool names and descriptions,
endpoint paths, and project-authored help are available through the read-only
GraphQL `mcpHelp` field.

## Documentation and compatibility routes

| Method | Path | Behavior |
|--------|------|----------|
| GET | `https://YOUR_SERVER/api/v1/server/swagger` | Generated OpenAPI JSON |
| GET | `https://YOUR_SERVER/api/swagger` | Unversioned OpenAPI JSON alias |
| GET | `https://YOUR_SERVER/server/docs/swagger` | Swagger UI |
| GET, POST | `https://YOUR_SERVER/api/v1/server/graphql` | Public read-only GraphQL API for the REST-equivalent health payload (including maintenance and self-healing state, dynamic checks, and 64-bit stats), MCP help, public security overview/policy/thanks, and visibility-filtered user profiles. Writes and non-public reads use REST |
| GET, POST | `https://YOUR_SERVER/api/graphql` | Unversioned GraphQL alias |
| GET | `https://YOUR_SERVER/server/docs/graphql` | GraphQL playground |
| GET, POST | `https://YOUR_SERVER/api/json` | Authenticated Jenkins discovery response; full Jenkins REST compatibility is incomplete |
| POST | `https://YOUR_SERVER/api/{api_version}/webhooks/{provider}` | Provider-signature verified webhook; requires `Content-Type: application/json`, caps bodies at 1 MiB (`413`), derives `sha256:` plus the raw-body SHA-256 when the provider delivery id is missing, returns `200` for a duplicate, `202` when queued, `503` with `Retry-After` when storage or queueing fails, `415` for other media types, and an empty `401` for failed verification |

The OpenAPI document is served as JSON; there is no YAML endpoint. Individual
operations can declare other request media types, including multipart avatar
uploads and the browser Reporting API.
The served OpenAPI 3 document resolves `servers[0].url` from the validated
request origin and configured base path on each request; it is not shared-cache
eligible. MCP tool input schemas are derived from the same generated operation
document. The generated OpenAPI document contains no `x-schema-incomplete`
markers, but that does not prove every request schema matches a complete field
contract. The profile update accepts `display_name`, `bio`, `location`,
`website`, and `timezone`; an unknown field returns `400`, an invalid value
returns `422`, and `email` returns `422` because email changes use the
verification flow. Fully specified route contracts are represented by
field-level request schemas; the generator marks a request body as incomplete
when a route has no schema.

## Error and response formats

Native API success responses use `{ "ok": true, "data": ... }`. A response
described below as a payload is the `data` value inside that envelope. A `204`
response has no body or envelope. Health endpoints return the bare health
object; third-party compatibility endpoints return the target protocol's
native response; binary routes return their bytes and `Content-Type`; MCP
uses JSON-RPC 2.0; GraphQL uses its standard `{ "data": ... }` response map.

Native API errors use the canonical shape:

```json
{
  "ok": false,
  "error": "VALIDATION_FAILED",
  "message": "Validation failed",
  "details": { "field": "email", "rule": "format" }
}
```

`error` is a machine-readable `UPPER_SNAKE_CASE` code, and the HTTP status is
not repeated in the body. `message` is safe for end users and never contains
internal details. `details` is optional structured context; input values for
sensitive fields are redacted. GraphQL execution errors use the GraphQL
`errors` array with an `extensions.code` and HTTP `200`; errors before
execution retain the canonical error shape and their HTTP status. MCP uses its
JSON-RPC error object for parsed requests and the canonical error shape only
when a request cannot be parsed. Compatibility and binary responses follow
their route contracts.
