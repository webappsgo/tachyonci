## Project description

TachyonCI (CI/CD Application Server for Continuous Integration) is a complete CI/CD
platform delivered as a single static Go binary. It replaces Jenkins, GitHub
Actions, GitLab CI, CircleCI, Travis CI, and similar tools for teams and
individuals who want one deployable that runs existing CI/CD pipelines
unchanged, starts without hand-written configuration, and scales from a
laptop to a cluster of 1000+ build nodes.

The problem TachyonCI solves: current CI/CD tooling is fragmented (a different
product per platform), fragile (plugin dependency hell, breaking updates),
expensive (enterprise CI/CD billing), and a supply-chain risk (plugins and
third-party actions as an attack surface). TachyonCI's answer is one binary that
speaks every major CI/CD dialect natively, needs zero configuration to start,
has security scanning built in rather than bolted on, and is priced to run
for roughly $83/year.

## Project variables

project_name:  tachyonci
project_org:   webappsgo
# FROZEN — never edit after first run
internal_name: tachyonci
# FROZEN — never edit after first run
internal_org:  casapps
app_name:      TachyonCI
official_site: https://tachyonci.cc
repository:    https://github.com/webappsgo/tachyonci

## Business logic

### Product scope & non-goals

TachyonCI must:
- Run as a single static binary with no required external services (embedded
  database by default; external database is opt-in, and when present the
  database — not a config file — is the source of truth).
- Work with zero operator-supplied configuration on first run and never
  require CLI flags for normal operation; operators can manage supported
  settings from the web UI, and cluster nodes share consistent configuration.
- Be self-healing: automatic error recovery, graceful degradation, and
  resistance to misconfiguration are product requirements, not aspirational.
- Scale from a single laptop instance up to clusters of 1000+ build nodes
  without a different deployment model.
- Target an operating cost around $83/year for a reference small deployment
  (this is a design constraint on resource usage and defaults, not a billing
  feature).
- Meet stated performance targets at scale: sub-100ms (p99) API response,
  build start under 2 seconds, sub-50ms log-streaming latency, and support
  for thousands of concurrent WebSocket connections and tens of thousands of
  builds/day on larger clusters.

Component: agent

### Agent

- Purpose: collect host health and resource metrics from managed machines and
  report them to TachyonCI for owner-scoped monitoring.
- Direction: send (agent to server); the agent does not receive commands,
  configuration, or work assignments.
- Listens on: none; it initiates HTTPS requests to its configured TachyonCI
  server.
- agent_privileges: service-user
- placement: host
- Data sensitivity: hostnames, operating system and architecture, tags, peer
  IP addresses, uptime, and resource metrics are sensitive operational
  metadata. Agent tokens are authentication secrets and are never stored in
  plaintext on the server.
- External-service trust and failures: the agent trusts only its configured
  TachyonCI server over certificate-verified HTTPS. Unavailable servers,
  rejected requests, and invalid responses do not count as successful
  reports; bounded local buffering retains samples while offline and drops
  the oldest samples first when full.
- Threats and defenses: stolen or replayed tokens could submit forged metrics
  or exhaust reporting capacity. Scope each token to one owner and agent, store
  only its SHA-256 hash server-side, require TLS, validate and bound report
  payloads, and derive agent ownership from the token rather than request
  fields.
- Security exceptions: none. The agent has no remote command, shell, or
  configuration execution capability and does not require root privileges.

TachyonCI must NOT:
- Require a plugin system to add functionality — plugin-equivalent behavior
  is implemented natively in the binary, not loaded from external code.
- Require any config file to be hand-edited for normal operation.
- Aggregate or bill for users' own cloud/infrastructure costs — TachyonCI
  provides the base platform; a user's own cloud accounts are used and paid
  for directly by that user, with no bill aggregation by TachyonCI.

### Compatibility requirements

- **Jenkins**: must be 100% compatible with the Jenkins REST API (including
  the Blue Ocean API and `jenkins-cli.jar`-style CLI operations) and must
  parse existing Jenkins XML job configuration and Jenkinsfiles (declarative
  and scripted) unchanged. Jenkins plugin APIs must respond successfully
  (functionality implemented natively) rather than by loading real plugins,
  covering the functionality of the most common Jenkins plugins in use.
- **CI/CD format parity** — the following formats must run unchanged, at the
  compatibility level noted:
  - Jenkinsfile / Blue Ocean / multibranch pipelines — 100%
  - GitHub Actions (`.github/workflows/*.yml`, all action types, matrix
    builds, secrets/variables) — 100%
  - GitLab CI (`.gitlab-ci.yml`, includes, extends/anchors, DAG pipelines) —
    100%
  - Travis CI (`.travis.yml`, build matrices, stages) — 100%
  - CircleCI (`.circleci/config.yml`, workflows, orbs) — 99%
  - Azure Pipelines (multi-stage, templates) — 99%
  - Bitbucket Pipelines (pipes) — 90%
  - Drone CI, Buildkite — 95% · Tekton, Woodpecker — 90% · CodeFresh — 85%
  - If a repository has none of the above, TachyonCI must be able to
    auto-generate a pipeline from project detection.
- **Cloud providers** — must support provisioning/destroying build capacity
  on AWS, Google Cloud, Azure, and Oracle Cloud, plus on-demand hourly/burst
  providers (Vultr, Hetzner Cloud, DigitalOcean, Linode). Provisioned
  instances must never sit idle — they are destroyed as soon as a build
  completes or times out.
- **Compliance standards** — must support operating under HIPAA, SOX,
  PCI-DSS, GDPR, FedRAMP, and ISO 27001, including each standard's audit-log
  retention expectations (HIPAA 6 years, SOX 7 years, PCI-DSS 1 year access
  logging) and GDPR rights (data minimization, right to deletion, data
  portability).

### Roles & permissions

- **Administrator** — manages server configuration, nodes, and settings
  only. Cannot create builds and cannot access other users' data. Default
  username `steward` (changeable); `administrator` is reserved. The primary
  server administrator is created through first-run setup; regular-user
  registration never grants server-administrator access.
- **Regular user** — creates and manages their own projects, runs builds,
  manages their own infrastructure connections (cloud accounts, private
  servers, storage, optional databases), and can only see their own
  projects, logs, and metrics.
- **Service account** — API-only access with limited, token-scoped
  permissions and a full audit trail; not a human login.
- Regular-user access is owner-scoped; regular-user roles do not grant
  server-administrator access. Server-administrator roles follow AI.md PART 17.

### Multi-tenancy & trust boundaries

- **Project isolation** — a user must never be able to see another user's
  projects, credentials, workspaces, or build queues.
- **Build isolation** — each build runs in its own container/VM with network
  isolation and no storage shared with other users' builds; environments are
  clean per build.
- **Resource isolation** — per-user quotas and fair scheduling are required;
  no user's workload may starve another's.
- **Data isolation** — per-user encryption keys, no cross-user queries, and
  independent backup/retention per user.
- **Secrets are untrusted once outside their vault** — credentials and
  secrets must never appear in logs or build artifacts, must be injected
  just-in-time, and must be cleaned up automatically after use.
- **User-supplied infrastructure is trusted only for that user** — cloud
  credentials, private servers, and storage a user connects to TachyonCI are
  used exclusively for that user's builds and are never accessible to other
  tenants or to TachyonCI operators outside the scope the user granted.
- Every build's output must be verifiable: binaries are signed, dependencies
  get an SBOM, and every build is scanned for vulnerabilities, secrets, and
  license issues by default (with a configurable block-on-critical policy).

### Spending & budget controls

- Users set their own monthly and per-provider spending limits for
  cloud/hourly infrastructure they connect; TachyonCI must check budget before
  provisioning and must offer an emergency "destroy all hourly instances"
  control. Because provider billing APIs lag in real time, budget
  enforcement is explicitly best-effort, not a hard guarantee, and this
  limitation must be disclosed to the user.

### Data model & sensitivity

- Users own projects, pipeline definitions, builds, logs, artifacts, infrastructure connections, credentials, budgets, and notification settings. Administrators own server configuration and node/server settings; they do not own or browse user project data.
- Account identifiers, password hashes, session records, API tokens, provider credentials, private keys, pipeline contents, source metadata, build logs, artifacts, security scan results, audit records, and per-user encryption keys are sensitive. Provider spend limits and usage data are private to the user who connected that provider.
- Secrets are injected only for the owning user's build, are never emitted in logs or artifacts, and are removed after use. Build workspaces and queues are isolated between users.
- Build outputs are signed, accompanied by an SBOM, and scanned for vulnerabilities, secrets, and license issues by default.

### Trust boundaries & external services

- Repository content, pipeline files, build scripts, dependencies, webhook payloads, and build outputs are untrusted input, including when supplied by a user's own repository.
- Each user's cloud accounts, private servers, storage, and optional databases are trusted only for that user's builds. Their credentials and resulting resources are not shared with other users or used outside the scope the user granted.
- Git hosting and CI compatibility protocols, cloud APIs, hourly compute providers, user-supplied servers, and user-supplied storage are external dependencies. Their outages or rejected requests must not be reported as successful operations or weaken user/data isolation. Capacity provisioning must not proceed when provider authorization or the budget pre-check fails; a provider's delayed billing data means budget enforcement remains best-effort as stated above.
- TachyonCI does not aggregate or bill users for their infrastructure charges. Users pay their providers directly.

### Threat model & abuse cases

- **Assets:** user credentials and secrets; source and pipeline content; build workspaces, logs, and artifacts; provider accounts and spending; user identity and project ownership; audit evidence; server and cluster availability.
- **Attacker inputs:** anonymous HTTP/API traffic, authenticated users, repository and dependency contents, webhooks, pipeline scripts, artifacts, and responses from external providers.
- **Attacker goals:** read another user's projects or secrets, execute code outside an isolated build, steal credentials from logs/artifacts, tamper with build results, consume another user's quota, exhaust shared capacity, or evade required scans and audit records.
- **Required defenses:** strict per-user authorization and encryption boundaries; clean isolated build environments; just-in-time secret injection and cleanup; safe handling of untrusted files and scripts; resource quotas and fair scheduling; authenticated and validated webhooks; signed outputs, SBOMs, default vulnerability/secret/license scanning; immutable audit trails; and fail-closed authorization and provisioning checks. An external provider failure is surfaced as a failed or degraded operation, never as a success.

### Security decisions & exceptions

- There are no intentionally weaker authentication, authorization, transport, build-isolation, secret-handling, or abuse-control modes. Compatibility with an existing CI/CD format does not grant its pipeline access to another user's resources or relax build isolation.
- Regular-user and administrator accounts share rolling login lockout thresholds: five failed logins in 15 minutes lock the account for 15 minutes, ten in one hour lock it for one hour, and fifteen in 24 hours lock it until an administrator unlocks the account or its password is reset. A successful login clears that account's failure history and lockout state. IP-based controls remain separate and protect requests across accounts.
- Spending limits are explicitly best-effort because provider billing APIs can lag. This is a documented limitation, not a guarantee that a limit cannot be exceeded.
- SAML service-provider support uses `github.com/supatype/saml` v0.7.0, a maintained fork of `crewjam/saml` based on upstream commit `3465403`. It carries the namespace-binding and assertion-validation fixes for GO-2026-6909, plus updated `goxmldsig` v1.6.1 and replay-cache support. This replaces the vulnerable upstream `crewjam/saml` module; review the Go vulnerability database findings for the exact pinned dependency graph before release.

### API routes

These are TachyonCI product routes beyond the common server routes defined by AI.md. User-owned resources require the owning user's authentication; server-wide administration routes require a server administrator. Requests and responses use the canonical API envelopes defined by AI.md. The `Permission` column is `-` when the AI.md PART 34 method mapping applies; an explicit value names a route-specific permission exception.

| Method | Path | Auth | Purpose and request/response summary | Permission | GraphQL field |
|---|---|---|---|---|---|
| GET, POST | `/api/{api_version}/projects` | User | List the caller's projects; create a project from repository/source and project settings. | - | - (Authenticated) |
| GET, PATCH, DELETE | `/api/{api_version}/projects/{project_id}` | Owning user | Read, update, or delete one owned project, including its owner-scoped artifact storage connection. | - | - (Authenticated) |
| GET | `/api/{api_version}/projects/{project_id}/pipelines` | Owning user | List detected or configured pipelines and their source format. | - | - (Authenticated) |
| GET | `/api/{api_version}/projects/{project_id}/pipelines/{pipeline_id}` | Owning user | Read a pipeline definition and its validation/detection result. | - | - (Authenticated) |
| GET, POST | `/api/{api_version}/projects/{project_id}/builds` | Owning user | List builds or trigger a build with revision, ref, and permitted inputs; return the build record. | - | - (Authenticated) |
| GET | `/api/{api_version}/builds/{build_id}` | Owning user | Read build state, timing, status, and scan summary. | - | - (Authenticated) |
| POST | `/api/{api_version}/builds/{build_id}/cancel` | Owning user | Cancel an active build and return its resulting state. | - | - |
| GET | `/api/{api_version}/builds/{build_id}/logs` | Owning user | Read or stream the build's logs. | - | - (Authenticated) |
| GET | `/api/{api_version}/builds/{build_id}/artifacts` | Owning user | List signed build artifacts and their metadata. | - | - (Authenticated) |
| GET | `/api/{api_version}/builds/{build_id}/artifacts/{artifact_id}` | Owning user | Download an owned build artifact with safe content headers. | - | - (Authenticated) |
| GET, POST | `/api/{api_version}/infrastructure/connections` | User | List or add the caller's cloud, private-server, or storage connection; secrets are write-only. | - | - (Authenticated) |
| GET, PATCH, DELETE | `/api/{api_version}/infrastructure/connections/{connection_id}` | Owning user | Read safe connection metadata, update, or revoke one owned connection. | - | - (Authenticated) |
| GET, PUT | `/api/{api_version}/budgets` | User | Read or set the caller's monthly and per-provider spending limits. | - | - (Authenticated) |
| POST | `/api/{api_version}/infrastructure/hourly-instances/destroy-all` | User | Emergency destruction of the caller's hourly/burst instances; returns per-instance outcomes. | - | - |
| GET | `/api/{api_version}/security/reports` | Owning user | List security scan reports for the caller's builds. | - | - (Authenticated) |
| GET | `/api/{api_version}/security/reports/{report_id}` | Owning user | Read one scan report belonging to the caller's build. | - | - (Authenticated) |
| POST | `/api/{api_version}/webhooks/{provider}` | Provider signature | Accept a provider-signed event and enqueue the associated user's build without exposing credentials. | - | - |
| GET, PATCH | `/api/{api_version}/users/settings/privacy` | User | Read or partially update the caller's flat privacy settings: profile visibility and the email-on-public-profile opt-in. | - | - (Authenticated) |
| GET, PATCH | `/api/{api_version}/users/settings/appearance` | User | Read or partially update the caller's flat appearance settings. | - | - (Authenticated) |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/web` | Server administrator | Read or update CORS, privacy-signal handling, and public report rate limits. | - | - (Authenticated) |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/web/robots` | Server administrator | Read or update crawler allow and deny paths; include the generated robots.txt preview. | - | - (Authenticated) |
| GET | `/api/{api_version}/server/{admin_path}/web/robots/preview` | Server administrator | Read the generated robots.txt document. | - | - (Authenticated) |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/web/security` | Server administrator | Read or update the RFC 9116 contact projection and expiry for security.txt; generated report-form contacts are read-only. | - | - (Authenticated) |
| GET | `/api/{api_version}/server/{admin_path}/web/security/preview` | Server administrator | Read the generated security.txt document. | - | - (Authenticated) |
| GET | `/api/{api_version}/server/{admin_path}/nodes` | Server administrator | List registered server nodes and their health. | - | - (Authenticated) |
| GET | `/api/{api_version}/server/{admin_path}/nodes/{node_id}` | Server administrator | Read one server node and its latest heartbeat data. | - | - (Authenticated) |
| POST | `/api/{api_version}/server/{admin_path}/nodes/join` | One-use hostname-bound node token or cluster API key | Join a server node to its cluster. | - | - |
| POST | `/api/{api_version}/server/{admin_path}/nodes/tokens` | Server administrator | Generate a hostname-bound one-use node registration token. | - | - |
| POST | `/api/{api_version}/nodes/{node_id}/heartbeat` | Node credential | Submit node health and capacity. | - | - |
| POST | `/api/{api_version}/server/{admin_path}/nodes/{node_id}/drain` | Server administrator | Drain the cluster node identified by `srv_nodes.id` from new work. | - | - |
| POST | `/api/{api_version}/server/{admin_path}/nodes/leave` | Server administrator | Remove this server node from the cluster. | - | - |
| GET, POST | `/api/{api_version}/server/{admin_path}/backup` | Server administrator | List safe archive metadata or create and verify a full backup; an optional password is write-only. | - | - (Authenticated) |
| GET, PATCH | `/api/{api_version}/server/{admin_path}/backup/settings` | Server administrator | Read or partially update scheduled-backup enablement, hourly incremental enablement, retention policy, and import limits. | - | - (Authenticated) |
| GET, DELETE | `/api/{api_version}/server/{admin_path}/backup/{id}` | Server administrator | Read metadata or delete an archive; deletion is refused when an incremental depends on it. | - | - (Authenticated) |
| GET | `/api/{api_version}/server/{admin_path}/backup/{id}/download` | Server administrator | Download an archive as an attachment. | - | - (Authenticated) |
| POST | `/api/{api_version}/server/{admin_path}/backup/test` | Server administrator | Verify an existing archive's checksum, manifest, and encryption using its filename and optional password. | - | - |
| POST | `/api/{api_version}/server/{admin_path}/backup/restore` | Server administrator | Verify and restore an archive, then restart through the supervisor; requires the backup password when encrypted and typed filename confirmation. | - | - |
| GET | `/api/{api_version}/security/reports` | Owning user | List the caller's security scan reports. | - | - (Authenticated) |
| GET | `/api/{api_version}/security/reports/{report_id}` | Owning user | Read one owned security report. | - | - (Authenticated) |
| GET, PUT | `/api/{api_version}/security/config` | Server administrator | Read or update scanning configuration. | - | - (Authenticated) |
| GET | `/api/{api_version}/security/statistics` | Server administrator | Read aggregate scan statistics. | - | - (Authenticated) |
| GET, POST | `/api/{api_version}/notifications` | User | List or create the caller's notification integrations. | - | - (Authenticated) |
| GET, PUT, PATCH, DELETE | `/api/{api_version}/notifications/{notification_id}` | Owning user | Read, update, or remove one notification integration. | - | - (Authenticated) |
| POST | `/api/{api_version}/notifications/{notification_id}/test` | Owning user | Send a test notification. | - | - |
| GET | `/api/{api_version}/notifications/types` | User | List supported notification channels. | - | - (Authenticated) |
| GET | `/api/{api_version}/notifications/events` | User | List supported notification event types. | - | - (Authenticated) |
| GET, POST | `/api/{api_version}/credentials/user` | User | List or create the caller's encrypted credentials. | - | - (Authenticated) |
| GET, PUT, PATCH, DELETE | `/api/{api_version}/credentials/user/{credential_id}` | Owning user | Read safe metadata, update, or remove one user credential. Secret values are write-only. | - | - (Authenticated) |
| GET, PUT, PATCH, DELETE | `/api/{api_version}/credentials/project/{project_id}/{credential_id}` | Owning user | Read safe metadata, update, or remove one project credential. Secret values are write-only. | - | - (Authenticated) |
| GET | `/api/{api_version}/audit/events` | User | Query the caller's audit events. | - | - (Authenticated) |
| GET | `/api/{api_version}/audit/status` | Server administrator | Read audit subsystem status. | - | - (Authenticated) |
| GET, PUT, PATCH | `/api/{api_version}/audit/config` | Server administrator | Read or update audit retention configuration. | - | - (Authenticated) |
| POST | `/api/{api_version}/audit/cleanup` | Server administrator | Run audit retention cleanup. | - | - |
| GET, POST | `/api/json` | Jenkins-compatible client authentication | Serve the Jenkins-compatible API discovery resource. | - | - (Authenticated) |
| GET, PUT, PATCH | `/api/{api_version}/compliance/config` | Server administrator | Read or update compliance configuration. | - | - (Authenticated) |
| GET | `/api/{api_version}/compliance/modes` | Server administrator | List available compliance modes. | - | - (Authenticated) |
| POST, PUT | `/api/{api_version}/compliance/mode` | Server administrator | Set the active compliance mode. | - | - |
| GET | `/api/{api_version}/compliance/preset` | Server administrator | Read the active compliance preset. | - | - (Authenticated) |
| POST | `/api/{api_version}/compliance/check` | Server administrator | Run a compliance check. | - | - |
| POST | `/users/settings` | User session + CSRF | Submit the account settings page as a standard HTML form when JavaScript is unavailable. | - | - |
| GET, POST | `/users/security` | User session; POST requires CSRF | Review account security and change the password with a standard HTML form. | - | - (Authenticated) |
| GET | `/users/security/sessions` | User session | Review the signed-in user's active sessions. | - | - (Authenticated) |
| POST | `/users/security/sessions/{session_id}/revoke` | User session + CSRF | Revoke one eligible session from a standard HTML form. | - | - |
### Page routes

These are TachyonCI product pages and their HTML form actions beyond the common template routes in AI.md. Session-authenticated mutations use CSRF-protected `POST` forms; the deletion-status capability URL uses its scoped capability for status reads and refreshes. JavaScript-enhanced APIs are documented separately above.

| Path | Method | Description | Paired API route |
|---|---|---|---|
| `/users/tokens` | GET | List the signed-in user's token metadata. | N/A |
| `/users/tokens` | POST | Create or revoke the signed-in user's API token through the HTML form. | `POST /api/{api_version}/users/tokens`; `DELETE /api/{api_version}/users/tokens/{token_id}` |
| `/users/infrastructure` | GET | List the user's infrastructure connections and show the connection form. | N/A |
| `/users/infrastructure` | POST | Add, update, or revoke the user's infrastructure connection. | `POST /api/{api_version}/infrastructure/connections`; `PATCH /api/{api_version}/infrastructure/connections/{connection_id}`; `DELETE /api/{api_version}/infrastructure/connections/{connection_id}` |
| `/users/budgets` | GET | Show the user's spending budgets. | N/A |
| `/users/budgets` | POST | Save the user's spending budgets. | `PUT /api/{api_version}/budgets` |
| `/projects` | GET | List the signed-in user's projects. | N/A |
| `/projects` | POST | Create a project for the signed-in user. | `POST /api/{api_version}/projects` |
| `/projects/{project_id}` | GET | Show an owned project and its settings. | N/A |
| `/projects/{project_id}` | POST | Update an owned project or its credentials. | `PATCH /api/{api_version}/projects/{project_id}` |
| `/builds/{build_id}` | GET | Show an owned build and its logs and artifacts. | N/A |
| `/builds/{build_id}` | POST | Cancel an owned active build. | `POST /api/{api_version}/builds/{build_id}/cancel` |
| `/users/{username}` | GET | Show the public profile allowed by the owner's visibility settings. | N/A |
| `/users/security` | GET | Show account security status. | N/A |
| `/users/security/password` | GET | Open the signed-in user's password-change form through the account-security page. | `POST /api/{api_version}/users/security/password` |
| `/users/security` | POST | Change the account password through a CSRF-protected HTML form. | `POST /api/{api_version}/users/security/password` |
| `/users/security/2fa/start` | POST | Start authenticator setup from the signed-in user's CSRF-protected form and render the pending QR code and secret. | `POST /api/{api_version}/users/security/2fa/start` |
| `/users/security/2fa/verify` | POST | Verify the pending authenticator code from the signed-in user's CSRF-protected form and render one-time recovery keys. | `POST /api/{api_version}/users/security/2fa/verify` |
| `/users/security/2fa/disable` | POST | Disable authenticator setup with the current password and exactly one authenticator code or recovery key from a CSRF-protected form. | `POST /api/{api_version}/users/security/2fa/disable` |
| `/users/security/recovery` | GET | Show recovery-key status. | N/A |
| `/users/security/recovery/regenerate` | POST | Regenerate recovery keys and display them once. | `POST /api/{api_version}/users/security/recovery/regenerate` |
| `/users/security/recovery-keys/ack` | POST | Acknowledge saving pending recovery keys. | `POST /api/{api_version}/users/security/recovery-keys/ack` |
| `/users/security/sessions` | GET | List the signed-in user's active sessions. | N/A |
| `/users/security/sessions/{session_id}/revoke` | POST | Revoke an eligible session. | `DELETE /api/{api_version}/users/security/sessions/{session_id}` |
| `/users/security/passkeys` | GET | List passkeys and show registration controls. | N/A |
| `/users/security/passkeys` | POST | Revoke a passkey through a CSRF-protected HTML form. | `DELETE /api/{api_version}/users/security/passkeys/{passkey_id}` |
| `/users/security/passkeys/registration/start` | POST | Start the browser's WebAuthn registration ceremony through the session-authenticated, CSRF-protected web route. | `POST /api/{api_version}/users/security/passkeys/registration/start` |
| `/users/security/passkeys/registration/complete` | POST | Complete the browser's WebAuthn registration ceremony through the session-authenticated, CSRF-protected web route. | `POST /api/{api_version}/users/security/passkeys/registration/complete` |
| `/users/settings` | GET | Show the caller's account settings. | N/A |
| `/users/settings` | POST | Save the caller's account settings. | `PATCH /api/{api_version}/users/settings` |
| `/users/settings/privacy` | GET | Show the caller's privacy settings. | N/A |
| `/users/settings/privacy` | POST | Save profile visibility and the email-on-profile opt-in with CSRF protection. | `PATCH /api/{api_version}/users/settings/privacy` |
| `/users/settings/appearance` | GET | Show the caller's appearance settings. | N/A |
| `/users/settings/appearance` | POST | Save appearance settings with CSRF protection. | `PATCH /api/{api_version}/users/settings/appearance` |
| `/users/settings/email` | GET | Show account and notification email settings. | N/A |
| `/users/settings/email/account` | POST | Change the account email after password verification. | N/A |
| `/users/settings/email/notification` | POST | Add or update the notification email. | `PATCH /api/{api_version}/users/settings` |
| `/users/settings/email/notification/remove` | POST | Remove the notification email. | `PATCH /api/{api_version}/users/settings` |
| `/users/settings/email/use-account` | POST | Use the account email for notifications. | `PATCH /api/{api_version}/users/settings` |
| `/users/consents` | GET | Review consent records and privacy controls. | N/A |
| `/users/consents` | POST | Save privacy consent choices. | `PATCH /api/{api_version}/users/consents` |
| `/users/consents/import` | POST | Import a consent archive after validation. | `POST /api/{api_version}/users/consents/import` |
| `/users/notifications` | GET | View the signed-in user's notifications. | N/A |
| `/users/notifications/read-all` | POST | Mark all notifications as read. | `POST /api/{api_version}/users/notifications/read-all` |
| `/users/notifications/clear` | POST | Clear the user's notification center. | `DELETE /api/{api_version}/users/notifications` |
| `/users/notifications/{notification_id}/read` | POST | Mark one owned notification as read. | `POST /api/{api_version}/users/notifications/{notification_id}/read` |
| `/users/settings/notifications` | GET | Show notification delivery preferences. | N/A |
| `/users/settings/notifications` | POST | Save notification delivery preferences. | `PATCH /api/{api_version}/users/notifications/preferences` |
| `/users/data/export` | GET | Show personal-data export request status and controls. | N/A |
| `/users/data/export` | POST | Queue an export of the signed-in user's data. | `POST /api/{api_version}/users/data/export` |
| `/users/data/export/{id}` | GET | Download a ready export owned by the signed-in user. | `GET /api/{api_version}/users/data/export/{export_id}` |
| `/users/data/delete` | GET | Show account-deletion controls and request status. | N/A |
| `/users/data/delete` | POST | Request account deletion. | `POST /api/{api_version}/users/data/delete` |
| `/users/data/delete/{request_id}/cancel` | POST | Cancel the signed-in user's pending deletion request. | `POST /api/{api_version}/users/data/delete/{request_id}/cancel` |
| `/users/data/requests/{request_id}` | GET | Show an owned data-request status. | `GET /api/{api_version}/users/data/requests/{request_id}` |
| `/users/data/requests/{request_id}/status` | GET | Read deletion status through its capability URL. | N/A |
| `/users/data/requests/{request_id}/status` | POST | Refresh deletion status through its capability URL form. | N/A |
| `/users/agents` | GET | List the signed-in user's agents. | N/A |
| `/users/agents` | POST | Add or remove an owned agent. | `POST /api/{api_version}/users/agents/register` |

Compatibility interfaces are additional to these native routes: Jenkins REST and Blue Ocean resources, Jenkins crumb and CLI operations; GitHub Actions, GitLab CI, Travis CI, CircleCI, Azure Pipelines, Bitbucket Pipelines, Drone, Buildkite, Tekton, Woodpecker, and CodeFresh pipeline formats; and the provider-specific webhook event routes required to trigger those pipelines. Each protocol must preserve the compatibility level stated above while enforcing the same user ownership, build isolation, and secret boundaries.

### Homepage

- title: TachyonCI
- description: CI/CD Application Server for Continuous Integration
- sections:
  - id: explore
    title: Explore TachyonCI
    items:
      - id: about
        label: About TachyonCI
        description: Learn about TachyonCI and the CI/CD workflows it supports.
        url: /server/about
      - id: help
        label: Help and documentation
        description: Find setup guidance, API documentation, and operator help.
        url: /server/help

### UI components

| Name | Block and elements | Variants and states |
|---|---|---|
| Help installation guide | `.install-card`, `.install-steps` | Static browser-family steps; the card is hidden in standalone display mode; its install action starts hidden and appears only after `beforeinstallprompt`. |
| Cookie preference dialog | `.cookie-preferences-dialog`, `.manage-preferences` | Native dialog opened by the consent banner when JavaScript is available; the privacy page renders the same preference form for no-JavaScript use. |
| Brand mark | `.logo-img` | The configured site logo displayed within the shared brand link. |
| Admin header action | `.admin-header-action-form` | The signed-in administrator's CSRF-protected sign-out form, aligned as the trailing header action. |
| Email template editor | `.email-template-editor`, `.email-template-highlight`, `.email-template-token`, `.email-template-suggestions`, `.email-template-variable`, `.email-template-preview` | The source textarea overlays an accessible highlighted preview; variable suggestions are keyboard-operable and the live sample preview remains available without JavaScript. |
| Notification center | `.notification-list`, `.notification-item`, `.unread` | Presents owned notifications as a responsive list and marks unread entries with a visible state. |
| Security credential lists | `.passkey-list`, `.recovery-codes`, `.session-list`, `.totp-qr` | Presents passkeys, one-time recovery codes, active sessions, and authenticator enrollment QR codes. |
| External identity providers | `.provider-list` | Lists enabled external sign-in providers as keyboard-accessible actions. |
| Help project details | `.markdown-content` | Presents the sanitized project documentation returned by the help page. |
| Admin logs | `.log-entries`, `.pagination` | Shows recent log records and native link-based pagination. |
| Profile dropdown | `.profile-dropdown-heading` | Identifies the signed-in account above profile navigation and account actions. |
| CAPTCHA provider widgets | `.g-recaptcha`, `.h-captcha` | Vendor-owned challenge widgets are constrained to the available form width; provider scripts render their own controls. |
| Admin shell | `.admin-layout`, `.admin-content`, `.admin-sidebar`, `.admin-nav`, `.admin-nav-item`, `.admin-nav-checkbox`, `.admin-nav-toggle-label`, `.admin-nav-scrim`, `.admin-brand` | Responsive administrator navigation with an accessible checkbox-controlled mobile drawer and current-page state. |
| Contact review | `.contact-review-overlay`, `.contact-review-card`, `.contact-review-email` | Shows the submitted contact message for explicit review before delivery; content remains bounded and long addresses wrap. |
| Copy feedback | `.copy-status` | Announces the result of copying a sensitive generated value without exposing it in the status message. |
| Footer content groups | `.footer-links`, `.footer-branding`, `.footer-meta` | Organizes public navigation, site attribution, and server/build metadata within the shared footer. |
| Input group | `.input-group`, `.input-group-input` | Keeps a related field and its action together, wrapping on narrow screens. |
| Modal dialog | `.modal`, `.modal-header`, `.modal-title`, `.modal-body`, `.modal-actions` | Native `<dialog>` with form-based close, cancel, and confirm controls; JavaScript only opens the dialog and optionally closes it on backdrop activation. |
| Reset popover | `.reset-popover` | Native popover containing a confirmed reset or token-rotation form, with a visible backdrop and bounded mobile width. |
| Selectable value | `.selectable-value` | Allows a user to select the complete displayed value for copying. |
| Toast content | `.toast-content`, `.toast-title`, `.toast-message` | Groups a toast's optional title and message while preserving its status announcement semantics. |

### JavaScript features

| Feature | User action | Why HTML and CSS cannot do it | No-JavaScript behavior |
|---|---|---|---|
| WebAuthn passkey ceremonies | Sign in with a passkey, complete a second-factor challenge, register or revoke passkeys, and prove administrator or user identity for sensitive changes. | The browser must call `navigator.credentials.get()` or `navigator.credentials.create()` and return the resulting assertion or attestation to the server. | Password, TOTP, recovery-key, and server-rendered account forms remain available; passkey-only users receive the server-rendered recovery path. |
| Email template editing assistance | Edit an email subject or body, inspect highlighted variables and a sample message, and insert an available variable while editing. | Live syntax highlighting, cursor-aware suggestions, and an input-synchronized preview require access to the current editor selection and values. | The source fields, available variable list, and server-rendered sample preview remain available. |
| Owner-scoped notification live updates | A signed-in administrator or regular user receives notification events and unread counts, marks one item or all items read from the header, and follows an item's related link. | The client uses the authenticated, owner-scoped notification WebSocket for live events and read acknowledgements. | The server-rendered notification dropdown and CSRF-protected read forms remain fully usable without JavaScript. |
