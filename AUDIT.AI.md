# Project Audit

Started: 2026-12-01
Last reviewed: 2026-12-22
Spec version: AI.md, 75,431 lines, SHA-256 `2650f79efb2914b146919e3c72e3e24a2628a89e9fb1ea516535ccc0c3872aa6`

## Issues Found

Current-session verification on 2026-12-22: after adding provider-scoped
encrypted inbound webhook secrets, Forgejo signature verification, and local
`app_secrets` preservation during self-removal, the wrapped full `make test
DOCKER_TIMEOUT=7200` gate passed at 60.5% coverage; the wrapped full
`golangci-lint run --timeout=15m ./...` passed with zero issues; `make build
DOCKER_TIMEOUT=7200` passed all eight server targets and local server, CLI,
and agent builds; the wrapped SSR, no-JavaScript and browser E2E suite passed;
`make release DOCKER_TIMEOUT=7200` completed all release targets with SBOM and
checksums; `make docker DOCKER_TIMEOUT=7200` completed production, development,
and AIO image health checks; and the strict Python 3.14 MkDocs build passed.
Release SBOM generation warned that license metadata
was unavailable for `github.com/tinylib/msgp` and the Go standard library.
These checks do not complete the open feature and parity findings below.

- [x] OpenAPI generation derived its operations from AI.md and IDEA.md rather
  than code annotations implementing their route contract; it now generates
  OpenAPI from the code-owned operation catalog.
- [x] Build, test, and CI generator commands wrote API artifacts into the
  checkout; they now generate temporary candidates and compare snapshots.
- [ ] Field-level MCP/OpenAPI request-body contracts remain unverified. The
  committed snapshot has zero `x-schema-incomplete` markers, but marker absence
  does not establish parity with each route contract. AI.md PART 14 line 24099
  requires route inventory drift checks across router, OpenAPI, llms.txt and
  text serialization; review each generated request and response schema against
  the corresponding AI.md and IDEA.md contract.
- [x] MCP tool dispatch now re-enters the configured in-process request stack,
  preserving middleware before invoking the existing route handler.
- [x] GraphQL omitted the public security overview, policy, and researcher
  acknowledgment reads; schema, resolver, server callbacks, and snapshots now
  expose those reads. Candidate generation passes.
- [x] CLI, API, WebUI, and lifecycle restore flows consume the AI.md
  project-scoped backup password variables and carry the separately supplied
  scheduled password for encrypted restore.
- [ ] `RouteRegistry` is only partially adopted. Production initializes it
  and selected route families call `addRegisteredRoute`, but most routes still
  mount directly on `s.router`; production OpenAPI, llms.txt, MCP, and text
  serialization do not consume the registry's metadata methods. This violates
  AI.md PART 14's shared-route-source requirement and remains unfinished.
- [x] Dynamic public user profiles are included in sitemap output with weekly
  frequency and priority 0.6. `ListPublicProfileUsernames` selects active,
  non-admin accounts whose visibility is public; sitemap generation path-escapes
  each username and applies the configured robots allow/deny rules.
- [x] Cluster-version propagation is implemented. `ClusterHeartbeat` reports
  `config.Version()` and `config.CommitID()` every 30 seconds through
  `UpdateClusterHeartbeat`, which persists both fields on the node row; the
  admin node API/page expose the version, and the join handler rejects a
  mismatched version with `409 CONFLICT`.
- [x] The previously reported missing cluster join/bootstrap and leave
  handlers now exist in `src/server/cluster_nodes.go`; the bootstrap path
  encrypts the payload, validates shared credentials and TLS files, applies
  cluster configuration, records the node join, and schedules restart. Tests
  cover join lifecycle and bootstrap cryptography; primary-session validation
  remains required.
- [ ] Configuration writes and cluster sync remain incomplete in production.
  `persistEffectiveConfigKeys` is called by `SaveDatabaseSettings` and
  `SaveLogSettings`, but the other administrator/API settings save paths do
  not call it; shared-setting database synchronization is also absent from
  `src/config` (only cluster-leave generation writes `server.d/cluster.yml`).
  `docs/configuration.md` now states the required source-aware and sync
  contract and identifies this implementation gap. AI.md PART 5's
  Configuration Storage and Config Sync sections and PART 30 require these
  behaviors.
- [x] The admin `/agents/{name}` route now renders an owner-scoped detail
  page with persisted peer IP, heartbeat uptime, interval-based sample health,
  connected duration, tag/token/removal controls, and ordered `/report`
  sample ingestion.
- [x] Agent install commands now use the validated request origin, honor the
  configured or trusted request base path, return no guessed origin when
  resolution fails, and pipe the token to `--token-file -` rather than expose
  it in process arguments. The agent rejects `--token`, reads a bounded token
  line from stdin or a private owner-checked file, and saves enrollment tokens
  in owner-only `agent.yml`.

## Sync Required

- [x] `docs/development.md` described removed Makefile targets, stale output
  paths, and an outdated coverage status.
- [x] `README.md` documented a Makefile target forbidden by PART 26; it now
  lists only the supported build and test commands.
- [x] `docs/configuration.md` now includes the omitted PART 5 organization,
  custom-domain and custom-domain scheduler keys, including type-inferable
  defaults, meanings and restart requirements. The guide documents the
  required source-aware write and Cluster Mode synchronization contract and
  distinguishes the remaining implementation gap. AI.md PART 5's
  Configuration Key Reference and PART 30's configuration-guide contract.
- [x] `docs/agents.md` and `docs/index.md` now document the current agent
  setup/configuration and provide the required Quick Start and Features
  sections.
- [x] `docs/admin.md` described missing node pages after settings/detail routes
  were added; the page and API limitations are now documented.

## Completed

- `Makefile`: removed the extra `dev` target and moved test temporary files to
  the private project-scoped `runs` directory.
- `docs/development.md`: synchronized the target list, artifact paths, and
  fixed coverage threshold.
- `README.md` and `docs/development.md`: removed the unsupported `make dev`
  target and kept the published target lists aligned with PART 26.
- `docs/configuration.md`: added the required configuration guide sections,
  platform/container paths, precedence example, environment tables, terminal
  output preferences, cluster key groups, and current implementation limits.
- `src/config/config.go`: changed backup password override to the
  project-scoped environment variable specified by AI.md.
- `src/config/config_test.go`: added a regression test for backup password
  override precedence.
- `src/config/config.go`: branding updates now write to `server.d/branding.yml`,
  startup detects legacy branding in `server.yml`, and server config rewrites
  omit branding. SEO configuration now feeds shared page metadata, canonical
  links, social tags, fail-closed per-route robots metadata, noindex headers,
  and validated branding image assets. Legacy server SEO settings migrate to
  `server.d/branding.yml`. Route directives also honor the
  configured robots allow/deny rules, the head emits Twitter site attribution
  and JSON-LD WebSite data, and verified search-engine/service tags are
  validated before rendering. The verification editor, secure remote image
  fetching and cache, local image limits, sitemap limits/splitting, and
  contrast-adjusted theme/accent runtime CSS are now implemented. Dynamic
  sitemap entries, sitemap image locations, public feed items, and image
  upload/scaling remain open.
  Regression tests cover canonical writes, legacy detection, assets, and pages.
- `src/server/server.go` and `src/graphql/`: added the public GraphQL security
  read callbacks and server integration; generated GraphQL snapshots pass the
  temporary candidate comparison.
- `src/swagger/`: made the code-owned operation catalog the OpenAPI source and
  moved the embedded JSON snapshot to `openapi.json` as specified.
- Singular package directories and `src/server/metrics/` now match AI.md's
  naming rules; import aliases preserve existing call-site identifiers.
- `src/client/main.go`: made `--color` default to `auto` while preserving
  environment and config fallback when the flag is not explicitly supplied;
  client login success output now applies the configured TTY color and emoji
  preferences while JSON responses stay plain.

- [x] SQL Server is integrated into database creation and migrations. The
  `New` and `Migrate` switches select `MSSQLConnector`, whose migration path
  takes the session-owned `sp_getapplock`; remaining SQL Server conformance
  needs the environment-backed integration checks listed in TODO.AI.md.
