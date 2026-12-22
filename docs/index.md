# TachyonCI documentation

TachyonCI is a Go CI/CD application server under active development. These pages
describe the implementation in this repository; they distinguish available
routes and components from planned product capabilities.

## Start here

- [Install TachyonCI](installation.md) with the provided Docker Compose files or a
  locally built binary.
- Review [configuration](configuration.md) before exposing an instance.
- Use the [API reference](api.md) for the currently mounted HTTP routes.
- Read the [security notes](security.md) before running pipelines from
  untrusted repositories.

## Quick Start

Create a dedicated deployment directory outside the source checkout, download
the production Compose file there, start TachyonCI, and check its health route:

```bash
mkdir -p /path/to/tachyonci-deployment/volumes/config \
  /path/to/tachyonci-deployment/volumes/data
curl -q -LSsf -o /path/to/tachyonci-deployment/docker-compose.yml \
  https://raw.githubusercontent.com/webappsgo/tachyonci/main/docker/docker-compose.yml
docker compose -f /path/to/tachyonci-deployment/docker-compose.yml up -d
curl -q -LSsf http://172.17.0.1:64580/server/healthz
```

The Compose file binds the service to the Docker bridge and stores its
configuration and data under `volumes/` beside the Compose file. Replace
`/path/to/tachyonci-deployment` with a writable absolute path outside the
checkout. See the
[installation guide](installation.md) for binary, All-in-One, and service
installation options.

## Features

- Server-rendered public, user, and administrator pages with account security,
  preferences, and browser-based setup
- User-owned projects, builds, credentials, artifacts, and infrastructure
  connection metadata
- A container-based build executor with public HTTPS repository checkout and
  configured security scans
- Versioned REST APIs, generated OpenAPI, limited read-only GraphQL, and
  authenticated MCP tooling
- Companion client and build-node agent, plus administrator-controlled
  service, backup, update, security, and operational features
- Public discovery, webhooks, optional Tor/I2P endpoints, and an installable
  progressive web application

Parser coverage, provider provisioning, multi-user isolation, and several
security and operations workflows remain incomplete. See
[Current limitations](#current-limitations) for deployment constraints.

## Current application surface

The server exposes a public web shell, local and configured external sign-in,
user profile/security/preferences/help pages, user infrastructure and budget
pages, an admin dashboard and configuration sections, versioned API handlers,
health and readiness endpoints, Swagger UI, GraphQL, MCP, webhooks, and
Jenkins-shaped compatibility endpoints. It includes coordinated security
report intake and review. The browser shell has an installable PWA with
versioned static assets, offline fallback for eligible public pages, and an
update prompt only in installed apps. Browser tabs activate worker updates
without a prompt. Static installation instructions and the optional install
button appear only in the Help page. Several subsystems are
incomplete; consult the limitations below and the relevant reference pages
before relying on them.

## Current limitations

- The project is not yet a production-complete replacement for Jenkins or the
  other CI systems whose formats it parses.
- OpenAPI is generated from the route contract. GraphQL provides public,
  read-only health, security overview/policy/thanks, and visibility-filtered
  user-profile reads; writes and non-public reads use REST.
- Public abuse, DMCA, and privacy submissions use CAPTCHA, one-time form and
  review tokens, layered rate/content checks, and two-step confirmation. Delivery
  requires configured SMTP and sends one message to the selected contact role.
- Security reports are encrypted at rest and use the security report workflow;
  maintainer notification with per-admin PGP encryption remains incomplete.
- MCP tool routing covers only a subset of the API. Named token scopes filter
  tools and authorize operations; the complete shared API limiter and audit
  pipeline remain incomplete.
- Build isolation, multi-user isolation, workload fairness, provider
  provisioning, and several security controls remain incomplete.
- Shell completion, native service lifecycle commands, and backup and restore
  maintenance commands are implemented. Windows service accounts cannot
  install updates; an elevated manual update can replace the binary and
  coordinate the service stop and restart. Automatic recovery after an
  unhealthy Windows service start remains unavailable. See the [CLI](cli.md)
  and [service](services.md) references for platform support.
- The configured test gate requires at least 60% statement coverage; run
  `make test` for the current result.

## Documentation pages

- [Installation](installation.md)
- [Configuration](configuration.md)
- [API reference](api.md)
- [API quick reference](api-quickref.md)
- [CLI reference](cli.md)
- [Agent management](agents.md)
- [Admin panel](admin.md)
- [Security](security.md)
- [Integrations](integrations.md)
- [Service installers](services.md)
- [Development](development.md)
- [Translation guidance](translating.md)

The official site is [https://tachyonci.cc](https://tachyonci.cc).

## Links

- [Repository](https://github.com/webappsgo/tachyonci)
- [Official site](https://tachyonci.cc)
- Swagger UI route: `/server/docs/swagger`
- GraphiQL route: `/server/docs/graphql`

Runtime routes are shown as text because they refer to a TachyonCI instance,
not the documentation site.
