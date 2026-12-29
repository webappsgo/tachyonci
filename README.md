# TachyonCI

[![CI](https://github.com/webappsgo/tachyonci/actions/workflows/ci.yml/badge.svg)](https://github.com/webappsgo/tachyonci/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/webappsgo/tachyonci)](https://github.com/webappsgo/tachyonci/releases)
[![License](https://img.shields.io/badge/license-MIT%20source%20%7C%20GPL--3.0%20binaries-blue.svg)](LICENSE.md)
[![Docs](https://img.shields.io/badge/docs-repository-blue)](https://github.com/webappsgo/tachyonci/tree/main/docs)

## About

TachyonCI is an open-source CI/CD application server written in Go. The repository
contains a server-rendered web interface, a versioned REST API, a GraphQL
endpoint, pipeline parsers, build and node services, and supporting packages.
The project is actively under development; the feature list below describes
implemented code and does not imply complete compatibility with the systems
TachyonCI aims to support.

## Official Site

[https://tachyonci.cc](https://tachyonci.cc)

## Features

- Server-rendered home, health, account sign-in, preferences, help, legal, and
  security pages
- Installable PWA shell with build-stamped assets, public-page offline fallback,
  Help-page installation guidance, and update prompts for installed apps; an
  accepted update reloads on worker takeover or after a five-second fallback
- SQLite, PostgreSQL, MySQL/MariaDB, and MSSQL database drivers, plus remote
  libSQL/Turso for single-instance deployments
- User registration and login, named per-user `usr_` API tokens with one-time
  display, rotation, and scoped revocation, project CRUD, and build lifecycle
  API handlers
- Administrator user moderation includes disable/enable, role changes,
  session revocation, and audited soft deletion with a 30-day purge period
- First-run server administrator setup, separate administrator sessions and
  `adm_` tokens, administrator token management, TOTP, and WebAuthn passkeys
- Server-managed Tor v3 hidden services when Tor is available, and optional
  I2P eepsites through either a managed `i2pd` process or an external SAM bridge
- Configurable OIDC, LDAP, and SAML sign-in, with provider account linking and
  explicit account-onboarding and role-mapping flows
- Encrypted security-report intake and review, scheduled and manual backups,
  user-managed infrastructure connection metadata, and best-effort budgets
- Container executor and build queue, with local build-node management routes
- Parsers for several common CI configuration formats; parser support does not
  mean full runtime compatibility with those CI systems
- Credential encryption, notification configuration, security scan models and
  handlers, audit logging, compliance configuration, and metrics packages
- Versioned REST endpoints, Swagger UI, a generated OpenAPI endpoint, GraphQL
  endpoint, and authenticated Streamable HTTP MCP endpoint
- Companion `tachyonci-cli` commands for health, projects, builds,
  infrastructure, budgets, security, notifications, credentials, audit,
  compliance, account settings, and authenticated versioned API requests
- Docker image and Compose configurations, plus service installer scripts

## Production

### Docker

The Compose file publishes the application on the Docker bridge at
`172.17.0.1:64580`; place a reverse proxy in front if the service must be
reachable outside the local machine. Keep the Compose file and its runtime
volumes in a dedicated deployment directory outside the source checkout.

```bash
mkdir -p /path/to/tachyonci-deployment/volumes/config \
  /path/to/tachyonci-deployment/volumes/data
curl -q -LSsf -o /path/to/tachyonci-deployment/docker-compose.yml \
  https://raw.githubusercontent.com/webappsgo/tachyonci/main/docker/docker-compose.yml
docker compose -f /path/to/tachyonci-deployment/docker-compose.yml up -d
```

Replace `/path/to/tachyonci-deployment` with a writable absolute path outside
the checkout. The Compose file's relative `volumes/` mounts resolve beside it.

The Compose setup also starts Valkey. Configure `cache.type` as `valkey` or
`redis` to share request limits across server instances; if the cache becomes
unavailable, the server falls back to local counters and reports degraded
cache health. The application currently uses its configured SQLite database
by default. PostgreSQL, MySQL/MariaDB, and MSSQL are supported for shared remote
databases; libSQL/Turso is supported for single-instance deployments. Local
SQLite separates server state and user-owned records into `server.db` and
`users.db`. Review
[Configuration](https://github.com/webappsgo/tachyonci/tree/main/docs/configuration.md) before selecting an external database.

### Binary

Build debug binaries for the current platform and all eight release targets
with `make build`, or production binaries, a CycloneDX SBOM, and checksums
with `make release`.
Builds run in Docker using `casjaysdev/go:latest`. The platform targets are
Linux, macOS, Windows, and FreeBSD on amd64 and arm64. Build output stays
outside the checkout under `$PROJECT_TMP_DIR/go/bin/` or
`$PROJECT_TMP_DIR/go/release/`.

The server's build isolation requires Docker Engine with the `overlay2`
storage driver on an XFS filesystem mounted with `pquota`. At startup, TachyonCI
checks that a 1 MiB container writable-layer limit rejects a 2 MiB write with
`ENOSPC`. Builds remain unavailable when this check fails; configure the
required Docker storage setup before enabling build execution. Build source
repositories must use public HTTPS on port 443; private, local, special-use,
credential-bearing, query, and fragment URLs are rejected. DNS results are
checked again when connecting, and redirects must follow the same policy.

### Service installers

The server binary can install and control supported native service managers
with `--service --install`, `start`, `stop`, `restart`, `reload`, `--disable`,
and `--uninstall`. Review [Service management](https://github.com/webappsgo/tachyonci/tree/main/docs/services.md) before using
system-level actions; uninstall removes application data after confirmation.

## Client

The companion `tachyonci-cli` provides command-line and interactive TUI access
to health, project and build workflows, infrastructure connections and budgets,
security, notifications, credentials, audit, compliance, account settings, and
other versioned API routes. An interactive first run offers a TUI setup flow;
GUI-tagged builds on Linux, macOS, and Windows also provide a native setup flow.
Build it with `make build` for debug binaries or `make release` for production
targets. For example, `tachyonci-cli --server https://YOUR_SERVER status`
checks a configured server. See the [CLI reference](https://github.com/webappsgo/tachyonci/tree/main/docs/cli.md) for
authentication, configuration, and command details.

## Configuration

TachyonCI loads `server.yml`, ordered `server.d/` overrides, and credentials from
`secrets.yml` in its resolved configuration directory. Current configuration covers server address and
port, mode, API and admin path segments, branding, theme and accent, page
content, TLS, database connections, CORS, security contacts and policies, user
registration, identity providers, SMTP, scheduler tasks, backups, updates, and
per-kind log formats and rotation. The listener can use one HTTP port, one
HTTPS port, or simultaneous HTTP and HTTPS ports; see the listener examples
and override order in the [Configuration guide](https://github.com/webappsgo/tachyonci/tree/main/docs/configuration.md#listener-ports-and-protocols).
Some server settings remain read-only in the admin UI. Cluster-wide
database-backed configuration and server-secret synchronization are not
implemented; cluster join and bootstrap support is partial. A configured
global cluster API key in remote cluster mode triggers a startup warning
because it grants unlimited admin authority.

See [Configuration](https://github.com/webappsgo/tachyonci/tree/main/docs/configuration.md) for current paths, environment
variables, and supported settings.

## API

The default API prefix is `/api/v1`. The version segment
is configurable. Current route groups include authentication and external
identity, users, projects, builds, nodes, credentials, notifications,
infrastructure connections and budgets, security reports, audit, compliance,
metrics, server health/help/preferences, browser reports, and MCP. The
machine-readable OpenAPI document is generated from the route contract; see
the [API Reference](https://github.com/webappsgo/tachyonci/tree/main/docs/api.md) for authentication and behavior details.

- Health: `GET /api/v1/server/healthz` (JSON) or
  `GET /api/v1/server/healthz.txt` (plain text)
- Help: `GET /api/v1/server/help`
- MCP: `POST /api/v1/server/mcp`
- OpenAPI JSON: `GET /api/v1/server/swagger`
- Swagger UI: `GET /server/docs/swagger`
- GraphQL: `/api/v1/server/graphql` (resolver coverage
  is incomplete)

## Other

- The repository ships six locale files: Arabic (`ar`), German (`de`), English
  (`en`), Spanish (`es`), French (`fr`), and Italian (`it`). Locale availability
  does not mean every application feature is translated; see the
  [translation guide](https://github.com/webappsgo/tachyonci/tree/main/docs/translating.md).
- [Installation and service setup](https://github.com/webappsgo/tachyonci/tree/main/docs/installation.md)
- [Configuration reference](https://github.com/webappsgo/tachyonci/tree/main/docs/configuration.md)
- [REST and GraphQL API reference](https://github.com/webappsgo/tachyonci/tree/main/docs/api.md)
- [CLI reference](https://github.com/webappsgo/tachyonci/tree/main/docs/cli.md)
- [Agent management](https://github.com/webappsgo/tachyonci/tree/main/docs/agents.md)
- [Admin panel](https://github.com/webappsgo/tachyonci/tree/main/docs/admin.md)
- [Security model and current limitations](https://github.com/webappsgo/tachyonci/tree/main/docs/security.md)
- [Integrations and protocol support](https://github.com/webappsgo/tachyonci/tree/main/docs/integrations.md)
- [Troubleshooting](https://github.com/webappsgo/tachyonci/tree/main/docs/index.md#current-limitations)

## Development

Go builds and tests run in Docker. The Makefile provides these primary targets:

```bash
make build
make test
```

`make test` runs `go test ./...` with coverage enforcement and currently
requires at least 60% total statement coverage. See
[Development](https://github.com/webappsgo/tachyonci/tree/main/docs/development.md) for toolchain, test, and contribution notes.

Run `tests/database_compatibility.sh` manually after database-driver, schema, or
date/time mapping changes. It checks the supported SQL drivers' mapped schema
types and 2038/2040/9999 timestamp round trips in disposable Docker databases;
it is not part of `make test` or normal pull-request CI.

For full init-system checks, run `tests/incus.sh [systemd|openrc|all]`. It
builds local-platform debug binaries in Docker, then tests Debian trixie/systemd
and Alpine 3.25/OpenRC sequentially by default in disposable Incus containers;
Incus and Docker are required. The run log stays under the project-scoped
temporary directory.
Run `scripts/verify-licenses.sh` inside `casjaysdev/go:latest` to reject GPL-family licenses and compare shipped Go dependencies with `LICENSE.md`. Scanner-unknown licenses require a reviewed entry in `.github/license-overrides.txt`.

## Disclaimer

This software is provided “as is,” without warranty of any kind. Use it at your
own risk and review the implementation before production deployment.

- **No warranty:** The authors are not responsible for damages, data loss, or
  other issues arising from use of this software.
- **No professional advice:** TachyonCI does not provide legal, financial, medical,
  or other professional advice.
- **Third-party services:** External services have their own terms and privacy
  policies.
- **Security:** No software can be guaranteed free of vulnerabilities. Assess
  the current implementation and its limitations before exposing an instance.
- **Production use:** Test the deployment, backups, access controls, and
  recovery process before relying on it.

By using this software, you acknowledge that you have read and understood this
disclaimer.

## License

TachyonCI is licensed under the MIT License. See [LICENSE.md](LICENSE.md).
