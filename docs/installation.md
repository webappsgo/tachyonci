# Installation

TachyonCI can be run from the provided container image or built as static Go
binaries. `make build` produces the server and companion `tachyonci-cli` client.
The server binary also supports native service installation and lifecycle
commands on the documented service managers. See [Service management](services.md)
for supported operations and platform details; installer scripts remain
available for systemd and other platform-specific setups.

## Docker Compose

The production Compose file binds the application to the Docker bridge at
`172.17.0.1:64580` and starts a Valkey service. It mounts `./volumes/config`
and `./volumes/data` from the directory where Compose runs.

```bash
curl -q -LSsf -o docker-compose.yml \
  https://raw.githubusercontent.com/webappsgo/tachyonci/main/docker/docker-compose.yml
docker compose -f docker-compose.yml up -d
```

The container listens on port `80`. The included health check runs
`tachyonci --status`. Status checks read the configured listener without rewriting
configuration files. The Compose file does not configure an external SQL
database; SQLite is the current default.

### All-in-One image

`docker/Dockerfile.aio` packages TachyonCI with PostgreSQL, Valkey, Tor, and i2pd
in a Debian-based image. When the Tor binary is available, the server manages
its v3 hidden service. I2P can use the packaged i2pd process or an external SAM
bridge when enabled in the server configuration.
The `docker/all-in-one.yml` Compose file
publishes the application at `172.17.0.1:64580` and stores configuration and
data under `./volumes/` relative to the Compose file's working directory.
Database and cache services remain internal to the container. Build and
publish this image through the provider's `docker-aio.yml` workflow; it is
tagged with the `-aio` suffix.

For development or tests, inspect `docker/docker-compose.dev.yml` and
`docker/docker-compose.test.yml`. Those files are project tooling, not
production configuration.

## Build and run a binary

All Go builds use the Docker toolchain configured in the Makefile.

```bash
make build
```

`make build` builds debug binaries for the current platform and Linux, macOS,
Windows, and FreeBSD on amd64 and arm64. Build output is stored under
`$PROJECT_TMP_DIR/go/bin/`, outside the checkout. `make release` builds the
production binaries, source archive, CycloneDX SBOM, and SHA-256/SHA-512
checksums under
`$PROJECT_TMP_DIR/go/release/`.

Run the resulting binary with no arguments to start the server. On first run,
TachyonCI creates its configuration and data directories and writes `server.yml`.
The default native port is selected from `64000–64999` and persisted. The
container port is `80`.

## Verify a running instance

```bash
curl -q -LSsf https://YOUR_SERVER/server/healthz
```

The JSON API health endpoint is
`https://YOUR_SERVER/api/v1/server/healthz`; the plain-text endpoint is
`https://YOUR_SERVER/api/v1/server/healthz.txt`. `tachyonci --status` checks the
configured local server address and port; it exits `0` when the health check
succeeds and non-zero when it fails. It reads configuration without applying
startup migrations or changing file ownership and permissions.

## Linux systemd

The repository provides `scripts/install-systemd.sh` and
`scripts/tachyonci.service`. Build or obtain the `tachyonci` binary first, then place it
in the installer’s expected working directory and review the script before
running it as root:

Run on the host yourself — not by AI. These commands change host service
accounts, files, and systemd state.

```bash
sudo ./scripts/install-systemd.sh
sudo systemctl enable --now tachyonci
```

The installer creates or renames the `tachyonci` service account, copies the
binary to `/usr/local/bin/tachyonci`, installs the unit, and creates the
configuration, data, log, and cache paths. When upgrading an existing `casci`
installation, it stops and disables the old unit and moves the old config,
data, log, cache, and backup directories when the matching new paths do not
exist. It also renames the old service account and removes the old unit file.
The installer stops with an error if an old path is a symlink or both old and
new directories exist; reconcile those paths before rerunning it. Review the
installer and unit before using them on an existing host.

## macOS launchd and Windows services

The repository includes `scripts/install-launchd.sh`,
`scripts/install-windows.ps1`, service definitions, and an uninstall helper.
Review each script and its target paths before running it with administrative
privileges. The macOS installer removes the legacy `com.casapps.casci`
launchd plist and moves its prior data, config, log, cache, and backup paths
when their TachyonCI destinations are absent. The Windows installer stops the
legacy `casci` service and moves `%PROGRAMDATA%\casapps\casci` when the new
directory is absent; it also stores database and path settings in the new
service environment. Conflicting paths stop installation instead of merging
data. The scripts have not been validated as a complete cross-platform service
lifecycle.

## Next steps

- Read [Configuration](configuration.md) and set a private CORS allowlist
  before exposing the service.
- Review [Security](security.md), especially build execution and user
  isolation limitations.
- Use [CLI Reference](cli.md) for server flags and client commands.
