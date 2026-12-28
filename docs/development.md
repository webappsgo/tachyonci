# Development

TachyonCI is a Go project. Use the repository's Docker-based Make targets rather
than installing a separate local Go toolchain.

## Requirements

- Docker with the ability to run the project toolchain image
- Git
- A working directory with enough space for the Go module and build caches

The Makefile uses `casjaysdev/go:latest` and keeps build outputs and Go caches
under `${TMPDIR:-$HOME/.local/tmp}/webappsgo/tachyonci/`. Override
`PROJECT_TMP_DIR` to select another project-scoped temporary directory.

## Build and test

```bash
make build
make test
```

| Target | Behavior |
|--------|----------|
| `make build` | Build debug binaries for the local platform and all eight configured OS/architecture targets |
| `make test` | Run static checks, vulnerability scanning, Go tests with coverage enforcement, and the binary checks |
| `make release` | Build production binaries, a source archive, a CycloneDX SBOM, and SHA-256/SHA-512 checksums without publishing |
| `make docker` | Build the local-platform container image locally without pushing |
| `make clean` | Remove only the project Go binary and release output directories |
| `make help` | List the available targets; this is the default target |

The test gate requires at least 60% total statement coverage. Keep this
threshold fixed and add coverage when the suite falls short.

`make docker` runs `tests/image.sh` against the image it builds. CI runs the
same check for the standard, development, and all-in-one images. It verifies
the required runtime commands and waits for Tor health, allowing a skip only
when the runner has no outbound network and `REQUIRE_OVERLAY=1` is unset.

## CI providers and local gates

The repository includes native CI workflows for all five providers required
by `AI.md` PART 28. The repository's provider runs its matching workflow:

| Provider | Workflow files |
|----------|----------------|
| GitHub Actions | `.github/workflows/` |
| GitLab CI | `.gitlab-ci.yml` |
| Gitea Actions | `.gitea/workflows/` |
| Forgejo Actions | `.forgejo/workflows/` |
| Jenkins | `Jenkinsfile` |

### Optional third-party container registry

Each image publishing workflow can copy its published tags to another
container registry. Set `DOCKER_USERNAME` to enable the copy. `DOCKER_REGISTRY`
defaults to `docker.io`, and `DOCKER_ORG` defaults to `DOCKER_USERNAME`. The
destination uses the repository name and the source image's tag.

Configure `DOCKER_USERNAME`, `DOCKER_REGISTRY`, and `DOCKER_ORG` as repository
or organization variables in GitHub, Gitea, and Forgejo, and configure the
`DOCKER_TOKEN` secret in the same scope. In GitLab, configure them as CI/CD
variables and mark `DOCKER_TOKEN` as masked and protected where appropriate.
In Jenkins, provide the three non-secret values as environment values and add
a Secret text credential whose ID is exactly `DOCKER_TOKEN`; the pipeline
binds it only during registry login. The publishing workflow skips the copy
when `DOCKER_USERNAME` is unset.

The token must have write access to the destination registry. Do not print,
commit, or pass it as a command-line argument.

The GitHub, Gitea, and Forgejo `ci.yml`, `devel.yml`, `docker.yml`, and
`docker-aio.yml` branch workflows ignore changes limited to Markdown files,
`docs/**`, or `.claude/**`. A change that also modifies other files still
triggers the eligible workflow. Scheduled runs, tag pushes, and manual
dispatches are not filtered by these path rules.

GitLab and Jenkins do not have repository-level documentation path filters.
For a documentation-only commit on those providers, end the commit message
with `[skip ci]`. GitLab honors that marker natively. Jenkins honors it only
when its controller has the SCM Skip plugin configured; this repository's
`Jenkinsfile` does not install or configure that plugin.

Provider-side filtering or `[skip ci]` never replaces local checks. Run
`make test` and the applicable local lint and quality gates for every task and
commit, including documentation-only changes. The local Makefile targets run
the Go toolchain in Docker; provider workflows use their own explicit commands
and do not use Makefile targets.

Build and test artifacts belong under the project-scoped temporary root, not
among tracked source files. Test runs create private directories below its
`runs/` subdirectory and remove them on exit.

## Public URL resolution

Server handlers use `(*Server).BuildURL` for request-aware absolute URLs,
`BuildAbsoluteURL` when the caller must fail closed without an origin, and
`BuildStartupURL` when no request exists. Request hosts and schemes are
validated for each request. Effective URL settings are published as an atomic
snapshot after startup and admin saves; learned proxy origins refresh according
to `url_detection.live_reload` and expire after the configured sample
window. Keep email, API, SEO, and well-known URL consumers on these methods so
they follow the same host and proxy rules.

Builds embed the optional public-site address in `OfficialSite`. The first
line of the repository-root `site.txt` takes precedence; if it is absent, the
local `OFFICIAL_SITE` variable or provider secret is used, and an unset value
stays empty. Every build path accepts only an empty value or a one-line
`http://` or `https://` URL containing URL-safe characters before using it in
linker flags or container build arguments. The value is public metadata and
must never contain credentials.

## API snapshots

Build, test, container, and CI workflows run
`scripts/verify-generated-api.sh`. It generates OpenAPI and GraphQL candidates
under the project temporary root and fails if they differ from the committed
snapshots. For an intentional API change, update the code annotations and
`IDEA.md` route inventory first, review the candidate diff, then run
`scripts/verify-generated-api.sh --update-snapshots` in the project toolchain
container and commit the snapshots with the implementation.

## Dependency licenses

Run `scripts/verify-licenses.sh` inside `casjaysdev/go:latest`. It scans shipped
packages under `src/`, rejects GPL-family dependencies, and compares each
module/version/license ID with the third-party attribution table in `LICENSE.md`.
Scanner-unknown licenses require a reviewed entry in
`.github/license-overrides.txt`, with the license source and maintainer review
recorded there. The scanner report and saved license files are created under a
private project-scoped temporary directory and removed when the script exits.

## Source layout

```text
src/        Go application and packages
tests/      Docker/API/Incus/browser test runners
docker/     Production, development, and test container files
scripts/    Service installation helpers
docs/       MkDocs documentation
```

Go unit tests are kept beside the package source as `*_test.go` files.

## UI component gallery

When debug mode is enabled, `/debug/components` renders the shared component
gallery in light and dark themes and in left-to-right and right-to-left
directions. Debug routes require the operator Bearer token. The gallery shows
the catalog's component styles, sizes, and representative visual states. A
server test reads the catalog from `AI.md` and requires every catalog class,
variant, and size to have both a CSS selector and a gallery sample. Update the
gallery with shared UI changes. The browser E2E suite checks toast dismissal
and accessible modal keyboard behavior.

## Test runners

`tests/run_tests.sh` runs the basic Docker suite in `tests/docker.sh` and exits
with status 69 when Docker is unavailable. It accepts no arguments.
`tests/incus.sh [systemd|openrc|all]` builds local-platform debug binaries in
Docker, then tests Debian trixie/systemd followed by Alpine 3.25/OpenRC by
default, in disposable, resource-limited Incus containers. It verifies service
installation, start, restart, stop, recovery after a container restart, public
health, and the Tor and I2P health fields. The test runner requires Incus and
Docker and retains its owner-only log under the project-scoped temporary
directory. Run `tests/e2e.sh` separately for browser integration. Pass Go test
flags through the runner to select tests, for example
`tests/e2e.sh -run '^Test02PublicPages'`. `tests/api.sh` targets an already-
running server. The primary Go unit suite runs through `make test`.

Run `tests/database_compatibility.sh` manually after database-driver, schema,
or date/time mapping changes. The suite starts disposable SQLite, libSQL,
PostgreSQL, MySQL, MariaDB, and MSSQL databases in Docker, then checks schema
types and direct signed-64-bit epoch and UTC datetime round trips through 9999.
It runs quarterly from the scheduled GitHub workflow and stays outside
`make test` and ordinary push or pull-request gates.

The Docker runner creates a fresh project-prefixed network with an 8-character
lowercase hexadecimal suffix for each run and removes it during cleanup. The
Incus runner accepts `TACHYONCI_INCUS_BOOT_WAIT` to set the boot wait; the
legacy `CASCI_INCUS_BOOT_WAIT` variable is used only when the canonical
variable is unset.

The browser suite builds the production image, starts the application and a
pinned headless Chromium container on an isolated Docker network, and checks
server-rendered pages, a JavaScript-disabled preferences submission, toast
dismissal, modal keyboard behavior, administrator login, audit-page, settings,
and logout, plus regular-user registration, login, logout, and protected profile
pages. It checks themed 404 and operator-token-protected
500 pages; the test reads the token directly from the isolated E2E secrets file.
It requires Docker
and OpenSSL. A temporary
test CA enables HTTPS so the browser exercises the same `Secure` session-cookie
rules as a deployed server. The runner uses the shared project Go caches and
stores test data below `$PROJECT_TMP_DIR/runs`. It removes temporary data after
a passing run; on failure it retains owner-only screenshots, page HTML, and a
redacted server log for diagnosis. The GitHub, Gitea, and Forgejo CI workflows
can run this suite manually by setting `run_e2e` to `true`; each optional job
uploads its failure artifacts.

## Documentation

The docs use MkDocs Material and ReadTheDocs configuration. Install the
Python dependencies from `docs/requirements.txt` in an isolated environment,
then preview with `mkdocs serve`. Update `mkdocs.yml` navigation whenever a
new documentation page is added.

## Contribution expectations

- Keep changes aligned with `AI.md` and `IDEA.md`.
- Add tests for behavior changes and update affected docs in the same change.
- Preserve existing user changes and do not add credentials or generated
  attribution to commits.
- Run the project-required tests, linters, build, and CI checks before merging.
