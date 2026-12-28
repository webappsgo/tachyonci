# CLI reference

TachyonCI ships a server executable (`tachyonci`), an API client (`tachyonci-cli`), and a
build-node agent (`tachyonci-agent`). All three binaries use the same release
version, commit ID, and UTC build timestamp. The client and agent are built by
`make build` for the eight supported OS and architecture combinations.

```text
tachyonci-cli [flags] COMMAND
```

## Global flags

| Flag | Description |
|------|-------------|
| `--server URL` | TachyonCI server URL; help shows the embedded `OfficialSite` default when set |
| `--api-version VERSION` | Versioned API path; defaults to `v1` |
| `--format FORMAT` | Output format: `table`, `json`, or `plain` |
| `--token TOKEN` | API token (highest token-source priority) |
| `--token-file FILE` | Read an API token from a private file |
| `--user NAME` | Target a user for an API route under `/users/{name}/`; `@NAME` forces a user target; place the global flag before the command |
| `--debug` | Log request method, path, and response status to standard error |
| `--color auto\|on\|off` | Select color output behavior (default `auto`; any documented truthy/falsey value is accepted); JSON responses remain plain |
| `--lang CODE` | Set the `Accept-Language` header for server responses |
| `--shell completions\|init [SHELL]` | Print shell completion scripts or an initialization command |
| `--version`, `-v` | Print the invoked binary name, version, commit ID, and build timestamp |
| `--help`, `-h` | Print usage |

The token source order is `--token`, `--token-file`, `TACHYONCI_TOKEN` (or
`TOKEN` when the prefixed variable is unset), `auth.token` in `cli.yml`,
`auth.token_file` in `cli.yml` (relative paths resolve under the default
configuration directory), then the standalone `token` file. The default
files are under the current user's configuration directory at
`casapps/tachyonci/`. Credential files with group or world permissions are
rejected; use `chmod 0600` to secure them. `CASCI_TOKEN` remains a fallback
alias during upgrades when `TACHYONCI_TOKEN` is unset.

The client resolves its server URL from `--server`, `TACHYONCI_SERVER_PRIMARY`,
`DOMAIN` (with optional `PORT`), `server.primary`, `server.cluster`, then the
embedded `OfficialSite`. Each candidate must pass `GET /api/autodiscover` and
identify this project before use. A repository page or unrelated public site is
skipped. The language comes from `--lang`,
`defaults.lang` in `cli.yml`, `LC_ALL`,
then `LANG`; unsupported language codes fall back to English.
`CASCI_SERVER_PRIMARY` remains a fallback alias for the prefixed server
variable during upgrades.

The client's `cli.yml` may also set `output.format`, `output.color`, `output.emoji`, and
`tui.theme` (`dark`, `light`, or `system`; default `dark`). System theme
selection reads the terminal background index from the final semicolon-delimited
field of `COLORFGBG`; missing or invalid values select dark. Success output uses
the corresponding ANSI palette and stays plain when `NO_COLOR` is set or the
output is not a terminal.
`TACHYONCI_OUTPUT_COLOR` and `TACHYONCI_OUTPUT_EMOJI` override those values.
Their previous `CASCI_OUTPUT_COLOR` and `CASCI_OUTPUT_EMOJI` names remain
fallback aliases during upgrades. Color and emoji output requires stdout to be a TTY; a non-empty `NO_COLOR` disables
both. `TERM=dumb` disables configured color and emoji, while an explicit
`--color=on` can enable ANSI color on a TTY. JSON response output remains
plain for piping and automation.

With no command, the client detects its display mode. An interactive terminal
opens the Bubble Tea menu; the optional `gui` build opens the native window on
a local display. The default build maps a detected local GUI to the TUI when a
usable terminal is present. A forced unavailable mode reports an error rather
than silently switching interfaces. When no server is configured, an
interactive first run opens a connection setup flow; narrow terminals and
`TERM=dumb` sessions use the inline setup prompts. Setup verifies the server
and, when supplied, the API token before saving the connection. The default
config is created with owner-only permissions. A custom `--config` file
outside the default config directory is read-only and must already exist.

The TUI menu includes health, project, build, infrastructure, budget, security,
notification, credential, audit, compliance and account actions, with the
generic API command available for other documented endpoints. Its command
prompt accepts the same command syntax as the CLI. TUI layout responds to
terminal resize events and shortens its header and help text on compact screens.
The native GUI provides
health and project-list buttons and a command field for any CLI command.
Dedicated forms and screens for each operation are still in progress.
Piped output and `NO_COLOR`, `TERM=dumb`, or `output.emoji: false` select plain
lines without a box or icons.

## Commands

| Command | Description | Authentication |
|---------|-------------|----------------|
| `status` or `health` | Fetch server health | Public health endpoint |
| `projects list` | List projects owned by the authenticated user | API token required |
| `projects create NAME REPOSITORY_URL [BRANCH]` | Create a project; branch defaults to `main` | API token required |
| `projects show ID`, `projects update ID JSON_BODY`, `projects delete ID` | Read, update, or delete an owned project | API token required |
| `projects pipelines ID [show PIPELINE_ID]` | List project pipelines or inspect one | API token required |
| `projects builds ID [create JSON_BODY]` | List project builds or start one | API token required |
| `builds show|cancel|logs|artifacts BUILD_ID` | Read or cancel an owned build, or list its logs/artifacts | API token required |
| `builds artifact BUILD_ID ARTIFACT_ID OUTPUT_FILE` | Download an artifact to a new owner-only file | API token required |
| `infrastructure connections ...` | List, create, show, update, or delete an owned infrastructure connection | API token required |
| `infrastructure destroy-hourly` | Request destruction of the caller's hourly instances | API token required |
| `budgets [show|set JSON_BODY]` | Read or replace the caller's spending budgets | API token required |
| `security reports [REPORT_ID]`, `security config`, `security statistics` | Read owned reports or administrator scan configuration/statistics | API token required |
| `notifications ...` | Manage integrations, list types/events, or send a test | API token required |
| `credentials user ...` | Manage encrypted user credentials | API token required |
| `audit events|status|config|cleanup` | Read audit events or administer audit settings | API token required |
| `compliance config|modes|mode|preset|check` | Read or administer compliance settings and checks | API token required |
| `account ...` | Read/update profile, appearance, or privacy settings | API token required |
| `api METHOD /RESOURCE [JSON_BODY]` | Call another versioned API resource | API token required |
| `login USERNAME` | Authenticate and save a regular-user API token | Reads the password from standard input |

The generic `api` command accepts `GET`, `POST`, `PUT`, `PATCH`, and `DELETE`.
Its resource path is appended to `/api/{api-version}`; it must start with `/`
and cannot contain a query, fragment, or `..` sequence. Supply request
data as one JSON argument.

With `--user @alice`, a generic API route under `/users/{resource}` is sent to
`/users/alice/{resource}` (for example,
`--user @alice api GET /users/projects`). Bare names are treated as users
because organization support (PART 35) is disabled; `+ORG` is a usage error.
Commands whose routes are outside the `/users/{name}/` family, including
project and build commands, reject `--user` with a usage error.

Commands that change data accept a JSON object as one `JSON_BODY` argument.
The server remains responsible for authorization and field validation. The
`--format` flag overrides `TACHYONCI_OUTPUT_FORMAT`, which overrides
`output.format` in the selected CLI configuration. JSON output is indented;
table output uses tab-separated columns for object lists and plain output
unwraps text responses or scalar JSON values.

## Examples

```bash
tachyonci-cli --server https://tachyonci.example --version
tachyonci-cli --server https://tachyonci.example status
tachyonci-cli --server https://tachyonci.example --token-file "$HOME/.config/casapps/tachyonci/token" projects list
tachyonci-cli --server https://tachyonci.example --token "$TACHYONCI_TOKEN" projects create demo https://git.example/team/demo.git main
printf '%s\n' "$TACHYONCI_PASSWORD" | tachyonci-cli --server https://tachyonci.example login alice
tachyonci-cli --server https://tachyonci.example --token "$TACHYONCI_TOKEN" api GET /projects
tachyonci-cli --lang es --server https://tachyonci.example status
tachyonci-cli --shell completions bash
```

The client requires a configured server URL when none of its candidates passes
autodiscovery. It sends tokens only in the `Authorization: Bearer` header,
sets `Accept-Language` from the selected language, and uses the
`tachyonci-cli/{version}` User-Agent. HTTPS is required for non-local server
URLs; plain HTTP is accepted only for loopback development instances. Login
for a server administrator returns a browser session rather than a user API
token; the CLI login flow therefore requires regular-user login to be enabled.

## Server executable

The `tachyonci` binary starts the server. Its flags include `--help`, `--version`,
`--status`, `--mode`, `--config`, `--data`, `--cache`, `--log`, `--backup`,
`--address`, `--port`, `--baseurl`, `--daemon`, `--debug`, `--color`, `--lang`,
`--service`, `--maintenance`, `--update`, and `--shell`. See
[Configuration](configuration.md) for runtime paths and precedence.

Each binary's top-level help ends with its exit-code list. The server's
`--service help` and `--maintenance help` output also ends with the codes used
by those command groups. Explicit `--help` and `--version` requests succeed
with code `0`; invalid flags and command syntax return usage code `2`.
Shell completion, initialization, and help output also returns code `74` if
stdout fails while writing the requested output.

`tachyonci --status` writes health details to stdout only when the server is
healthy. When unhealthy or unreachable, it writes the reason to stderr and
exits with code `1`.

`tachyonci --maintenance mode MODE` prints the canonical mode after updating
`server.mode`. If stdout fails while writing the result, the command exits
with code `74`.

`tachyonci --maintenance backup test [file]` verifies the newest full backup
and any present daily/hourly incrementals with their bases. Supplying `file`
tests only that archive and its base. Encrypted sets use one password from
`TACHYONCI_BACKUP_PASSWORD` or one interactive prompt; this command has no
password flag. It reports each archive result and fails overall if any archive
fails verification.

`tachyonci --maintenance backup [FILE]` creates and verifies a backup, then
prints its path and size. If stdout fails while writing that summary, the
command exits with code `74`; the verified archive remains in the backup
directory.

`tachyonci --maintenance security export TRACKING_ID [--output FILE]` exports
the report's existing encrypted body without decrypting it. It requires root or
the server operator token, entered at an interactive prompt or read from
`--token-file PATH` (mode `0600`, caller-owned). The default output is
`TRACKING_ID.asc` in the current directory; files are created exclusively with
mode `0600`. Use `--output -` to write the encrypted bytes to standard output.
The command records `security.report_exported` with the tracking ID only.

The server prints one responsive startup banner after its listeners are ready.
The same lines are used at every width; narrow terminals get a compact line,
and the rounded box appears only when it fits. Piped or plain-output modes omit
icons and box drawing. On the first start that creates `server.token`, the raw
operator token follows the banner in the same console write. Later starts print
no operator-token line. The setup URL follows the banner during first-run
setup. The separate setup token is shown only on an interactive operator TTY.

`tachyonci --maintenance setup-token` atomically replaces a pending first-run
or recovery-token hash, preserving its recovery scope, and prints the
replacement once. It requires root or
Administrator privileges plus an interactive stdin and stdout. After setup
completes, it prints `Error: setup is already complete` to stderr and exits
with usage code `2`. The plaintext token is never written to logs or files.
If stdout fails while printing the replacement, the command exits with code
`74`; because the hash has already rotated, run `setup-token` again to create
and disclose another replacement.

`tachyonci --update check` checks the configured release channel. `tachyonci --update
branch stable|beta|devel` changes that channel, and `tachyonci --update yes` downloads,
verifies, installs, and restarts when a newer release is available. Installation
requires the privilege and ownership conditions documented in the update
settings. A Windows service account does not install updates because it cannot
write to the protected installation directory. An elevated manual update can
stage a replacement, preserve the executable ACLs, and coordinate the service
stop and restart. Automatic recovery after an unhealthy Windows service start
still requires an elevated recovery component; until that is available, do not
rely on automatic Windows rollback.

The client provides an interactive TUI setup wizard. Builds compiled with the
`gui` build tag on Linux, macOS, or Windows also provide a native GUI setup
flow. The full command tree, localized local messages, and automatic version
compatibility check are not implemented.
Both the server and client binaries provide shell completion scripts.
The client and agent are documented separately in [Agent management](agents.md);
their `--version` output also includes the commit ID and build timestamp.
