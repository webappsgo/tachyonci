# Agent management

TachyonCI includes a companion agent for collecting machine health and metrics.
Its `--version` output reports the embedded release version, commit ID, and
UTC build timestamp, matching the server and client binaries.
Server administrators manage server agents at
`https://YOUR_SERVER/server/{admin_path}/agents`; regular users manage only their own agents at
`https://YOUR_SERVER/users/agents`. The default administrator path is `administration`.

## Create an agent

Sign in and create an agent from the appropriate Agents page. Choose an
expiration of one hour, 24 hours, seven days, or never. The page displays the
generated install command once. Treat the token in that command as a secret:
TachyonCI stores only its SHA-256 hash. Use the rotate action if the command or
token is lost or exposed.

The machine token is a regular `adm_` or `usr_` token with `scope: agent` and
is limited to that agent's registration, heartbeat, report, policy-poll, and
binary-download routes. The agent can poll `GET /policy?after_seq={n}`, but
the current project defines no instruction types, so the server returns an
empty list and the agent does not receive or execute commands. Agent tokens
cannot use account management routes. User management requires the owner's
bearer API token; the agent token must not be used for management calls.

## Agent API

The administrator base path is
`https://YOUR_SERVER/api/{api_version}/server/{admin_path}/agents`; the user base path is
`https://YOUR_SERVER/api/{api_version}/users/agents`. Management routes require an administrator
or owner account token respectively.

| Method | Suffix | Purpose |
|--------|--------|---------|
| GET | empty | List agents for the authenticated owner |
| POST | empty | Create an agent record and scoped token |
| GET | `/{name}` | Read one owned agent |
| PATCH | `/{name}` | Update its optional name and tags |
| DELETE | `/{name}` | Revoke its token and remove its metrics and record |
| POST | `/{name}/token` | Rotate its token |
| GET | `/{name}/metrics` | Read up to 100 recent metric samples |
| POST | `/register` | Register the machine using its agent token |
| POST | `/heartbeat` | Report uptime, collection interval, version, and agent update status |
| POST | `/report` | Submit up to `collection.batch_size` ordered metric samples using the agent token |
| GET | `/policy?after_seq={n}` | Poll signed instructions; currently returns an empty list because IDEA.md defines no instruction types |

Management `PATCH /{name}` accepts optional `name` and `tags` fields. Omitted
fields stay unchanged. `labels` can be supplied at machine registration but is
not part of the management update contract.

Machine requests send the credential only in the authorization header:

```http
Authorization: Bearer adm_<agent-token>
Content-Type: application/json
```

Registration payload:

```json
{
  "hostname": "build-01",
  "os": "linux",
  "arch": "amd64",
  "version": "1.0.0",
  "interval_seconds": 60,
  "display_name": "build-01",
  "tags": ["ci"],
  "labels": {"zone": "east"}
}
```

Heartbeat requests contain `uptime_seconds`, `interval_seconds`, `version`,
`update_available`, and `update_required`. The update fields are the newer
eligible version and the configured minimum agent version that applies to this
agent; each is an empty string when no update applies. The server stores the
latest heartbeat time, peer IP, uptime, interval, and update status.

Report requests contain a `samples` array with at most
`collection.batch_size` samples, ordered oldest first. Each sample has an RFC
3339 UTC `recorded_at`, supported metric fields, and optional JSON
`custom_metrics`. The server stores one metric row per sample and refreshes
last-seen time and the peer IP from the socket address. `collection.buffer_size`
sets how many samples the agent retains while offline; it drops the oldest
first. Agents with no heartbeat or report for 90 seconds appear offline. The
owner can read metric history; an agent token cannot.

Downloads use the agent's scoped API base:
`https://YOUR_SERVER/api/{api_version}/server/{admin_path}/agents/agent/binaries/{project_name}-agent-{os}-{arch}`
for an admin agent or `https://YOUR_SERVER/api/{api_version}/users/agents/agent/binaries/{project_name}-agent-{os}-{arch}`
for a user agent. Replace `{api_version}` with `server.api_version` (default
`v1`) in both paths. The request must use that agent's own bearer token. The server
serves only published binaries with a matching SHA-256 entry in the release
checksum file. The `https://YOUR_SERVER/api/autodiscover` response advertises
available platform versions and checksums.

## Local configuration

The agent reads `agent.yml` from the directory selected by `--config`. By
default, it uses TachyonCI's resolved configuration directory. Enrollment writes
`agent.yml` atomically with owner-only permissions and stores the agent
credential in its `auth.token` setting. Keep this file private. The token is
not accepted as a command-line value: `--token` is unsupported. To supply a
token during enrollment, use `--token-file FILE`; relative paths resolve from
the configuration directory, and `--token-file -` reads one line from
standard input.

The configuration supports the `server`, `identity`, `collection`, `logging`,
`health`, `update`, and `output` groups, plus `lang`, `debug`, and `mode`. For
example:

```yaml
lang: auto
server:
  primary: https://tachyonci.example
  api_version: v1
  admin_path: administration
  timeout: 30s
  retry: 3
  retry_delay: 5s
  reconnect_delay: 10s
auth:
  token: ""
identity:
  hostname: build-01
  display_name: Build node 01
  tags: [ci]
collection:
  enabled: true
  interval: 60s
  batch_size: 100
  buffer_size: 1000
logging:
  level: info
  max_size: 10MB
  max_files: 5
health:
  enabled: true
  interval: 30s
update:
  auto: false
  check_interval: 6h
output:
  color: auto
  # emoji: false
debug: false
mode: production
```

The agent accepts `--config`, `--data`, `--log`, `--server`, `--token-file`,
`--mode`, `--debug`, `--status`, `--color`, `--lang`, `--update`, `--service`,
and `--shell`, alongside `--help` and `--version`. Its commands are `status`,
`test`, and `register`; `test` checks the configured server connection, while
`status` reports the last persisted health state. `--color` accepts `auto` or
a documented truthy/falsey value. Color and emoji output requires TTY stdout;
a non-empty `NO_COLOR` disables both, and `TERM=dumb` blocks configured color
and emoji.

The script-friendly `--status` command writes the health result to stdout only
when healthy. On an unhealthy result, it writes the reason to stderr and exits
with code `1`.

The agent startup banner uses the same responsive renderer as the server and
client. It shows the executable name, version, mode, resolved server, hostname,
configured tags, current connection state, and startup time. A narrow terminal
gets one compact line; non-TTY and plain-output modes omit icons and box
drawing. Server resolution checks the configured primary and cluster nodes,
then the documented environment and embedded `OfficialSite` candidates against
`/api/autodiscover`.

Connection, identity, collection, mode, and token settings come from
`agent.yml` or the documented command-line flags. Terminal output preferences
can use these project environment variables:

| Variable | Setting |
|----------|---------|
| `TACHYONCI_AGENT_SERVER_PRIMARY` | `server.primary` |
| `DOMAIN`, `PORT` | Server domain and optional port when the agent-specific server variable is unset |
| `TACHYONCI_AGENT_TOKEN` | `auth.token` |
| `TOKEN` | `auth.token` when the agent-specific token variable is unset |
| `TACHYONCI_AGENT_HOSTNAME` | `identity.hostname` |
| `TACHYONCI_AGENT_COLLECTION_INTERVAL` | `collection.interval` |
| `TACHYONCI_OUTPUT_COLOR` | `output.color` |
| `TACHYONCI_OUTPUT_EMOJI` | `output.emoji` |

During upgrades, the previous `CASCI_OUTPUT_COLOR` and
`CASCI_OUTPUT_EMOJI` names remain fallback aliases. A set canonical variable
takes precedence. The agent checks its configured primary and cluster nodes,
then the embedded `OfficialSite` when needed. Each candidate must pass
`/api/autodiscover` and identify TachyonCI before the agent registers.

## Current limits

Agent ownership currently supports administrator and individual user scopes.
Organization-scoped agent APIs, real-time connection notifications, and
cross-platform full-fidelity machine metrics are not implemented. Agent
configuration, service behavior, update behavior, and platform coverage still
have gaps. Check this guide and the release notes for the deployed version
before installing agents in production.
