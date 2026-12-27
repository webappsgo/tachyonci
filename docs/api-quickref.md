# API quick reference

This is a route index for the currently registered server. `YOUR_SERVER` is a
placeholder for the deployed instance's origin; replace it before making a
request. Read-only examples are shown to avoid accidentally changing a live
instance. OpenAPI is generated from the route contract. See the
[full API reference](api.md) for access notes and behavior.
The examples use the default API version, `v1`. Replace it with the value of
`server.api_version` when the server uses a different version prefix.

## Service endpoints

| Method | Purpose | URL |
|--------|---------|-----|
| GET | HTML health page | `https://YOUR_SERVER/server/healthz` |
| GET | JSON health | `https://YOUR_SERVER/api/v1/server/healthz` |
| GET | Plain-text health | `https://YOUR_SERVER/api/v1/server/healthz.txt` |
| GET | Readiness | `https://YOUR_SERVER/readyz` |
| GET | Liveness | `https://YOUR_SERVER/livez` |
| GET | API discovery | `https://YOUR_SERVER/api/v1` |
| GET | Version-independent API discovery | `https://YOUR_SERVER/api/autodiscover` |
| GET | Help JSON | `https://YOUR_SERVER/api/v1/server/help` |
| GET | MCP help JSON | `https://YOUR_SERVER/api/v1/server/help/mcp` |
| GET | OpenAPI JSON | `https://YOUR_SERVER/api/v1/server/swagger` |
| GET | Swagger UI | `https://YOUR_SERVER/server/docs/swagger` |
| GET, POST | GraphQL | `https://YOUR_SERVER/api/v1/server/graphql` |
| POST | MCP | `https://YOUR_SERVER/api/v1/server/mcp` |

The API root without a trailing slash is canonical. The trailing-slash form
`/api/v1/` redirects with `301`. Direct aliases include `/api/healthz`,
`/api/swagger`, `/api/graphql`, `/api/mcp`, and `/mcp`; each uses the same
handler as its canonical route. Metrics aliases are INTERNAL and are listed
with the metrics contract in the full [API reference](api.md).

## Authentication

Authentication endpoints are `https://YOUR_SERVER/api/v1/server/auth/login` and, when public
registration is enabled, `https://YOUR_SERVER/api/v1/server/auth/register`. Use
`https://YOUR_SERVER/api/v1/server/auth/check` with a Bearer
token to validate a server or user credential. Authenticated REST handlers
require the credential type their route supports, sent as
`Authorization: Bearer`. Other token headers are ignored.

```bash
curl -q -LSsf https://YOUR_SERVER/api/v1/users \
  -H 'Authorization: Bearer <bearer-token>'
```

## Main route groups

| Resource | Paths |
|----------|-------|
| Users | `https://YOUR_SERVER/api/v1/users`, `https://YOUR_SERVER/api/v1/users/tokens`, `https://YOUR_SERVER/api/v1/users/tokens/{token_id}`, `https://YOUR_SERVER/api/v1/users/tokens/{token_id}/rotate` |
| Projects | `https://YOUR_SERVER/api/v1/projects`, `https://YOUR_SERVER/api/v1/projects/{id}`, `https://YOUR_SERVER/api/v1/projects/{id}/pipelines[/{pipeline_id}]` |
| Builds | `https://YOUR_SERVER/api/v1/projects/{id}/builds`, `https://YOUR_SERVER/api/v1/builds/{id}` and subroutes, including `/artifacts` |
| Webhooks | `https://YOUR_SERVER/api/{api_version}/webhooks/{provider}` |
| Cluster nodes | `https://YOUR_SERVER/api/v1/server/{admin_path}/nodes` and its `/{node_id}`, `/tokens`, `/join`, `/leave`, `/settings`, and `/api-key` subroutes; joining nodes use the hostname-bound one-time token over HTTPS |
| Credentials | `https://YOUR_SERVER/api/v1/credentials/user/**`, `https://YOUR_SERVER/api/v1/credentials/project/**` |
| Notifications | `https://YOUR_SERVER/api/v1/notifications` and subroutes |
| Security | `https://YOUR_SERVER/api/v1/security/**`, `https://YOUR_SERVER/api/v1/builds/{id}/security/**` |
| Audit | `https://YOUR_SERVER/api/v1/audit/**` |
| Compliance | `https://YOUR_SERVER/api/v1/compliance/**` |
| Metrics | See the INTERNAL metrics endpoints in the [full API reference](api.md#security-audit-compliance-and-metrics) |
| Preferences/help | `https://YOUR_SERVER/api/v1/server/preferences/**`, `https://YOUR_SERVER/api/v1/server/help/**` |

For the full method and access matrix, use [API Reference](api.md).
