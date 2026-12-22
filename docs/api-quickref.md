# API quick reference

This is a route index for the currently registered server. `YOUR_SERVER` is a
placeholder for the deployed instance's origin; replace it before making a
request. Read-only examples are shown to avoid accidentally changing a live
instance. OpenAPI is generated from the route contract. See the
[full API reference](api.md) for access notes and behavior.
The examples use the default API version, `v1`. Replace it with the value of
`server.api_version` when the server uses a different version prefix.

## Service endpoints

| Purpose | URL |
|---------|-----|
| HTML health | `https://YOUR_SERVER/server/healthz` |
| JSON health | `https://YOUR_SERVER/api/v1/server/healthz` |
| Plain-text health | `https://YOUR_SERVER/api/v1/server/healthz.txt` |
| Readiness | `https://YOUR_SERVER/readyz` |
| Liveness | `https://YOUR_SERVER/livez` |
| Help JSON | `https://YOUR_SERVER/api/v1/server/help` |
| MCP help JSON | `https://YOUR_SERVER/api/v1/server/help/mcp` |
| OpenAPI JSON | `https://YOUR_SERVER/api/v1/server/swagger` |
| Swagger UI | `https://YOUR_SERVER/server/docs/swagger` |
| GraphQL | `https://YOUR_SERVER/api/v1/server/graphql` |
| MCP | `https://YOUR_SERVER/api/v1/server/mcp` |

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
| Metrics | `https://YOUR_SERVER/metrics[/{prometheus,grafana,loki}]`, `https://YOUR_SERVER/server/metrics[/{prometheus,grafana,loki}]`, `https://YOUR_SERVER/api/v1/server/metrics/**` |
| Preferences/help | `https://YOUR_SERVER/api/v1/server/preferences/**`, `https://YOUR_SERVER/api/v1/server/help/**` |

For the full method and access matrix, use [API Reference](api.md).
