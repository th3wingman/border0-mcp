# border0-mcp

A small MCP server for a Border0 organization. By default it is **read-only** (sockets, connectors,
service accounts, sessions, session recordings, audit log). Tools that change something are off until
you turn on their switch; together they cover what the Terraform provider does for sockets, connectors,
service accounts and tokens.

Transport: Streamable HTTP (stateless) at `/mcp`; `GET /healthz` returns 200.
There is no authentication on the MCP endpoint and no `Host`/`Origin` check: restrict access
with the network. The Border0 token is only used for outbound API calls. Everyone who can reach the
endpoint acts with that token's rights, so think twice before combining an admin token with
`BORDER0_MCP_ENABLE_IAM=true`.

## Tools

These 13 tools are always registered and annotated `readOnlyHint: true`. Results are one text item of compact JSON.
API errors come back as MCP tool errors (`isError`) with the HTTP status and API message.

| Tool | API | Notes |
|---|---|---|
| `list_sockets` | `GET /sockets` | filters `name`, `search`, `socket_type`, `tag`, paging; trimmed fields |
| `get_socket` | `GET /socket/{x}` + `/upstream_configurations` + `/connectors` | redacted; secondary failures reported in `secondary_errors` |
| `list_connectors` | `GET /connectors` | trimmed |
| `list_sessions` | `GET /sessions` | filters, paging; TLS sessions hidden unless `include_tls`; `hidden_tls_sessions` count |
| `get_session` | `GET /session/{socket_id}/{session_id}` | recording data replaced by `data_bytes` |
| `get_session_recording` | `GET /session/{socket_id}/{session_id}/session_log` | chunked by `offset`/`max_bytes` (default 16000, max 64000); follow `next_offset` |
| `session_stats` | `GET /sessions/stats/{locations\|sockets\|users}` | filters |
| `list_audit_actions` | `GET /audit_actions` | `actor_email`, `resource_type`, `resource_id`, paging |
| `get_connector` | `GET /connector/{id}` | |
| `list_connector_tokens` | `GET /connector/{id}/tokens` | metadata only, never the token |
| `list_service_accounts`, `get_service_account` | `GET /organizations/iam/service_accounts[/{name}]` | |
| `list_service_account_tokens` | `GET /organizations/iam/service_accounts/{name}/tokens` | metadata only, never the token |

Registered only when `BORDER0_MCP_ENABLE_WRITES=true`:

| Tool | API | Notes |
|---|---|---|
| `create_connector_invite` | `POST /connector/install_tokens` | returns `invite_code` (8h, single use) for installing a Border0 connector |
| `get_connector_invite_status` | `GET /connector/install_tokens/{code}` | read-only; `pending` or `installed` with connector id/name |
| `create_sandbox_socket` | `POST /socket` | `target` ssh/http/mysql/postgres/vnc/rdp/tcp pointing at Border0's public playground servers; body built server-side; tagged `managed_by=border0-mcp`, `sandbox=true` |
| `delete_sandbox_socket` | `GET` then `DELETE /socket/{id}` | destructive; needs neither the delete switch nor `confirm_name`, but refuses unless the socket has both tags |
| `kill_session` | `PUT /session/{socket_id}/{session_id}` `{"killed":true}` | destructive; UUIDs validated |
| `get_socket_config_schema` | none | read-only; fields and an example for one socket type |
| `create_socket` | `POST /socket` | ssh, http, database, tls, vnc, rdp, subnet_router, exit_node, snowflake, elasticsearch, kubernetes, aws_s3 |
| `update_socket` | `GET` then `PUT /socket/{id}` | omitted fields keep their value; `upstream_configuration` is replaced as a whole, and credentials in the socket's legacy fields are then cleared |
| `create_connector` | `POST /connector` | may return a Tailscale auth key, once |
| `update_connector` | `GET` then `PUT /connector` | turning off the built-in SSH service also needs the delete switch |

Registered only when `BORDER0_MCP_ENABLE_DELETES=true`:

| Tool | API | Notes |
|---|---|---|
| `delete_socket` | `GET` then `DELETE /socket/{id}` | needs `confirm_name` |
| `delete_connector` | `GET` then `DELETE /connector/{id}` | needs `confirm_name`; refuses if a protected socket uses the connector |

Registered only when `BORDER0_MCP_ENABLE_IAM=true`:

| Tool | API | Notes |
|---|---|---|
| `create_connector_token`, `delete_connector_token` | `POST /connector/token`, `DELETE /connector/{id}/token/{token_id}` | value returned once; needs `expires_at` or `no_expiry` |
| `create_service_account`, `update_service_account`, `delete_service_account` | `/organizations/iam/service_accounts[/{name}]` | needs an admin `BORDER0_TOKEN` |
| `create_service_account_token`, `delete_service_account_token` | `/organizations/iam/service_accounts/{name}/tokens[/{id}]` | needs an admin `BORDER0_TOKEN`; value returned once |

Tokens cannot be updated, in the API or in Terraform: delete and create. Not covered: policies, groups,
users and approval flows.

### Known limits in Tailscale-managed organizations

- `snowflake`, `subnet_router` and `exit_node` sockets cannot be created; the API answers with HTTP 500.
- A connector cannot be renamed when `BORDER0_TOKEN` belongs to a service account; rename it in the portal.
  Deleting a connector with such a token can leave its device in the tailnet.
- Renaming a socket works as long as its stored upstream configuration can be read; without it the API answers
  with HTTP 500 and nothing changes. A rename changes the `svc:<name>` that ACL grants and URLs refer to.

Write requests are never retried. Resources on the protected list are never changed.

New tokens, auth keys and any password you pass to `create_socket` go through the AI client's context.
Prefer short expiries, and secret references resolved on the connector where the socket type allows them.

Recording shapes: `kind` is `text` (SSH terminal output, from `format=text`), `raw` (e.g. database
query logs, which have no text format; the tool falls back automatically), `events` (HTTP
sessions; paged by event index) or `empty`.

## Redaction

Every tool result passes through `internal/redact`. Strings under keys containing `password`,
`secret`, `private_key`, `privatekey`, `passphrase`, `token`, `credential`, `access_key`, `api_key`,
`auth_key`, `client_key` (or equal to `sshkey`, `upstream_key` or a credential-bearing HTTP header name) become `"[redacted]"`; under such a key holding an object or
array, all string leaves are redacted (this includes the usernames and certificates in a
`tls_auth_configuration`). All values in a `headers` array and the
`user:password@` part of any URL are redacted. The only exceptions
are values the API shows once, returned by the tool that created them. Any string containing `PRIVATE KEY-----` is redacted, and
long PEM certificates are replaced by `[omitted N bytes]`. A recording chunk containing a private
key is therefore redacted as a whole.

## Configuration (environment only)

| Variable | Default | |
|---|---|---|
| `BORDER0_TOKEN` | required | Border0 API token; the process exits if unset |
| `BORDER0_API_URL` | `https://api.border0.com/api/v1` | |
| `MCP_LISTEN_ADDR` | `:8108` | |
| `BORDER0_MCP_ENABLE_WRITES` | unset | `true` registers the sandbox tools and create/update for sockets and connectors |
| `BORDER0_MCP_ENABLE_DELETES` | unset | `true` registers `delete_socket` and `delete_connector` |
| `BORDER0_MCP_ENABLE_IAM` | unset | `true` registers service account writes and token creation/deletion |
| `BORDER0_MCP_PROTECTED_NAMES` | `border0-mcp` | comma-separated names or ids of sockets, connectors and service accounts no tool may change; replaces the default, so include this server's own socket and connector |
| `BORDER0_MCP_SANDBOX_PASSWORD_SSH`, `_MYSQL`, `_POSTGRES`, `_VNC`, `_RDP` | unset | upstream passwords for the playground targets; `create_sandbox_socket` returns an error naming the variable if the one it needs is missing. Never stored in this repository. |

The API is not contacted at startup.

## Install

Binaries for Linux, macOS and Windows (amd64, arm64) with `checksums.txt` are on the
[releases page](https://github.com/th3wingman/border0-mcp/releases).

    BORDER0_TOKEN=... ./border0-mcp

Container image (linux/amd64, linux/arm64):

    docker run --rm -p 127.0.0.1:8108:8108 -e BORDER0_TOKEN ghcr.io/th3wingman/border0-mcp:latest

Pushing a `v*` tag runs `.github/workflows/release.yml`, which publishes both.

## Build from source

Source: <https://github.com/th3wingman/border0-mcp> (default branch `main`).

    git clone https://github.com/th3wingman/border0-mcp.git && cd border0-mcp
    go test ./...
    docker build --network host -t local/border0-mcp:dev .
    docker run --rm -p 127.0.0.1:8108:8108 -e BORDER0_TOKEN local/border0-mcp:dev

MCP endpoint: `http://127.0.0.1:8108/mcp`.

## Deployment

The lab deployment (compose service, token file, NAT rule, Border0 socket, tailnet ACL, Aperture
connector), what was verified, and API notes for the next stages are in
[docs/lab-deployment.md](docs/lab-deployment.md).

## Stages

1. Read-only tools (implemented).
2. Write tools behind an explicit flag (2a: connector invite, sandbox sockets, kill session; implemented).
3. Parity with the Terraform provider: sockets, connectors, service accounts and tokens implemented;
   policies, groups, users and approval flows not.
