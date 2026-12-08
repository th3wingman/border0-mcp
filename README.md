# border0-mcp

A small MCP server that gives AI clients **read-only** access to a Border0 organization
(sockets, connectors, sessions, session recordings, audit log). Stage 1 of 3 is read-only; stage 2a
adds five write tools behind `BORDER0_MCP_ENABLE_WRITES=true`.

Transport: Streamable HTTP (stateless) at `/mcp`; `GET /healthz` returns 200.
There is no authentication on the MCP endpoint and no `Host`/`Origin` check: restrict access
with the network. The Border0 token is only used for outbound API calls.

## Tools

The first eight tools are always registered and annotated `readOnlyHint: true`. Results are one text item of compact JSON.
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

Write tools (stage 2a), registered only when `BORDER0_MCP_ENABLE_WRITES=true`:

| Tool | API | Notes |
|---|---|---|
| `create_connector_invite` | `POST /connector/install_tokens` | returns `invite_code` (8h, single use) for installing a Border0 connector |
| `get_connector_invite_status` | `GET /connector/install_tokens/{code}` | read-only; `pending` or `installed` with connector id/name |
| `create_sandbox_socket` | `POST /socket` | `target` ssh/http/mysql/postgres/vnc/rdp/tcp pointing at Border0's public playground servers; body built server-side; tagged `managed_by=border0-mcp`, `sandbox=true` |
| `delete_sandbox_socket` | `GET` then `DELETE /socket/{id}` | destructive; refuses unless the socket has both tags |
| `kill_session` | `PUT /session/{socket_id}/{session_id}` `{"killed":true}` | destructive; UUIDs validated |

Write requests are never retried.

Recording shapes: `kind` is `text` (SSH terminal output, from `format=text`), `raw` (e.g. database
query logs, which have no text format; the tool falls back automatically), `events` (HTTP
sessions; paged by event index) or `empty`.

## Redaction

Every tool result passes through `internal/redact`. Strings under keys containing `password`,
`secret`, `private_key`, `privatekey`, `passphrase`, `token`, `credential`, `access_key`, `api_key`
(or equal to `sshkey`/`upstream_key`) become `"[redacted]"`; under such a key holding an object or
array, all string leaves are redacted. Any string containing `PRIVATE KEY-----` is redacted, and
long PEM certificates are replaced by `[omitted N bytes]`. A recording chunk containing a private
key is therefore redacted as a whole.

## Configuration (environment only)

| Variable | Default | |
|---|---|---|
| `BORDER0_TOKEN` | required | Border0 API token; the process exits if unset |
| `BORDER0_API_URL` | `https://api.border0.com/api/v1` | |
| `MCP_LISTEN_ADDR` | `:8108` | |
| `BORDER0_MCP_ENABLE_WRITES` | unset | `true` registers the five write tools (13 tools instead of 8) |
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

1. Read-only tools (this stage).
2. Write tools behind an explicit flag (2a: connector invite, sandbox sockets, kill session; implemented).
3. Parity with the portal / Terraform provider.
