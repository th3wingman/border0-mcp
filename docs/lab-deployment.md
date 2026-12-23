# Lab deployment and API notes

State as of 2026-12-23. The stack this server runs in is documented in `~/ops/your-tailnet/README.md`
(the parent directory, not part of this repository); this file covers only what concerns `border0-mcp`.

## Where it runs

| Thing | Value |
|---|---|
| Host | VM `mcp-server` (`<vm-ip>`), compose project in `/root/mcp` |
| Container | `mcp-border0-mcp-1`, image `local/border0-mcp:dev`, `<container-ip>:8108` |
| Token | `/root/mcp/border0-mcp.env` (mode 600), one line `BORDER0_TOKEN=...`, role `member` |
| Border0 socket | `border0-mcp`, type `tls`, ID `<socket-id>` |
| Tailscale Service | `border0-mcp.your-tailnet.ts.net:8108`, VIP `<service-vip>` |
| Aperture connector | `Border0` (tools appear as `Border0_<tool>` on `https://aperture.your-tailnet.ts.net/v1/mcp`) |

Compose service (identical in the VM and laptop compose files):

```yaml
  border0-mcp:
    image: local/border0-mcp:dev
    build:
      context: ./border0-mcp
      network: host   # the mcp network has no internet egress during build
    restart: unless-stopped
    hostname: border0-mcp
    dns: [1.1.1.1]
    env_file:
      - path: border0-mcp.env
        required: false
    environment:
      MCP_LISTEN_ADDR: ":8108"
      BORDER0_MCP_ENABLE_WRITES: "true"
      # this server's own socket and connector: no tool may change them
      BORDER0_MCP_PROTECTED_NAMES: "border0-mcp,<connector-name>"
    networks:
      mcp:
        ipv4_address: <container-ip>
```

Host prerequisites that are not in compose:

- NAT rule, saved in `/etc/iptables/rules.v4`:
  `-A POSTROUTING -s <container-ip>/32 -o <uplink-if> -j MASQUERADE`. Docker's own NAT is off on this VM.
- Tailnet ACL: `svc:border0-mcp` must be in the `dst` list of the grant for `host:aperture`
  (and of any grant for people). Without it Aperture shows the connector as `ready` with 0 tools.

## Deploy a new build

Before an upgrade, keep the running image. Skip this on a first install and when retrying a failed rollout,
otherwise the rollback tag ends up on the broken build:

```bash
docker tag local/border0-mcp:dev local/border0-mcp:rollback   # on the VM
```

The VM has no git or rsync, so the source is copied with tar and built there.

```bash
S="ssh -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519 root@<vm-ip>"
tar -C ~/ops/your-tailnet --exclude=.git -czf - border0-mcp \
  | $S 'rm -rf /root/mcp/border0-mcp && tar -C /root/mcp -xzf -'
$S 'cd /root/mcp && docker compose build border0-mcp && docker compose up -d --no-deps border0-mcp'
```

After a deploy that adds or removes tools:

1. Refresh the `Border0` connector in Aperture; it caches the tool list.
2. Add new tools to the tailnet policy and to the JIT flows (see "Access through Aperture"). Agents do not
   see a tool the policy does not name.

To roll back: `docker tag local/border0-mcp:rollback local/border0-mcp:dev`, then the same `up` command.

## Verify

`mcpt.sh` is the one-line MCP session script from the parent README (`/root/mcp/mcpt.sh` on the VM).

```bash
# on the VM, straight to the container
/root/mcp/mcpt.sh http://<container-ip>:8108/mcp list_sockets '{"page_size":5}'
# from a tailnet device, through the Border0 socket
mcpt.sh http://border0-mcp.your-tailnet.ts.net:8108/mcp list_connectors '{}'
# through Aperture: tool name is Border0_list_connectors on https://aperture.your-tailnet.ts.net/v1/mcp
```

Verified on 2026-12-03 from the laptop through the socket: all 8 tools return data, `tools/list` shows
8 tools, all read-only, and both the service name and the VIP work. Through Aperture:
`Border0_list_connectors` returned data.

Verified on 2026-12-23 with `BORDER0_MCP_ENABLE_WRITES=true`: `tools/list` shows 23 tools. As an agent through
Aperture: 15 read-only tools without a grant, six more with "MCP write: Border0", no delete tools. `update_socket`
changed and restored a sandbox socket's description and kept its tags, connector and upstream. Names on the
protected list were refused.

In a separate organization the same build created, updated and deleted sockets of nine types (ssh, http,
database, tls, vnc, rdp, elasticsearch, kubernetes, aws_s3), created and deleted connectors, switched the
built-in SSH service on and off, and renamed sockets. Not run live: the IAM write tools.

## What the live org looks like

- 14 sockets. About 430 sessions, almost all of type `tls`: every TCP connection through a `tls`
  socket is logged as a session, and the MCP traffic of this lab goes through `tls` sockets. This is
  why `list_sessions` hides `tls` unless `include_tls` is set.
- Recordings exist for SSH (`asciinema`, served as text) and database sessions
  (`database_query_log`, newline-delimited JSON, served raw only; `format=text` gives 404).
- No HTTP session has a recording, so the `events` path of `get_session_recording` is covered by
  unit tests only.
- Recording text is returned as recorded. Anything typed or printed in a session, including
  passwords, reaches the model. Only chunks containing a PEM private key marker are redacted.

## API notes for the next stages

Sources: Swagger spec `mysocketio/api/internal/docs/v1_swagger.json` (incomplete), router
`internal/app/api/api.go`, handlers under `internal/app/api/handlers/v1/`.

- **HTTP client.** `border0-go` v1.4.128 does not export a generic request method and has no session
  API, so stage 1 uses a small stdlib client (`internal/b0api`, GET only). For typed socket creation
  in stage 2, `border0-go`'s `CreateSocket`/`UpdateSocket`/`DeleteSocket` are available.
- **Roles.** Service accounts are `client`, `read only`, `service manager`, `policy manager`, `member` or
  `admin`. `member` can manage sockets and connectors but only read service accounts; IAM writes need `admin`. Handlers
  check `rolepolicy.Evaluate` with an action, the resource type, the socket name and the socket tags,
  so tags can influence who may manage a socket.
- **Kill a session.** `PUT /session/{socket_id}/{session_id}` with body `{"killed": true}`. Both IDs
  must be UUIDs.
- **Update a socket.** `PUT /socket/{id_or_name}` is **not** a partial update. `socket_type` is required.
  Omitting `tags`, `display_name`, `custom_domains` or the `cloud_authentication_*` lists clears them.
  `connector_ids` is ignored unless `upstream_configuration` is sent too. `name` and `description` are
  applied only when non-empty; `recording_enabled` is unchanged when omitted. `upstream_configuration`, when present, is handed to the
  service builder as a whole. `GET .../upstream_configurations` returns credentials **decrypted**, so its
  output must always be redacted. `update_socket` handles all of this.
- **Create / delete a socket.** `POST /socket` (rate limit 300/min), `DELETE /socket/{id_or_name}`
  (500/min). A working `tls` create body is in `~/ops/your-tailnet/create-mcp-sockets.sh`.
- **Renaming a socket** fails in Tailscale-managed organizations unless `upstream_configuration` is in the same
  request; `update_socket` sends the stored one back, or tries without it if it cannot be read. A rename
  also changes the DNS name and Tailscale Service name, which breaks `svc:` entries
  in the tailnet ACL and connector URLs in Aperture.
- **Secondary socket endpoints** (`/upstream_configurations`, `/connectors`) accept only the socket
  ID, not the name.

## Stage 2a: write tools for the onboarding demo

Enabled with `BORDER0_MCP_ENABLE_WRITES: "true"` under `environment` in the compose service; that wins over
`border0-mcp.env`, so change it there. It is logged at startup as `writes_enabled`. With all three switches off
the server exposes only the 13 read-only tools. Add to `border0-mcp.env` on the VM (never commit):

```
BORDER0_MCP_SANDBOX_PASSWORD_SSH=...      # also _MYSQL, _POSTGRES, _VNC, _RDP as needed
```

Passwords for the public playground servers are in the Border0 FAQ ("Are there any example or
sandbox server I can connect to?"). The `member` token must be allowed to create connector invites
and sockets, delete sockets and update sessions.

Demo flow for an agent:

1. `create_connector_invite` returns an invite code. The agent installs the Border0 connector with it
   on the empty box over its own SSH (this server never touches hosts).
2. `get_connector_invite_status` until `installed`; take `connector_id`.
3. `create_sandbox_socket` per target. Sockets are tagged `managed_by=border0-mcp` and `sandbox=true`.
   The tailnet ACL must grant `svc:<socket name>` before anyone can connect.
4. Clean up with `delete_sandbox_socket` (only works on sockets with both tags). `kill_session`
   terminates a live session.

Socket bodies follow the typed structs of `border0-go` (`types/service`): `ssh` is `ssh` /
`standard` with `username_and_password` auth (`username_provider: defined`); `mysql` and `postgres`
are `database` sockets with `upstream_type` `mysql`/`postgres` and a standard database config;
`http` is a standard HTTP config with `upstream_http_hostname`; `vnc` and `rdp` carry host, port and
credentials directly; `tcp` is socket type `tls` (as in `create-mcp-sockets.sh`). Recording defaults
to on except for `tcp`.

## Demo run, 2026-12-03

The flow above was run against an empty Debian 13 droplet (`168.144.169.204`, `debian-s-1vcpu-1gb-syd1`).

| Step | Result |
|---|---|
| `create_connector_invite` | Code returned; the connector was installed with it unattended over SSH |
| `get_connector_invite_status` | `installed`, connected, connector ID `<connector-id>` |
| `create_sandbox_socket` for `ssh`, `tcp`, `http` | Created and active on the connector |
| Same three deleted and recreated by an agent through Aperture (`Border0_*` tools) | 12 tool calls, all succeeded; names and VIPs unchanged |

Observations:

- A deleted socket is still returned by the API for a few seconds.
- The installer also creates a built-in SSH service for the host (`ssh-<hostname>`).
- `ssh` and `tcp` sockets got a Tailscale VIP within about 30 seconds. The `http` socket shows no VIP in
  `tailzero status services`, although the API reports one; its browser URL
  (`https://<name>-your-tailnet.border0.io`) redirects to the Border0 login.
- Nobody connected through a sandbox socket from the lab side; the tailnet ACL needs `svc:<name>` grants
  first, and SSH or database sockets probably need more than the `tcp` permission.
- Aperture cached the 8-tool list after the deploy that added the write tools; it showed 13 after a refresh.
- Not run live: `kill_session`, and sandbox sockets of type `mysql`, `postgres`, `vnc`, `rdp`.

## Access through Aperture

Since 2026-12-04 the tailnet policy decides who may call which tool (see `tailnet-acl/README.md` in the
parent directory). For this server:

| Class | Tools | Who |
|---|---|---|
| read | the 13 read-only tools, `get_connector_invite_status` and `get_socket_config_schema` | humans; agents at all times |
| mutate | `create_connector_invite`, `create_sandbox_socket`, `create_socket`, `update_socket`, `create_connector`, `update_connector` | humans; agents with the JIT flow "MCP write: Border0" |
| delete | `delete_sandbox_socket`, `kill_session` | humans; agents with "MCP full access: Border0" |

`update_socket` and `update_connector` carry `destructiveHint: true`, because they overwrite state. Class them by
name, not by that hint. With the delete or IAM switch on, their tools need classifying too. With the delete
switch on, also move `update_connector` to the delete class: it can then delete a connector's built-in SSH socket.

Aperture connector config (entry under the MCP servers map):

```json
"Border0": {
    "protocol":    "mcp",
    "url":         "https://border0-mcp.your-tailnet.ts.net/mcp",
    "provider":    "Custom",
    "description": "Border0 / tailscale-pam: sockets, connectors, service accounts, sessions, session recordings, audit log.",
},
```

## Design notes

Design decision: one server per Border0 org. A second org is a second container with its own token,
socket and Aperture connector.
