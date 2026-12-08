# Devices & Roles

Give each phone, laptop or tablet its own login and decide what it may do.
The master API key stays your admin credential; paired devices get their own
tokens that can be limited to certain areas, expire automatically, and be
revoked one by one.

!!! note "Requires an API key"
    Device logins only apply when the server runs with an API key
    (`jarvis auth create-key`). Without a key the server is unauthenticated
    and every caller already has full access.

## In the web app

Open **Settings → Devices**.

- **As admin** (master key or an admin device): enter a name, pick a role and
  how long the login lasts, then **Create code**. Share the code, or copy the
  link (`…/settings?pair=CODE`), which opens Settings on the other device with
  the code filled in. The list below shows every paired device: change its
  role or **Log out** to revoke it. **Roles & permissions** lets you tick the
  areas per role, set tool capabilities and add new roles.
- **On the new device**: enter the code under **Pair this device**. The token
  is stored as this browser's API key. **Log out this device** ends the login.

The link only works if the other device can reach the server's web UI
(same network, or a tunnel).

## Quick start (CLI)

```bash
# On the server: create a one-time code (valid 10 minutes)
jarvis devices pair --name "Anna's laptop" --role guest --ttl 1d

# On the new device: redeem it for a token (shown once)
curl -X POST http://<server>:8000/v1/devices/pair \
     -H 'Content-Type: application/json' -d '{"code": "ABCD-EFGH"}'
```

Use the returned `oj_dev_…` token exactly like an API key
(`Authorization: Bearer …`, or the API-key field of the web UI).

### Logging in as admin on someone else's computer

```bash
jarvis devices pair --name "At Max's place" --role admin --ttl 2h
```

The login ends by itself after two hours. You can end it sooner from that
computer (`POST /v1/devices/me/logout`) or from anywhere with
`jarvis devices revoke <id>`.

## Roles

| Role    | Areas | Tool capabilities |
|---------|-------|-------------------|
| `admin` | all   | all (cannot be changed) |
| `guest` | `chat` | none: tools that need a capability are blocked |

Create your own:

```bash
jarvis devices roles set friend \
    --area chat,memory \
    --cap memory:read \
    --cap "network:fetch@web_search" \
    --description "Chat and knowledge base, web search only"
jarvis devices set <device-id> --role friend
```

Role changes apply on the device's next request.

### Areas

| Area | Covers |
|------|--------|
| `chat` | chat completions, model list, sessions, speech, feedback |
| `memory` | memory/knowledge base, connectors & uploads, research, digest |
| `agents` | managed agents, templates, tool list, agent event stream |
| `channels` | messaging channels |
| `analytics` | analytics, telemetry, traces, savings, budget, `/metrics` |
| `system` | model pull/delete, cloud & security settings, learning, optimize, skills, tool approvals, device management, API docs |

Routes not listed belong to `system`, so a new endpoint is admin-only until
it is mapped.

### Capabilities

A capability grant is a capability glob (`file:read`, `memory:*`, `*`),
optionally followed by `@` and a tool-name glob (`network:fetch@web_*`).
Every tool an agent runs on behalf of a device request is checked against
the device's grants, in addition to the agent capability policy
(`[security.capabilities]`). Tools that need no capability (e.g. the
calculator) are always allowed.

!!! warning "Agents run later without the device's limits"
    Managed agents run on a schedule outside any request, so the creating
    device's role does not follow them. Give the `agents` area only to people
    you would trust with admin-level automation.

## Commands

| Command | Purpose |
|---------|---------|
| `jarvis devices pair --name N --role R [--ttl 2h]` | one-time pairing code |
| `jarvis devices list [--all]` | paired devices |
| `jarvis devices set ID [--role R] [--name N] [--ttl 7d\|never]` | change a device |
| `jarvis devices revoke ID` | log a device out now |
| `jarvis devices roles list\|set\|delete` | manage roles |
| `jarvis devices areas` | list areas |

## HTTP API

| Method & path | Who | Purpose |
|---------------|-----|---------|
| `POST /v1/devices/pair` | anyone holding a code | redeem a code for a token |
| `GET /v1/devices/me` | any authenticated caller | own role, areas, capabilities |
| `POST /v1/devices/me/logout` | paired device | revoke own token |
| `GET /v1/devices` | admin | list devices |
| `POST /v1/devices/pairing-codes` | admin | `{"name", "role", "ttl"}` |
| `PATCH /v1/devices/{id}` | admin | `{"role", "name", "ttl"}` |
| `DELETE /v1/devices/{id}` | admin | revoke |
| `GET/PUT/DELETE /v1/devices/roles[/{name}]` | admin | manage roles |
| `GET /v1/devices/areas` | admin | list areas |

Tokens and pairing codes are stored only as SHA-256 hashes in
`~/.openjarvis/devices.db` (file mode 0600). Pairing is locked for 15 minutes
after 20 wrong codes.
