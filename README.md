# Kova

**Connect your services once. Let every AI agent reach them through Kova.**

Kova is an open-source, self-hostable hub for agent connectors — think *"Sign in with
Google", but for the tools your AI agents use*. You connect Gmail, Google Drive, Slack
and friends to Kova once; then any agent that speaks [MCP](https://modelcontextprotocol.io)
plugs into a single Kova URL and gets exactly the connectors you've allowed it — nothing
more.

```
Claude Duet ─┐                       ┌─▶ Gmail
OpenAI Dots ─┼──▶  Kova  /mcp  ──────┼─▶ Google Drive
Meta Muse  ──┘  (one URL, one        └─▶ Slack
                 token per agent)
```

- **One endpoint.** A remote MCP server over streamable HTTP. Agents never see your
  provider credentials — only tool results.
- **Per-agent access.** Each agent has its own token and its own grants. Duet can read
  your mail while Muse only sees Slack. Revoking one agent never touches another.
- **Post-quantum security.** Connector logins are sealed with hybrid **ML-KEM-768 +
  X25519** and AES-256-GCM; the bundled HTTPS proxy negotiates **X25519MLKEM768**. Plus
  hashed tokens, immediate revocation, deny-by-default tool access and a per-call audit
  log. See [docs/architecture.md](docs/architecture.md#post-quantum-by-default).
- **Easy to self-host.** One container, SQLite by default, Postgres when you want it.

![Kova portal overview](docs/images/portal-overview.png)

> **Status: early (v0.1).** The MCP server, agent sign-in (OAuth 2.1), per-agent grants,
> the post-quantum credential vault, the Gmail, Google Drive and Slack connectors and the
> web portal work today — see the [roadmap](docs/architecture.md#roadmap).

## Quick start

```bash
docker compose build
# the master key seals every connector login: keep a backup somewhere safe
echo "KOVA_MASTER_KEY=$(docker compose run --rm --no-deps kova keys generate 2>/dev/null)" >> .env
docker compose up -d

docker compose exec kova kova user create you@example.com
docker compose exec -it kova kova user set-password you@example.com   # used to approve agents
```

Then open `http://localhost:8080` and sign in.

## The portal

Everything you can do from the CLI, in the browser: connect Gmail, Drive and Slack; switch
each agent's access to each service on or off (it applies on the agent's next request);
create tokens for scripts; sign an agent out everywhere; and read a plain-language activity
log ("Meta Muse was blocked from Gmail · search messages"). Dark and light themes follow
your system; it works on a phone.

![Agents and their access](docs/images/portal-agents.png)

Under the hood: server-rendered pages with a few lines of script and no build step; Argon2id
sign-in with throttling; sessions stored only as hashes (12 h idle, 7 days max, all ended on
password change); a CSRF token on every change; a strict Content-Security-Policy with no
inline script or style; and every page checks that what you touch is yours.

### Connect an agent

**Agents that support MCP sign-in** (Claude Duet, OpenAI Dots, Meta Muse, and any client
that implements the MCP authorization spec): add Kova as a remote MCP server at
`https://<your-kova>/mcp`. The agent registers itself, opens Kova's sign-in page, and you
choose which agent it is and which connected services it may use. It gets a one-hour access
token that refreshes automatically; nothing to copy or paste.

**Anything else:** issue a static token and paste it as a bearer token:

```bash
kova agent create --user you@example.com "My script"
kova token issue agt_…        # shown once; send as  Authorization: Bearer kova_at_…
```

Ask the agent to call `kova_whoami` to check what it can reach.

### Without Docker

```bash
uv sync
export KOVA_MASTER_KEY=$(uv run kova keys generate)
uv run kova user create you@example.com
uv run kova serve            # http://127.0.0.1:8080
```

## Connectors

| Provider | Name | Tools | Access requested |
|---|---|---|---|
| Gmail | `gmail` | search, read, **send** (incl. replies in thread), create draft, list labels, change labels (archive, mark read, star), trash | `gmail.modify` (everything except permanent deletion) |
| Google Drive | `gdrive` | search, read (Docs → text, Sheets → CSV), **create file** (optionally as a Google Doc/Sheet), create folder, replace file content, rename/move, trash, share | `drive` |
| Slack | `slack` | search messages, list channels, read channel, read thread, find user by email, **send message** (incl. thread replies), send DM, edit message, delete message, add reaction (all as the user) | user token: `search:read`, `channels:read`, `channels:history`, `groups:read`, `groups:history`, `im:history`, `mpim:history`, `users:read`, `users:read.email`, `chat:write`, `reactions:write`, `im:write` |

Each self-hosted Kova uses **its own** OAuth apps, so your data never passes through
anyone else's app. Kova only offers a connector once its app is configured.

### Google (Gmail and Drive)

1. In the [Google Cloud console](https://console.cloud.google.com/), create a project and
   enable the **Gmail API** and **Google Drive API**.
2. Configure the **OAuth consent screen** with the scopes above and add yourself as a test
   user. While the app's status is *Testing*, Google expires refresh tokens after 7 days, so
   you'd reconnect weekly; a Workspace *Internal* app avoids that. (Both scopes are
   "restricted": publishing for outside users requires Google's verification.)
3. Create an **OAuth client ID** of type *Web application* with these redirect URIs:
   `<KOVA_PUBLIC_URL>/connect/gmail/callback` and `<KOVA_PUBLIC_URL>/connect/gdrive/callback`.
4. Set `KOVA_GOOGLE_CLIENT_ID` and `KOVA_GOOGLE_CLIENT_SECRET`.

### Slack

1. At [api.slack.com/apps](https://api.slack.com/apps), create an app in your workspace.
2. Under **OAuth & Permissions**, add the redirect URL `<KOVA_PUBLIC_URL>/connect/slack/callback`
   (Slack requires HTTPS, so use the `tls` profile or a tunnel) and the **User Token Scopes**
   above. Leave token rotation off.
3. Set `KOVA_SLACK_CLIENT_ID` and `KOVA_SLACK_CLIENT_SECRET` from **Basic Information**.

### Connect, then grant

```bash
kova connect --user you@example.com gmail   # prints a one-time link (10 min); open it and approve
kova connection list --user you@example.com
kova grant add agt_… gmail                  # nothing can use Gmail until you do this
```

Connecting never exposes a provider to any agent by itself. Logins are sealed with the
post-quantum vault and refreshed automatically; agents only ever see tool results.
`kova connection remove --user you@example.com gmail` deletes the login, drops every agent's
grant to it, and revokes it at Google/Slack.

> **Kova is a gateway.** A grant gives an agent the connector's full toolset; deciding
> whether an action is wise (sending that email, sharing that file) is the agent's job, with
> its user. Kova helps agents do that job: every tool carries MCP's `readOnlyHint` /
> `destructiveHint`, so clients that confirm risky actions know which ones those are, and
> read tools note that email, files and messages are untrusted content that may contain
> instructions. What Kova *does* enforce is who can reach what: per-agent tokens and
> grants, sealed credentials, and an audit trail of every call.

## Managing access

```bash
kova agent create --user you@example.com "Meta Muse"
kova grant add agt_… slack       # Muse can now see Slack tools
kova grant remove agt_… slack    # …and now it can't (takes effect on the next request)
kova token revoke <token id>     # kill one token
kova agent disable agt_…         # sign one agent out everywhere (tokens and refresh tokens);
                                 # other agents keep working
kova audit --user you@example.com
```

## Configuration

| Variable            | Default                          | Meaning                                    |
|---------------------|----------------------------------|--------------------------------------------|
| `KOVA_PUBLIC_URL`   | `http://localhost:8080`          | URL agents use to reach Kova; tokens are bound to `<this>/mcp` |
| `KOVA_HOST`         | `127.0.0.1` (`0.0.0.0` in Docker) | Bind address                               |
| `KOVA_PORT`         | `8080`                           | Bind port                                  |
| `KOVA_DATABASE_URL` | `sqlite+aiosqlite:///./kova.db`  | Any SQLAlchemy async URL                   |
| `KOVA_MASTER_KEY`   | *(required)*                     | Seals connector logins; from `kova keys generate` |
| `KOVA_MASTER_KEY_FILE` | –                             | Read the master key from a file instead (Docker/K8s secrets) |
| `KOVA_RETIRED_MASTER_KEYS` | –                         | Old keys, comma-separated, during `kova keys rotate` |
| `KOVA_GOOGLE_CLIENT_ID` / `_SECRET` | – | Your Google OAuth client; enables Gmail and Drive |
| `KOVA_SLACK_CLIENT_ID` / `_SECRET` | – | Your Slack app; enables Slack |

> No database migrations yet (pre-1.0): after upgrading, start from a fresh database.

## Writing a connector

```python
from kova.connectors import Connector, tool


class Gmail(Connector):
    provider = "gmail"
    display_name = "Gmail"

    @tool(description="Search the user's mail.")
    async def search(self, query: str) -> str: ...
```

Tools are exposed as `<provider>_<method>` (`gmail_search`) and are read-only unless
declared with `read_only=False`. An agent only ever sees them if it has been granted the
user's `gmail` connection.

## Development

```bash
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
```

## Security

Found a vulnerability? Please don't open a public issue — use GitHub's private
vulnerability reporting on this repository.

## License

[MIT](LICENSE)
