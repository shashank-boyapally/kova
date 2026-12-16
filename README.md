# Kova

**Connect your services once. Let every AI agent reach them through Kova.**

Kova is an open-source, self-hostable hub for agent connectors — think *"Sign in with
Google", but for the tools your AI agents use*. You connect Gmail, Slack, GitHub and
friends to Kova once; then any agent that speaks [MCP](https://modelcontextprotocol.io)
plugs into a single Kova URL and gets exactly the connectors you've allowed it — nothing
more.

```
Claude Duet ─┐                       ┌─▶ Gmail
OpenAI Dots ─┼──▶  Kova  /mcp  ──────┼─▶ Slack
Meta Muse  ──┘  (one URL, one        └─▶ GitHub
                 token per agent)
```

- **One endpoint.** A remote MCP server over streamable HTTP. Agents never see your
  provider credentials — only tool results.
- **Per-agent access.** Each agent has its own token and its own grants. Duet can read
  your mail while Muse only sees Slack. Revoking one agent never touches another.
- **Security first.** Hashed tokens, immediate revocation, deny-by-default tool access,
  per-call audit log, credentials encrypted at rest (in progress). See
  [docs/architecture.md](docs/architecture.md).
- **Easy to self-host.** One container, SQLite by default, Postgres when you want it.

> **Status: early (v0.1).** The MCP server and per-agent token/grant enforcement work
> today. Connector credential storage, the first real connectors (Gmail, Slack, GitHub),
> the OAuth login flow for agents and the web portal are next — see the
> [roadmap](docs/architecture.md#roadmap).

## Quick start

```bash
docker compose up -d --build

# create yourself and an agent, then mint the agent's token (shown once)
docker compose exec kova kova user create you@example.com
docker compose exec kova kova agent create --user you@example.com "Claude Duet"
docker compose exec kova kova token issue agt_…
```

Point your agent's MCP connector at `http://localhost:8080/mcp` with header
`Authorization: Bearer kova_at_…`, then ask it to call `kova_whoami`.

For anything beyond localhost, run Kova behind a TLS-terminating reverse proxy and set
`KOVA_PUBLIC_URL` to the public `https://` URL — tokens are bound to it.

### Without Docker

```bash
uv sync
uv run kova user create you@example.com
uv run kova serve            # http://127.0.0.1:8080
```

## Managing access

```bash
kova agent create --user you@example.com "Meta Muse"
kova connection add --user you@example.com slack   # placeholder until connector OAuth lands
kova grant add agt_… slack       # Muse can now see Slack tools
kova grant remove agt_… slack    # …and now it can't (takes effect on the next request)
kova token revoke <token id>     # kill one token
kova agent disable agt_…         # kill every token of one agent; others keep working
kova audit --user you@example.com
```

## Configuration

| Variable            | Default                          | Meaning                                    |
|---------------------|----------------------------------|--------------------------------------------|
| `KOVA_PUBLIC_URL`   | `http://localhost:8080`          | URL agents use to reach Kova; tokens are bound to `<this>/mcp` |
| `KOVA_HOST`         | `127.0.0.1` (`0.0.0.0` in Docker) | Bind address                               |
| `KOVA_PORT`         | `8080`                           | Bind port                                  |
| `KOVA_DATABASE_URL` | `sqlite+aiosqlite:///./kova.db`  | Any SQLAlchemy async URL                   |

## Writing a connector

```python
from kova.connectors import Connector, tool

class Gmail(Connector):
    provider = "gmail"
    display_name = "Gmail"

    @tool(description="Search the user's mail.")
    async def search(self, query: str) -> str:
        ...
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
