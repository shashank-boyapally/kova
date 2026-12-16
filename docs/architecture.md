# Kova architecture

Kova is a self-hostable hub that holds a user's connector logins (Gmail, Slack,
GitHub, …) and lets each of their AI agents reach those connectors through one
remote MCP endpoint. Every agent has its own credential, and sees only the
connectors the user has granted it.

```
 Claude Duet ─┐                          ┌──────────── Kova ─────────────┐
 OpenAI Dots ─┼─ MCP (streamable HTTP) ─▶│ /mcp                          │──▶ Gmail API
 Meta Muse  ──┘   Authorization: Bearer  │  1. verify agent token        │──▶ Slack API
                  kova_at_<id>_<secret>  │  2. load agent's grants       │──▶ GitHub API
                                         │  3. filter tools/list         │
       user ── browser ── /portal ──────▶│  4. gate tools/call           │
                                         │  5. decrypt connector creds   │
                                         │  6. audit                     │
                                         └──────────── DB ───────────────┘
```

## Concepts

| Concept      | What it is                                                                 |
|--------------|-----------------------------------------------------------------------------|
| User         | A person who owns connections and agents.                                   |
| Connection   | One user's login to one provider (e.g. their Gmail). Holds encrypted OAuth tokens. One per provider per user in v1. |
| Agent        | An AI client the user plugs into Kova ("Claude Duet", "Muse"). Belongs to one user. |
| Agent token  | The credential an agent presents. An agent may hold several; each is revocable on its own. |
| Grant        | "Agent X may use connection Y." The only thing that makes a connector's tools visible to an agent. |
| Audit event  | Append-only record of tool calls, denials, and credential changes. Never stores tool arguments or results. |

## Request path (MCP)

1. **Transport auth (HTTP layer).** Every request to `/mcp` must carry
   `Authorization: Bearer <agent token>`. The token is checked against the
   database *on every request*, so revocation takes effect immediately — no
   cache, no JWT that stays valid until expiry. Missing or bad tokens get a
   `401` with an RFC 9728 `WWW-Authenticate: Bearer resource_metadata=…`
   header so OAuth-capable clients can discover how to log in.
2. **Agent middleware (MCP layer).** A `ServerMiddleware` resolves the
   calling agent and its grants, then:
   - `tools/list` → returns only core tools plus tools of granted connectors.
     The result is marked `cacheScope: private`, `ttlMs: 0` so no client or
     proxy can reuse one agent's list for another.
   - `tools/call` → if the tool belongs to a connector the agent is not granted,
     the call is refused with exactly the same error as a non-existent tool
     (`Unknown tool: …`), so agents can't probe for what else the user has
     connected.
   - Every allowed and refused call is written to the audit log.
3. **Tool execution.** The tool asks the vault for credentials *for this agent
   and this provider*. The vault re-checks the grant before decrypting
   (defence in depth: a bug in step 2 must not leak credentials).

## Token format

```
kova_at_<16 hex token id>_<43 char urlsafe secret>
```

- 256-bit random secret. The DB stores only `sha256(secret)`; comparison is
  constant-time. The token id is a lookup key, never a secret.
- The fixed `kova_at_` prefix makes leaked tokens greppable and lets us
  register a GitHub secret-scanning pattern.
- Tokens are shown once at creation and can never be retrieved again.
- Agent tokens are bound to Kova's MCP resource URL (RFC 8707 `resource`),
  and the server refuses tokens bound to any other resource.

## Connecting agents

| Client        | How it connects                                                                 |
|---------------|----------------------------------------------------------------------------------|
| Claude Duet   | Remote MCP connector → Kova URL → OAuth 2.1 (PKCE + dynamic client registration). |
| OpenAI Dots   | Same as Duet.                                                                    |
| Meta Muse     | User gives Muse the Kova URL in chat. If Muse runs the standard MCP OAuth discovery, it gets the same flow. **Open question:** if it can only take a bare URL, we need a per-agent *capability URL* (`/mcp/c/<token>`). That puts a secret in a URL (logs, chat history), so it would be opt-in, short-lived, and clearly labelled in the portal. Needs verifying against Muse's real behaviour before we build it. |
| Anything else | Static bearer token from `kova token issue` (CLI or portal).                    |

In the OAuth flow Kova is its own authorization server: the consent screen is
where the user picks (or creates) which **agent** the client is, and which
connectors it gets. Every OAuth access token Kova issues is an ordinary agent
token underneath, so revocation and grants work the same way.

## Secrets at rest (phase 2)

- **Envelope encryption.** Each connection's OAuth tokens are encrypted with
  AES-256-GCM under a per-connection data key; data keys are wrapped by a key
  encryption key (`KOVA_MASTER_KEY`, or a KMS in later versions).
- **AAD binding.** The ciphertext's associated data is `(connection id, user id,
  provider)`, so a row's ciphertext cannot be copied onto another row.
- **Key rotation** via a `key_id` column; old keys stay decrypt-only.
- Provider refresh tokens never leave Kova; agents never see any provider
  credential, only tool results.

## Repo layout

```
kova/
├── src/kova/
│   ├── config.py          # Settings from KOVA_* env vars
│   ├── db.py              # SQLAlchemy models + async engine
│   ├── tokens.py          # mint / parse / hash agent tokens
│   ├── store.py           # users, agents, tokens, connections, grants, audit
│   ├── auth.py            # MCP TokenVerifier → AgentPrincipal
│   ├── access.py          # per-agent MCP middleware (list filter, call gate)
│   ├── connectors/
│   │   ├── base.py        # Connector base class, @tool decorator, registry
│   │   └── …              # gmail, slack, github (phase 3)
│   ├── server.py          # MCPServer factory + core tools (kova_whoami)
│   ├── app.py             # ASGI app (MCP now; portal + OAuth later)
│   └── cli.py             # `kova serve | user | agent | token | connection | grant`
├── tests/
├── docs/architecture.md
├── Dockerfile, docker-compose.yml
└── .github/workflows/ci.yml
```

## Roadmap

1. **MCP server + per-agent tokens** ← *this change*. Bearer tokens, grants,
   filtering, audit, CLI, Docker.
2. **Vault.** Envelope encryption of connector credentials; Alembic migrations.
3. **First connectors** (2–3, done well): Gmail, Slack, GitHub. Read-only
   tools first; write tools behind a separate per-grant "can write" toggle.
4. **OAuth 2.1 authorization server** for Duet/Dots/Muse, with a consent
   screen that binds the client to an agent.
5. **Portal.** Log in, connect providers, toggle agent ↔ connector grants,
   revoke agents, view audit log.

Out of scope for v1: a shared browser for agents.
