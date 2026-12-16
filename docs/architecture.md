# Kova architecture

Kova is a self-hostable hub that holds a user's connector logins (Gmail, Google Drive,
Slack, …) and lets each of their AI agents reach those connectors through one
remote MCP endpoint. Every agent has its own credential, and sees only the
connectors the user has granted it.

```
 Claude Duet ─┐                          ┌──────────── Kova ─────────────┐
 OpenAI Dots ─┼─ MCP (streamable HTTP) ─▶│ /mcp                          │──▶ Gmail API
 Meta Muse  ──┘   Authorization: Bearer  │  1. verify agent token        │──▶ Slack API
                  kova_at_<id>_<secret>  │  2. load agent's grants       │──▶ Drive API
                                         │  3. filter tools/list         │
       user ── browser ── /portal ──────▶│  4. gate tools/call           │
                                         │  5. open sealed creds (PQ)    │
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

## Connecting providers (OAuth)

1. `kova connect --user U gmail` (later: the portal) creates a **connect request**:
   a random `state` (only its hash is stored), the user and provider, and a PKCE verifier
   sealed by the vault. It expires in 10 minutes and works once.
2. `/connect/start?state=…` redirects to the provider's consent screen with the PKCE
   challenge (Google). Slack uses its confidential-client flow with *user* scopes.
3. `/connect/<provider>/callback` atomically consumes the request, exchanges the code
   (with the verifier), checks every requested scope was actually granted, labels the
   account, and seals the tokens. The browser is never trusted for *who* is connecting;
   that comes from the request the `state` points to.
4. Connecting grants nothing: an agent sees the provider only after `kova grant add`.
5. During tool calls, expired access tokens are refreshed (or once on a `401`) and the
   new tokens re-sealed, through the same grant check as reading them.
6. Agent-supplied ids are validated before they go into provider URL paths; email headers
   are built with the standard library (newlines in headers are refused); provider content
   is returned as data with an explicit "untrusted" note in each read tool's description.

**Kova is a gateway, not a policy engine.** A grant gives an agent everything the
connector offers. Whether a given send, share or trash is wise is the agent's decision with
its user; Kova supports it by labelling every tool with MCP's `readOnlyHint` and
`destructiveHint`. Kova's own job is the boundary: which agent can reach which of the
user's accounts, with credentials no agent ever sees, and an audit trail.

## Connecting agents (Kova as an OAuth 2.1 server)

Clients that implement the MCP authorization spec (Claude Duet, OpenAI Dots, Meta Muse,
…) sign in by themselves:

1. The client calls `/mcp`, gets `401` + `WWW-Authenticate: Bearer resource_metadata=…`,
   reads the protected-resource metadata, then Kova's authorization-server metadata.
2. It registers itself (RFC 7591 dynamic client registration). Registration is open, as
   the spec expects, but redirect URIs must be HTTPS or loopback, and the client's name is
   shown on the consent screen as *self-declared*, next to the host it redirects to.
3. `/authorize` (PKCE S256 required; a `resource` other than Kova's own `/mcp` is refused)
   parks the request for 10 minutes and sends the browser to `/oauth/consent`.
4. The user signs in with their Kova email and password (Argon2id, throttled per email and
   per address, same work for unknown accounts). A cookie whose hash is stored on the request
   means only the browser that signed in can approve; every form carries a CSRF token.
5. The user picks **which agent** this client is (new or existing) and which connected
   services it may use. Approving issues a 256-bit, single-use, 5-minute code.
6. `/token` exchanges the code (verifier checked) for a **1-hour access token** (an ordinary
   `kova_at_` agent token) and a **30-day refresh token** (`kova_rt_`). Refresh tokens rotate
   on every use; presenting a used one, or replaying a code, revokes the whole sign-in.
7. `/revoke` and `kova agent disable` end a sign-in immediately.

Because every OAuth token is an agent token underneath, grants, filtering, audit and
revocation work exactly as for static tokens.

| Client        | How it connects                                                                 |
|---------------|----------------------------------------------------------------------------------|
| Claude Duet, OpenAI Dots | Add Kova as a remote MCP connector; sign in on Kova's page.           |
| Meta Muse     | Give it the Kova URL in chat. If it runs the standard MCP sign-in, same flow. If it can only use a bare URL, Kova would need a per-agent secret URL — still an open question, to check against Muse's real behaviour. |
| Anything else | Static token from `kova token issue`.                                            |

Tested end to end with the MCP Python SDK's own OAuth client (discovery → registration →
PKCE → consent → token → tool calls), not against the named clients themselves.

## Post-quantum by default

Kova is built so that recording its traffic or stealing its database today doesn't let a
future quantum computer read users' connector logins ("harvest now, decrypt later").

| Where               | What Kova uses                                                        | Quantum-safe because |
|---------------------|-----------------------------------------------------------------------|----------------------|
| Connector logins at rest | Hybrid KEM **ML-KEM-768 (FIPS 203) + X25519**, then **AES-256-GCM** | ML-KEM resists quantum attacks; AES-256 keeps ~128-bit security against Grover |
| Traffic (HTTPS)     | TLS 1.3 with hybrid **X25519MLKEM768** key exchange (Caddy, `--profile tls`) | Same hybrid as browsers; classical clients fall back to X25519 |
| Agent tokens        | 256-bit random secrets, stored as SHA-256                             | Hash preimages stay ~128-bit hard under Grover |
| Signatures          | None. Agent tokens are opaque and checked in the database, never RSA/ECDSA-signed JWTs | Nothing for Shor's algorithm to forge |

### The vault (`src/kova/vault.py`)

- **One master key** (`KOVA_MASTER_KEY`, 32 random bytes from `kova keys generate`)
  deterministically derives an X25519 key pair and an ML-KEM-768 key pair via HKDF.
- **Sealing a secret** runs both KEMs against those public keys, then combines the two
  shared secrets with HKDF-SHA256, salted with a hash of the whole transcript (both
  ciphertexts, both public keys, the key id). The output key encrypts the secret with
  AES-256-GCM. Every seal does a fresh encapsulation, so every record has its own key.
- **Hybrid on purpose.** ML-KEM is young; X25519 is old but quantum-breakable. The
  combined key is safe as long as *either* holds. Tests swap one KEM half between two
  ciphertexts and check that decryption fails.
- **Bound to its row.** The AEAD associated data is `(connection id, user id, provider)`,
  length-prefixed, so a ciphertext copied onto another user's or provider's row won't
  open. Tested with a simulated attacker who has database write access.
- **Grant re-check.** Connector tools get credentials only through
  `Store.credentials_for(agent, provider)`, which re-checks the grant itself before
  decrypting.
- **Rotation.** Set the new key as `KOVA_MASTER_KEY`, put the old one in
  `KOVA_RETIRED_MASTER_KEYS`, run `kova keys rotate`, then drop the old key. Each blob
  carries its key id, so mixed states keep working.
- Blob: `0x01 | key id (8) | X25519 ephemeral key (32) | ML-KEM ciphertext (1088) | nonce (12) | ciphertext + tag` (~1.2 KB overhead per credential).
- Provider refresh tokens never leave Kova; agents only ever see tool results.

**Honest limits.** The master key lives in Kova's environment, so anyone who can read the
running server's environment *and* its database can decrypt. Post-quantum crypto protects
data that is stolen or recorded; it doesn't protect a fully compromised host. A KMS/HSM
backend for the master key is on the roadmap.

## Repo layout

```
kova/
├── src/kova/
│   ├── config.py          # Settings from KOVA_* env vars
│   ├── db.py              # SQLAlchemy models + async engine
│   ├── tokens.py          # mint / parse / hash agent tokens
│   ├── vault.py           # post-quantum sealing (ML-KEM-768 + X25519, AES-256-GCM)
│   ├── store.py           # users, agents, tokens, connections, grants, audit
│   ├── auth.py            # MCP TokenVerifier → AgentPrincipal
│   ├── access.py          # per-agent MCP middleware (list filter, call gate)
│   ├── connect.py         # /connect/start → provider consent → /connect/<p>/callback
│   ├── passwords.py       # Argon2id
│   ├── oauth/
│   │   ├── provider.py    # OAuth 2.1 server: clients, codes, rotating refresh tokens
│   │   ├── consent.py     # /oauth/consent: sign in, pick agent + services, approve
│   │   └── limiter.py     # sign-in throttling
│   ├── portal/
│   │   ├── routes.py      # pages and actions (session + CSRF on every change)
│   │   ├── render.py      # Jinja2 (autoescaped) + security headers
│   │   ├── describe.py    # audit events in plain language
│   │   ├── templates/     # server-rendered pages
│   │   └── static/        # portal.css, portal.js (progressive enhancement only)
│   ├── connectors/
│   │   ├── base.py        # Connector base class, @tool decorator, registry
│   │   ├── oauth.py       # consent URL, code exchange, refresh, revoke, API calls
│   │   ├── google.py      # Gmail, Google Drive
│   │   ├── slack.py       # Slack (user token)
│   │   └── catalog.py     # which connectors are enabled, from configured OAuth apps
│   ├── server.py          # MCPServer factory + core tools (kova_whoami)
│   ├── app.py             # ASGI app (MCP now; portal + OAuth later)
│   └── cli.py             # `kova serve | user | agent | token | connection | grant`
├── tests/
├── docs/architecture.md
├── deploy/Caddyfile        # HTTPS with X25519MLKEM768
├── Dockerfile, docker-compose.yml
└── .github/workflows/ci.yml
```

## Roadmap

1. **MCP server + per-agent tokens.** Bearer tokens, grants, filtering, audit,
   CLI, Docker. *Done.*
2. **Post-quantum vault.** Hybrid ML-KEM-768 + X25519 sealing of connector
   credentials, key rotation, PQ TLS via Caddy. *Done.* Still to come: Alembic
   migrations, KMS/HSM master-key backend.
   - **TODO: align with CNSA 2.0** (prompted by the Dec 2026 OpenAI/Anthropic and
     NSA statements on cryptography): ML-KEM-768 → ML-KEM-1024, HKDF and token
     hashes SHA-256 → SHA-384, keep X25519 as a hybrid layer and AES-256-GCM as is.
     Bump the vault blob version so old seals still open, then `kova keys rotate`.
     Check whether Caddy and agent clients support an ML-KEM-1024 TLS group before
     claiming it for HTTPS.
3. **First connectors: Gmail, Google Drive, Slack.** Read and write tools for all three; OAuth connect flow with PKCE and single-use sealed connect
   requests; automatic token refresh; revocation at the provider on disconnect. *Done.*
4. **OAuth 2.1 authorization server** for Duet/Dots/Muse: dynamic registration, PKCE,
   consent screen that binds the client to an agent, rotating refresh tokens with reuse
   detection. *Done.* Later: Client ID Metadata Documents, passkeys.
5. **Portal.** Sign in, connect providers, toggle agent ↔ connector grants live, issue
   and revoke tokens, sign agents out, plain-language activity log, change password; the
   consent screen shares its look and skips the password when you're already signed in.
   *Done.*

Out of scope for v1: a shared browser for agents.
