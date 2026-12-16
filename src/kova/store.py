"""All reads and writes of Kova's own data: users, agents, agent tokens, connections, grants, audit."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from kova import passwords, tokens
from kova.db import (
    Agent,
    AgentToken,
    AuditEvent,
    Connection,
    ConnectRequest,
    Database,
    Grant,
    PortalSession,
    RefreshTokenRow,
    User,
    utcnow,
)
from kova.vault import Vault, VaultError, context

PROVIDER_RE = re.compile(r"^[a-z][a-z0-9]{1,39}$")
RESERVED_PROVIDERS = frozenset({"kova"})
SESSION_IDLE = timedelta(hours=12)
SESSION_MAX = timedelta(days=7)
CONNECT_REQUEST_TTL = timedelta(minutes=10)
_LAST_USED_RESOLUTION = timedelta(minutes=1)


class StoreError(Exception):
    """A request that can't be satisfied (unknown id, duplicate name, …). Safe to show to the user."""


@dataclass(frozen=True)
class AgentPrincipal:
    """Who is calling: resolved from a valid agent token on every request."""

    user_id: str
    agent_id: str
    agent_name: str
    token_id: str
    expires_at: datetime | None
    oauth_client_id: str | None = None


def validate_provider(provider: str) -> str:
    if not PROVIDER_RE.match(provider) or provider in RESERVED_PROVIDERS:
        raise StoreError(f"invalid provider name: {provider!r}")
    return provider


@dataclass(frozen=True, repr=False)
class PendingConnect:
    user_id: str
    provider: str
    code_verifier: str

    def __repr__(self) -> str:
        return f"PendingConnect(user_id={self.user_id!r}, provider={self.provider!r})"


def _state_hash(state: str) -> bytes:
    return hashlib.sha256(state.encode()).digest()


def _verifier_aad(state_hash: bytes, user_id: str, provider: str) -> bytes:
    return context("connect-request", state_hash.hex(), user_id, provider)


def _credentials_aad(conn: Connection) -> bytes:
    # Binds the ciphertext to its row: copied onto another user's or provider's row it won't open.
    return context("connection-credentials", conn.id, conn.user_id, conn.provider)


class Store:
    def __init__(self, db: Database, vault: Vault | None = None) -> None:
        self.db = db
        self.vault = vault

    def _require_vault(self) -> Vault:
        if self.vault is None:
            raise StoreError("no master key configured")
        return self.vault

    # ── users ────────────────────────────────────────────────────────────────

    async def create_user(self, email: str) -> User:
        email = email.strip().lower()
        if "@" not in email:
            raise StoreError("invalid email")
        async with self.db.sessions() as s:
            user = User(email=email)
            s.add(user)
            try:
                await s.commit()
            except IntegrityError:
                raise StoreError(f"user {email} already exists") from None
            return user

    async def get_user_by_email(self, email: str) -> User | None:
        async with self.db.sessions() as s:
            return await s.scalar(select(User).where(User.email == email.strip().lower()))

    async def set_password(self, email: str, password: str) -> None:
        problem = passwords.check_strength(password)
        if problem:
            raise StoreError(problem)
        user = await self.require_user(email)
        async with self.db.sessions() as s:
            await s.execute(
                update(User).where(User.id == user.id).values(password_hash=passwords.hash_password(password))
            )
            await s.commit()
        await self.audit(user_id=user.id, action="user.set_password", outcome="ok")

    async def check_login(self, email: str, password: str) -> User | None:
        """Email + password → user. Same work whether or not the account exists."""
        user = await self.get_user_by_email(email)
        ok = passwords.verify_password(password, user.password_hash if user else None)
        await self.audit(user_id=user.id if user else None, action="user.login", outcome="ok" if ok else "denied")
        return user if ok and user else None

    async def get_user(self, user_id: str) -> User | None:
        async with self.db.sessions() as s:
            return await s.get(User, user_id)

    async def change_password(self, user_id: str, current: str, new: str) -> None:
        user = await self.get_user(user_id)
        if user is None or not passwords.verify_password(current, user.password_hash):
            raise StoreError("your current password is incorrect")
        await self.set_password(user.email, new)
        await self.end_sessions(user_id)

    # ── portal sessions ──────────────────────────────────────────────────────

    async def create_session(self, user_id: str) -> tuple[str, str]:
        """Returns (cookie value, csrf token)."""
        sid = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        async with self.db.sessions() as s:
            s.add(
                PortalSession(
                    id_hash=hashlib.sha256(sid.encode()).digest(),
                    user_id=user_id,
                    csrf=csrf,
                    expires_at=utcnow() + SESSION_MAX,
                )
            )
            await s.commit()
        return sid, csrf

    async def get_session(self, sid: str | None) -> tuple[PortalSession, User] | None:
        if not sid or len(sid) > 100:
            return None
        now = utcnow()
        async with self.db.sessions() as s:
            sess = await s.get(PortalSession, hashlib.sha256(sid.encode()).digest())
            if sess is None:
                return None
            if sess.expires_at <= now or now - sess.last_seen_at > SESSION_IDLE:
                await s.delete(sess)
                await s.commit()
                return None
            user = await s.get(User, sess.user_id)
            if user is None:
                return None
            if now - sess.last_seen_at > timedelta(minutes=1):
                sess.last_seen_at = now
                await s.commit()
            return sess, user

    async def end_session(self, sid: str | None) -> None:
        if not sid:
            return
        async with self.db.sessions() as s:
            await s.execute(delete(PortalSession).where(PortalSession.id_hash == hashlib.sha256(sid.encode()).digest()))
            await s.commit()

    async def end_sessions(self, user_id: str) -> None:
        async with self.db.sessions() as s:
            await s.execute(delete(PortalSession).where(PortalSession.user_id == user_id))
            await s.commit()

    async def require_user(self, email: str) -> User:
        user = await self.get_user_by_email(email)
        if user is None:
            raise StoreError(f"no user {email}")
        return user

    # ── agents ───────────────────────────────────────────────────────────────

    async def create_agent(self, user_id: str, name: str) -> Agent:
        name = name.strip()
        if not 1 <= len(name) <= 100:
            raise StoreError("agent name must be 1-100 characters")
        async with self.db.sessions() as s:
            agent = Agent(user_id=user_id, name=name)
            s.add(agent)
            try:
                await s.commit()
            except IntegrityError:
                raise StoreError(f"agent {name!r} already exists") from None
            return agent

    async def create_agent_unique(self, user_id: str, name: str) -> Agent:
        """Create an agent, adding " (2)", " (3)"… if the user already has one with this name."""
        base = (name.strip() or "Agent")[:90]
        for n in range(1, 50):
            try:
                return await self.create_agent(user_id, base if n == 1 else f"{base} ({n})")
            except StoreError:
                continue
        raise StoreError("too many agents with that name")

    async def get_agent(self, agent_id: str) -> Agent | None:
        async with self.db.sessions() as s:
            return await s.get(Agent, agent_id)

    async def list_agents(self, user_id: str) -> list[Agent]:
        async with self.db.sessions() as s:
            return list(await s.scalars(select(Agent).where(Agent.user_id == user_id).order_by(Agent.created_at)))

    async def disable_agent(self, agent_id: str) -> int:
        """Disable an agent and revoke all of its tokens. Returns how many tokens were revoked.

        Other agents are untouched, even ones of the same user.
        """
        now = utcnow()
        async with self.db.sessions() as s:
            agent = await s.get(Agent, agent_id)
            if agent is None:
                raise StoreError(f"no agent {agent_id}")
            agent.disabled_at = agent.disabled_at or now
            result = await s.execute(
                update(AgentToken)
                .where(AgentToken.agent_id == agent_id, AgentToken.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            await s.execute(
                update(RefreshTokenRow)
                .where(RefreshTokenRow.agent_id == agent_id, RefreshTokenRow.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            await s.commit()
        await self.audit(user_id=agent.user_id, agent_id=agent_id, action="agent.disable", outcome="ok")
        return result.rowcount or 0

    # ── agent tokens ─────────────────────────────────────────────────────────

    async def issue_token(
        self, agent_id: str, *, ttl: timedelta | None = None, label: str | None = None
    ) -> tokens.MintedToken:
        minted = tokens.mint()
        async with self.db.sessions() as s:
            agent = await s.get(Agent, agent_id)
            if agent is None:
                raise StoreError(f"no agent {agent_id}")
            if agent.disabled_at is not None:
                raise StoreError(f"agent {agent_id} is disabled")
            s.add(
                AgentToken(
                    id=minted.token_id,
                    agent_id=agent_id,
                    secret_hash=minted.secret_hash,
                    label=label,
                    expires_at=utcnow() + ttl if ttl else None,
                )
            )
            await s.commit()
        await self.audit(
            user_id=agent.user_id, agent_id=agent_id, token_id=minted.token_id, action="token.issue", outcome="ok"
        )
        return minted

    async def list_tokens(self, agent_id: str) -> list[AgentToken]:
        async with self.db.sessions() as s:
            return list(
                await s.scalars(
                    select(AgentToken).where(AgentToken.agent_id == agent_id).order_by(AgentToken.created_at)
                )
            )

    async def revoke_token(self, token_id: str) -> bool:
        """Revoke one token. Returns False if it doesn't exist or was already revoked."""
        async with self.db.sessions() as s:
            row = (
                await s.execute(
                    select(AgentToken, Agent)
                    .join(Agent, Agent.id == AgentToken.agent_id)
                    .where(AgentToken.id == token_id)
                )
            ).first()
            if row is None or row.AgentToken.revoked_at is not None:
                return False
            row.AgentToken.revoked_at = utcnow()
            await s.commit()
        await self.audit(
            user_id=row.Agent.user_id, agent_id=row.Agent.id, token_id=token_id, action="token.revoke", outcome="ok"
        )
        return True

    async def authenticate(self, presented: str) -> AgentPrincipal | None:
        """Resolve a presented token to its agent, or ``None``. Runs on every MCP request."""
        parsed = tokens.parse(presented)
        if parsed is None:
            return None
        async with self.db.sessions() as s:
            row = (
                await s.execute(
                    select(AgentToken, Agent)
                    .join(Agent, Agent.id == AgentToken.agent_id)
                    .where(AgentToken.id == parsed.token_id)
                )
            ).first()
            if row is None:
                return None
            token, agent = row.AgentToken, row.Agent
            if not tokens.secret_matches(parsed.secret, token.secret_hash):
                return None
            now = utcnow()
            if token.revoked_at is not None or agent.disabled_at is not None:
                return None
            if token.expires_at is not None and token.expires_at <= now:
                return None
            if token.last_used_at is None or now - token.last_used_at >= _LAST_USED_RESOLUTION:
                token.last_used_at = now
                await s.commit()
            return AgentPrincipal(
                user_id=agent.user_id,
                agent_id=agent.id,
                agent_name=agent.name,
                token_id=token.id,
                expires_at=token.expires_at,
                oauth_client_id=token.oauth_client_id,
            )

    # ── connections and grants ───────────────────────────────────────────────

    async def add_connection(self, user_id: str, provider: str) -> Connection:
        validate_provider(provider)
        async with self.db.sessions() as s:
            conn = Connection(user_id=user_id, provider=provider)
            s.add(conn)
            try:
                await s.commit()
            except IntegrityError:
                raise StoreError(f"{provider} is already connected") from None
            return conn

    async def list_connections(self, user_id: str) -> list[Connection]:
        async with self.db.sessions() as s:
            return list(
                await s.scalars(select(Connection).where(Connection.user_id == user_id).order_by(Connection.provider))
            )

    async def grant(self, agent_id: str, provider: str) -> None:
        """Let an agent use the agent owner's connection to ``provider``."""
        validate_provider(provider)
        async with self.db.sessions() as s:
            agent = await s.get(Agent, agent_id)
            if agent is None:
                raise StoreError(f"no agent {agent_id}")
            # The connection is looked up through the agent's own user: an agent can never
            # be granted another user's connection.
            conn = await s.scalar(
                select(Connection).where(Connection.user_id == agent.user_id, Connection.provider == provider)
            )
            if conn is None:
                raise StoreError(f"{provider} is not connected for this agent's user")
            if await s.get(Grant, (agent_id, conn.id)) is None:
                s.add(Grant(agent_id=agent_id, connection_id=conn.id))
                await s.commit()
        await self.audit(user_id=agent.user_id, agent_id=agent_id, action="grant.add", target=provider, outcome="ok")

    async def revoke_grant(self, agent_id: str, provider: str) -> bool:
        async with self.db.sessions() as s:
            agent = await s.get(Agent, agent_id)
            if agent is None:
                raise StoreError(f"no agent {agent_id}")
            conn_ids = select(Connection.id).where(Connection.user_id == agent.user_id, Connection.provider == provider)
            result = await s.execute(delete(Grant).where(Grant.agent_id == agent_id, Grant.connection_id.in_(conn_ids)))
            await s.commit()
        removed = bool(result.rowcount)
        if removed:
            await self.audit(
                user_id=agent.user_id, agent_id=agent_id, action="grant.remove", target=provider, outcome="ok"
            )
        return removed

    async def granted_providers(self, agent_id: str) -> frozenset[str]:
        """Providers whose tools this agent may see and call."""
        async with self.db.sessions() as s:
            rows = await s.scalars(
                select(Connection.provider)
                .join(Grant, Grant.connection_id == Connection.id)
                .join(Agent, Agent.id == Grant.agent_id)
                .where(
                    Grant.agent_id == agent_id,
                    Connection.user_id == Agent.user_id,  # belt and braces: never cross users
                    Agent.disabled_at.is_(None),
                )
            )
            return frozenset(rows)

    # ── credentials (sealed by the vault) ────────────────────────────────────

    async def set_credentials(self, user_id: str, provider: str, credentials: dict) -> None:
        """Seal and store a user's provider credentials (e.g. OAuth tokens from the connect flow)."""
        vault = self._require_vault()
        async with self.db.sessions() as s:
            conn = await s.scalar(
                select(Connection).where(Connection.user_id == user_id, Connection.provider == provider)
            )
            if conn is None:
                raise StoreError(f"{provider} is not connected")
            conn.credentials = vault.seal(json.dumps(credentials).encode(), _credentials_aad(conn))
            conn.credentials_updated_at = utcnow()
            await s.commit()
        await self.audit(user_id=user_id, action="credentials.set", target=provider, outcome="ok")

    async def credentials_for(self, principal: AgentPrincipal, provider: str) -> dict:
        """Open a provider's credentials on behalf of an agent, for a connector tool.

        Re-checks the grant itself instead of trusting that the caller did: a bug in the
        access middleware must not be enough to leak credentials.
        """
        vault = self._require_vault()
        async with self.db.sessions() as s:
            conn = await s.scalar(
                select(Connection)
                .join(Grant, Grant.connection_id == Connection.id)
                .join(Agent, Agent.id == Grant.agent_id)
                .where(
                    Agent.id == principal.agent_id,
                    Agent.user_id == principal.user_id,
                    Agent.disabled_at.is_(None),
                    Connection.user_id == Agent.user_id,
                    Connection.provider == provider,
                )
            )
        if conn is None:
            await self.audit_principal(principal, action="credentials.open", target=provider, outcome="denied")
            raise StoreError(f"{provider} is not available to this agent")
        if conn.credentials is None:
            raise StoreError(f"{provider} has no credentials yet; reconnect it in Kova")
        try:
            return json.loads(vault.open(conn.credentials, _credentials_aad(conn)))
        except VaultError:
            await self.audit_principal(principal, action="credentials.open", target=provider, outcome="error")
            raise StoreError(f"{provider} credentials could not be opened") from None

    async def rotate_credentials(self) -> int:
        """Re-seal every credential not sealed with the current master key. Returns how many."""
        vault = self._require_vault()
        count = 0
        async with self.db.sessions() as s:
            for conn in await s.scalars(select(Connection).where(Connection.credentials.is_not(None))):
                if vault.sealed_key_id(conn.credentials) == vault.key_id:
                    continue
                aad = _credentials_aad(conn)
                conn.credentials = vault.seal(vault.open(conn.credentials, aad), aad)
                count += 1
            await s.commit()
        await self.audit(action="keys.rotate", target=f"{count} credentials", outcome="ok")
        return count

    async def update_credentials_for(self, principal: AgentPrincipal, provider: str, credentials: dict) -> None:
        """Write back refreshed provider tokens during a tool call. Same grant check as reading."""
        vault = self._require_vault()
        async with self.db.sessions() as s:
            conn = await s.scalar(
                select(Connection)
                .join(Grant, Grant.connection_id == Connection.id)
                .join(Agent, Agent.id == Grant.agent_id)
                .where(
                    Agent.id == principal.agent_id,
                    Agent.user_id == principal.user_id,
                    Agent.disabled_at.is_(None),
                    Connection.user_id == Agent.user_id,
                    Connection.provider == provider,
                )
            )
            if conn is None:
                raise StoreError(f"{provider} is not available to this agent")
            conn.credentials = vault.seal(json.dumps(credentials).encode(), _credentials_aad(conn))
            conn.credentials_updated_at = utcnow()
            await s.commit()

    # ── connecting providers (OAuth) ─────────────────────────────────────────

    async def create_connect_request(self, user_id: str, provider: str) -> str:
        """Start connecting ``provider`` for a user. Returns the one-time ``state`` for the link."""
        validate_provider(provider)
        vault = self._require_vault()
        state = secrets.token_urlsafe(32)
        verifier = secrets.token_urlsafe(64)[:96]  # RFC 7636: 43-128 unreserved characters
        state_hash = _state_hash(state)
        async with self.db.sessions() as s:
            s.add(
                ConnectRequest(
                    state_hash=state_hash,
                    user_id=user_id,
                    provider=provider,
                    code_verifier=vault.seal(verifier.encode(), _verifier_aad(state_hash, user_id, provider)),
                    expires_at=utcnow() + CONNECT_REQUEST_TTL,
                )
            )
            await s.commit()
        await self.audit(user_id=user_id, action="connect.start", target=provider, outcome="ok")
        return state

    async def _load_connect_request(self, state: str, *, consume: bool) -> PendingConnect | None:
        vault = self._require_vault()
        state_hash = _state_hash(state)
        async with self.db.sessions() as s:
            req = await s.get(ConnectRequest, state_hash)
            if req is None or req.used_at is not None or req.expires_at <= utcnow():
                return None
            if consume:
                # Single use: the conditional update means two concurrent callbacks can't both win.
                result = await s.execute(
                    update(ConnectRequest)
                    .where(ConnectRequest.state_hash == state_hash, ConnectRequest.used_at.is_(None))
                    .values(used_at=utcnow())
                )
                await s.commit()
                if result.rowcount != 1:
                    return None
            try:
                verifier = vault.open(req.code_verifier, _verifier_aad(state_hash, req.user_id, req.provider))
            except VaultError:
                return None
            return PendingConnect(user_id=req.user_id, provider=req.provider, code_verifier=verifier.decode())

    async def peek_connect_request(self, state: str) -> PendingConnect | None:
        return await self._load_connect_request(state, consume=False)

    async def consume_connect_request(self, state: str) -> PendingConnect | None:
        return await self._load_connect_request(state, consume=True)

    async def save_connection(self, user_id: str, provider: str, credentials: dict, account: str | None) -> Connection:
        """Create or update a user's connection with freshly obtained, sealed credentials."""
        validate_provider(provider)
        vault = self._require_vault()
        async with self.db.sessions() as s:
            conn = await s.scalar(
                select(Connection).where(Connection.user_id == user_id, Connection.provider == provider)
            )
            if conn is None:
                conn = Connection(user_id=user_id, provider=provider)
                s.add(conn)
                await s.flush()  # assigns conn.id, which the AAD binds to
            conn.account = account
            conn.credentials = vault.seal(json.dumps(credentials).encode(), _credentials_aad(conn))
            conn.credentials_updated_at = utcnow()
            await s.commit()
        await self.audit(user_id=user_id, action="connect.finish", target=provider, outcome="ok")
        return conn

    async def remove_connection(self, user_id: str, provider: str) -> dict | None:
        """Delete a connection (and every agent's grant to it). Returns its credentials, if any,
        so the caller can revoke them at the provider."""
        vault = self._require_vault()
        async with self.db.sessions() as s:
            conn = await s.scalar(
                select(Connection).where(Connection.user_id == user_id, Connection.provider == provider)
            )
            if conn is None:
                raise StoreError(f"{provider} is not connected")
            creds = None
            if conn.credentials is not None:
                try:
                    creds = json.loads(vault.open(conn.credentials, _credentials_aad(conn)))
                except VaultError:
                    creds = None
            await s.delete(conn)
            await s.commit()
        await self.audit(user_id=user_id, action="connection.remove", target=provider, outcome="ok")
        return creds

    # ── audit ────────────────────────────────────────────────────────────────

    async def audit(
        self,
        *,
        action: str,
        outcome: str,
        user_id: str | None = None,
        agent_id: str | None = None,
        token_id: str | None = None,
        target: str | None = None,
    ) -> None:
        async with self.db.sessions() as s:
            s.add(
                AuditEvent(
                    user_id=user_id, agent_id=agent_id, token_id=token_id, action=action, target=target, outcome=outcome
                )
            )
            await s.commit()

    async def audit_principal(
        self, principal: AgentPrincipal, *, action: str, target: str | None, outcome: str
    ) -> None:
        await self.audit(
            user_id=principal.user_id,
            agent_id=principal.agent_id,
            token_id=principal.token_id,
            action=action,
            target=target,
            outcome=outcome,
        )

    async def count_audit(self, user_id: str, *, actions: tuple[str, ...], outcome: str, since: datetime) -> int:
        from sqlalchemy import func

        async with self.db.sessions() as s:
            return (
                await s.scalar(
                    select(func.count(AuditEvent.id)).where(
                        AuditEvent.user_id == user_id,
                        AuditEvent.action.in_(actions),
                        AuditEvent.outcome == outcome,
                        AuditEvent.ts >= since,
                    )
                )
                or 0
            )

    async def list_audit(self, user_id: str, limit: int = 100, before_id: int | None = None) -> list[AuditEvent]:
        query = select(AuditEvent).where(AuditEvent.user_id == user_id)
        if before_id is not None:
            query = query.where(AuditEvent.id < before_id)
        async with self.db.sessions() as s:
            return list(await s.scalars(query.order_by(AuditEvent.id.desc()).limit(limit)))
