"""The MCP SDK's ``OAuthAuthorizationServerProvider``, backed by Kova's database.

The SDK's handlers do the protocol work (client registration, PKCE verification, redirect URI
matching, code expiry). This class adds Kova's rules:

* Every sign-in is approved by the user on Kova's consent screen, where they choose which
  **agent** the client is. Every token Kova issues belongs to that agent, so grants and
  revocation work exactly as for static tokens.
* Codes, refresh tokens and access tokens are stored only as SHA-256 hashes.
* Codes are single-use; replaying one revokes everything issued from it.
* Refresh tokens rotate on every use; replaying a rotated one revokes the whole sign-in
  (the "family"), because only a thief would present an already-used token.
* Tokens are bound to Kova's own MCP resource URL.
"""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import timedelta
from urllib.parse import urlsplit

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl, ValidationError
from sqlalchemy import select, update

from kova import tokens
from kova.auth import KovaTokenVerifier
from kova.config import Settings
from kova.db import (
    AgentToken,
    AuthorizationCodeRow,
    OAuthClient,
    PendingAuthorization,
    RefreshTokenRow,
    new_id,
    utcnow,
)
from kova.store import Store, StoreError
from kova.vault import context

ACCESS_TTL = timedelta(hours=1)
REFRESH_TTL = timedelta(days=30)
CODE_TTL = timedelta(minutes=5)
PENDING_TTL = timedelta(minutes=10)
MAX_REDIRECT_URIS = 10
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]"}


def _h(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def _same_url(a: str, b: str) -> bool:
    try:
        return str(AnyHttpUrl(a)).removesuffix("/") == str(AnyHttpUrl(b)).removesuffix("/")
    except ValidationError:
        return False


def redirect_host(uri: str) -> str:
    parts = urlsplit(uri)
    return parts.netloc or uri


class KovaAuthorizationCode(AuthorizationCode):
    agent_id: str
    family_id: str


class KovaRefreshToken(RefreshToken):
    agent_id: str
    family_id: str
    token_id: str


class KovaOAuthProvider:
    def __init__(self, settings: Settings, store: Store, verifier: KovaTokenVerifier) -> None:
        self.settings = settings
        self.store = store
        self.verifier = verifier

    # ── clients (RFC 7591 dynamic registration) ──────────────────────────────

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in client_info.redirect_uris or []]
        if not uris or len(uris) > MAX_REDIRECT_URIS:
            raise RegistrationError("invalid_redirect_uri", f"register 1-{MAX_REDIRECT_URIS} redirect URIs")
        for uri in uris:
            parts = urlsplit(uri)
            # MCP spec: redirect URIs must be HTTPS or loopback.
            if not (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOOPBACK)):
                raise RegistrationError("invalid_redirect_uri", "redirect URIs must use https (or http on localhost)")
            if parts.fragment:
                raise RegistrationError("invalid_redirect_uri", "redirect URIs must not contain a fragment")
        if client_info.client_name and len(client_info.client_name) > 100:
            raise RegistrationError("invalid_client_metadata", "client_name is too long")
        vault = self.store._require_vault()
        secret = client_info.client_secret
        metadata = client_info.model_dump(mode="json", exclude={"client_secret"}, exclude_none=True)
        async with self.store.db.sessions() as s:
            s.add(
                OAuthClient(
                    client_id=client_info.client_id,
                    metadata_json=json.dumps(metadata),
                    client_secret=vault.seal(secret.encode(), context("oauth-client", client_info.client_id))
                    if secret
                    else None,
                )
            )
            await s.commit()
        await self.store.audit(action="oauth.register", target=(client_info.client_name or "")[:100], outcome="ok")

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        async with self.store.db.sessions() as s:
            row = await s.get(OAuthClient, client_id)
        if row is None:
            return None
        info = json.loads(row.metadata_json)
        if row.client_secret is not None:
            vault = self.store._require_vault()
            info["client_secret"] = vault.open(row.client_secret, context("oauth-client", client_id)).decode()
        return OAuthClientInformationFull.model_validate(info)

    # ── /authorize → consent screen ──────────────────────────────────────────

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and not _same_url(params.resource, self.settings.mcp_url):
            raise AuthorizeError("invalid_target", "this server only issues tokens for its own MCP endpoint")
        request_id = secrets.token_urlsafe(32)
        async with self.store.db.sessions() as s:
            s.add(
                PendingAuthorization(
                    id_hash=_h(request_id),
                    client_id=client.client_id,
                    params_json=params.model_dump_json(),
                    csrf=secrets.token_urlsafe(32),
                    expires_at=utcnow() + PENDING_TTL,
                )
            )
            await s.commit()
        return f"{self.settings.base_url}/oauth/consent?req={request_id}"

    async def get_pending(self, request_id: str) -> PendingAuthorization | None:
        async with self.store.db.sessions() as s:
            pending = await s.get(PendingAuthorization, _h(request_id))
        if pending is None or pending.expires_at <= utcnow():
            return None
        return pending

    async def bind_user(self, request_id: str, user_id: str) -> str:
        """The user signed in for this request. Returns a browser secret to set as a cookie."""
        browser = secrets.token_urlsafe(32)
        async with self.store.db.sessions() as s:
            await s.execute(
                update(PendingAuthorization)
                .where(PendingAuthorization.id_hash == _h(request_id))
                .values(user_id=user_id, browser_hash=_h(browser))
            )
            await s.commit()
        return browser

    @staticmethod
    def browser_matches(pending: PendingAuthorization, browser: str | None) -> bool:
        return (
            bool(browser)
            and pending.browser_hash is not None
            and secrets.compare_digest(_h(browser), pending.browser_hash)
        )

    async def _take_pending(self, request_id: str) -> PendingAuthorization | None:
        async with self.store.db.sessions() as s:
            pending = await s.get(PendingAuthorization, _h(request_id))
            if pending is None:
                return None
            await s.delete(pending)
            await s.commit()
        return pending if pending.expires_at > utcnow() else None

    async def approve(self, request_id: str, agent_id: str) -> str:
        """Issue an authorization code for ``agent_id``; returns the client redirect URL."""
        pending = await self._take_pending(request_id)
        if pending is None or pending.user_id is None:
            raise StoreError("this sign-in request has expired; start again from your agent")
        agent = await self.store.get_agent(agent_id)
        if agent is None or agent.user_id != pending.user_id or agent.disabled_at is not None:
            raise StoreError("that agent isn't available")
        params = AuthorizationParams.model_validate_json(pending.params_json)
        code = secrets.token_urlsafe(32)  # 256 bits
        async with self.store.db.sessions() as s:
            s.add(
                AuthorizationCodeRow(
                    code_hash=_h(code),
                    client_id=pending.client_id,
                    agent_id=agent_id,
                    family_id=new_id("fam"),
                    params_json=pending.params_json,
                    expires_at=utcnow() + CODE_TTL,
                )
            )
            await s.commit()
        await self.store.audit(
            user_id=pending.user_id, agent_id=agent_id, action="oauth.approve", target=pending.client_id, outcome="ok"
        )
        return construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state)

    async def deny(self, request_id: str) -> str | None:
        pending = await self._take_pending(request_id)
        if pending is None:
            return None
        params = AuthorizationParams.model_validate_json(pending.params_json)
        await self.store.audit(
            user_id=pending.user_id, action="oauth.approve", target=pending.client_id, outcome="denied"
        )
        return construct_redirect_uri(
            str(params.redirect_uri), error="access_denied", error_description="the user declined", state=params.state
        )

    # ── codes ────────────────────────────────────────────────────────────────

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> KovaAuthorizationCode | None:
        async with self.store.db.sessions() as s:
            row = await s.get(AuthorizationCodeRow, _h(authorization_code))
        if row is None or row.client_id != client.client_id:
            return None
        if row.used_at is not None:
            # RFC 6749 §4.1.2: a replayed code means it leaked; revoke what it produced.
            await self.revoke_family(row.family_id, reason="code replay")
            return None
        params = AuthorizationParams.model_validate_json(row.params_json)
        return KovaAuthorizationCode(
            code=authorization_code,
            scopes=params.scopes or [],
            expires_at=row.expires_at.timestamp(),
            client_id=row.client_id,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,
            agent_id=row.agent_id,
            family_id=row.family_id,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: KovaAuthorizationCode
    ) -> OAuthToken:
        async with self.store.db.sessions() as s:
            result = await s.execute(
                update(AuthorizationCodeRow)
                .where(
                    AuthorizationCodeRow.code_hash == _h(authorization_code.code),
                    AuthorizationCodeRow.used_at.is_(None),
                )
                .values(used_at=utcnow())
            )
            await s.commit()
        if result.rowcount != 1:  # lost a race with a concurrent exchange of the same code
            await self.revoke_family(authorization_code.family_id, reason="code replay")
            raise TokenError("invalid_grant", "authorization code already used")
        return await self._issue(
            client,
            agent_id=authorization_code.agent_id,
            family_id=authorization_code.family_id,
            scopes=authorization_code.scopes,
        )

    # ── refresh tokens ───────────────────────────────────────────────────────

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> KovaRefreshToken | None:
        parsed = tokens.parse(refresh_token, tokens.REFRESH_PREFIX)
        if parsed is None:
            return None
        async with self.store.db.sessions() as s:
            row = await s.get(RefreshTokenRow, parsed.token_id)
        if row is None or not tokens.secret_matches(parsed.secret, row.secret_hash):
            return None
        if row.client_id != client.client_id or row.revoked_at is not None:
            return None
        if row.used_at is not None:
            await self.revoke_family(row.family_id, reason="refresh token reuse")
            return None
        return KovaRefreshToken(
            token=refresh_token,
            token_id=row.id,
            client_id=row.client_id,
            scopes=row.scopes.split() if row.scopes else [],
            expires_at=int(row.expires_at.timestamp()),
            resource=row.resource,
            agent_id=row.agent_id,
            family_id=row.family_id,
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: KovaRefreshToken, scopes: list[str]
    ) -> OAuthToken:
        async with self.store.db.sessions() as s:
            result = await s.execute(
                update(RefreshTokenRow)
                .where(
                    RefreshTokenRow.id == refresh_token.token_id,
                    RefreshTokenRow.used_at.is_(None),
                    RefreshTokenRow.revoked_at.is_(None),
                )
                .values(used_at=utcnow())
            )
            await s.commit()
        if result.rowcount != 1:
            await self.revoke_family(refresh_token.family_id, reason="refresh token reuse")
            raise TokenError("invalid_grant", "refresh token already used")
        return await self._issue(
            client, agent_id=refresh_token.agent_id, family_id=refresh_token.family_id, scopes=scopes
        )

    # ── issuing, verifying, revoking ─────────────────────────────────────────

    async def _issue(
        self, client: OAuthClientInformationFull, *, agent_id: str, family_id: str, scopes: list[str]
    ) -> OAuthToken:
        agent = await self.store.get_agent(agent_id)
        if agent is None or agent.disabled_at is not None:
            raise TokenError("invalid_grant", "this agent has been disabled in Kova")
        access = tokens.mint(tokens.PREFIX)
        refresh = tokens.mint(tokens.REFRESH_PREFIX)
        now = utcnow()
        label = f"oauth: {(client.client_name or client.client_id)[:80]}"
        async with self.store.db.sessions() as s:
            s.add(
                AgentToken(
                    id=access.token_id,
                    agent_id=agent_id,
                    secret_hash=access.secret_hash,
                    label=label,
                    expires_at=now + ACCESS_TTL,
                    family_id=family_id,
                    oauth_client_id=client.client_id,
                )
            )
            s.add(
                RefreshTokenRow(
                    id=refresh.token_id,
                    secret_hash=refresh.secret_hash,
                    client_id=client.client_id,
                    agent_id=agent_id,
                    family_id=family_id,
                    scopes=" ".join(scopes),
                    resource=self.settings.mcp_url,
                    expires_at=now + REFRESH_TTL,
                )
            )
            await s.commit()
        await self.store.audit(
            user_id=agent.user_id, agent_id=agent_id, token_id=access.token_id, action="oauth.token", outcome="ok"
        )
        return OAuthToken(
            access_token=access.plaintext,
            token_type="Bearer",  # noqa: S106 (a token type, not a secret)
            expires_in=int(ACCESS_TTL.total_seconds()),
            refresh_token=refresh.plaintext,
            scope=" ".join(scopes) or None,
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        return await self.verifier.verify_token(token)

    async def revoke_token(self, token: AccessToken | KovaRefreshToken) -> None:
        if isinstance(token, KovaRefreshToken):
            await self.revoke_family(token.family_id, reason="revoked by client")
            return
        token_id = (token.claims or {}).get("kova", {}).get("token_id") if token.claims else None
        if not token_id:
            return
        async with self.store.db.sessions() as s:
            row = await s.get(AgentToken, token_id)
        if row is None:
            return
        if row.family_id:
            await self.revoke_family(row.family_id, reason="revoked by client")
        else:
            await self.store.revoke_token(token_id)

    async def revoke_family(self, family_id: str, *, reason: str) -> None:
        now = utcnow()
        async with self.store.db.sessions() as s:
            await s.execute(
                update(AgentToken)
                .where(AgentToken.family_id == family_id, AgentToken.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            await s.execute(
                update(RefreshTokenRow)
                .where(RefreshTokenRow.family_id == family_id, RefreshTokenRow.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            agent_id = await s.scalar(select(RefreshTokenRow.agent_id).where(RefreshTokenRow.family_id == family_id))
            await s.commit()
        user_id = None
        if agent_id:
            agent = await self.store.get_agent(agent_id)
            user_id = agent.user_id if agent else None
        await self.store.audit(
            user_id=user_id, agent_id=agent_id, action="oauth.revoke_family", target=reason, outcome="ok"
        )
