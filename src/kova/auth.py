"""Turns a presented bearer token into an MCP ``AccessToken`` that carries the calling agent."""

from __future__ import annotations

from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken

from kova.store import AgentPrincipal, Store

_CLAIM = "kova"


class KovaTokenVerifier:
    """MCP ``TokenVerifier`` backed by the Kova store.

    Called by the SDK's bearer middleware on every HTTP request to ``/mcp``, so a revoked
    token stops working on the very next request.
    """

    def __init__(self, store: Store, *, issuer: str, resource_url: str) -> None:
        self.store = store
        self.issuer = issuer
        self.resource_url = resource_url

    async def verify_token(self, token: str) -> AccessToken | None:
        principal = await self.store.authenticate(token)
        if principal is None:
            return None
        claims: dict[str, Any] = {
            "iss": self.issuer,
            _CLAIM: {
                "agent_id": principal.agent_id,
                "agent_name": principal.agent_name,
                "token_id": principal.token_id,
            },
        }
        return AccessToken(
            # The SDK never reads the raw token back on the resource-server side, so keep
            # only the non-secret token id in memory rather than the plaintext.
            token=principal.token_id,
            # The OAuth client for tokens from a sign-in (the SDK matches revocations on it);
            # the agent itself for static tokens. Kova's own checks use the claim below.
            client_id=principal.oauth_client_id or principal.agent_id,
            subject=principal.user_id,
            scopes=[],
            expires_at=int(principal.expires_at.timestamp()) if principal.expires_at else None,
            resource=self.resource_url,
            claims=claims,
        )


def principal_from_access_token(token: AccessToken | None) -> AgentPrincipal | None:
    if token is None or token.subject is None or not token.claims or _CLAIM not in token.claims:
        return None
    extra = token.claims[_CLAIM]
    return AgentPrincipal(
        user_id=token.subject,
        agent_id=extra["agent_id"],
        agent_name=extra["agent_name"],
        token_id=extra["token_id"],
        expires_at=None,
    )


def current_principal() -> AgentPrincipal | None:
    """The agent making the current MCP request, as authenticated by the HTTP layer."""
    return principal_from_access_token(get_access_token())
