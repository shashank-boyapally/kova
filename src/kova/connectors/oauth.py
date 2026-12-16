"""OAuth 2.0 plumbing shared by connectors: building the consent URL, exchanging the code,
refreshing access tokens, revoking on disconnect, and making authorised API calls."""

from __future__ import annotations

import base64
import hashlib
import time
from dataclasses import dataclass
from typing import Any, ClassVar
from urllib.parse import urlencode

import httpx
from mcp.server.mcpserver.exceptions import ToolError

from kova.auth import current_principal
from kova.connectors.base import Connector
from kova.store import StoreError

_REFRESH_MARGIN_S = 60
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


class ConnectError(Exception):
    """Connecting a provider failed. The message is safe to show to the user."""


@dataclass(frozen=True, repr=False)
class OAuthApp:
    """A self-hoster's OAuth client registration at a provider."""

    client_id: str
    client_secret: str

    def __repr__(self) -> str:
        return f"OAuthApp(client_id={self.client_id!r})"


def pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode().rstrip("=")


class OAuthConnector(Connector):
    authorize_url: ClassVar[str]
    token_url: ClassVar[str]
    scopes: ClassVar[tuple[str, ...]]
    uses_pkce: ClassVar[bool] = True

    def __init__(self, app: OAuthApp, *, http: httpx.AsyncClient | None = None) -> None:
        self.app = app
        self.http = http or httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=False)

    # ── connect flow (no agent involved) ─────────────────────────────────────

    def authorization_url(self, *, redirect_uri: str, state: str, code_verifier: str) -> str:
        params = {
            "client_id": self.app.client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "scope": " ".join(self.scopes),
            "state": state,
            **self.extra_authorize_params(),
        }
        if self.uses_pkce:
            params |= {"code_challenge": pkce_challenge(code_verifier), "code_challenge_method": "S256"}
        return f"{self.authorize_url}?{urlencode(params)}"

    def extra_authorize_params(self) -> dict[str, str]:
        return {}

    async def exchange_code(self, *, code: str, redirect_uri: str, code_verifier: str) -> dict[str, Any]:
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": self.app.client_id,
            "client_secret": self.app.client_secret,
        }
        if self.uses_pkce:
            data["code_verifier"] = code_verifier
        body = await self._token_request(data)
        creds = self._normalize(body)
        missing = set(self.scopes) - set(creds.get("scope", "").split())
        if missing:
            raise ConnectError(
                f"{self.display_name} access was not fully granted (missing: {', '.join(sorted(missing))})"
            )
        if not creds.get("access_token"):
            raise ConnectError(f"{self.display_name} returned no access token")
        return creds

    async def account_label(self, creds: dict[str, Any]) -> str | None:
        """Which account was connected (e.g. an email address), for display."""
        return None

    async def revoke(self, creds: dict[str, Any]) -> None:
        """Best-effort revocation at the provider when a connection is removed."""

    # ── token handling ───────────────────────────────────────────────────────

    def _normalize(self, body: dict[str, Any], previous: dict[str, Any] | None = None) -> dict[str, Any]:
        creds = dict(previous or {})
        creds["access_token"] = body.get("access_token")
        if body.get("refresh_token"):
            creds["refresh_token"] = body["refresh_token"]
        if "scope" in body:
            creds["scope"] = body["scope"]
        expires_in = body.get("expires_in")
        creds["expires_at"] = int(time.time()) + int(expires_in) if expires_in else None
        return creds

    async def _token_request(self, data: dict[str, str]) -> dict[str, Any]:
        try:
            response = await self.http.post(self.token_url, data=data, headers={"Accept": "application/json"})
        except httpx.HTTPError:
            raise ConnectError(f"could not reach {self.display_name}") from None
        try:
            body = response.json()
        except ValueError:
            body = {}
        if response.status_code != 200 or "error" in body:
            raise ConnectError(f"{self.display_name} refused the request ({body.get('error', response.status_code)})")
        return body

    async def refresh(self, creds: dict[str, Any]) -> dict[str, Any]:
        if not creds.get("refresh_token"):
            raise ConnectError(f"{self.display_name} login expired; reconnect it in Kova")
        body = await self._token_request(
            {
                "grant_type": "refresh_token",
                "refresh_token": creds["refresh_token"],
                "client_id": self.app.client_id,
                "client_secret": self.app.client_secret,
            }
        )
        return self._normalize(body, previous=creds)

    @staticmethod
    def _expired(creds: dict[str, Any]) -> bool:
        expires_at = creds.get("expires_at")
        return bool(expires_at) and expires_at - _REFRESH_MARGIN_S <= time.time()

    async def _fresh_credentials(self, *, force_refresh: bool = False) -> dict[str, Any]:
        creds = await self.credentials()
        if set(self.scopes) - set((creds.get("scope") or "").split()):
            raise ToolError(
                f"{self.display_name} was connected with fewer permissions than Kova now uses; reconnect it"
            )
        if force_refresh or self._expired(creds):
            principal = current_principal()
            try:
                creds = await self.refresh(creds)
                await self._store.update_credentials_for(principal, self.provider, creds)
            except (ConnectError, StoreError) as e:
                raise ToolError(str(e)) from None
        return creds

    # ── API calls made by tools ──────────────────────────────────────────────

    async def api(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        """An authorised request as the calling agent's user. Refreshes once on 401."""
        creds = await self._fresh_credentials()
        for attempt in range(2):
            headers = {**kwargs.pop("headers", {}), "Authorization": f"Bearer {creds['access_token']}"}
            try:
                response = await self.http.request(method, url, headers=headers, **kwargs)
            except httpx.HTTPError:
                raise ToolError(f"could not reach {self.display_name}") from None
            if response.status_code == 401 and attempt == 0 and creds.get("refresh_token"):
                creds = await self._fresh_credentials(force_refresh=True)
                continue
            break
        if response.status_code == 401:
            raise ToolError(f"{self.display_name} login is no longer valid; reconnect it in Kova")
        if response.status_code == 403:
            raise ToolError(f"{self.display_name} denied access to that item")
        if response.status_code == 404:
            raise ToolError("not found")
        if response.status_code == 429:
            raise ToolError(f"{self.display_name} rate limit reached; try again shortly")
        if response.status_code >= 400:
            raise ToolError(f"{self.display_name} request failed ({response.status_code})")
        return response
