"""The ASGI application: MCP endpoint now; the portal and OAuth server mount here later."""

from __future__ import annotations

from collections.abc import AsyncIterator, Iterable
from contextlib import asynccontextmanager

from mcp.server.transport_security import TransportSecuritySettings
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

import kova
from kova.config import Settings
from kova.connect import SECURITY_HEADERS, connect_routes
from kova.connectors.base import Connector
from kova.connectors.catalog import configured_connectors
from kova.connectors.oauth import OAuthConnector
from kova.db import Database
from kova.oauth.consent import consent_routes
from kova.portal.routes import portal_routes
from kova.server import build_mcp_server
from kova.store import Store

_LOCAL_HOSTS = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
_LOCAL_ORIGINS = ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]


def transport_security(settings: Settings) -> TransportSecuritySettings:
    """DNS-rebinding protection: only accept requests addressed to Kova's own public host."""
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[settings.public_host, *_LOCAL_HOSTS],
        allowed_origins=[settings.base_url, *_LOCAL_ORIGINS],
    )


def create_app(settings: Settings | None = None, *, connectors: Iterable[Connector] | None = None) -> Starlette:
    settings = settings or Settings()
    db = Database(settings.database_url)
    store = Store(db, settings.load_vault())  # refuses to start without a master key
    connectors = list(configured_connectors(settings) if connectors is None else connectors)
    oauth_connectors = {c.provider: c for c in connectors if isinstance(c, OAuthConnector)}
    mcp = build_mcp_server(settings, store, connectors)
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        # Every request is authenticated and authorised on its own; no server-side session
        # state means nothing to hijack and nothing to pin to one replica.
        stateless_http=True,
        transport_security=transport_security(settings),
    )

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "version": kova.__version__}, headers=SECURITY_HEADERS)

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        await db.create_all()
        async with mcp.session_manager.run():
            yield
        for http in {id(c.http): c.http for c in oauth_connectors.values()}.values():
            await http.aclose()
        await db.dispose()

    app = Starlette(
        routes=[
            Route("/healthz", healthz),
            *connect_routes(settings, store, oauth_connectors),
            *consent_routes(settings, store, mcp.kova_oauth),
            *portal_routes(settings, store, oauth_connectors),
            Mount("/", app=mcp_app),  # /mcp and /.well-known/oauth-protected-resource/mcp
        ],
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.store = store
    app.state.mcp = mcp
    return app
