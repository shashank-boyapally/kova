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
from kova.connectors.base import Connector
from kova.db import Database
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


def create_app(settings: Settings | None = None, *, connectors: Iterable[Connector] = ()) -> Starlette:
    settings = settings or Settings()
    db = Database(settings.database_url)
    store = Store(db, settings.load_vault())  # refuses to start without a master key
    mcp = build_mcp_server(settings, store, connectors)
    mcp_app = mcp.streamable_http_app(
        streamable_http_path="/mcp",
        # Every request is authenticated and authorised on its own; no server-side session
        # state means nothing to hijack and nothing to pin to one replica.
        stateless_http=True,
        transport_security=transport_security(settings),
    )

    async def healthz(_: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "version": kova.__version__})

    @asynccontextmanager
    async def lifespan(_: Starlette) -> AsyncIterator[None]:
        await db.create_all()
        async with mcp.session_manager.run():
            yield
        await db.dispose()

    app = Starlette(
        routes=[
            Route("/healthz", healthz),
            Mount("/", app=mcp_app),  # /mcp and /.well-known/oauth-protected-resource/mcp
        ],
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.store = store
    app.state.mcp = mcp
    return app
