"""Builds Kova's MCP server: auth, per-agent access middleware, core tools and connector tools."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.mcpserver import MCPServer

import kova
from kova.access import AgentAccessMiddleware
from kova.auth import KovaTokenVerifier, current_principal
from kova.config import Settings
from kova.connectors.base import Connector, ToolRegistry
from kova.oauth.provider import KovaOAuthProvider
from kova.store import Store

INSTRUCTIONS = (
    "Kova gives you access to the services this user has connected and allowed you to use. "
    "Call kova_whoami to see which connectors are available to you."
)


def build_mcp_server(settings: Settings, store: Store, connectors: Iterable[Connector] = ()) -> MCPServer:
    verifier = KovaTokenVerifier(store, issuer=settings.base_url, resource_url=settings.mcp_url)
    # Kova is its own OAuth authorization server; the provider verifies tokens via `verifier`.
    oauth = KovaOAuthProvider(settings, store, verifier)
    server = MCPServer(
        name="kova",
        title="Kova",
        instructions=INSTRUCTIONS,
        version=kova.__version__,
        website_url="https://github.com/shashank-boyapally/kova",
        auth_server_provider=oauth,
        auth=AuthSettings(
            issuer_url=settings.base_url,
            resource_server_url=settings.mcp_url,
            validate_token_resource=True,
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )
    registry = ToolRegistry(server, store)
    server.middleware.append(AgentAccessMiddleware(store, registry))

    async def kova_whoami() -> dict[str, Any]:
        principal = current_principal()
        if principal is None:  # unreachable behind the auth middleware; fail closed anyway
            raise PermissionError("not authenticated")
        granted = await store.granted_providers(principal.agent_id)
        return {
            "agent": principal.agent_name,
            "agent_id": principal.agent_id,
            "connectors": sorted(p for p in granted if p in registry.connectors),
        }

    registry.add_core_tool(
        kova_whoami,
        name="kova_whoami",
        description="Which agent you are connected as, and which of the user's connectors you may use.",
    )
    for connector in connectors:
        registry.add_connector(connector)

    server.kova_registry = registry  # type: ignore[attr-defined]  # for tests and introspection
    server.kova_oauth = oauth  # type: ignore[attr-defined]
    return server
