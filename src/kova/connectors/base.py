"""Connector base class and the registry that maps every MCP tool to the provider that owns it.

A connector is a class with ``@tool``-decorated async methods::

    class Gmail(Connector):
        provider = "gmail"
        display_name = "Gmail"

        @tool(description="Search the user's mail.")
        async def search(self, query: str) -> str: ...

Its tools are exposed as ``<provider>_<method>`` (here ``gmail_search``), and only to
agents that have been granted the user's Gmail connection.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any, ClassVar

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations

from kova.auth import current_principal
from kova.store import Store, StoreError, validate_provider

CORE_PREFIX = "kova_"


@dataclass(frozen=True)
class ToolSpec:
    description: str | None
    title: str | None
    read_only: bool
    destructive: bool


def tool(
    *,
    description: str | None = None,
    title: str | None = None,
    read_only: bool = True,
    destructive: bool | None = None,
) -> Callable:
    """Mark a connector method as an MCP tool.

    Kova is a gateway: it doesn't decide which actions an agent may take within a granted
    connector. It does label each tool honestly with MCP's hints, so agents can ask their
    user before anything destructive. Write tools are destructive unless declared additive.
    """

    def decorate(fn: Callable) -> Callable:
        fn.__kova_tool__ = ToolSpec(  # type: ignore[attr-defined]
            description=description,
            title=title,
            read_only=read_only,
            destructive=(not read_only) if destructive is None else destructive,
        )
        return fn

    return decorate


class Connector:
    provider: ClassVar[str]
    display_name: ClassVar[str]
    _store: Store | None = None

    async def credentials(self) -> dict:
        """The calling user's credentials for this provider, opened from the vault.

        Only works inside a tool call by an agent that has been granted this provider.
        """
        principal = current_principal()
        if principal is None or self._store is None:
            raise ToolError("no authenticated agent")
        try:
            return await self._store.credentials_for(principal, self.provider)
        except StoreError as e:
            raise ToolError(str(e)) from None

    def tools(self) -> Iterator[tuple[str, Callable[..., Any], ToolSpec]]:
        for attr in sorted(dir(type(self))):
            spec = getattr(getattr(type(self), attr, None), "__kova_tool__", None)
            if isinstance(spec, ToolSpec):
                yield f"{self.provider}_{attr}", getattr(self, attr), spec


class ToolRegistry:
    """Knows which provider owns each tool. Tools it doesn't know are never shown or callable.

    Fail closed: a tool registered on the MCP server by any other route is invisible to
    agents, because the access middleware only lets through names found here.
    """

    def __init__(self, server: MCPServer, store: Store) -> None:
        self._server = server
        self._store = store
        self._owner: dict[str, str | None] = {}
        self.connectors: dict[str, Connector] = {}

    def add_core_tool(self, fn: Callable[..., Any], *, name: str, description: str) -> None:
        """A Kova tool available to every authenticated agent (no connector data behind it)."""
        if not name.startswith(CORE_PREFIX):
            raise ValueError(f"core tool names must start with {CORE_PREFIX!r}")
        self._register(name, None)
        self._server.add_tool(fn, name=name, description=description, annotations=ToolAnnotations(read_only_hint=True))

    def add_connector(self, connector: Connector) -> None:
        provider = validate_provider(connector.provider)
        if provider in self.connectors:
            raise ValueError(f"connector {provider!r} is already registered")
        self.connectors[provider] = connector
        connector._store = self._store
        for name, fn, spec in connector.tools():
            self._register(name, provider)
            self._server.add_tool(
                fn,
                name=name,
                title=spec.title,
                description=spec.description,
                annotations=ToolAnnotations(
                    read_only_hint=spec.read_only, destructive_hint=spec.destructive, open_world_hint=True
                ),
            )

    def _register(self, name: str, provider: str | None) -> None:
        if name in self._owner:
            raise ValueError(f"tool {name!r} is already registered")
        self._owner[name] = provider

    def is_visible(self, tool_name: str, granted: frozenset[str]) -> bool:
        if tool_name not in self._owner:
            return False
        provider = self._owner[tool_name]
        return provider is None or provider in granted

    def provider_of(self, tool_name: str) -> str | None:
        return self._owner.get(tool_name)
