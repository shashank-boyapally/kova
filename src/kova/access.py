"""Per-agent access control for MCP requests.

Runs as an MCP ``ServerMiddleware``, after the HTTP layer has authenticated the agent token:

* ``tools/list`` shows only core tools and the tools of connectors granted to the calling agent.
* ``tools/call`` on anything else fails exactly like a call to a tool that doesn't exist, so an
  agent can't discover which other connectors the user has.
* Kova exposes tools only; nothing else has grant checks yet. ``resources/list``,
  ``resources/templates/list`` and ``prompts/list`` answer with empty lists (clients call them right
  after connecting and some give up on an error); every other ``resources/*``, ``prompts/*`` and
  ``completion/*`` request is refused.
"""

from __future__ import annotations

import logging
from typing import Any

from mcp.server.context import CallNext, HandlerResult, ServerRequestContext
from mcp.shared.exceptions import MCPError
from mcp_types import (
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    CallToolResult,
    ListPromptsResult,
    ListResourcesResult,
    ListResourceTemplatesResult,
    ListToolsResult,
    TextContent,
)

from kova.auth import current_principal
from kova.connectors.base import ToolRegistry
from kova.store import Store

logger = logging.getLogger(__name__)

_REFUSED_PREFIXES = ("resources/", "prompts/", "completion/")
_EMPTY_LISTS = {
    "resources/list": lambda: ListResourcesResult(resources=[], cache_scope="private", ttl_ms=0),
    "resources/templates/list": lambda: ListResourceTemplatesResult(
        resource_templates=[], cache_scope="private", ttl_ms=0
    ),
    "prompts/list": lambda: ListPromptsResult(prompts=[], cache_scope="private", ttl_ms=0),
}
_AUDIT_TARGET_MAX = 200


def unknown_tool(name: object) -> CallToolResult:
    """Byte-for-byte what the SDK returns for a tool that doesn't exist."""
    return CallToolResult(content=[TextContent(type="text", text=f"Unknown tool: {name}")], is_error=True)


class AgentAccessMiddleware:
    def __init__(self, store: Store, registry: ToolRegistry) -> None:
        self.store = store
        self.registry = registry

    async def __call__(self, ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        method = ctx.method
        if method in _EMPTY_LISTS:
            self._require_principal()
            return _EMPTY_LISTS[method]()
        if method.startswith(_REFUSED_PREFIXES):
            raise MCPError(code=METHOD_NOT_FOUND, message=f"Method not supported: {method}")
        if method == "tools/list":
            return await self._list_tools(ctx, call_next)
        if method == "tools/call":
            return await self._call_tool(ctx, call_next)
        return await call_next(ctx)

    def _require_principal(self):
        principal = current_principal()
        if principal is None:
            # The HTTP layer rejects unauthenticated requests before they get here; if one
            # does arrive (misconfiguration, new transport), fail closed.
            raise MCPError(code=INVALID_REQUEST, message="Authentication required")
        return principal

    async def _list_tools(self, ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        principal = self._require_principal()
        granted = await self.store.granted_providers(principal.agent_id)
        result = await call_next(ctx)

        def visible(tool: Any) -> bool:
            name = tool.get("name") if isinstance(tool, dict) else getattr(tool, "name", None)
            return isinstance(name, str) and self.registry.is_visible(name, granted)

        # Each agent gets a different list: forbid any client or proxy from sharing it.
        if isinstance(result, dict):
            result["tools"] = [t for t in result.get("tools", []) if visible(t)]
            result["cacheScope"] = "private"
            result["ttlMs"] = 0
            return result
        if isinstance(result, ListToolsResult):
            return result.model_copy(
                update={"tools": [t for t in result.tools if visible(t)], "cache_scope": "private", "ttl_ms": 0}
            )
        raise MCPError(code=INVALID_REQUEST, message="Unexpected tools/list result")  # fail closed

    async def _call_tool(self, ctx: ServerRequestContext[Any, Any], call_next: CallNext) -> HandlerResult:
        principal = self._require_principal()
        name = (ctx.params or {}).get("name")
        target = str(name)[:_AUDIT_TARGET_MAX]

        granted = await self.store.granted_providers(principal.agent_id)
        if not isinstance(name, str) or not self.registry.is_visible(name, granted):
            await self.store.audit_principal(principal, action="tool.call", target=target, outcome="denied")
            return unknown_tool(name)

        try:
            result = await call_next(ctx)
        except Exception:
            await self.store.audit_principal(principal, action="tool.call", target=target, outcome="error")
            raise
        failed = (isinstance(result, CallToolResult) and result.is_error) or (
            isinstance(result, dict) and result.get("isError") is True
        )
        await self.store.audit_principal(
            principal, action="tool.call", target=target, outcome="error" if failed else "ok"
        )
        return result
