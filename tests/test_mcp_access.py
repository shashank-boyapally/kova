"""End to end: real HTTP, real MCP client, real tokens."""

from __future__ import annotations

import httpx2
import pytest
from mcp.shared.exceptions import MCPError

from kova.store import Store

from .conftest import RunningKova, mcp_client


async def _setup(store: Store):
    """Ada has Alpha and Beta connected. Duet may use Alpha; Muse may use Beta; Dots gets nothing."""
    ada = await store.create_user("ada@example.com")
    await store.add_connection(ada.id, "alpha")
    await store.add_connection(ada.id, "beta")
    agents = {}
    for name in ("Claude Duet", "Meta Muse", "OpenAI Dots"):
        agent = await store.create_agent(ada.id, name)
        agents[name] = (agent, await store.issue_token(agent.id))
    await store.grant(agents["Claude Duet"][0].id, "alpha")
    await store.grant(agents["Meta Muse"][0].id, "beta")
    return ada, agents


async def _tool_names(url: str, token: str) -> set[str]:
    async with mcp_client(url, token) as client:
        return {t.name for t in (await client.list_tools()).tools}


async def test_each_agent_sees_only_its_granted_connectors(kova_server: RunningKova, store: Store):
    _, agents = await _setup(store)
    url = kova_server.mcp_url
    assert await _tool_names(url, agents["Claude Duet"][1].plaintext) == {"kova_whoami", "alpha_read", "alpha_account"}
    assert await _tool_names(url, agents["Meta Muse"][1].plaintext) == {"kova_whoami", "beta_write"}
    assert await _tool_names(url, agents["OpenAI Dots"][1].plaintext) == {"kova_whoami"}


async def test_granted_tool_call_works_and_is_audited(kova_server: RunningKova, store: Store):
    ada, agents = await _setup(store)
    async with mcp_client(kova_server.mcp_url, agents["Claude Duet"][1].plaintext) as client:
        result = await client.call_tool("alpha_read", {"item": "x"})
    assert not result.is_error
    assert result.content[0].text == "alpha:x"
    [event] = [e for e in await store.list_audit(ada.id) if e.action == "tool.call"]
    assert (event.target, event.outcome, event.agent_id) == ("alpha_read", "ok", agents["Claude Duet"][0].id)


async def test_ungranted_tool_looks_exactly_like_a_missing_tool(kova_server: RunningKova, store: Store):
    ada, agents = await _setup(store)
    async with mcp_client(kova_server.mcp_url, agents["Claude Duet"][1].plaintext) as client:
        denied = await client.call_tool("beta_write", {"text": "hi"})
        missing = await client.call_tool("gamma_nothing", {})
    assert denied.is_error and missing.is_error
    assert denied.content[0].text == "Unknown tool: beta_write"
    assert missing.content[0].text == "Unknown tool: gamma_nothing"
    outcomes = {(e.target, e.outcome) for e in await store.list_audit(ada.id) if e.action == "tool.call"}
    assert ("beta_write", "denied") in outcomes


async def test_connector_tools_get_only_their_users_credentials(kova_server: RunningKova, store: Store):
    ada, agents = await _setup(store)
    await store.set_credentials(ada.id, "alpha", {"account": "ada@alpha", "refresh_token": "r1"})
    eve = await store.create_user("eve@example.com")
    await store.add_connection(eve.id, "alpha")
    await store.set_credentials(eve.id, "alpha", {"account": "eve@alpha"})
    eve_agent = await store.create_agent(eve.id, "Eve's Duet")
    await store.grant(eve_agent.id, "alpha")
    eve_token = await store.issue_token(eve_agent.id)

    async with mcp_client(kova_server.mcp_url, agents["Claude Duet"][1].plaintext) as client:
        assert (await client.call_tool("alpha_account", {})).content[0].text == "ada@alpha"
    async with mcp_client(kova_server.mcp_url, eve_token.plaintext) as client:
        assert (await client.call_tool("alpha_account", {})).content[0].text == "eve@alpha"


async def test_whoami_reports_the_calling_agent(kova_server: RunningKova, store: Store):
    _, agents = await _setup(store)
    agent, token = agents["Meta Muse"]
    async with mcp_client(kova_server.mcp_url, token.plaintext) as client:
        result = await client.call_tool("kova_whoami", {})
    assert result.structured_content == {"agent": "Meta Muse", "agent_id": agent.id, "connectors": ["beta"]}


async def test_grant_changes_apply_on_the_next_request(kova_server: RunningKova, store: Store):
    _, agents = await _setup(store)
    agent, token = agents["OpenAI Dots"]
    async with mcp_client(kova_server.mcp_url, token.plaintext) as client:
        assert {t.name for t in (await client.list_tools()).tools} == {"kova_whoami"}
        await store.grant(agent.id, "alpha")
        assert {t.name for t in (await client.list_tools()).tools} == {"kova_whoami", "alpha_read", "alpha_account"}
        await store.revoke_grant(agent.id, "alpha")
        assert (await client.call_tool("alpha_read", {"item": "x"})).is_error


async def test_tool_lists_are_never_shareable_between_agents(kova_server: RunningKova, store: Store):
    _, agents = await _setup(store)
    async with mcp_client(kova_server.mcp_url, agents["Claude Duet"][1].plaintext) as client:
        result = await client.list_tools()
    assert result.cache_scope == "private"
    assert result.ttl_ms == 0


async def test_resources_and_prompts_are_empty_and_unreadable(kova_server: RunningKova, store: Store):
    _, agents = await _setup(store)
    async with mcp_client(kova_server.mcp_url, agents["Claude Duet"][1].plaintext) as client:
        assert (await client.list_resources()).resources == []
        assert (await client.list_resource_templates()).resource_templates == []
        assert (await client.list_prompts()).prompts == []
        with pytest.raises(MCPError):
            await client.read_resource("file:///etc/passwd")
        with pytest.raises(MCPError):
            await client.get_prompt("anything")


# ── HTTP-level authentication ───────────────────────────────────────────────


def _post(url: str, token: str | None) -> httpx2.Response:
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    return httpx2.post(url, json=body, headers=headers)


@pytest.mark.parametrize("token", [None, "garbage", "kova_at_short", "kova_at_0000000000000000_" + "A" * 43])
async def test_requests_without_a_valid_token_get_401_with_discovery(kova_server: RunningKova, store: Store, token):
    response = _post(kova_server.mcp_url, token)
    assert response.status_code == 401
    challenge = response.headers["www-authenticate"]
    assert challenge.startswith("Bearer ")
    assert f'resource_metadata="{kova_server.base_url}/.well-known/oauth-protected-resource/mcp"' in challenge


async def test_protected_resource_metadata_is_published(kova_server: RunningKova):
    response = httpx2.get(f"{kova_server.base_url}/.well-known/oauth-protected-resource/mcp")
    assert response.status_code == 200
    meta = response.json()
    assert meta["resource"] == kova_server.mcp_url
    assert meta["authorization_servers"] == [kova_server.base_url]


async def test_revocation_is_immediate_and_isolated(kova_server: RunningKova, store: Store):
    _, agents = await _setup(store)
    duet_token = agents["Claude Duet"][1]
    muse_token = agents["Meta Muse"][1]

    async with mcp_client(kova_server.mcp_url, duet_token.plaintext) as client:
        assert "alpha_read" in {t.name for t in (await client.list_tools()).tools}

    await store.revoke_token(duet_token.token_id)

    assert _post(kova_server.mcp_url, duet_token.plaintext).status_code == 401
    assert await _tool_names(kova_server.mcp_url, muse_token.plaintext) == {"kova_whoami", "beta_write"}


async def test_dns_rebinding_protection_rejects_foreign_hosts(kova_server: RunningKova, store: Store):
    _, agents = await _setup(store)
    headers = {
        "Authorization": f"Bearer {agents['Claude Duet'][1].plaintext}",
        "Host": "evil.example.com",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    response = httpx2.post(kova_server.mcp_url, json=body, headers=headers)
    assert response.status_code in (400, 403, 421)


def test_healthz(kova_server: RunningKova):
    assert httpx2.get(f"{kova_server.base_url}/healthz").json()["status"] == "ok"
