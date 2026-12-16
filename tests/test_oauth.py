"""Agent sign-in end to end: discovery → registration → authorize → sign in → consent → token → MCP."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from kova.store import Store

from .conftest import RunningKova, mcp_client

PASSWORD = "correct horse battery staple"
REDIRECT = "http://localhost:9999/callback"


@dataclass
class Flow:
    """A pretend MCP client (think Claude Duet) and the user's browser."""

    kova: RunningKova
    client_id: str = ""
    verifier: str = ""
    browser: httpx.Client | None = None

    def register(self, name: str = "Claude Duet", redirect: str = REDIRECT) -> httpx.Response:
        meta = httpx.get(f"{self.kova.base_url}/.well-known/oauth-authorization-server").json()
        response = httpx.post(
            meta["registration_endpoint"],
            json={
                "client_name": name,
                "redirect_uris": [redirect],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        if response.status_code == 201:
            self.client_id = response.json()["client_id"]
        return response

    def authorize(self, resource: str | None = None) -> httpx.Response:
        self.verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).decode().rstrip("=")
        self.browser = httpx.Client(base_url=self.kova.base_url)
        return self.browser.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": self.client_id,
                "redirect_uri": REDIRECT,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st-123",
                "resource": resource or self.kova.mcp_url,
            },
        )

    def consent_page(self, authorize_response: httpx.Response) -> tuple[str, str, str]:
        location = authorize_response.headers["location"]
        assert location.startswith(f"{self.kova.base_url}/oauth/consent?req="), location
        page = self.browser.get(location)
        req = parse_qs(urlsplit(location).query)["req"][0]
        return req, _field(page.text, "csrf"), page.text

    def sign_in(self, req: str, csrf: str, email: str = "ada@example.com", password: str = PASSWORD):
        return self.browser.post(
            "/oauth/consent", data={"req": req, "csrf": csrf, "action": "login", "email": email, "password": password}
        )

    def approve(self, req: str, csrf: str, agent: str = "new", grants: tuple[str, ...] = ("alpha",)):
        data: dict = {"req": req, "csrf": csrf, "action": "approve", "agent": agent, "grant": list(grants)}
        return self.browser.post("/oauth/consent", data=data)

    def token(self, code: str) -> httpx.Response:
        return httpx.post(
            f"{self.kova.base_url}/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT,
                "client_id": self.client_id,
                "code_verifier": self.verifier,
                "resource": self.kova.mcp_url,
            },
        )

    def refresh(self, refresh_token: str) -> httpx.Response:
        return httpx.post(
            f"{self.kova.base_url}/token",
            data={"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": self.client_id},
        )

    def full(self, agent: str = "new", grants: tuple[str, ...] = ("alpha",)) -> dict:
        assert self.register().status_code == 201
        req, csrf, _ = self.consent_page(self.authorize())
        assert self.sign_in(req, csrf).status_code == 303
        page = self.browser.get(f"/oauth/consent?req={req}")
        done = self.approve(req, _field(page.text, "csrf"), agent, grants)
        assert done.status_code == 303, done.text
        callback = urlsplit(done.headers["location"])
        query = {k: v[0] for k, v in parse_qs(callback.query).items()}
        assert f"{callback.scheme}://{callback.netloc}{callback.path}" == REDIRECT
        assert query["state"] == "st-123"
        tokens = self.token(query["code"])
        assert tokens.status_code == 200, tokens.text
        return {"code": query["code"], **tokens.json()}


def _field(page: str, name: str) -> str:
    match = re.search(rf'name="{name}" value="([^"]*)"', page)
    assert match, f"no {name} field in page"
    return match.group(1)


async def _user(store: Store, email: str = "ada@example.com") -> str:
    user = await store.create_user(email)
    await store.set_password(email, PASSWORD)
    await store.add_connection(user.id, "alpha")
    await store.add_connection(user.id, "beta")
    return user.id


async def _tool_names(kova: RunningKova, token: str) -> set[str]:
    async with mcp_client(kova.mcp_url, token) as client:
        return {t.name for t in (await client.list_tools()).tools}


def _status(kova: RunningKova, token: str) -> int:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
    return httpx.post(kova.mcp_url, json=body, headers=headers).status_code


# ── discovery ───────────────────────────────────────────────────────────────


def test_discovery_metadata(kova_server: RunningKova):
    prm = httpx.get(f"{kova_server.base_url}/.well-known/oauth-protected-resource/mcp").json()
    assert prm["authorization_servers"] == [kova_server.base_url]
    meta = httpx.get(f"{kova_server.base_url}/.well-known/oauth-authorization-server").json()
    assert meta["issuer"] == kova_server.base_url
    assert meta["code_challenge_methods_supported"] == ["S256"]
    for endpoint in ("authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint"):
        assert meta[endpoint].startswith(kova_server.base_url)


# ── the happy path ──────────────────────────────────────────────────────────


async def test_agent_signs_in_and_gets_only_what_was_approved(kova_server: RunningKova, store: Store):
    user_id = await _user(store)
    flow = Flow(kova_server)
    result = flow.full(grants=("alpha",))
    assert result["access_token"].startswith("kova_at_") and result["refresh_token"].startswith("kova_rt_")
    assert result["token_type"] == "Bearer" and result["expires_in"] == 3600

    assert await _tool_names(kova_server, result["access_token"]) == {"kova_whoami", "alpha_read", "alpha_account"}
    [agent] = await store.list_agents(user_id)
    assert agent.name == "Claude Duet"
    actions = [e.action for e in await store.list_audit(user_id)]
    assert {"oauth.approve", "oauth.token", "grant.add"} <= set(actions)


async def test_signing_in_as_an_existing_agent(kova_server: RunningKova, store: Store):
    user_id = await _user(store)
    muse = await store.create_agent(user_id, "Meta Muse")
    await store.grant(muse.id, "beta")
    result = Flow(kova_server).full(agent=muse.id, grants=())
    async with mcp_client(kova_server.mcp_url, result["access_token"]) as client:
        who = (await client.call_tool("kova_whoami", {})).structured_content
    assert who["agent_id"] == muse.id and who["connectors"] == ["beta"]  # existing grants kept


# ── tokens: rotation, reuse detection, revocation ───────────────────────────


async def test_refresh_rotates_and_reuse_revokes_the_sign_in(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    first = flow.full()
    second = flow.refresh(first["refresh_token"])
    assert second.status_code == 200
    second = second.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert _status(kova_server, second["access_token"]) == 200

    replay = flow.refresh(first["refresh_token"])  # a thief replays the old one
    assert replay.status_code == 400 and replay.json()["error"] == "invalid_grant"
    assert _status(kova_server, second["access_token"]) == 401  # whole family revoked
    assert flow.refresh(second["refresh_token"]).status_code == 400


async def test_code_is_single_use_and_replay_revokes(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    result = flow.full()
    replay = flow.token(result["code"])
    assert replay.status_code == 400
    assert _status(kova_server, result["access_token"]) == 401


async def test_wrong_pkce_verifier_is_refused(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    assert flow.register().status_code == 201
    req, csrf, _ = flow.consent_page(flow.authorize())
    flow.sign_in(req, csrf)
    page = flow.browser.get(f"/oauth/consent?req={req}")
    done = flow.approve(req, _field(page.text, "csrf"))
    code = parse_qs(urlsplit(done.headers["location"]).query)["code"][0]
    flow.verifier = secrets.token_urlsafe(48)  # attacker without the real verifier
    assert flow.token(code).status_code == 400


async def test_client_revocation_and_disabling_the_agent(kova_server: RunningKova, store: Store):
    user_id = await _user(store)
    flow = Flow(kova_server)
    first = flow.full()
    revoke = httpx.post(
        f"{kova_server.base_url}/revoke",
        data={"token": first["refresh_token"], "client_id": flow.client_id, "client_secret": ""},
    )
    assert revoke.status_code == 200
    assert _status(kova_server, first["access_token"]) == 401

    second = Flow(kova_server).full()
    [_, agent] = await store.list_agents(user_id)  # second sign-in made "Claude Duet (2)"
    await store.disable_agent(agent.id)
    assert _status(kova_server, second["access_token"]) == 401
    assert Flow(kova_server, client_id=flow.client_id).refresh(second["refresh_token"]).status_code == 400


# ── the consent screen ──────────────────────────────────────────────────────


async def test_wrong_password_and_throttling(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    flow.register()
    req, csrf, _ = flow.consent_page(flow.authorize())
    for _ in range(5):
        bad = flow.sign_in(req, csrf, password="wrong password!")
        assert bad.status_code == 400 and "incorrect" in bad.text
    blocked = flow.sign_in(req, csrf)  # even the right password, for a while
    assert blocked.status_code == 400 and "Too many attempts" in blocked.text
    unknown = flow.sign_in(req, csrf, email="nobody@example.com", password="whatever12345")
    assert unknown.status_code == 400


async def test_only_the_signed_in_browser_can_approve(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    flow.register()
    req, csrf, _ = flow.consent_page(flow.authorize())
    flow.sign_in(req, csrf)
    other_browser = httpx.Client(base_url=kova_server.base_url)  # e.g. someone who saw the link
    data = {"req": req, "csrf": csrf, "action": "approve", "agent": "new"}
    attempt = other_browser.post("/oauth/consent", data=data)  # noqa: ASYNC212
    assert attempt.status_code == 400 and "sign in" in attempt.text.lower()
    assert "location" not in attempt.headers


async def test_csrf_token_is_required(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    flow.register()
    req, _, _ = flow.consent_page(flow.authorize())
    forged = flow.sign_in(req, "forged-csrf")
    assert forged.status_code == 400 and "kova_consent" not in forged.headers.get("set-cookie", "")


async def test_deny_returns_access_denied(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    flow.register()
    req, csrf, _ = flow.consent_page(flow.authorize())
    denied = flow.browser.post("/oauth/consent", data={"req": req, "csrf": csrf, "action": "deny"})
    query = parse_qs(urlsplit(denied.headers["location"]).query)
    assert query["error"] == ["access_denied"] and query["state"] == ["st-123"]


async def test_cannot_grant_unconnected_services_or_other_users_agents(kova_server: RunningKova, store: Store):
    await _user(store)
    eve_id = await _user(store, "eve@example.com")
    eves_agent = await store.create_agent(eve_id, "Eve's agent")
    flow = Flow(kova_server)
    flow.register()
    req, csrf, _ = flow.consent_page(flow.authorize())
    flow.sign_in(req, csrf)
    csrf = _field(flow.browser.get(f"/oauth/consent?req={req}").text, "csrf")
    bad = flow.approve(req, csrf, grants=("gamma",))
    assert bad.status_code == 400 and "Pick from your connected services" in bad.text  # re-shown with an error
    assert "location" not in flow.approve(req, csrf, agent=eves_agent.id, grants=()).headers


async def test_client_name_is_escaped_and_flagged_as_self_declared(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    flow.register(name='<img src=x onerror="alert(1)">')
    _, _, page = flow.consent_page(flow.authorize())
    assert "<img" not in page and "&lt;img" in page
    assert "Name chosen by the app itself" in page and "localhost:9999" in page


# ── registration and authorize validation ───────────────────────────────────


@pytest.mark.parametrize("redirect", ["http://evil.example.com/cb", "javascript:alert(1)", "https://x.io/cb#frag"])
def test_registration_requires_safe_redirects(kova_server: RunningKova, redirect: str):
    assert Flow(kova_server).register(redirect=redirect).status_code == 400


async def test_tokens_for_another_resource_are_refused(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    flow.register()
    response = flow.authorize(resource="https://other.example.com/mcp")
    location = response.headers.get("location", "")
    assert "error=invalid_target" in location


async def test_revoking_an_access_token_revokes_its_sign_in(kova_server: RunningKova, store: Store):
    await _user(store)
    flow = Flow(kova_server)
    result = flow.full()
    revoke = httpx.post(
        f"{kova_server.base_url}/revoke",
        data={"token": result["access_token"], "client_id": flow.client_id, "client_secret": ""},
    )
    assert revoke.status_code == 200
    assert _status(kova_server, result["access_token"]) == 401
    assert flow.refresh(result["refresh_token"]).status_code == 400


async def test_one_client_cannot_revoke_another_clients_tokens(kova_server: RunningKova, store: Store):
    await _user(store)
    victim = Flow(kova_server)
    result = victim.full()
    attacker = Flow(kova_server)
    assert attacker.register(name="Other app").status_code == 201
    httpx.post(
        f"{kova_server.base_url}/revoke",
        data={"token": result["access_token"], "client_id": attacker.client_id, "client_secret": ""},
    )
    assert _status(kova_server, result["access_token"]) == 200


# ── interop: the MCP SDK's own OAuth client, as Duet/Dots-style clients use it ──


async def test_standard_mcp_oauth_client_end_to_end(kova_server: RunningKova, store: Store):
    """Discovery from the 401, dynamic registration, PKCE, consent, token, then MCP calls."""
    import asyncio

    import httpx2
    from mcp import Client
    from mcp.client.auth import OAuthClientProvider
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata

    await _user(store)
    result: asyncio.Future[AuthorizationCodeResult] = asyncio.get_running_loop().create_future()

    class Memory:
        tokens = None
        client = None

        async def get_tokens(self):
            return self.tokens

        async def set_tokens(self, tokens):
            self.tokens = tokens

        async def get_client_info(self):
            return self.client

        async def set_client_info(self, info):
            self.client = info

    def act_as_user_in_browser(authorize_url: str) -> AuthorizationCodeResult:
        browser = httpx.Client()
        to_consent = browser.get(authorize_url)
        location = to_consent.headers["location"]
        req = parse_qs(urlsplit(location).query)["req"][0]
        csrf = _field(browser.get(location).text, "csrf")
        login = {"req": req, "csrf": csrf, "action": "login", "email": "ada@example.com", "password": PASSWORD}
        browser.post(f"{kova_server.base_url}/oauth/consent", data=login)
        csrf = _field(browser.get(location).text, "csrf")
        approve = {"req": req, "csrf": csrf, "action": "approve", "agent": "new", "grant": ["beta"]}
        done = browser.post(f"{kova_server.base_url}/oauth/consent", data=approve)
        query = parse_qs(urlsplit(done.headers["location"]).query)
        return AuthorizationCodeResult(code=query["code"][0], state=query["state"][0])

    async def redirect_handler(url: str) -> None:
        result.set_result(await asyncio.to_thread(act_as_user_in_browser, url))

    async def callback_handler() -> AuthorizationCodeResult:
        return await result

    storage = Memory()
    auth = OAuthClientProvider(
        server_url=kova_server.mcp_url,
        client_metadata=OAuthClientMetadata(
            client_name="Interop Agent",
            redirect_uris=[REDIRECT],
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            token_endpoint_auth_method="none",
        ),
        storage=storage,
        redirect_handler=redirect_handler,
        callback_handler=callback_handler,
    )
    async with httpx2.AsyncClient(auth=auth) as http:
        async with Client(streamable_http_client(kova_server.mcp_url, http_client=http)) as client:
            names = {t.name for t in (await client.list_tools()).tools}
            who = (await client.call_tool("kova_whoami", {})).structured_content
    assert names == {"kova_whoami", "beta_write"}
    assert who["agent"] == "Interop Agent" and who["connectors"] == ["beta"]
    assert storage.tokens.access_token.startswith("kova_at_")
