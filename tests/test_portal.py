"""The web portal: sessions, CSRF, ownership checks, and every page and action."""

from __future__ import annotations

import re
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from kova.connectors.google import Gmail
from kova.connectors.oauth import OAuthApp
from kova.store import Store

from .conftest import RunningKova, mcp_client, run_kova
from .fake_providers import CLIENT_ID, CLIENT_SECRET, FakeProviders

PASSWORD = "correct horse battery staple"


async def _ada(store: Store, email: str = "ada@example.com"):
    user = await store.create_user(email)
    await store.set_password(email, PASSWORD)
    await store.add_connection(user.id, "alpha")
    await store.add_connection(user.id, "beta")
    return user


def _browser(kova: RunningKova, email: str = "ada@example.com", password: str = PASSWORD) -> httpx.Client:
    browser = httpx.Client(base_url=kova.base_url)
    response = browser.post("/portal/login", data={"email": email, "password": password, "next": "/portal"})
    assert response.status_code == 303, response.text
    return browser


def _csrf(page: str) -> str:
    return re.search(r'name="csrf" content="([^"]+)"', page).group(1)


# ── sign in ─────────────────────────────────────────────────────────────────


async def test_pages_require_sign_in(kova_server: RunningKova, store: Store):
    response = httpx.get(f"{kova_server.base_url}/portal/agents")
    assert response.status_code == 303
    assert response.headers["location"] == "/portal/login?next=/portal/agents"
    assert httpx.post(f"{kova_server.base_url}/portal/agents", data={"name": "x"}).status_code == 401
    assert httpx.get(f"{kova_server.base_url}/").headers["location"] == "/portal"


async def test_sign_in_sets_a_hardened_cookie(kova_server: RunningKova, store: Store):
    await _ada(store)
    bad = httpx.post(f"{kova_server.base_url}/portal/login", data={"email": "ada@example.com", "password": "nope"})
    assert bad.status_code == 400 and "incorrect" in bad.text
    ok = httpx.post(
        f"{kova_server.base_url}/portal/login",
        data={"email": "ada@example.com", "password": PASSWORD, "next": "/portal/settings"},
    )
    assert ok.status_code == 303 and ok.headers["location"] == "/portal/settings"
    cookie = ok.headers["set-cookie"].lower()
    assert "kova_session=" in cookie and "httponly" in cookie and "samesite=lax" in cookie


@pytest.mark.parametrize("target", ["//evil.example.com", "https://evil.example.com", "/\\evil.example.com"])
async def test_no_open_redirect_after_sign_in(kova_server: RunningKova, store: Store, target: str):
    await _ada(store)
    response = httpx.post(
        f"{kova_server.base_url}/portal/login", data={"email": "ada@example.com", "password": PASSWORD, "next": target}
    )
    assert response.headers["location"] == "/portal"


async def test_every_page_renders_with_strict_headers(kova_server: RunningKova, store: Store):
    user = await _ada(store)
    agent = await store.create_agent(user.id, "Claude Duet")
    browser = _browser(kova_server)
    for path in ("/portal", "/portal/agents", f"/portal/agents/{agent.id}", "/portal/connections",
                 "/portal/activity", "/portal/settings"):  # fmt: skip
        page = browser.get(path)
        assert page.status_code == 200, path
        csp = page.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
        assert ' style="' not in page.text  # the CSP would block inline styles
    assert browser.get("/static/portal.css").headers["content-type"].startswith("text/css")


async def test_logout_ends_the_session(kova_server: RunningKova, store: Store):
    await _ada(store)
    browser = _browser(kova_server)
    csrf = _csrf(browser.get("/portal").text)
    browser.post("/portal/logout", data={"csrf": csrf})
    assert browser.get("/portal").status_code == 303


# ── agents ──────────────────────────────────────────────────────────────────


async def test_toggle_access_needs_csrf_and_applies_immediately(kova_server: RunningKova, store: Store):
    user = await _ada(store)
    agent = await store.create_agent(user.id, "Claude Duet")
    token = (await store.issue_token(agent.id)).plaintext
    browser = _browser(kova_server)
    url = f"/portal/agents/{agent.id}/grants"
    assert browser.post(url, data={"provider": "alpha", "on": "1"}).status_code == 403  # no CSRF token
    csrf = _csrf(browser.get("/portal/agents").text)
    on = browser.post(
        url, data={"provider": "alpha", "on": "1"}, headers={"X-CSRF": csrf, "Accept": "application/json"}
    )
    assert on.json() == {"ok": True, "on": True}
    async with mcp_client(kova_server.mcp_url, token) as client:
        assert "alpha_read" in {t.name for t in (await client.list_tools()).tools}
    browser.post(url, data={"provider": "alpha", "on": "0", "csrf": csrf})
    assert await store.granted_providers(agent.id) == frozenset()


async def test_cannot_touch_another_users_agent(kova_server: RunningKova, store: Store):
    await _ada(store)
    eve = await _ada(store, "eve@example.com")
    eves_agent = await store.create_agent(eve.id, "Eve's agent")
    browser = _browser(kova_server)  # signed in as Ada
    csrf = _csrf(browser.get("/portal").text)
    assert browser.get(f"/portal/agents/{eves_agent.id}").status_code == 404
    for path in ("grants", "tokens", "disable"):
        response = browser.post(
            f"/portal/agents/{eves_agent.id}/{path}", data={"csrf": csrf, "provider": "alpha", "on": "1"}
        )
        assert response.status_code == 404, path
    assert (await store.get_agent(eves_agent.id)).disabled_at is None
    assert await store.list_tokens(eves_agent.id) == []


async def test_create_agent_issue_token_once_and_revoke(kova_server: RunningKova, store: Store):
    await _ada(store)
    browser = _browser(kova_server)
    csrf = _csrf(browser.get("/portal/agents").text)
    created = browser.post("/portal/agents", data={"csrf": csrf, "name": "<script>alert(1)</script>"})
    agent_path = created.headers["location"].split("?")[0]
    page = browser.get(agent_path).text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;" in page

    issued = browser.post(f"{agent_path}/tokens", data={"csrf": csrf, "label": "laptop", "ttl_days": "30"})
    token = re.search(r"kova_at_[0-9a-f]{16}_[A-Za-z0-9_-]{43}", issued.text).group(0)
    assert issued.status_code == 200 and "location" not in issued.headers  # never in a URL
    assert token not in browser.get(agent_path).text  # shown once
    async with mcp_client(kova_server.mcp_url, token) as client:
        assert (await client.call_tool("kova_whoami", {})).structured_content["agent"] == "<script>alert(1)</script>"

    token_id = token[8:24]
    browser.post(f"{agent_path}/tokens/{token_id}/revoke", data={"csrf": csrf})
    assert await store.authenticate(token) is None


async def test_sign_agent_out_everywhere(kova_server: RunningKova, store: Store):
    user = await _ada(store)
    agent = await store.create_agent(user.id, "Meta Muse")
    token = (await store.issue_token(agent.id)).plaintext
    browser = _browser(kova_server)
    csrf = _csrf(browser.get(f"/portal/agents/{agent.id}").text)
    done = browser.post(f"/portal/agents/{agent.id}/disable", data={"csrf": csrf})
    assert done.headers["location"].endswith("?n=agent-disabled")
    assert await store.authenticate(token) is None
    assert "Signed out" in browser.get(f"/portal/agents/{agent.id}").text


# ── activity, settings ──────────────────────────────────────────────────────


async def test_activity_reads_like_a_sentence(kova_server: RunningKova, store: Store):
    user = await _ada(store)
    agent = await store.create_agent(user.id, "Claude Duet")
    await store.grant(agent.id, "alpha")
    token = (await store.issue_token(agent.id)).plaintext
    async with mcp_client(kova_server.mcp_url, token) as client:
        await client.call_tool("alpha_read", {"item": "x"})
        await client.call_tool("beta_write", {"text": "x"})  # not granted
    page = _browser(kova_server).get("/portal/activity").text
    assert "Claude Duet used alpha read" in page
    assert "Claude Duet was blocked from beta write" in page
    assert "Claude Duet can now use alpha" in page


async def test_change_password_signs_out_other_browsers(kova_server: RunningKova, store: Store):
    await _ada(store)
    laptop = _browser(kova_server)
    phone = _browser(kova_server)
    csrf = _csrf(laptop.get("/portal/settings").text)
    wrong = laptop.post("/portal/settings/password", data={"csrf": csrf, "current": "nope", "new": "x" * 14})
    assert wrong.status_code == 400 and "incorrect" in wrong.text
    ok = laptop.post(
        "/portal/settings/password", data={"csrf": csrf, "current": PASSWORD, "new": "a brand new passphrase"}
    )
    assert ok.headers["location"] == "/portal/settings?n=password"
    assert laptop.get("/portal/settings").status_code == 200  # this browser stays signed in
    assert phone.get("/portal/settings").status_code == 303  # the other one doesn't
    assert await store.check_login("ada@example.com", "a brand new passphrase") is not None


# ── connections ─────────────────────────────────────────────────────────────


@pytest.fixture
def google_kova(db_url: str, master_key: str):
    providers = FakeProviders()
    yield from run_kova(db_url, master_key, [Gmail(OAuthApp(CLIENT_ID, CLIENT_SECRET), http=providers.client())])


async def test_connect_and_disconnect_from_the_portal(google_kova: RunningKova, store: Store):
    user = await store.create_user("ada@example.com")
    await store.set_password("ada@example.com", PASSWORD)
    browser = _browser(google_kova)
    page = browser.get("/portal/connections").text
    assert "Connect Gmail" in page and "Not set up on this server" in page  # Drive/Slack not configured
    csrf = _csrf(page)
    start = browser.post("/portal/connections/gmail/connect", data={"csrf": csrf})
    assert start.headers["location"].startswith(f"{google_kova.base_url}/connect/start?state=")
    google = httpx.get(start.headers["location"])
    assert google.headers["location"].startswith("https://accounts.google.com/")
    assert parse_qs(urlsplit(google.headers["location"]).query)["client_id"] == [CLIENT_ID]

    await store.save_connection(user.id, "gmail", {"access_token": "t", "refresh_token": "r"}, "ada@gmail.example")
    gone = browser.post("/portal/connections/gmail/disconnect", data={"csrf": csrf})
    assert gone.headers["location"] == "/portal/connections?n=disconnected"
    assert await store.list_connections(user.id) == []


# ── agent sign-in, when already signed in to the portal ─────────────────────


async def test_consent_skips_password_when_signed_in_to_the_portal(kova_server: RunningKova, store: Store):
    from .test_oauth import Flow

    await _ada(store)
    flow = Flow(kova_server)
    flow.register()
    browser = _browser(kova_server)  # the user's browser, signed in to the portal
    flow.browser = browser
    consent_url = flow.authorize().headers["location"]
    page = browser.get(consent_url, follow_redirects=True)
    assert "Allow this agent?" in page.text and "ada@example.com" in page.text
    assert 'type="password"' not in page.text
