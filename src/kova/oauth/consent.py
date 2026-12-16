"""The browser side of agent sign-in: ``/oauth/consent``.

1. An MCP client sends the user to ``/authorize``; the SDK validates it and Kova parks the
   request (10 minutes) and redirects here.
2. The user signs in with their Kova email and password. Only the browser that signed in
   (a cookie whose hash is stored on the request) can continue.
3. The user picks which agent this client is (new or existing) and which connected
   services it may use, then approves or declines. Approving issues a single-use code back to
   the client's registered redirect URI.
"""

from __future__ import annotations

import html
import secrets

from mcp.server.auth.provider import AuthorizationParams
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from kova.config import Settings
from kova.connectors.catalog import KNOWN_PROVIDERS
from kova.oauth.limiter import LoginLimiter
from kova.oauth.provider import KovaOAuthProvider, redirect_host
from kova.store import Store, StoreError

COOKIE = "kova_consent"
HEADERS = {
    "Cache-Control": "no-store",
    # No form-action directive: approving ends in a redirect to the client's own URI.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}

_CSS = """
:root{color-scheme:light dark;--bg:light-dark(#fff,#120d0b);--ink:light-dark(#111,#f3ece8);--mute:light-dark(#5a5a5a,#b5aaa4);
--line:light-dark(#ddd,#3a2f2a);--acc:#ff4a1c}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:30rem;margin:8vh auto;padding:0 18px}h1{font-size:1.7rem;line-height:1.15;margin:0 0 .4rem}
p{margin:.4rem 0 1rem}.mute{color:var(--mute);font-size:.92rem}.who{border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:1rem 0}
label{display:block;margin:.8rem 0 .3rem;font-weight:600}input[type=email],input[type=password],input[type=text],select{width:100%;font:inherit;
font-size:16px;padding:10px 12px;border:1px solid var(--line);border-radius:6px;background:transparent;color:inherit}
.check{display:flex;gap:10px;align-items:center;font-weight:400;margin:.5rem 0}.check input{width:20px;height:20px}
.row{display:flex;gap:10px;margin-top:1.4rem}button{font:inherit;font-weight:600;min-height:44px;padding:0 18px;border-radius:6px;
border:1px solid var(--line);background:transparent;color:inherit;cursor:pointer}button.go{background:var(--acc);border-color:var(--acc);color:#fff}
button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid var(--acc);outline-offset:2px}.err{color:var(--acc);font-weight:600}
"""


def _e(value: object) -> str:
    return html.escape(str(value), quote=True)


def _page(body: str, status: int = 200) -> HTMLResponse:
    doc = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1"><title>Kova · Sign in an agent</title>'
        f"<style>{_CSS}</style></head><body><main>{body}</main></body></html>"
    )
    return HTMLResponse(doc, status_code=status, headers=HEADERS)


def _expired() -> HTMLResponse:
    return _page("<h1>This sign-in has expired</h1><p>Go back to your agent and connect to Kova again.</p>", status=400)


def _client_box(client_name: str | None, redirect_uri: str) -> str:
    name = _e(client_name) if client_name else "An app"
    return (
        f'<div class="who"><b>{name}</b> wants to use your Kova.<br>'
        f'<span class="mute">Name chosen by the app itself. It will be sent back to '
        f"<b>{_e(redirect_host(redirect_uri))}</b>; only continue if you started this from that app.</span></div>"
    )


def consent_routes(settings: Settings, store: Store, provider: KovaOAuthProvider) -> list[Route]:
    limiter = LoginLimiter()
    secure_cookie = settings.base_url.startswith("https://")

    async def _context(req: str):
        pending = await provider.get_pending(req) if req else None
        if pending is None:
            return None, None, None
        client = await provider.get_client(pending.client_id)
        params = AuthorizationParams.model_validate_json(pending.params_json)
        return pending, client, params

    def _login_form(req: str, csrf: str, client, params, error: str = "", email: str = "") -> HTMLResponse:
        err = f'<p class="err" role="alert">{_e(error)}</p>' if error else ""
        return _page(
            f"<h1>Sign in to Kova</h1>{_client_box(client.client_name, str(params.redirect_uri))}{err}"
            f'<form method="post" action="/oauth/consent">'
            f'<input type="hidden" name="req" value="{_e(req)}"><input type="hidden" name="csrf" value="{_e(csrf)}">'
            f'<label for="email">Email</label><input id="email" name="email" type="email" autocomplete="username" '
            f'required value="{_e(email)}">'
            f'<label for="password">Password</label><input id="password" name="password" type="password" '
            f'autocomplete="current-password" required>'
            f'<div class="row"><button class="go" name="action" value="login">Sign in</button>'
            f'<button name="action" value="deny" formnovalidate>Cancel</button></div></form>',
            status=400 if error else 200,
        )

    async def _approve_form(req: str, pending, client, params, error: str = "") -> HTMLResponse:
        agents = [a for a in await store.list_agents(pending.user_id) if a.disabled_at is None]
        connections = await store.list_connections(pending.user_id)
        options = f'<option value="new">New agent: {_e(client.client_name or "Agent")}</option>' + "".join(
            f'<option value="{_e(a.id)}">{_e(a.name)}</option>' for a in agents
        )
        checks = (
            "".join(
                f'<label class="check"><input type="checkbox" name="grant" value="{_e(c.provider)}"> '
                f"{_e(KNOWN_PROVIDERS.get(c.provider, c.provider))}"
                f"{' · ' + _e(c.account) if c.account else ''}</label>"
                for c in connections
            )
            or '<p class="mute">You haven\'t connected any services yet (kova connect).</p>'
        )
        err = f'<p class="err" role="alert">{_e(error)}</p>' if error else ""
        return _page(
            f"<h1>Allow this agent?</h1>{_client_box(client.client_name, str(params.redirect_uri))}{err}"
            f'<form method="post" action="/oauth/consent">'
            f'<input type="hidden" name="req" value="{_e(req)}"><input type="hidden" name="csrf" value="{_e(pending.csrf)}">'
            f'<label for="agent">Sign it in as</label><select id="agent" name="agent">{options}</select>'
            f"<label>Let it use</label>{checks}"
            f'<p class="mute">An existing agent keeps the access it already has. You can change access or '
            f"sign the agent out at any time.</p>"
            f'<div class="row"><button class="go" name="action" value="approve">Allow</button>'
            f'<button name="action" value="deny">Deny</button></div></form>'
        )

    async def get(request: Request) -> Response:
        req = request.query_params.get("req", "")
        pending, client, params = await _context(req)
        if pending is None or client is None:
            return _expired()
        if pending.user_id and provider.browser_matches(pending, request.cookies.get(COOKIE)):
            return await _approve_form(req, pending, client, params)
        return _login_form(req, pending.csrf, client, params)

    async def post(request: Request) -> Response:
        form = await request.form()
        req = str(form.get("req", ""))
        pending, client, params = await _context(req)
        if pending is None or client is None:
            return _expired()
        if not secrets.compare_digest(str(form.get("csrf", "")).encode(), pending.csrf.encode()):
            return _page("<h1>Something went wrong</h1><p>Reload the page and try again.</p>", status=400)
        action = form.get("action")

        if action == "deny":
            url = await provider.deny(req)
            return RedirectResponse(url, status_code=303, headers=HEADERS) if url else _expired()

        if action == "login":
            email = str(form.get("email", "")).strip().lower()[:320]
            keys = (f"email:{email}", f"ip:{request.client.host if request.client else '?'}")
            if limiter.blocked(*keys):
                return _login_form(req, pending.csrf, client, params, "Too many attempts. Wait 15 minutes.", email)
            user = await store.check_login(email, str(form.get("password", "")))
            if user is None:
                limiter.failed(*keys)
                return _login_form(req, pending.csrf, client, params, "Email or password is incorrect.", email)
            limiter.succeeded(*keys)
            browser = await provider.bind_user(req, user.id)
            response = RedirectResponse(f"/oauth/consent?req={req}", status_code=303, headers=HEADERS)
            response.set_cookie(
                COOKIE, browser, max_age=600, path="/oauth/consent", httponly=True, secure=secure_cookie, samesite="lax"
            )
            return response

        if action == "approve":
            if not (pending.user_id and provider.browser_matches(pending, request.cookies.get(COOKIE))):
                return _login_form(req, pending.csrf, client, params, "Please sign in again.")
            connected = {c.provider for c in await store.list_connections(pending.user_id)}
            wanted = {str(g) for g in form.getlist("grant")}
            if not wanted <= connected:
                return await _approve_form(req, pending, client, params, "Pick from your connected services.")
            choice = str(form.get("agent", "new"))
            try:
                if choice == "new":
                    agent = await store.create_agent_unique(pending.user_id, client.client_name or "Agent")
                else:
                    agent = await store.get_agent(choice)
                    if agent is None or agent.user_id != pending.user_id or agent.disabled_at is not None:
                        return await _approve_form(req, pending, client, params, "Pick one of your agents.")
                for provider_name in sorted(wanted):
                    await store.grant(agent.id, provider_name)
                url = await provider.approve(req, agent.id)
            except StoreError as e:
                return _page(f"<h1>Couldn't finish signing in</h1><p>{_e(e)}</p>", status=400)
            response = RedirectResponse(url, status_code=303, headers=HEADERS)
            response.delete_cookie(COOKIE, path="/oauth/consent")
            return response

        return _page("<h1>Something went wrong</h1><p>Reload the page and try again.</p>", status=400)

    return [Route("/oauth/consent", get, methods=["GET"]), Route("/oauth/consent", post, methods=["POST"])]
