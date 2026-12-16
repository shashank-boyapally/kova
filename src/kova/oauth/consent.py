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

import secrets

from mcp.server.auth.provider import AuthorizationParams
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response
from starlette.routing import Route

from kova.config import Settings
from kova.connectors.catalog import KNOWN_PROVIDERS
from kova.oauth.limiter import LoginLimiter
from kova.oauth.provider import KovaOAuthProvider, redirect_host
from kova.portal.render import HEADERS, message, render
from kova.store import Store, StoreError

PORTAL_COOKIE = "kova_session"

COOKIE = "kova_consent"


def _expired() -> Response:
    return message("This sign-in has expired", "Go back to your agent and connect to Kova again.", status=400)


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

    def _common(req: str, client, params) -> dict:
        return {
            "title": "Connect an agent",
            "req": req,
            "client_name": client.client_name,
            "redirect_host": redirect_host(str(params.redirect_uri)),
        }

    def _login_form(req: str, csrf: str, client, params, error: str = "", email: str = "") -> Response:
        return render(
            "consent_login.html",
            400 if error else 200,
            **_common(req, client, params),
            csrf=csrf,
            error=error,
            email=email,
        )

    async def _approve_form(req: str, pending, client, params, error: str = "") -> Response:
        user = await store.get_user(pending.user_id)
        agents = [a for a in await store.list_agents(pending.user_id) if a.disabled_at is None]
        connections = [
            {"provider": c.provider, "name": KNOWN_PROVIDERS.get(c.provider, c.provider), "account": c.account}
            for c in await store.list_connections(pending.user_id)
        ]
        return render(
            "consent_approve.html",
            400 if error else 200,
            **_common(req, client, params),
            csrf=pending.csrf,
            error=error,
            agents=agents,
            connections=connections,
            user_email=user.email if user else "",
        )

    async def get(request: Request) -> Response:
        req = request.query_params.get("req", "")
        pending, client, params = await _context(req)
        if pending is None or client is None:
            return _expired()
        if pending.user_id and provider.browser_matches(pending, request.cookies.get(COOKIE)):
            return await _approve_form(req, pending, client, params)
        portal = await store.get_session(request.cookies.get(PORTAL_COOKIE))
        if portal is not None:
            # Already signed in to the portal in this browser: no need to type the password again.
            browser = await provider.bind_user(req, portal[1].id)
            response = RedirectResponse(f"/oauth/consent?req={req}", status_code=303, headers=HEADERS)
            response.set_cookie(
                COOKIE, browser, max_age=600, path="/oauth/consent", httponly=True, secure=secure_cookie, samesite="lax"
            )
            return response
        return _login_form(req, pending.csrf, client, params)

    async def post(request: Request) -> Response:
        form = await request.form()
        req = str(form.get("req", ""))
        pending, client, params = await _context(req)
        if pending is None or client is None:
            return _expired()
        if not secrets.compare_digest(str(form.get("csrf", "")).encode(), pending.csrf.encode()):
            return message("Something went wrong", "Reload the page and try again.", status=400)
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
                return message("Couldn't finish signing in", str(e), status=400)
            response = RedirectResponse(url, status_code=303, headers=HEADERS)
            response.delete_cookie(COOKIE, path="/oauth/consent")
            return response

        return message("Something went wrong", "Reload the page and try again.", status=400)

    return [Route("/oauth/consent", get, methods=["GET"]), Route("/oauth/consent", post, methods=["POST"])]
