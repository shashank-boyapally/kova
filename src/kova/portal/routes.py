"""Portal routes. Every page requires a signed-in session; every change requires its CSRF token."""

from __future__ import annotations

import math
import secrets
from collections.abc import Awaitable, Callable, Mapping
from datetime import timedelta
from urllib.parse import quote

from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles

from kova.config import Settings
from kova.connect import start_url
from kova.connectors.catalog import KNOWN_PROVIDERS
from kova.connectors.oauth import OAuthConnector
from kova.db import utcnow
from kova.oauth.limiter import LoginLimiter
from kova.portal.describe import describe, service
from kova.portal.render import HEADERS, STATIC_DIR, ago, day, in_, render
from kova.store import Store, StoreError

SESSION_COOKIE = "kova_session"
BLURBS = {
    "gmail": "Read, send and organise mail",
    "gdrive": "Find, read, create and share files",
    "slack": "Search, read and post as you",
}
NOTICES = {
    "agent-created": ("gold", "Agent created. Create a token for it below."),
    "token-revoked": ("ok", "Token revoked."),
    "agent-disabled": ("ok", "Agent signed out everywhere."),
    "disconnected": ("ok", "Service disconnected and its login revoked."),
    "password": ("ok", "Password updated. Other browsers were signed out."),
    "connect-unavailable": ("bad", "That service isn't set up on this server."),
}

Handler = Callable[[Request, object, object], Awaitable[Response]]


def _safe_next(value: str | None) -> str:
    # Only same-site paths: never let ?next= send people to another origin.
    if value and value.startswith("/") and not value.startswith("//") and "\\" not in value:
        return value
    return "/portal"


def portal_routes(settings: Settings, store: Store, connectors: Mapping[str, OAuthConnector]) -> list:
    limiter = LoginLimiter()
    secure_cookie = settings.base_url.startswith("https://")

    async def session_of(request: Request):
        return await store.get_session(request.cookies.get(SESSION_COOKIE))

    def page(handler: Handler, *, write: bool = False) -> Callable[[Request], Awaitable[Response]]:
        async def endpoint(request: Request) -> Response:
            found = await session_of(request)
            if found is None:
                if request.method == "GET":
                    return RedirectResponse(f"/portal/login?next={quote(request.url.path)}", status_code=303)
                return Response("Sign in again.", status_code=401, headers=HEADERS)
            sess, user = found
            if write:
                form = await request.form()
                token = request.headers.get("x-csrf") or str(form.get("csrf", ""))
                if not secrets.compare_digest(token.encode(), sess.csrf.encode()):
                    return Response("Reload the page and try again.", status_code=403, headers=HEADERS)
            return await handler(request, sess, user)

        return endpoint

    def base_ctx(request: Request, sess, user, section: str, title: str) -> dict:
        note = NOTICES.get(request.query_params.get("n", ""))
        return {
            "user": user,
            "csrf": sess.csrf,
            "section": section,
            "title": title,
            "mcp_url": settings.mcp_url,
            "notice": {"kind": note[0], "text": note[1]} if note else None,
        }

    async def connections_view(user_id: str) -> list[dict]:
        return [
            {"provider": c.provider, "name": KNOWN_PROVIDERS.get(c.provider, c.provider), "account": c.account}
            for c in await store.list_connections(user_id)
        ]

    async def agents_view(user_id: str) -> list[dict]:
        out = []
        for a in await store.list_agents(user_id):
            toks = await store.list_tokens(a.id)
            granted = await store.granted_providers(a.id)
            used = max((t.last_used_at for t in toks if t.last_used_at), default=None)
            oauth = any(t.family_id for t in toks)
            out.append(
                {
                    "id": a.id,
                    "name": a.name,
                    "active": a.disabled_at is None,
                    "granted": granted,
                    "services": ", ".join(service(p) for p in sorted(granted)),
                    "via": "Signed in with MCP" if oauth else ("Static token" if toks else "Not connected yet"),
                    "last_used": f"active {ago(used)}" if used else "not used yet",
                }
            )
        return out

    # ── sign in / out ────────────────────────────────────────────────────────

    async def login_get(request: Request) -> Response:
        if await session_of(request):
            return RedirectResponse(_safe_next(request.query_params.get("next")), status_code=303)
        return render("login.html", title="Sign in", next=_safe_next(request.query_params.get("next")), email="")

    async def login_post(request: Request) -> Response:
        form = await request.form()
        email = str(form.get("email", "")).strip().lower()[:320]
        nxt = _safe_next(str(form.get("next", "")))
        keys = (f"email:{email}", f"ip:{request.client.host if request.client else '?'}")
        if limiter.blocked(*keys):
            return render(
                "login.html", 429, title="Sign in", next=nxt, email=email, error="Too many attempts. Wait 15 minutes."
            )
        user = await store.check_login(email, str(form.get("password", "")))
        if user is None:
            limiter.failed(*keys)
            return render(
                "login.html", 400, title="Sign in", next=nxt, email=email, error="Email or password is incorrect."
            )
        limiter.succeeded(*keys)
        sid, _ = await store.create_session(user.id)
        response = RedirectResponse(nxt, status_code=303)
        response.set_cookie(SESSION_COOKIE, sid, httponly=True, secure=secure_cookie, samesite="lax", path="/")
        return response

    async def logout(request: Request, sess, user) -> Response:
        await store.end_session(request.cookies.get(SESSION_COOKIE))
        response = RedirectResponse("/portal/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    # ── pages ────────────────────────────────────────────────────────────────

    async def overview(request: Request, sess, user) -> Response:
        agents = await agents_view(user.id)
        connections = await connections_view(user.id)
        week = utcnow() - timedelta(days=7)
        names = {a["id"]: a["name"] for a in agents}
        events = [describe(e, names) for e in await store.list_audit(user.id, limit=8)]
        active = [a for a in agents if a["active"]]
        nodes = [("agent", a["name"], "") for a in active[:5]] or [
            ("agent", n, "") for n in ("Claude Duet", "OpenAI Dots", "Meta Muse")
        ]
        nodes += [("service", c["name"], c["provider"]) for c in connections[:3]]
        orbit = []
        for i, (kind, label, provider) in enumerate(nodes):
            angle = -math.pi / 2 + 2 * math.pi * i / len(nodes) + 0.35
            rx, ry = (170, 96) if kind == "agent" else (112, 62)
            orbit.append(
                {
                    "x": round(200 + rx * math.cos(angle), 1),
                    "y": round(150 + ry * math.sin(angle), 1),
                    "kind": kind,
                    "provider": provider,
                    "initial": label[:1].upper(),
                    "label": label if len(label) <= 16 else label[:15] + "…",
                }
            )
        return render(
            "overview.html",
            **base_ctx(request, sess, user, "overview", "Overview"),
            greeting="Your Kova",
            agents=agents,
            agents_active=len(active),
            connections=connections,
            events=events,
            orbit=orbit,
            calls_7d=await store.count_audit(user.id, actions=("tool.call",), outcome="ok", since=week),
            denied_7d=await store.count_audit(
                user.id, actions=("tool.call", "credentials.open", "user.login"), outcome="denied", since=week
            ),
        )

    async def agents_page(request: Request, sess, user) -> Response:
        return render(
            "agents.html",
            **base_ctx(request, sess, user, "agents", "Agents"),
            agents=await agents_view(user.id),
            connections=await connections_view(user.id),
        )

    async def agents_create(request: Request, sess, user) -> Response:
        form = await request.form()
        try:
            agent = await store.create_agent(user.id, str(form.get("name", "")))
        except StoreError as e:
            return render(
                "agents.html",
                400,
                **{**base_ctx(request, sess, user, "agents", "Agents"), "notice": {"kind": "bad", "text": str(e)}},
                agents=await agents_view(user.id),
                connections=await connections_view(user.id),
            )
        return RedirectResponse(f"/portal/agents/{agent.id}?n=agent-created", status_code=303)

    async def _own_agent(user, agent_id: str):
        agent = await store.get_agent(agent_id)
        return agent if agent is not None and agent.user_id == user.id else None

    async def agent_page(request: Request, sess, user, *, new_token: str | None = None, status: int = 200) -> Response:
        agent = await _own_agent(user, request.path_params["agent_id"])
        if agent is None:
            return render("message.html", 404, title="Not found", heading="Not found", text="No such agent.")
        toks = await store.list_tokens(agent.id)
        now = utcnow()
        tokens = []
        for t in sorted(toks, key=lambda t: t.created_at, reverse=True):
            if t.revoked_at:
                state, kind = "Revoked", "bad"
            elif t.expires_at and t.expires_at <= now:
                state, kind = "Expired", ""
            else:
                state, kind = "Active", "ok"
            label = t.label or ""
            tokens.append(
                {
                    "id": t.id,
                    "label": label,
                    "created": day(t.created_at),
                    "expires": in_(t.expires_at) if t.expires_at else "never",
                    "last_used": ago(t.last_used_at),
                    "state": state,
                    "state_kind": kind,
                }
            )
        oauth = any(t.family_id for t in toks)
        return render(
            "agent.html",
            status,
            **base_ctx(request, sess, user, "agents", agent.name),
            agent=agent,
            active=agent.disabled_at is None,
            via="Signed in with MCP" if oauth else ("Static token" if toks else "Not connected yet"),
            created=day(agent.created_at),
            granted=await store.granted_providers(agent.id),
            connections=await connections_view(user.id),
            tokens=tokens,
            new_token=new_token,
        )

    async def agent_get(request: Request, sess, user) -> Response:
        return await agent_page(request, sess, user)

    async def agent_grants(request: Request, sess, user) -> Response:
        agent = await _own_agent(user, request.path_params["agent_id"])
        form = await request.form()
        provider = str(form.get("provider", ""))
        on = str(form.get("on", "")) == "1"
        wants_json = "application/json" in request.headers.get("accept", "")
        if agent is None or agent.disabled_at is not None:
            return JSONResponse({"ok": False}, 404) if wants_json else Response(status_code=404)
        try:
            if on:
                await store.grant(agent.id, provider)
            else:
                await store.revoke_grant(agent.id, provider)
        except StoreError as e:
            return JSONResponse({"ok": False, "error": str(e)}, 400) if wants_json else Response(str(e), 400)
        if wants_json:
            return JSONResponse({"ok": True, "on": on}, headers={"Cache-Control": "no-store"})
        return RedirectResponse(f"/portal/agents/{agent.id}", status_code=303)

    async def agent_token(request: Request, sess, user) -> Response:
        agent = await _own_agent(user, request.path_params["agent_id"])
        if agent is None:
            return Response(status_code=404)
        form = await request.form()
        try:
            days = int(str(form.get("ttl_days", "30")))
        except ValueError:
            days = 30
        days = days if days in (0, 30, 90, 365) else 30
        label = str(form.get("label", "")).strip()[:100] or None
        try:
            minted = await store.issue_token(agent.id, ttl=timedelta(days=days) if days else None, label=label)
        except StoreError:
            return RedirectResponse(f"/portal/agents/{agent.id}", status_code=303)
        # Shown once, in this response only; never put in a URL or a redirect.
        return await agent_page(request, sess, user, new_token=minted.plaintext)

    async def agent_token_revoke(request: Request, sess, user) -> Response:
        agent = await _own_agent(user, request.path_params["agent_id"])
        token_id = request.path_params["token_id"]
        if agent is None or token_id not in {t.id for t in await store.list_tokens(agent.id)}:
            return Response(status_code=404)
        await store.revoke_token(token_id)
        return RedirectResponse(f"/portal/agents/{agent.id}?n=token-revoked", status_code=303)

    async def agent_disable(request: Request, sess, user) -> Response:
        agent = await _own_agent(user, request.path_params["agent_id"])
        if agent is None:
            return Response(status_code=404)
        await store.disable_agent(agent.id)
        return RedirectResponse(f"/portal/agents/{agent.id}?n=agent-disabled", status_code=303)

    async def connections_page(request: Request, sess, user) -> Response:
        mine = {c.provider: c for c in await store.list_connections(user.id)}
        agents = await store.list_agents(user.id)
        usage = {p: 0 for p in KNOWN_PROVIDERS}
        for a in agents:
            for p in await store.granted_providers(a.id):
                usage[p] = usage.get(p, 0) + 1
        providers = []
        for p, name in KNOWN_PROVIDERS.items():
            c = mine.get(p)
            providers.append(
                {
                    "provider": p,
                    "name": name,
                    "blurb": BLURBS.get(p, ""),
                    "connected": c is not None and c.credentials is not None,
                    "available": p in connectors,
                    "account": c.account if c else None,
                    "updated": ago(c.credentials_updated_at) if c else "",
                    "agents": usage.get(p, 0),
                }
            )
        return render(
            "connections.html", **base_ctx(request, sess, user, "connections", "Connections"), providers=providers
        )

    async def connection_connect(request: Request, sess, user) -> Response:
        provider = request.path_params["provider"]
        if provider not in connectors:
            return RedirectResponse("/portal/connections?n=connect-unavailable", status_code=303)
        state = await store.create_connect_request(user.id, provider)
        return RedirectResponse(start_url(settings, state), status_code=303)

    async def connection_disconnect(request: Request, sess, user) -> Response:
        provider = request.path_params["provider"]
        try:
            creds = await store.remove_connection(user.id, provider)
        except StoreError:
            return RedirectResponse("/portal/connections", status_code=303)
        if creds and provider in connectors:
            await connectors[provider].revoke(creds)
        return RedirectResponse("/portal/connections?n=disconnected", status_code=303)

    async def activity(request: Request, sess, user) -> Response:
        try:
            before = int(request.query_params["before"]) if "before" in request.query_params else None
        except ValueError:
            before = None
        rows = await store.list_audit(user.id, limit=50, before_id=before)
        names = {a.id: a.name for a in await store.list_agents(user.id)}
        return render(
            "activity.html",
            **base_ctx(request, sess, user, "activity", "Activity"),
            events=[describe(e, names) for e in rows],
            older=rows[-1].id if len(rows) == 50 else None,
        )

    async def settings_page(request: Request, sess, user) -> Response:
        return render("settings.html", **base_ctx(request, sess, user, "settings", "Settings"))

    async def settings_password(request: Request, sess, user) -> Response:
        form = await request.form()
        try:
            await store.change_password(user.id, str(form.get("current", "")), str(form.get("new", "")))
        except StoreError as e:
            ctx = base_ctx(request, sess, user, "settings", "Settings")
            ctx["notice"] = {"kind": "bad", "text": str(e).capitalize() + "."}
            return render("settings.html", 400, **ctx)
        sid, _ = await store.create_session(user.id)  # changing it ended every session; keep this one
        response = RedirectResponse("/portal/settings?n=password", status_code=303)
        response.set_cookie(SESSION_COOKIE, sid, httponly=True, secure=secure_cookie, samesite="lax", path="/")
        return response

    async def settings_sessions(request: Request, sess, user) -> Response:
        await store.end_sessions(user.id)
        response = RedirectResponse("/portal/login", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    async def root(_: Request) -> Response:
        return RedirectResponse("/portal", status_code=307)

    return [
        Route("/", root),
        Route("/portal/login", login_get, methods=["GET"]),
        Route("/portal/login", login_post, methods=["POST"]),
        Route("/portal/logout", page(logout, write=True), methods=["POST"]),
        Route("/portal", page(overview), methods=["GET"]),
        Route("/portal/agents", page(agents_page), methods=["GET"]),
        Route("/portal/agents", page(agents_create, write=True), methods=["POST"]),
        Route("/portal/agents/{agent_id}", page(agent_get), methods=["GET"]),
        Route("/portal/agents/{agent_id}/grants", page(agent_grants, write=True), methods=["POST"]),
        Route("/portal/agents/{agent_id}/tokens", page(agent_token, write=True), methods=["POST"]),
        Route(
            "/portal/agents/{agent_id}/tokens/{token_id}/revoke", page(agent_token_revoke, write=True), methods=["POST"]
        ),
        Route("/portal/agents/{agent_id}/disable", page(agent_disable, write=True), methods=["POST"]),
        Route("/portal/connections", page(connections_page), methods=["GET"]),
        Route("/portal/connections/{provider}/connect", page(connection_connect, write=True), methods=["POST"]),
        Route("/portal/connections/{provider}/disconnect", page(connection_disconnect, write=True), methods=["POST"]),
        Route("/portal/activity", page(activity), methods=["GET"]),
        Route("/portal/settings", page(settings_page), methods=["GET"]),
        Route("/portal/settings/password", page(settings_password, write=True), methods=["POST"]),
        Route("/portal/settings/sessions", page(settings_sessions, write=True), methods=["POST"]),
        Mount("/static", app=StaticFiles(directory=STATIC_DIR), name="static"),
    ]
