"""Browser routes for connecting a provider: ``/connect/start`` → provider consent → callback.

The flow is started by ``kova connect`` (later: the portal), which creates a one-time,
10-minute connect request for one user and one provider. Nothing here trusts the browser for
*who* is connecting: that comes from the request the ``state`` points to.
"""

from __future__ import annotations

import html
from collections.abc import Mapping

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response
from starlette.routing import Route

from kova.config import Settings
from kova.connectors.oauth import ConnectError, OAuthConnector
from kova.store import Store

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
    "Referrer-Policy": "no-referrer",  # never leak the code/state in a Referer header
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
}

_INVALID = "This connect link is invalid, already used, or expired. Create a new one with kova connect."


def _page(status: int, title: str, message: str) -> HTMLResponse:
    body = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Kova · {html.escape(title)}</title>
<style>body{{font:17px/1.5 system-ui,sans-serif;max-width:36rem;margin:15vh auto;padding:0 1.25rem}}
h1{{font-size:1.6rem;margin:0 0 .5rem}}</style></head>
<body><h1>{html.escape(title)}</h1><p>{html.escape(message)}</p></body></html>"""
    return HTMLResponse(body, status_code=status, headers=SECURITY_HEADERS)


def redirect_uri(settings: Settings, provider: str) -> str:
    return f"{settings.base_url}/connect/{provider}/callback"


def start_url(settings: Settings, state: str) -> str:
    return f"{settings.base_url}/connect/start?state={state}"


def connect_routes(settings: Settings, store: Store, connectors: Mapping[str, OAuthConnector]) -> list[Route]:
    async def start(request: Request) -> Response:
        state = request.query_params.get("state", "")
        pending = await store.peek_connect_request(state) if state else None
        connector = connectors.get(pending.provider) if pending else None
        if pending is None or connector is None:
            return _page(400, "Link not valid", _INVALID)
        url = connector.authorization_url(
            redirect_uri=redirect_uri(settings, pending.provider), state=state, code_verifier=pending.code_verifier
        )
        return RedirectResponse(url, status_code=302, headers=SECURITY_HEADERS)

    async def callback(request: Request) -> Response:
        provider = request.path_params["provider"]
        params = request.query_params
        state = params.get("state", "")
        connector = connectors.get(provider)
        pending = await store.consume_connect_request(state) if state and connector else None
        if pending is None or connector is None or pending.provider != provider:
            return _page(400, "Link not valid", _INVALID)
        name = connector.display_name
        if params.get("error") or not params.get("code"):
            await store.audit(user_id=pending.user_id, action="connect.finish", target=provider, outcome="denied")
            return _page(400, f"{name} not connected", f"{name} access was not granted.")
        try:
            creds = await connector.exchange_code(
                code=params["code"],
                redirect_uri=redirect_uri(settings, provider),
                code_verifier=pending.code_verifier,
            )
            account = await connector.account_label(creds)
        except ConnectError as e:
            await store.audit(user_id=pending.user_id, action="connect.finish", target=provider, outcome="error")
            return _page(400, f"{name} not connected", str(e))
        await store.save_connection(pending.user_id, provider, creds, account)
        who = f" as {account}" if account else ""
        return _page(
            200,
            f"{name} connected",
            f"Kova is now connected to {name}{who}. No agent can use it until you grant access "
            "(kova grant add <agent> " + provider + "). You can close this tab.",
        )

    return [
        Route("/connect/start", start, methods=["GET"]),
        Route("/connect/{provider}/callback", callback, methods=["GET"]),
    ]
