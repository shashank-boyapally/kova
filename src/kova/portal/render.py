"""Template rendering shared by the portal, the consent screen and the connect pages."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from starlette.responses import HTMLResponse

import kova
from kova.db import utcnow

HERE = Path(__file__).parent
STATIC_DIR = HERE / "static"

HEADERS = {
    "Cache-Control": "no-store",
    # Scripts and styles only from Kova itself. No form-action: connecting a service and
    # approving an agent legitimately end in redirects to Google, Slack or the agent's app.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}

env = Environment(
    loader=FileSystemLoader(HERE / "templates"),
    autoescape=select_autoescape(["html"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def render(name: str, status: int = 200, **ctx) -> HTMLResponse:
    ctx.setdefault("version", kova.__version__)
    return HTMLResponse(env.get_template(name).render(**ctx), status_code=status, headers=HEADERS)


def message(
    heading: str, text: str, *, status: int = 200, link: str | None = None, link_label: str = ""
) -> HTMLResponse:
    return render("message.html", status, title=heading, heading=heading, text=text, link=link, link_label=link_label)


def ago(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    seconds = (utcnow() - dt).total_seconds()
    if seconds < 0:
        return in_(dt)
    for limit, size, unit in ((60, 1, "just now"), (3600, 60, "min"), (86400, 3600, "h"), (86400 * 30, 86400, "d")):
        if seconds < limit:
            return "just now" if size == 1 else f"{int(seconds // size)}{' ' if unit == 'min' else ''}{unit} ago"
    return dt.strftime("%b %-d, %Y")


def in_(dt: datetime | None) -> str:
    if dt is None:
        return "never"
    seconds = (dt - utcnow()).total_seconds()
    if seconds <= 0:
        return "expired"
    if seconds < 3600:
        return f"in {int(seconds // 60)} min"
    if seconds < 86400:
        return f"in {int(seconds // 3600)}h"
    return f"in {int(seconds // 86400)}d"


def day(dt: datetime | None) -> str:
    return dt.strftime("%b %-d, %Y") if dt else "—"
