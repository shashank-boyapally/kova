"""Audit events in plain language."""

from __future__ import annotations

from dataclasses import dataclass

from kova.connectors.catalog import KNOWN_PROVIDERS
from kova.db import AuditEvent
from kova.portal.render import ago


@dataclass
class Line:
    text: str
    kind: str  # "", "ok", "bad", "gold"
    when: str
    iso: str


def service(provider: str | None) -> str:
    return KNOWN_PROVIDERS.get(provider or "", provider or "a service")


def tool_label(tool: str | None) -> str:
    if not tool:
        return "a tool"
    provider, _, rest = tool.partition("_")
    if provider in KNOWN_PROVIDERS and rest:
        return f"{KNOWN_PROVIDERS[provider]} · {rest.replace('_', ' ')}"
    return tool.replace("_", " ")


def describe(e: AuditEvent, agent_names: dict[str, str]) -> Line:
    agent = agent_names.get(e.agent_id or "", "An agent")
    a, o, t = e.action, e.outcome, e.target
    text, kind = f"{a} ({o})", ""
    if a == "tool.call":
        if o == "ok":
            text, kind = f"{agent} used {tool_label(t)}", "ok"
        elif o == "denied":
            text, kind = f"{agent} was blocked from {tool_label(t)}", "bad"
        else:
            text, kind = f"{agent}'s call to {tool_label(t)} failed", "bad"
    elif a == "oauth.approve":
        text, kind = (f"You approved a sign-in for {agent}", "gold") if o == "ok" else ("You declined a sign-in", "")
    elif a == "oauth.token":
        text = f"{agent} received a fresh access token"
    elif a == "oauth.revoke_family":
        text, kind = f"{agent}'s sign-in was revoked ({t})", "bad"
    elif a == "oauth.register":
        text = f"An app registered as “{t}”" if t else "An app registered"
    elif a == "token.issue":
        text, kind = f"New token created for {agent}", "gold"
    elif a == "token.revoke":
        text, kind = f"A token for {agent} was revoked", "bad"
    elif a == "grant.add":
        text, kind = f"{agent} can now use {service(t)}", "gold"
    elif a == "grant.remove":
        text = f"{agent} can no longer use {service(t)}"
    elif a == "agent.disable":
        text, kind = f"{agent} was signed out everywhere", "bad"
    elif a == "connect.start":
        text = f"Started connecting {service(t)}"
    elif a == "connect.finish":
        text, kind = (
            (f"{service(t)} connected", "ok") if o == "ok" else (f"Connecting {service(t)} didn't finish", "bad")
        )
    elif a == "connection.remove":
        text, kind = f"{service(t)} disconnected", "bad"
    elif a == "credentials.set":
        text = f"{service(t)} login updated"
    elif a == "credentials.open":
        text, kind = f"{agent} was refused {service(t)} credentials", "bad"
    elif a == "user.login":
        text, kind = ("You signed in", "") if o == "ok" else ("Failed sign-in attempt", "bad")
    elif a == "user.set_password":
        text = "Password changed"
    elif a == "keys.rotate":
        text = "Encryption keys rotated"
    return Line(text=text, kind=kind, when=ago(e.ts), iso=e.ts.isoformat())
