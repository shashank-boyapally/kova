"""``kova`` command line: run the server and administer users, agents, tokens and grants."""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Awaitable, Callable
from datetime import timedelta

from kova.config import Settings
from kova.db import Database
from kova.store import Store, StoreError
from kova.vault import VaultError, generate_master_key


def _fmt(dt) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "-"


async def _with_store(fn: Callable[[Store, argparse.Namespace], Awaitable[int]], args: argparse.Namespace) -> int:
    settings = Settings()
    db = Database(settings.database_url)
    try:
        await db.create_all()
        vault = settings.load_vault() if settings.has_master_key() else None
        return await fn(Store(db, vault), args)
    finally:
        await db.dispose()


# ── commands ─────────────────────────────────────────────────────────────────


async def user_create(store: Store, args) -> int:
    user = await store.create_user(args.email)
    print(f"created user {user.email} ({user.id})")
    return 0


async def user_set_password(store: Store, args) -> int:
    import getpass

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("New password: ")
        if getpass.getpass("Repeat it: ") != password:
            print("error: passwords don't match", file=sys.stderr)
            return 1
    await store.set_password(args.email, password)
    print(f"password set for {args.email}; agents can now be approved in the browser")
    return 0


async def agent_create(store: Store, args) -> int:
    user = await store.require_user(args.user)
    agent = await store.create_agent(user.id, args.name)
    print(f"created agent {agent.name!r}: {agent.id}")
    print(f"next: kova token issue {agent.id}", file=sys.stderr)
    return 0


async def agent_list(store: Store, args) -> int:
    user = await store.require_user(args.user)
    for agent in await store.list_agents(user.id):
        granted = ", ".join(sorted(await store.granted_providers(agent.id))) or "-"
        state = "disabled" if agent.disabled_at else "active"
        print(f"{agent.id}  {agent.name:<24} {state:<8}  connectors: {granted}")
    return 0


async def agent_disable(store: Store, args) -> int:
    revoked = await store.disable_agent(args.agent_id)
    print(f"disabled {args.agent_id}; revoked {revoked} token(s)")
    return 0


async def token_issue(store: Store, args) -> int:
    ttl = timedelta(days=args.ttl_days) if args.ttl_days else None
    minted = await store.issue_token(args.agent_id, ttl=ttl, label=args.label)
    print(f"token id {minted.token_id} — copy the token now, it is not shown again:", file=sys.stderr)
    print(minted.plaintext)
    return 0


async def token_list(store: Store, args) -> int:
    for t in await store.list_tokens(args.agent_id):
        state = "revoked" if t.revoked_at else "active"
        print(
            f"{t.id}  {state:<8} created {_fmt(t.created_at)}  expires {_fmt(t.expires_at)}  "
            f"last used {_fmt(t.last_used_at)}  {t.label or ''}"
        )
    return 0


async def token_revoke(store: Store, args) -> int:
    if not await store.revoke_token(args.token_id):
        print(f"no active token {args.token_id}", file=sys.stderr)
        return 1
    print(f"revoked {args.token_id}")
    return 0


def _offered() -> dict:
    from kova.connectors.catalog import configured_connectors

    return {c.provider: c for c in configured_connectors(Settings())}


async def connect(store: Store, args) -> int:
    from kova.connect import start_url
    from kova.connectors.catalog import KNOWN_PROVIDERS
    from kova.store import CONNECT_REQUEST_TTL

    offered = _offered()
    if args.provider not in offered:
        if args.provider in KNOWN_PROVIDERS:
            print(f"error: {args.provider} isn't set up on this server; see README 'Connectors'", file=sys.stderr)
        else:
            print(f"error: unknown provider; available: {', '.join(sorted(offered)) or 'none'}", file=sys.stderr)
        return 1
    user = await store.require_user(args.user)
    state = await store.create_connect_request(user.id, args.provider)
    minutes = int(CONNECT_REQUEST_TTL.total_seconds() // 60)
    print(f"open this link as {user.email} within {minutes} minutes (single use):", file=sys.stderr)
    print(start_url(Settings(), state))
    return 0


async def connection_list(store: Store, args) -> int:
    user = await store.require_user(args.user)
    for c in await store.list_connections(user.id):
        state = "ok" if c.credentials else "no login"
        print(f"{c.id}  {c.provider:<8} {state:<9} {c.account or '-':<32} updated {_fmt(c.credentials_updated_at)}")
    return 0


async def connection_remove(store: Store, args) -> int:
    user = await store.require_user(args.user)
    creds = await store.remove_connection(user.id, args.provider)
    connector = _offered().get(args.provider)
    if creds and connector is not None:
        await connector.revoke(creds)
        await connector.http.aclose()
        print(f"removed {args.provider} and revoked its login at the provider")
    else:
        print(f"removed {args.provider}")
    return 0


async def grant_add(store: Store, args) -> int:
    await store.grant(args.agent_id, args.provider)
    print(f"{args.agent_id} may now use {args.provider}")
    return 0


async def grant_remove(store: Store, args) -> int:
    removed = await store.revoke_grant(args.agent_id, args.provider)
    print(f"{args.agent_id} may no longer use {args.provider}" if removed else "no such grant")
    return 0


async def audit(store: Store, args) -> int:
    user = await store.require_user(args.user)
    for e in await store.list_audit(user.id, limit=args.limit):
        print(f"{_fmt(e.ts)}  {e.action:<14} {e.outcome:<7} agent={e.agent_id or '-'}  {e.target or ''}")
    return 0


async def keys_rotate(store: Store, args) -> int:
    count = await store.rotate_credentials()
    print(f"re-sealed {count} credential(s) with key {store._require_vault().key_id}")
    print("once this succeeds everywhere, remove the old key from KOVA_RETIRED_MASTER_KEYS", file=sys.stderr)
    return 0


def keys_generate(args) -> int:
    print("new master key (post-quantum hybrid ML-KEM-768 + X25519). Store it safely and back it up;", file=sys.stderr)
    print("without it, stored connector logins cannot be recovered:", file=sys.stderr)
    print(generate_master_key())
    return 0


def serve(args) -> int:
    import uvicorn

    from kova.app import create_app

    settings = Settings()
    app = create_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, proxy_headers=True)
    return 0


# ── parser ───────────────────────────────────────────────────────────────────


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="kova", description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("serve", help="run the Kova server").set_defaults(sync=serve)

    def group(name: str, help: str) -> argparse._SubParsersAction:
        return sub.add_parser(name, help=help).add_subparsers(dest="action", required=True)

    users = group("user", "manage users")
    c = users.add_parser("create")
    c.add_argument("email")
    c.set_defaults(run=user_create)
    c = users.add_parser("set-password", help="set the password used to approve agents in the browser")
    c.add_argument("email")
    c.add_argument("--password-stdin", action="store_true", help="read the password from stdin")
    c.set_defaults(run=user_set_password)

    agents = group("agent", "manage agents")
    c = agents.add_parser("create")
    c.add_argument("--user", required=True, help="owner's email")
    c.add_argument("name", help='e.g. "Claude Duet"')
    c.set_defaults(run=agent_create)
    c = agents.add_parser("list")
    c.add_argument("--user", required=True)
    c.set_defaults(run=agent_list)
    c = agents.add_parser("disable", help="disable an agent and revoke all its tokens")
    c.add_argument("agent_id")
    c.set_defaults(run=agent_disable)

    toks = group("token", "manage agent tokens")
    c = toks.add_parser("issue")
    c.add_argument("agent_id")
    c.add_argument("--ttl-days", type=int, default=None, help="expire after N days (default: never)")
    c.add_argument("--label", default=None)
    c.set_defaults(run=token_issue)
    c = toks.add_parser("list")
    c.add_argument("agent_id")
    c.set_defaults(run=token_list)
    c = toks.add_parser("revoke")
    c.add_argument("token_id")
    c.set_defaults(run=token_revoke)

    c = sub.add_parser("connect", help="print a one-time link that connects a provider for a user")
    c.add_argument("--user", required=True)
    c.add_argument("provider", help="gmail, gdrive or slack")
    c.set_defaults(run=connect)

    conns = group("connection", "manage connected providers")
    c = conns.add_parser("list")
    c.add_argument("--user", required=True)
    c.set_defaults(run=connection_list)
    c = conns.add_parser("remove", help="disconnect a provider and revoke its login at the provider")
    c.add_argument("--user", required=True)
    c.add_argument("provider")
    c.set_defaults(run=connection_remove)

    grants = group("grant", "control which agent can use which connection")
    for name, fn in (("add", grant_add), ("remove", grant_remove)):
        c = grants.add_parser(name)
        c.add_argument("agent_id")
        c.add_argument("provider")
        c.set_defaults(run=fn)

    keys = group("keys", "manage the master key that seals connector credentials")
    keys.add_parser("generate", help="print a new master key").set_defaults(sync=keys_generate)
    keys.add_parser("rotate", help="re-seal all credentials with the current master key").set_defaults(run=keys_rotate)

    c = sub.add_parser("audit", help="show recent audit events")
    c.add_argument("--user", required=True)
    c.add_argument("--limit", type=int, default=50)
    c.set_defaults(run=audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if hasattr(args, "sync"):
            return args.sync(args)
        return asyncio.run(_with_store(args.run, args))
    except (StoreError, VaultError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
