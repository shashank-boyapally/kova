from datetime import timedelta

import pytest

from kova import tokens
from kova.store import Store, StoreError


async def _agent(store: Store, email: str = "ada@example.com", name: str = "Claude Duet"):
    user = await store.get_user_by_email(email) or await store.create_user(email)
    return user, await store.create_agent(user.id, name)


async def test_valid_token_resolves_to_its_agent(store: Store):
    user, agent = await _agent(store)
    minted = await store.issue_token(agent.id)
    principal = await store.authenticate(minted.plaintext)
    assert principal is not None
    assert (principal.user_id, principal.agent_id, principal.agent_name) == (user.id, agent.id, "Claude Duet")


async def test_secret_is_not_stored(store: Store):
    _, agent = await _agent(store)
    minted = await store.issue_token(agent.id)
    [row] = await store.list_tokens(agent.id)
    assert row.secret_hash == minted.secret_hash
    assert minted.plaintext.encode() not in row.secret_hash


async def test_unknown_and_tampered_tokens_fail(store: Store):
    _, agent = await _agent(store)
    minted = await store.issue_token(agent.id)
    other = tokens.mint()
    assert await store.authenticate(other.plaintext) is None  # unknown id
    tampered = f"kova_at_{minted.token_id}_{tokens.parse(other.plaintext).secret}"
    assert await store.authenticate(tampered) is None  # right id, wrong secret
    assert await store.authenticate("not-a-token") is None


async def test_revoking_one_agent_never_affects_another(store: Store):
    _, duet = await _agent(store, name="Claude Duet")
    _, dots = await _agent(store, name="OpenAI Dots")
    duet_token = await store.issue_token(duet.id)
    dots_token = await store.issue_token(dots.id)

    assert await store.revoke_token(duet_token.token_id)
    assert await store.authenticate(duet_token.plaintext) is None
    assert await store.authenticate(dots_token.plaintext) is not None

    await store.disable_agent(duet.id)
    assert await store.authenticate(dots_token.plaintext) is not None


async def test_revoking_one_token_keeps_the_agents_other_tokens(store: Store):
    _, agent = await _agent(store)
    laptop = await store.issue_token(agent.id, label="laptop")
    phone = await store.issue_token(agent.id, label="phone")
    assert await store.revoke_token(laptop.token_id)
    assert await store.authenticate(laptop.plaintext) is None
    assert await store.authenticate(phone.plaintext) is not None
    assert not await store.revoke_token(laptop.token_id)  # already revoked


async def test_disabling_an_agent_revokes_all_its_tokens(store: Store):
    _, agent = await _agent(store)
    a = await store.issue_token(agent.id)
    b = await store.issue_token(agent.id)
    assert await store.disable_agent(agent.id) == 2
    assert await store.authenticate(a.plaintext) is None
    assert await store.authenticate(b.plaintext) is None
    with pytest.raises(StoreError):
        await store.issue_token(agent.id)


async def test_expired_token_fails(store: Store):
    _, agent = await _agent(store)
    expired = await store.issue_token(agent.id, ttl=timedelta(seconds=-1))
    fresh = await store.issue_token(agent.id, ttl=timedelta(days=1))
    assert await store.authenticate(expired.plaintext) is None
    assert await store.authenticate(fresh.plaintext) is not None


async def test_grants_are_per_agent(store: Store):
    user, duet = await _agent(store, name="Claude Duet")
    _, muse = await _agent(store, name="Meta Muse")
    await store.add_connection(user.id, "gmail")
    await store.add_connection(user.id, "slack")
    await store.grant(duet.id, "gmail")
    await store.grant(duet.id, "slack")
    await store.grant(muse.id, "slack")

    assert await store.granted_providers(duet.id) == {"gmail", "slack"}
    assert await store.granted_providers(muse.id) == {"slack"}

    assert await store.revoke_grant(duet.id, "slack")
    assert await store.granted_providers(duet.id) == {"gmail"}
    assert await store.granted_providers(muse.id) == {"slack"}


async def test_cannot_grant_another_users_connection(store: Store):
    ada, _ = await _agent(store, email="ada@example.com")
    _, eve_agent = await _agent(store, email="eve@example.com", name="Eve's agent")
    await store.add_connection(ada.id, "gmail")
    with pytest.raises(StoreError):
        await store.grant(eve_agent.id, "gmail")
    assert await store.granted_providers(eve_agent.id) == frozenset()


async def test_disabled_agent_has_no_grants(store: Store):
    user, agent = await _agent(store)
    await store.add_connection(user.id, "gmail")
    await store.grant(agent.id, "gmail")
    await store.disable_agent(agent.id)
    assert await store.granted_providers(agent.id) == frozenset()


@pytest.mark.parametrize("provider", ["kova", "Gmail", "g", "gmail-2", "", "a" * 41])
async def test_invalid_provider_names(store: Store, provider: str):
    user, _ = await _agent(store)
    with pytest.raises(StoreError):
        await store.add_connection(user.id, provider)


async def test_security_events_are_audited(store: Store):
    user, agent = await _agent(store)
    await store.add_connection(user.id, "gmail")
    minted = await store.issue_token(agent.id)
    await store.grant(agent.id, "gmail")
    await store.revoke_token(minted.token_id)
    actions = [e.action for e in await store.list_audit(user.id)]
    assert actions == ["token.revoke", "grant.add", "token.issue"]


# ── sealed credentials ──────────────────────────────────────────────────────


async def _granted(store: Store):
    user, agent = await _agent(store)
    await store.add_connection(user.id, "gmail")
    await store.set_credentials(user.id, "gmail", {"refresh_token": "r-123"})
    await store.grant(agent.id, "gmail")
    principal = await store.authenticate((await store.issue_token(agent.id)).plaintext)
    return user, agent, principal


async def test_credentials_are_sealed_at_rest(store: Store):
    user, _, _ = await _granted(store)
    [conn] = await store.list_connections(user.id)
    assert conn.credentials is not None
    assert b"r-123" not in conn.credentials
    assert store.vault.sealed_key_id(conn.credentials) == store.vault.key_id


async def test_granted_agent_can_open_credentials(store: Store):
    _, _, principal = await _granted(store)
    assert await store.credentials_for(principal, "gmail") == {"refresh_token": "r-123"}


async def test_credentials_recheck_the_grant(store: Store):
    _, agent, principal = await _granted(store)
    await store.revoke_grant(agent.id, "gmail")
    with pytest.raises(StoreError):
        await store.credentials_for(principal, "gmail")


async def test_ungranted_agent_cannot_open_credentials(store: Store):
    user, _, _ = await _granted(store)
    other = await store.create_agent(user.id, "Meta Muse")
    principal = await store.authenticate((await store.issue_token(other.id)).plaintext)
    with pytest.raises(StoreError):
        await store.credentials_for(principal, "gmail")


async def test_ciphertext_moved_to_another_row_does_not_open(store: Store):
    from sqlalchemy import update

    from kova.db import Connection

    ada, _, _ = await _granted(store)
    eve = await store.create_user("eve@example.com")
    await store.add_connection(eve.id, "gmail")
    eve_agent = await store.create_agent(eve.id, "Eve's agent")
    await store.grant(eve_agent.id, "gmail")
    eve_principal = await store.authenticate((await store.issue_token(eve_agent.id)).plaintext)
    [ada_conn] = await store.list_connections(ada.id)
    async with store.db.sessions() as s:  # simulate an attacker with database write access
        await s.execute(update(Connection).where(Connection.user_id == eve.id).values(credentials=ada_conn.credentials))
        await s.commit()
    with pytest.raises(StoreError):
        await store.credentials_for(eve_principal, "gmail")


async def test_rotation_reseals_under_the_new_key(store: Store, master_key: str):
    from kova.vault import Vault, generate_master_key

    user, _, principal = await _granted(store)
    new_key = generate_master_key()
    store.vault = Vault(new_key, retired=[master_key])
    assert await store.rotate_credentials() == 1
    assert await store.rotate_credentials() == 0
    store.vault = Vault(new_key)  # old key gone entirely
    assert await store.credentials_for(principal, "gmail") == {"refresh_token": "r-123"}
