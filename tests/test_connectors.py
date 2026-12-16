"""Gmail, Google Drive and Slack connectors against faithful fakes of their APIs."""

from __future__ import annotations

from collections.abc import Iterator
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from kova.connectors.google import Drive, Gmail, _drive_query
from kova.connectors.oauth import OAuthApp
from kova.connectors.slack import Slack
from kova.store import Store

from .conftest import RunningKova, mcp_client, run_kova
from .fake_providers import CLIENT_ID, CLIENT_SECRET, DRIVE_SCOPE, GMAIL_SCOPE, SLACK_SCOPES, FakeProviders


@pytest.fixture
def providers() -> FakeProviders:
    return FakeProviders()


@pytest.fixture
def kova(db_url: str, master_key: str, providers: FakeProviders) -> Iterator[RunningKova]:
    app = OAuthApp(CLIENT_ID, CLIENT_SECRET)
    http = providers.client()
    yield from run_kova(db_url, master_key, [Gmail(app, http=http), Drive(app, http=http), Slack(app, http=http)])


async def _connect(kova: RunningKova, store: Store, providers: FakeProviders, user_id: str, provider: str, scope: str):
    state = await store.create_connect_request(user_id, provider)
    start = httpx.get(f"{kova.base_url}/connect/start", params={"state": state})
    assert start.status_code == 302, start.text
    query = {k: v[0] for k, v in parse_qs(urlsplit(start.headers["location"]).query).items()}
    providers.allow_code("good-code", challenge=query.get("code_challenge"), scope=scope)
    callback = httpx.get(
        f"{kova.base_url}/connect/{provider}/callback", params={"state": query["state"], "code": "good-code"}
    )
    return start, query, callback


async def _agent_with(store: Store, user_id: str, *providers_: str) -> str:
    agent = await store.create_agent(user_id, f"agent-{'-'.join(providers_) or 'none'}")
    for p in providers_:
        await store.grant(agent.id, p)
    return (await store.issue_token(agent.id)).plaintext


# ── connect flow ────────────────────────────────────────────────────────────


async def test_gmail_connect_flow(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    start, query, callback = await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)

    location = urlsplit(start.headers["location"])
    assert f"{location.scheme}://{location.netloc}{location.path}" == "https://accounts.google.com/o/oauth2/v2/auth"
    assert query["client_id"] == CLIENT_ID
    assert query["redirect_uri"] == f"{kova.base_url}/connect/gmail/callback"
    assert query["scope"] == GMAIL_SCOPE
    assert query["code_challenge_method"] == "S256" and len(query["code_challenge"]) == 43
    assert query["access_type"] == "offline"
    assert CLIENT_SECRET not in start.headers["location"]

    assert callback.status_code == 200, callback.text
    assert "Gmail connected" in callback.text and "ada@gmail.example" in callback.text
    for header in ("content-security-policy", "referrer-policy", "cache-control", "x-frame-options"):
        assert header in callback.headers

    [conn] = await store.list_connections(ada.id)
    assert conn.provider == "gmail" and conn.account == "ada@gmail.example"
    assert b"g-rt" not in conn.credentials and b"g-at" not in conn.credentials  # sealed


async def test_connect_link_is_single_use(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    _, query, callback = await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    assert callback.status_code == 200
    providers.allow_code("good-code", challenge=query["code_challenge"], scope=GMAIL_SCOPE)
    replay = httpx.get(f"{kova.base_url}/connect/gmail/callback", params={"state": query["state"], "code": "good-code"})
    assert replay.status_code == 400
    assert httpx.get(f"{kova.base_url}/connect/start", params={"state": query["state"]}).status_code == 400


async def test_unknown_state_and_wrong_provider_are_refused(kova: RunningKova, store: Store, providers):
    ada = await store.create_user("ada@example.com")
    assert httpx.get(f"{kova.base_url}/connect/start", params={"state": "nope"}).status_code == 400
    state = await store.create_connect_request(ada.id, "gmail")
    wrong = httpx.get(f"{kova.base_url}/connect/slack/callback", params={"state": state, "code": "x"})
    assert wrong.status_code == 400
    assert await store.list_connections(ada.id) == []


async def test_pkce_verifier_must_match(kova: RunningKova, store: Store, providers: FakeProviders):
    """A stolen authorization code is useless without the verifier Kova keeps sealed."""
    ada = await store.create_user("ada@example.com")
    state = await store.create_connect_request(ada.id, "gmail")
    providers.allow_code("stolen", challenge="A" * 43, scope=GMAIL_SCOPE)  # challenge Kova never sent
    callback = httpx.get(f"{kova.base_url}/connect/gmail/callback", params={"state": state, "code": "stolen"})
    assert callback.status_code == 400
    assert await store.list_connections(ada.id) == []


async def test_denied_or_partial_consent(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    state = await store.create_connect_request(ada.id, "gmail")
    denied = httpx.get(f"{kova.base_url}/connect/gmail/callback", params={"state": state, "error": "access_denied"})
    assert denied.status_code == 400 and "not granted" in denied.text

    _, _, partial = await _connect(kova, store, providers, ada.id, "gdrive", "openid email")
    assert partial.status_code == 400 and "not fully granted" in partial.text
    assert await store.list_connections(ada.id) == []


async def test_provider_errors_are_escaped(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    providers.token_error = "<script>alert(1)</script>"
    _, _, callback = await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    assert callback.status_code == 400
    assert "<script>" not in callback.text and "&lt;script&gt;" in callback.text


# ── Gmail ───────────────────────────────────────────────────────────────────


async def test_gmail_tools(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    token = await _agent_with(store, ada.id, "gmail")
    async with mcp_client(kova.mcp_url, token) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert {"gmail_search_messages", "gmail_read_message"} <= names
        assert not any(n.startswith(("gdrive_", "slack_")) for n in names)

        found = (await client.call_tool("gmail_search_messages", {"query": "from:alice"})).structured_content
        assert [m["Subject"] for m in found["messages"]] == ["Hello m1", "Hello m2"]
        assert "X-Secret-Header" not in found["messages"][0]

        m1 = (await client.call_tool("gmail_read_message", {"message_id": "m1"})).structured_content
        assert m1["body"] == "Plain body for m1"
        assert m1["attachments"] == [{"filename": "invoice.pdf", "mime_type": "application/pdf"}]

        bad = await client.call_tool("gmail_read_message", {"message_id": "m1/../../profile"})
        assert bad.is_error and "invalid message id" in bad.content[0].text

        m2 = (await client.call_tool("gmail_read_message", {"message_id": "m2"})).structured_content
        assert m2["body"] == "Only & HTML"  # html converted, script/style dropped

    list_call = providers.calls("/gmail/v1/users/me/messages?")[0]
    assert list_call.url.params["q"] == "from:alice"


async def test_expired_access_token_is_refreshed_and_resealed(kova: RunningKova, store: Store, providers):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    [before] = await store.list_connections(ada.id)
    token = await _agent_with(store, ada.id, "gmail")

    providers.expire_all_access_tokens()  # the provider now answers 401 to the old token
    async with mcp_client(kova.mcp_url, token) as client:
        result = await client.call_tool("gmail_read_message", {"message_id": "m1"})
    assert not result.is_error, result.content
    refreshes = [r for r in providers.calls("oauth2.googleapis.com/token") if b"refresh_token" in r.content]
    assert len(refreshes) == 1
    [after] = await store.list_connections(ada.id)
    assert after.credentials != before.credentials  # new token saved, sealed again


async def test_revoked_refresh_token_asks_to_reconnect(kova: RunningKova, store: Store, providers):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    token = await _agent_with(store, ada.id, "gmail")
    providers.expire_all_access_tokens()
    providers.refresh_tokens.clear()
    async with mcp_client(kova.mcp_url, token) as client:
        result = await client.call_tool("gmail_search_messages", {"query": "x"})
    assert result.is_error
    assert "refused" in result.content[0].text or "reconnect" in result.content[0].text


# ── Drive ───────────────────────────────────────────────────────────────────


def test_drive_query_escaping():
    assert _drive_query("it's") == "fullText contains 'it\\'s' and trashed = false"
    assert _drive_query("a\\' or name contains '") == (
        "fullText contains 'a\\\\\\' or name contains \\'' and trashed = false"
    )


async def test_drive_tools(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    _, _, callback = await _connect(kova, store, providers, ada.id, "gdrive", DRIVE_SCOPE)
    assert callback.status_code == 200
    token = await _agent_with(store, ada.id, "gdrive")
    async with mcp_client(kova.mcp_url, token) as client:
        found = (await client.call_tool("gdrive_search_files", {"query": "plan"})).structured_content
        assert found["files"][0]["id"] == "d1"
        doc = (await client.call_tool("gdrive_read_file", {"file_id": "d1"})).structured_content
        assert doc["content"] == "The plan, as text."
        txt = (await client.call_tool("gdrive_read_file", {"file_id": "txt"})).structured_content
        assert txt["content"].startswith("notes")
        img = (await client.call_tool("gdrive_read_file", {"file_id": "img"})).structured_content
        assert img["content"] is None
        traversal = await client.call_tool("gdrive_read_file", {"file_id": "../../about"})
        assert traversal.is_error and "invalid file id" in traversal.content[0].text
        missing = await client.call_tool("gdrive_read_file", {"file_id": "nope"})
        assert missing.is_error and missing.content[0].text.endswith(": not found")
    export = providers.calls("/files/d1/export")[0]
    assert export.url.params["mimeType"] == "text/plain"


# ── Slack ───────────────────────────────────────────────────────────────────


async def test_slack_connect_and_tools(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    start, query, callback = await _connect(kova, store, providers, ada.id, "slack", SLACK_SCOPES)
    assert start.headers["location"].startswith("https://slack.com/oauth/v2/authorize?")
    assert set(query["user_scope"].split(",")) == set(SLACK_SCOPES.split(","))
    assert "scope" not in query and "code_challenge" not in query  # user token, no bot token
    assert callback.status_code == 200 and "ada @ Acme" in callback.text

    token = await _agent_with(store, ada.id, "slack")
    async with mcp_client(kova.mcp_url, token) as client:
        found = (await client.call_tool("slack_search_messages", {"query": "deploy"})).structured_content
        assert found["messages"][0]["channel"] == "eng"
        channels = (await client.call_tool("slack_list_channels", {})).structured_content
        assert channels["channels"] == [
            {"id": "C1", "name": "eng", "private": False},
            {"id": "D1", "name": "direct message", "private": True},
        ]
        history = (await client.call_tool("slack_read_channel", {"channel_id": "C1"})).structured_content
        assert history["messages"][0]["text"] == "hello" and history["more_available"] is True

        providers.slack_api_error = "ratelimited"
        limited = await client.call_tool("slack_read_channel", {"channel_id": "C1"})
        assert limited.is_error and "rate limit" in limited.content[0].text

        providers.slack_api_error = None
        providers.expire_all_access_tokens()
        expired = await client.call_tool("slack_read_channel", {"channel_id": "C1"})
        assert expired.is_error and "reconnect" in expired.content[0].text


async def test_slack_partial_scopes_refused(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    _, _, callback = await _connect(kova, store, providers, ada.id, "slack", "search:read")
    assert callback.status_code == 400 and "not fully granted" in callback.text


# ── isolation and removal ───────────────────────────────────────────────────


async def test_agents_only_reach_their_own_users_accounts(kova: RunningKova, store: Store, providers):
    ada = await store.create_user("ada@example.com")
    eve = await store.create_user("eve@example.com")
    await _connect(kova, store, providers, ada.id, "slack", SLACK_SCOPES)
    eve_token = await _agent_with(store, eve.id)  # Eve has no Slack; can't be granted Ada's
    async with mcp_client(kova.mcp_url, eve_token) as client:
        result = await client.call_tool("slack_search_messages", {"query": "x"})
    assert result.is_error and result.content[0].text == "Unknown tool: slack_search_messages"


async def test_remove_connection_revokes_at_provider_and_drops_grants(kova: RunningKova, store: Store, providers):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    token = await _agent_with(store, ada.id, "gmail")
    creds = await store.remove_connection(ada.id, "gmail")
    gmail = Gmail(OAuthApp(CLIENT_ID, CLIENT_SECRET), http=providers.client())
    await gmail.revoke(creds)
    assert providers.revoked == ["g-rt"]
    async with mcp_client(kova.mcp_url, token) as client:
        names = {t.name for t in (await client.list_tools()).tools}
    assert names == {"kova_whoami"}


# ── write tools (Kova is a gateway: the grant gives the full toolset) ──────


def _raw_email(message: dict) -> str:
    import base64

    return base64.urlsafe_b64decode(message["raw"] + "==").decode()


async def test_tools_are_labelled_for_agents(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    token = await _agent_with(store, ada.id, "gmail")
    async with mcp_client(kova.mcp_url, token) as client:
        tools = {t.name: t.annotations for t in (await client.list_tools()).tools}
    assert tools["gmail_search_messages"].read_only_hint is True
    assert tools["gmail_send_message"].read_only_hint is False and tools["gmail_send_message"].destructive_hint
    assert tools["gmail_trash_message"].destructive_hint is True
    assert tools["gmail_create_draft"].read_only_hint is False and tools["gmail_create_draft"].destructive_hint is False


async def test_gmail_send_reply_draft_labels_trash(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    token = await _agent_with(store, ada.id, "gmail")
    async with mcp_client(kova.mcp_url, token) as client:
        sent = await client.call_tool(
            "gmail_send_message",
            {
                "to": ["Bob <bob@example.com>"],
                "subject": "Re: Hello m1",
                "body": "Thanks!",
                "reply_to_message_id": "m1",
            },
        )
        assert sent.structured_content["status"] == "sent", sent.content
        draft = await client.call_tool(
            "gmail_create_draft",
            {"to": ["carol@example.com"], "subject": "Plan", "body": "Draft body", "cc": ["d@x.io"]},
        )
        assert draft.structured_content["draft_id"] == "draft1"
        archived = await client.call_tool("gmail_modify_labels", {"message_id": "m1", "remove_label_ids": ["INBOX"]})
        assert "INBOX" not in archived.structured_content["labels"]
        trashed = await client.call_tool("gmail_trash_message", {"message_id": "m1"})
        assert trashed.structured_content["status"] == "trashed"
        labels = await client.call_tool("gmail_list_labels", {})
        assert labels.structured_content["labels"][0]["id"] == "INBOX"

    [reply] = providers.sent
    assert reply["threadId"] == "t"
    raw = _raw_email(reply)
    assert "To: Bob <bob@example.com>" in raw and "Subject: Re: Hello m1" in raw
    assert "In-Reply-To: <m1@mail.example>" in raw and "Thanks!" in raw
    raw_draft = _raw_email(providers.drafts[0]["message"])
    assert "Cc: d@x.io" in raw_draft and "threadId" not in providers.drafts[0]["message"]


async def test_gmail_rejects_header_injection(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gmail", GMAIL_SCOPE)
    token = await _agent_with(store, ada.id, "gmail")
    async with mcp_client(kova.mcp_url, token) as client:
        smuggled = await client.call_tool(
            "gmail_send_message", {"to": ["a@example.com"], "subject": "hi\r\nBcc: evil@example.com", "body": "x"}
        )
        bad_to = await client.call_tool("gmail_send_message", {"to": ["not-an-address"], "subject": "s", "body": "x"})
    assert smuggled.is_error and bad_to.is_error
    assert providers.sent == []


async def test_connection_with_old_narrower_scopes_must_reconnect(kova: RunningKova, store: Store, providers):
    ada = await store.create_user("ada@example.com")
    providers.valid_tokens.add("old-token")
    old_creds = {"access_token": "old-token", "scope": "https://www.googleapis.com/auth/gmail.readonly"}
    await store.save_connection(ada.id, "gmail", old_creds, "ada@gmail.example")
    token = await _agent_with(store, ada.id, "gmail")
    async with mcp_client(kova.mcp_url, token) as client:
        result = await client.call_tool("gmail_search_messages", {"query": "x"})
    assert result.is_error and "reconnect" in result.content[0].text


async def test_drive_write_tools(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "gdrive", DRIVE_SCOPE)
    token = await _agent_with(store, ada.id, "gdrive")
    async with mcp_client(kova.mcp_url, token) as client:
        created = await client.call_tool("gdrive_create_file", {"name": "notes.md", "content": "# Hi\nthere"})
        assert created.structured_content["id"] == "new1", created.content
        sheet = await client.call_tool(
            "gdrive_create_file",
            {"name": "data", "content": "a,b\n1,2", "mime_type": "text/csv", "as_google_doc": True},
        )
        assert sheet.structured_content["mimeType"] == "application/vnd.google-apps.spreadsheet"
        binary = await client.call_tool("gdrive_create_file", {"name": "x", "content": "x", "mime_type": "image/png"})
        assert binary.is_error

        folder = await client.call_tool("gdrive_create_folder", {"name": "Reports"})
        assert folder.structured_content["mimeType"] == "application/vnd.google-apps.folder"

        updated = await client.call_tool("gdrive_update_file", {"file_id": "txt", "content": "new text"})
        assert updated.structured_content["id"] == "txt"
        native = await client.call_tool("gdrive_update_file", {"file_id": "d1", "content": "x"})
        assert native.is_error and "create a new file" in native.content[0].text

        moved = await client.call_tool(
            "gdrive_move_file", {"file_id": "txt", "new_name": "n2.txt", "to_folder_id": "B"}
        )
        assert moved.structured_content["name"] == "n2.txt"
        trashed = await client.call_tool("gdrive_trash_file", {"file_id": "txt"})
        assert trashed.structured_content["status"] == "trashed"

        shared = await client.call_tool(
            "gdrive_share_file", {"file_id": "txt", "email": "bob@example.com", "role": "commenter"}
        )
        assert shared.structured_content["role"] == "commenter"
        bad_role = await client.call_tool("gdrive_share_file", {"file_id": "txt", "email": "b@x.io", "role": "owner"})
        assert bad_role.is_error

    multipart = providers.uploads[0]
    assert multipart.url.params["uploadType"] == "multipart"
    assert b'"name": "notes.md"' in multipart.content and b"# Hi\nthere" in multipart.content
    move = [r for r in providers.calls("/drive/v3/files/txt?") if r.method == "PATCH" and "addParents" in r.url.params]
    assert move[0].url.params["addParents"] == "B" and move[0].url.params["removeParents"] == "folderA"


async def test_slack_write_tools(kova: RunningKova, store: Store, providers: FakeProviders):
    ada = await store.create_user("ada@example.com")
    await _connect(kova, store, providers, ada.id, "slack", SLACK_SCOPES)
    token = await _agent_with(store, ada.id, "slack")
    async with mcp_client(kova.mcp_url, token) as client:
        tools = {t.name: t.annotations for t in (await client.list_tools()).tools}
        assert tools["slack_send_message"].destructive_hint is True
        assert (
            tools["slack_add_reaction"].read_only_hint is False
            and tools["slack_add_reaction"].destructive_hint is False
        )
        assert tools["slack_read_thread"].read_only_hint is True

        reply = await client.call_tool("slack_send_message", {"channel_id": "C1", "text": "on it", "thread_ts": "2.0"})
        assert reply.structured_content == {"channel_id": "C1", "ts": "9.9", "status": "sent"}, reply.content
        bob = (await client.call_tool("slack_find_user", {"email": "bob@example.com"})).structured_content
        assert bob["id"] == "U2" and bob["real_name"] == "Bob B"
        dm = await client.call_tool("slack_send_direct_message", {"user_id": bob["id"], "text": "hi Bob"})
        assert dm.structured_content["channel_id"] == "D9"
        await client.call_tool("slack_update_message", {"channel_id": "C1", "ts": "9.9", "text": "done"})
        await client.call_tool("slack_add_reaction", {"channel_id": "C1", "ts": "2.0", "emoji": ":white_check_mark:"})
        deleted = await client.call_tool("slack_delete_message", {"channel_id": "C1", "ts": "9.9"})
        assert deleted.structured_content["status"] == "deleted"
        thread = (
            await client.call_tool("slack_read_thread", {"channel_id": "C1", "thread_ts": "2.0"})
        ).structured_content
        assert thread["messages"][0]["text"] == "root"

        refused = await client.call_tool("slack_delete_message", {"channel_id": "C1", "ts": "0.0"})
        assert refused.is_error and "cant_delete_message" in refused.content[0].text
        bad_ts = await client.call_tool("slack_send_message", {"channel_id": "C1", "text": "x", "thread_ts": "1.0&x=y"})
        bad_emoji = await client.call_tool("slack_add_reaction", {"channel_id": "C1", "ts": "2.0", "emoji": "a b"})
        empty = await client.call_tool("slack_send_message", {"channel_id": "C1", "text": ""})
        assert bad_ts.is_error and bad_emoji.is_error and empty.is_error

    assert providers.slack_posts == [
        ("chat.postMessage", {"channel": "C1", "text": "on it", "thread_ts": "2.0"}),
        ("conversations.open", {"users": "U2"}),
        ("chat.postMessage", {"channel": "D9", "text": "hi Bob"}),
        ("chat.update", {"channel": "C1", "ts": "9.9", "text": "done"}),
        ("reactions.add", {"channel": "C1", "timestamp": "2.0", "name": "white_check_mark"}),
        ("chat.delete", {"channel": "C1", "ts": "9.9"}),
        ("chat.delete", {"channel": "C1", "ts": "0.0"}),
    ]


async def test_slack_connection_from_read_only_era_must_reconnect(kova: RunningKova, store: Store, providers):
    ada = await store.create_user("ada@example.com")
    providers.valid_tokens.add("xoxp-old")
    await store.save_connection(ada.id, "slack", {"access_token": "xoxp-old", "scope": "search:read"}, "ada @ Acme")
    token = await _agent_with(store, ada.id, "slack")
    async with mcp_client(kova.mcp_url, token) as client:
        result = await client.call_tool("slack_list_channels", {})
    assert result.is_error and "reconnect" in result.content[0].text
