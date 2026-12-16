"""In-process fakes of the Google and Slack APIs Kova uses, behind an httpx MockTransport.

They check what the real providers check (client credentials, PKCE verifier, bearer tokens),
so connector tests exercise Kova's real request logic without network access.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from urllib.parse import parse_qs

import httpx

CLIENT_ID = "test-client-id"
CLIENT_SECRET = "test-client-secret"  # noqa: S105

GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.readonly"
SLACK_SCOPES = (
    "search:read,channels:read,channels:history,groups:read,groups:history,im:history,mpim:history,users:read"
)


def _b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _json(data: dict, status: int = 200) -> httpx.Response:
    return httpx.Response(status, json=data)


@dataclass
class FakeProviders:
    # code -> (pkce challenge or None, scope string to grant)
    codes: dict[str, tuple[str | None, str]] = field(default_factory=dict)
    valid_tokens: set[str] = field(default_factory=set)
    refresh_tokens: set[str] = field(default_factory=set)
    issued: int = 0
    requests: list[httpx.Request] = field(default_factory=list)
    revoked: list[str] = field(default_factory=list)
    token_error: str | None = None
    slack_api_error: str | None = None

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    def allow_code(self, code: str, *, challenge: str | None, scope: str) -> None:
        self.codes[code] = (challenge, scope)

    def _new_token(self, prefix: str) -> str:
        self.issued += 1
        token = f"{prefix}-at-{self.issued}"
        self.valid_tokens.add(token)
        return token

    def expire_all_access_tokens(self) -> None:
        self.valid_tokens.clear()

    def calls(self, path_fragment: str) -> list[httpx.Request]:
        return [r for r in self.requests if path_fragment in str(r.url)]

    # ── dispatch ─────────────────────────────────────────────────────────────

    async def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        host, path = request.url.host, request.url.path
        if host == "oauth2.googleapis.com" and path == "/token":
            return self._google_token(request)
        if host == "oauth2.googleapis.com" and path == "/revoke":
            self.revoked.append(parse_qs(request.content.decode())["token"][0])
            return httpx.Response(200)
        if host == "slack.com" and path == "/api/oauth.v2.access":
            return self._slack_token(request)
        if host == "slack.com" and path == "/api/auth.revoke":
            self.revoked.append(request.headers["authorization"].removeprefix("Bearer "))
            return _json({"ok": True, "revoked": True})
        bearer = request.headers.get("authorization", "").removeprefix("Bearer ")
        if host == "slack.com":
            if bearer not in self.valid_tokens:
                return _json({"ok": False, "error": "invalid_auth"})
            if self.slack_api_error:
                return _json({"ok": False, "error": self.slack_api_error})
            return self._slack_api(path.removeprefix("/api/"), request)
        if bearer not in self.valid_tokens:
            return _json({"error": {"code": 401, "message": "Invalid Credentials"}}, 401)
        if host == "gmail.googleapis.com":
            return self._gmail(path.removeprefix("/gmail/v1/users/me"), request)
        if host == "www.googleapis.com":
            return self._drive(path.removeprefix("/drive/v3"), request)
        return httpx.Response(404)

    # ── Google ───────────────────────────────────────────────────────────────

    def _google_token(self, request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        if form.get("client_id") != CLIENT_ID or form.get("client_secret") != CLIENT_SECRET:
            return _json({"error": "invalid_client"}, 401)
        if self.token_error:
            return _json({"error": self.token_error}, 400)
        if form["grant_type"] == "authorization_code":
            entry = self.codes.pop(form.get("code", ""), None)
            if entry is None:
                return _json({"error": "invalid_grant"}, 400)
            challenge, scope = entry
            verifier = form.get("code_verifier", "")
            computed = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            if challenge is not None and computed != challenge:
                return _json({"error": "invalid_grant", "error_description": "PKCE mismatch"}, 400)
            self.refresh_tokens.add("g-rt")
            return _json(
                {"access_token": self._new_token("g"), "refresh_token": "g-rt", "expires_in": 3599, "scope": scope}
            )
        if form["grant_type"] == "refresh_token":
            if form.get("refresh_token") not in self.refresh_tokens:
                return _json({"error": "invalid_grant"}, 400)
            return _json({"access_token": self._new_token("g"), "expires_in": 3599, "scope": "kept"})
        return _json({"error": "unsupported_grant_type"}, 400)

    def _gmail(self, path: str, request: httpx.Request) -> httpx.Response:
        if path == "/profile":
            return _json({"emailAddress": "ada@gmail.example"})
        if path == "/messages":
            return _json({"messages": [{"id": "m1", "threadId": "t1"}, {"id": "m2", "threadId": "t2"}]})
        if path in ("/messages/m1", "/messages/m2"):
            mid = path.rsplit("/", 1)[1]
            headers = [
                {"name": "From", "value": "Alice <alice@example.com>"},
                {"name": "Subject", "value": f"Hello {mid}"},
                {"name": "Date", "value": "Tue, 15 Dec 2026 10:00:00 +0000"},
                {"name": "X-Secret-Header", "value": "should not be returned"},
            ]
            if request.url.params.get("format") == "metadata":
                return _json({"id": mid, "threadId": "t", "snippet": "hi there", "payload": {"headers": headers}})
            if mid == "m1":
                payload = {
                    "mimeType": "multipart/mixed",
                    "headers": headers,
                    "parts": [
                        {
                            "mimeType": "multipart/alternative",
                            "parts": [
                                {"mimeType": "text/plain", "body": {"data": _b64("Plain body for m1")}},
                                {"mimeType": "text/html", "body": {"data": _b64("<p>HTML body</p>")}},
                            ],
                        },
                        {"mimeType": "application/pdf", "filename": "invoice.pdf", "body": {"attachmentId": "a1"}},
                    ],
                }
            else:
                html = "<html><head><style>p{}</style></head><body><p>Only &amp; HTML</p><script>x()</script></body>"
                payload = {"mimeType": "text/html", "headers": headers, "body": {"data": _b64(html)}}
            return _json({"id": mid, "threadId": "t", "labelIds": ["INBOX"], "payload": payload})
        return _json({"error": {"code": 404}}, 404)

    def _drive(self, path: str, request: httpx.Request) -> httpx.Response:
        if path == "/about":
            return _json({"user": {"emailAddress": "ada@gmail.example"}})
        if path == "/files":
            return _json({"files": [{"id": "d1", "name": "Plan", "mimeType": "application/vnd.google-apps.document"}]})
        if path == "/files/d1/export":
            return httpx.Response(200, text="The plan, as text.")
        if path == "/files/d1":
            return _json({"id": "d1", "name": "Plan", "mimeType": "application/vnd.google-apps.document"})
        if path == "/files/img":
            return _json({"id": "img", "name": "photo.png", "mimeType": "image/png", "size": "1000"})
        if path == "/files/txt":
            if request.url.params.get("alt") == "media":
                return httpx.Response(200, text="notes " * 10)
            return _json({"id": "txt", "name": "notes.txt", "mimeType": "text/plain", "size": "60"})
        return _json({"error": {"code": 404}}, 404)

    # ── Slack ────────────────────────────────────────────────────────────────

    def _slack_token(self, request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        if form.get("client_id") != CLIENT_ID or form.get("client_secret") != CLIENT_SECRET:
            return _json({"ok": False, "error": "invalid_client_id"})
        entry = self.codes.pop(form.get("code", ""), None)
        if entry is None:
            return _json({"ok": False, "error": "invalid_code"})
        _, scope = entry
        return _json(
            {
                "ok": True,
                "authed_user": {
                    "id": "U1",
                    "scope": scope,
                    "access_token": self._new_token("xoxp"),
                    "token_type": "user",
                },
                "team": {"id": "T1", "name": "Acme"},
            }
        )

    def _slack_api(self, method: str, request: httpx.Request) -> httpx.Response:
        if method == "auth.test":
            return _json({"ok": True, "user": "ada", "team": "Acme"})
        if method == "search.messages":
            return _json(
                {
                    "ok": True,
                    "messages": {
                        "total": 1,
                        "matches": [
                            {
                                "channel": {"id": "C1", "name": "eng"},
                                "username": "bob",
                                "text": f"deploy done ({request.url.params.get('query')})",
                                "ts": "1.0",
                                "permalink": "https://acme.slack.com/archives/C1/p1",
                            }
                        ],
                    },
                }
            )
        if method == "users.conversations":
            return _json(
                {
                    "ok": True,
                    "channels": [
                        {"id": "C1", "name": "eng", "is_private": False},
                        {"id": "D1", "is_im": True, "user": "U2"},
                    ],
                    "response_metadata": {"next_cursor": ""},
                }
            )
        if method == "conversations.history":
            return _json(
                {
                    "ok": True,
                    "messages": [{"user": "U2", "text": "hello", "ts": "2.0", "reply_count": 3}],
                    "has_more": True,
                }
            )
        return _json({"ok": False, "error": "unknown_method"})


def load_json(text: str) -> dict:
    return json.loads(text)
