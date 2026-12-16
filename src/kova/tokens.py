"""Agent token format.

A token looks like ``kova_at_<token id>_<secret>``:

* ``token id`` is 16 lowercase hex chars. It is a database lookup key, not a secret.
* ``secret`` is 32 random bytes, urlsafe-base64 encoded (43 chars).

Only ``sha256(secret)`` is ever stored. Because the secret has 256 bits of entropy,
a fast hash is sufficient: there is nothing to brute-force.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass

PREFIX = "kova_at_"
_ID_LEN = 16
_SECRET_BYTES = 32
_TOKEN_RE = re.compile(rf"^{PREFIX}(?P<id>[0-9a-f]{{{_ID_LEN}}})_(?P<secret>[A-Za-z0-9_-]{{43}})$")


@dataclass(frozen=True, repr=False)
class MintedToken:
    token_id: str
    secret_hash: bytes
    plaintext: str
    """Shown to the user exactly once. Never store or log this."""

    def __repr__(self) -> str:  # keep the plaintext out of logs and tracebacks
        return f"MintedToken(token_id={self.token_id!r})"


@dataclass(frozen=True, repr=False)
class ParsedToken:
    token_id: str
    secret: str

    def __repr__(self) -> str:
        return f"ParsedToken(token_id={self.token_id!r})"


def hash_secret(secret: str) -> bytes:
    return hashlib.sha256(secret.encode("ascii")).digest()


def mint() -> MintedToken:
    token_id = secrets.token_hex(_ID_LEN // 2)
    secret = secrets.token_urlsafe(_SECRET_BYTES)
    return MintedToken(token_id=token_id, secret_hash=hash_secret(secret), plaintext=f"{PREFIX}{token_id}_{secret}")


def parse(token: str) -> ParsedToken | None:
    """Split a presented token into id and secret, or return ``None`` if it is malformed."""
    match = _TOKEN_RE.match(token)
    if match is None:
        return None
    return ParsedToken(token_id=match["id"], secret=match["secret"])


def secret_matches(secret: str, expected_hash: bytes) -> bool:
    return hmac.compare_digest(hash_secret(secret), expected_hash)
