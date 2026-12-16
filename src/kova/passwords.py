"""Password hashing with Argon2id (memory-hard; unaffected by quantum attacks beyond Grover)."""

from __future__ import annotations

import secrets

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

# RFC 9106's second recommended option (64 MiB, 3 passes, 4 lanes).
_PARAMS = {"length": 32, "iterations": 3, "lanes": 4, "memory_cost": 64 * 1024}
MIN_LENGTH = 12
MAX_LENGTH = 1024


def hash_password(password: str) -> str:
    kdf = Argon2id(salt=secrets.token_bytes(16), **_PARAMS)
    return kdf.derive_phc_encoded(password.encode("utf-8"))


_DUMMY = hash_password(secrets.token_urlsafe(16))


def verify_password(password: str, encoded: str | None) -> bool:
    """Constant work whether or not the user exists, so timing doesn't reveal accounts."""
    if len(password) > MAX_LENGTH:
        return False
    try:
        Argon2id.verify_phc_encoded(password.encode("utf-8"), encoded or _DUMMY)
    except (InvalidKey, ValueError):
        return False
    return encoded is not None


def check_strength(password: str) -> str | None:
    if len(password) < MIN_LENGTH:
        return f"use at least {MIN_LENGTH} characters"
    if len(password) > MAX_LENGTH:
        return "that's too long"
    return None
