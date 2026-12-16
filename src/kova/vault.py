"""Post-quantum envelope encryption for connector credentials.

Every secret is sealed to Kova's master key pair with a **hybrid KEM**:

* **ML-KEM-768** (NIST FIPS 203) — secure against quantum computers.
* **X25519** — the well-studied classical curve.

Both are run for every seal and their shared secrets are combined with HKDF-SHA256 over the
whole transcript (both ciphertexts and both public keys). The result is secure as long as
*either* algorithm holds: a flaw in the young ML-KEM doesn't break it, and neither does a
quantum computer breaking X25519. This is the same pairing used by hybrid post-quantum TLS
(``X25519MLKEM768``).

The derived 256-bit key encrypts the secret with AES-256-GCM. A fresh encapsulation per seal
means every record has its own key. Symmetric AES-256 keeps ~128-bit security against
Grover's algorithm, so the whole envelope is quantum-resistant.

Each record is bound to where it lives through the AEAD associated data, so a ciphertext
copied onto another row (another user, another provider) fails to decrypt.

Blob layout (version 1)::

    0x01 | key_id (8) | x25519 ephemeral pub (32) | ml-kem ct (1088) | nonce (12) | aes-gcm ct+tag
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = 1
_LABEL = b"kova/vault/hybrid-x25519-mlkem768-aes256gcm/v1"
_ROOT_BYTES = 32
_KEY_ID_LEN = 8
_X25519_LEN = 32
_MLKEM_CT_LEN = 1088
_NONCE_LEN = 12
_HEADER_LEN = 1 + _KEY_ID_LEN + _X25519_LEN + _MLKEM_CT_LEN + _NONCE_LEN


class VaultError(Exception):
    """A secret could not be sealed or opened. Deliberately vague about why."""


def generate_master_key() -> str:
    """A new master key: 32 random bytes, urlsafe base64. Back it up; losing it loses every credential."""
    return base64.urlsafe_b64encode(secrets.token_bytes(_ROOT_BYTES)).decode().rstrip("=")


def _decode_root(encoded: str) -> bytes:
    try:
        raw = base64.urlsafe_b64decode(encoded.strip() + "=" * (-len(encoded.strip()) % 4))
    except (ValueError, TypeError):
        raise VaultError("master key is not valid base64") from None
    if len(raw) != _ROOT_BYTES:
        raise VaultError(f"master key must decode to {_ROOT_BYTES} bytes")
    return raw


def _derive(root: bytes, purpose: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=_LABEL + b"/" + purpose).derive(root)


@dataclass(frozen=True, repr=False)
class KeyPair:
    """The hybrid key pair derived from one master key. Never printed."""

    key_id: bytes
    x25519_private: x25519.X25519PrivateKey
    mlkem_private: mlkem.MLKEM768PrivateKey
    x25519_public_raw: bytes = field(init=False)
    mlkem_public_raw: bytes = field(init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "x25519_public_raw", self.x25519_private.public_key().public_bytes_raw())
        object.__setattr__(self, "mlkem_public_raw", self.mlkem_private.public_key().public_bytes_raw())

    @classmethod
    def from_master_key(cls, encoded: str) -> KeyPair:
        root = _decode_root(encoded)
        x_priv = x25519.X25519PrivateKey.from_private_bytes(_derive(root, b"x25519", 32))
        m_priv = mlkem.MLKEM768PrivateKey.from_seed_bytes(_derive(root, b"mlkem768-seed", 64))
        x_pub = x_priv.public_key().public_bytes_raw()
        m_pub = m_priv.public_key().public_bytes_raw()
        key_id = hashlib.sha256(_LABEL + b"/key-id" + x_pub + m_pub).digest()[:_KEY_ID_LEN]
        return cls(key_id=key_id, x25519_private=x_priv, mlkem_private=m_priv)

    def __repr__(self) -> str:
        return f"KeyPair(key_id={self.key_id.hex()!r})"


def _combine(pair: KeyPair, *, ss_x: bytes, ss_m: bytes, eph_x: bytes, ct_m: bytes) -> bytes:
    """Hybrid KEM combiner: HKDF over both shared secrets, bound to the full transcript."""
    transcript = hashlib.sha256(
        _LABEL + pair.key_id + eph_x + ct_m + pair.x25519_public_raw + pair.mlkem_public_raw
    ).digest()
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=transcript, info=_LABEL + b"/aead-key").derive(ss_m + ss_x)


def context(*parts: str) -> bytes:
    """Unambiguous associated data from a list of strings (length-prefixed, so ("ab","c") != ("a","bc"))."""
    out = bytearray(_LABEL)
    for part in parts:
        encoded = part.encode()
        out += struct.pack(">I", len(encoded)) + encoded
    return bytes(out)


class Vault:
    """Seals with the current master key; opens with the current or any retired key."""

    def __init__(self, current: str, retired: Iterable[str] = ()) -> None:
        self.current = KeyPair.from_master_key(current)
        self._by_id = {self.current.key_id: self.current}
        for encoded in retired:
            pair = KeyPair.from_master_key(encoded)
            self._by_id.setdefault(pair.key_id, pair)

    @property
    def key_id(self) -> str:
        return self.current.key_id.hex()

    def seal(self, plaintext: bytes, aad: bytes) -> bytes:
        pair = self.current
        eph = x25519.X25519PrivateKey.generate()
        eph_x = eph.public_key().public_bytes_raw()
        ss_x = eph.exchange(pair.x25519_private.public_key())
        ss_m, ct_m = pair.mlkem_private.public_key().encapsulate()
        key = _combine(pair, ss_x=ss_x, ss_m=ss_m, eph_x=eph_x, ct_m=ct_m)
        nonce = os.urandom(_NONCE_LEN)
        header = bytes([VERSION]) + pair.key_id + eph_x + ct_m + nonce
        return header + AESGCM(key).encrypt(nonce, plaintext, header + aad)

    def open(self, blob: bytes, aad: bytes) -> bytes:
        if len(blob) < _HEADER_LEN + 16 or blob[0] != VERSION:
            raise VaultError("cannot open secret")
        i = 1
        key_id = blob[i : i + _KEY_ID_LEN]
        i += _KEY_ID_LEN
        eph_x = blob[i : i + _X25519_LEN]
        i += _X25519_LEN
        ct_m = blob[i : i + _MLKEM_CT_LEN]
        i += _MLKEM_CT_LEN
        nonce = blob[i : i + _NONCE_LEN]
        header = blob[:_HEADER_LEN]
        pair = self._by_id.get(key_id)
        if pair is None:
            raise VaultError("cannot open secret: sealed with an unknown master key")
        try:
            ss_x = pair.x25519_private.exchange(x25519.X25519PublicKey.from_public_bytes(eph_x))
            ss_m = pair.mlkem_private.decapsulate(ct_m)
            key = _combine(pair, ss_x=ss_x, ss_m=ss_m, eph_x=eph_x, ct_m=ct_m)
            return AESGCM(key).decrypt(nonce, blob[_HEADER_LEN:], header + aad)
        except (InvalidTag, ValueError):
            raise VaultError("cannot open secret") from None

    def sealed_key_id(self, blob: bytes) -> str | None:
        if len(blob) < 1 + _KEY_ID_LEN or blob[0] != VERSION:
            return None
        return blob[1 : 1 + _KEY_ID_LEN].hex()
