import pytest

from kova.vault import KeyPair, Vault, VaultError, context, generate_master_key

AAD = context("connection-credentials", "con_1", "usr_1", "gmail")


@pytest.fixture
def vault() -> Vault:
    return Vault(generate_master_key())


def test_round_trip(vault: Vault):
    blob = vault.seal(b'{"refresh_token": "abc"}', AAD)
    assert vault.open(blob, AAD) == b'{"refresh_token": "abc"}'


def test_ciphertext_hides_the_plaintext_and_is_randomised(vault: Vault):
    a, b = vault.seal(b"secret-value", AAD), vault.seal(b"secret-value", AAD)
    assert a != b
    assert b"secret-value" not in a


def test_blob_carries_both_kem_ciphertexts(vault: Vault):
    blob = vault.seal(b"x", AAD)
    # version + key id + X25519 ephemeral key + ML-KEM-768 ciphertext + nonce + 1 byte + GCM tag
    assert len(blob) == 1 + 8 + 32 + 1088 + 12 + 1 + 16
    assert vault.sealed_key_id(blob) == vault.key_id


def test_blob_bound_to_its_row(vault: Vault):
    blob = vault.seal(b"x", AAD)
    for other in [
        context("connection-credentials", "con_2", "usr_1", "gmail"),
        context("connection-credentials", "con_1", "usr_2", "gmail"),
        context("connection-credentials", "con_1", "usr_1", "slack"),
        context("connection-credentials", "con_1usr_1", "", "gmail"),  # no ambiguity from concatenation
    ]:
        with pytest.raises(VaultError):
            vault.open(blob, other)


@pytest.mark.parametrize(
    "region",
    [
        ("version", 0, 1),
        ("key id", 1, 9),
        ("x25519", 9, 41),
        ("ml-kem", 41, 1129),
        ("nonce", 1129, 1141),
        ("ciphertext", 1141, None),
    ],
)
def test_any_tampering_is_detected(vault: Vault, region):
    blob = bytearray(vault.seal(b"secret", AAD))
    _, start, end = region
    i = (start + (end or len(blob))) // 2
    blob[i] ^= 0x01
    with pytest.raises(VaultError):
        vault.open(bytes(blob), AAD)


def test_breaking_one_kem_half_is_not_enough(vault: Vault):
    """Swap in the X25519 or the ML-KEM part of another seal: the hybrid key no longer matches."""
    a = vault.seal(b"one", AAD)
    b = vault.seal(b"two", AAD)
    x_from_b = a[:9] + b[9:41] + a[41:]
    m_from_b = a[:41] + b[41:1129] + a[1129:]
    for franken in (x_from_b, m_from_b):
        with pytest.raises(VaultError):
            vault.open(franken, AAD)


def test_other_master_key_cannot_open(vault: Vault):
    blob = vault.seal(b"x", AAD)
    with pytest.raises(VaultError):
        Vault(generate_master_key()).open(blob, AAD)


def test_rotation_keeps_old_secrets_readable():
    old, new = generate_master_key(), generate_master_key()
    blob = Vault(old).seal(b"x", AAD)
    rotated = Vault(new, retired=[old])
    assert rotated.open(blob, AAD) == b"x"
    assert rotated.sealed_key_id(rotated.seal(b"x", AAD)) == rotated.key_id != Vault(old).key_id


def test_master_key_derivation_is_deterministic():
    key = generate_master_key()
    assert KeyPair.from_master_key(key).key_id == KeyPair.from_master_key(key).key_id
    assert KeyPair.from_master_key(key).mlkem_public_raw == KeyPair.from_master_key(key).mlkem_public_raw


@pytest.mark.parametrize("bad", ["", "short", "!!!!", generate_master_key() + "AAAA"])
def test_bad_master_keys_are_rejected(bad: str):
    with pytest.raises(VaultError):
        Vault(bad)


def test_keys_never_appear_in_repr():
    key = generate_master_key()
    assert key not in repr(KeyPair.from_master_key(key))
    assert key not in repr(Vault(key).current)


def test_short_and_garbage_blobs(vault: Vault):
    for blob in [b"", b"\x01", b"\x02" + b"\x00" * 2000, b"\x01" + b"\x00" * 1200]:
        with pytest.raises(VaultError):
            vault.open(blob, AAD)
