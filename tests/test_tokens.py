from kova import tokens


def test_mint_and_parse_round_trip():
    minted = tokens.mint()
    parsed = tokens.parse(minted.plaintext)
    assert parsed is not None
    assert parsed.token_id == minted.token_id
    assert tokens.secret_matches(parsed.secret, minted.secret_hash)


def test_tokens_are_unique_and_prefixed():
    a, b = tokens.mint(), tokens.mint()
    assert a.plaintext != b.plaintext and a.token_id != b.token_id
    assert a.plaintext.startswith("kova_at_")


def test_wrong_secret_does_not_match():
    a, b = tokens.mint(), tokens.mint()
    parsed_b = tokens.parse(b.plaintext)
    assert not tokens.secret_matches(parsed_b.secret, a.secret_hash)


def test_malformed_tokens_are_rejected():
    good = tokens.mint().plaintext
    for bad in [
        "",
        "kova_at_",
        good[:-1],
        good + "x",
        good.replace("kova_at_", "kova_xx_"),
        "Bearer " + good,
        good.upper(),
        good.replace("_", "-", 3),
    ]:
        assert tokens.parse(bad) is None, bad


def test_secrets_never_appear_in_repr():
    minted = tokens.mint()
    parsed = tokens.parse(minted.plaintext)
    secret = minted.plaintext.rsplit("_", 1)[-1][-20:]
    assert secret not in repr(minted)
    assert secret not in repr(parsed)
