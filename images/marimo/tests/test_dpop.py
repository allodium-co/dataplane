from __future__ import annotations

import base64
import hashlib

import pytest
from allodium_kernel.dpop import ProofKey, access_token_hash, normalize_htu, thumbprint
from allodium_kernel.pkce import new_state, new_verifier, s256_challenge
from conftest import verify_proof


def test_proof_signature_and_header() -> None:
    key = ProofKey.generate()
    header, claims = verify_proof(key.sign_proof("GET", "https://wh-x.example.com/v1/statement", iat=1000))
    assert header == {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.jwk}
    assert set(key.jwk) == {"kty", "crv", "x", "y"}
    assert key.jwk["kty"] == "EC" and key.jwk["crv"] == "P-256"
    assert claims["htm"] == "GET"
    assert claims["iat"] == 1000
    assert "ath" not in claims and "nonce" not in claims


@pytest.mark.parametrize(
    ("url", "htu"),
    [
        ("https://wh-x.example.com/v1/statement?x=1#frag", "https://wh-x.example.com/v1/statement"),
        ("https://wh-x.example.com:443/v1/statement", "https://wh-x.example.com/v1/statement"),
        ("https://wh-x.example.com:8443/a", "https://wh-x.example.com:8443/a"),
        ("https://wh-x.example.com", "https://wh-x.example.com/"),
        ("https://WH-X.Example.COM/Path", "https://wh-x.example.com/Path"),
        ("https://wh-x.example.com/a%2Fb", "https://wh-x.example.com/a%2Fb"),
    ],
)
def test_htu_normalisation(url: str, htu: str) -> None:
    assert normalize_htu(url) == htu
    _, claims = verify_proof(ProofKey.generate().sign_proof("POST", url, iat=1))
    assert claims["htu"] == htu


@pytest.mark.parametrize("url", ["http://wh-x.example.com/", "https:///path", "https://u@wh-x.example.com/"])
def test_htu_refuses_non_https(url: str) -> None:
    with pytest.raises(ValueError):
        normalize_htu(url)


def test_ath_and_nonce() -> None:
    token = "eyJ.access.token"
    _, claims = verify_proof(
        ProofKey.generate().sign_proof("GET", "https://h.example/", iat=1, access_token=token, nonce="n-1")
    )
    expected = base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest()).rstrip(b"=").decode()
    assert claims["ath"] == expected == access_token_hash(token)
    assert claims["nonce"] == "n-1"


def test_jti_unique_and_long_enough() -> None:
    key = ProofKey.generate()
    jtis = {verify_proof(key.sign_proof("GET", "https://h.example/", iat=1))[1]["jti"] for _ in range(50)}
    assert len(jtis) == 50
    assert all(len(str(j)) >= 16 for j in jtis)  # ≥ 96 bits of base64url


def test_thumbprint_rfc7638_example() -> None:
    # RFC 7638 §3.1.
    jwk = {
        "kty": "RSA",
        "n": (
            "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECP"
            "ebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2Qv"
            "zqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6"
            "WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"
        ),
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29",
    }
    assert thumbprint(jwk) == "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"


def test_ec_thumbprint_hashes_only_required_members() -> None:
    key = ProofKey.generate()
    assert thumbprint({**key.jwk, "kid": "ignored", "use": "sig"}) == key.thumbprint


def test_key_pem_round_trip() -> None:
    key = ProofKey.generate()
    assert ProofKey.from_pem(key.to_pem()).jwk == key.jwk


def test_pkce_rfc7636_appendix_b() -> None:
    assert (
        s256_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk") == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    )


def test_pkce_verifier_shape() -> None:
    verifier = new_verifier()
    assert 43 <= len(verifier) <= 128
    assert set(verifier) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
    assert new_verifier() != verifier
    assert new_state() != new_state()
