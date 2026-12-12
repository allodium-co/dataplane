"""Shared fakes for the kernel identity tests: a settable clock, a scripted
token endpoint, an unsigned JWT and a DPoP proof verifier."""

from __future__ import annotations

import base64
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

# The image puts this directory on PYTHONPATH; the tests do the same.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "python"))

from allodium_kernel.oauth import HttpResponse

OWNER = "owner-sub"
DOMAIN = "dp.test.example"
TOKEN_URL = "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"
TOKEN_ENDPOINT = "https://issuer-jwks.tenant-acme-issuer.svc.cluster.local:8443/oauth/token"


def b64d(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def jwt(sub: str = OWNER, **claims: object) -> str:
    """An unsigned JWT-shaped access token; the sidecar never verifies it."""

    def seg(value: Mapping[str, object]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    return f"{seg({'alg': 'none'})}.{seg({'sub': sub, **claims})}.sig"


def verify_proof(proof: str) -> tuple[dict[str, object], dict[str, object]]:
    """(header, claims) of proof after checking its ES256 signature, r || s
    encoded, against the jwk it embeds."""
    h, c, s = proof.split(".")
    header = json.loads(b64d(h))
    jwk = header["jwk"]
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(b64d(jwk["x"]), "big"), int.from_bytes(b64d(jwk["y"]), "big"), ec.SECP256R1()
    ).public_key()
    raw = b64d(s)
    assert len(raw) == 64
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    public.verify(der, f"{h}.{c}".encode(), ec.ECDSA(hashes.SHA256()))
    return header, json.loads(b64d(c))


class Clock:
    def __init__(self, now: float = 1_700_000_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class Call:
    url: str
    form: dict[str, str]
    headers: dict[str, str]


@dataclass
class ScriptedPoster:
    """Answers token requests from a script of HttpResponses or exceptions,
    and records each request."""

    script: list[HttpResponse | Exception] = field(default_factory=list)
    calls: list[Call] = field(default_factory=list)

    def __call__(self, url: str, form: Mapping[str, str], headers: Mapping[str, str], timeout: float) -> HttpResponse:
        self.calls.append(Call(url, dict(form), dict(headers)))
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def token_response(
    access: str | None = None,
    *,
    refresh: str | None = "rt-1",
    expires_in: int = 300,
    token_type: str = "DPoP",
    headers: Mapping[str, str] | None = None,
) -> HttpResponse:
    body: dict[str, object] = {
        "access_token": access or jwt(),
        "token_type": token_type,
        "expires_in": expires_in,
    }
    if refresh is not None:
        body["refresh_token"] = refresh
    return HttpResponse(200, dict(headers or {}), json.dumps(body).encode())


def error_response(status: int, error: str, headers: Mapping[str, str] | None = None) -> HttpResponse:
    return HttpResponse(status, dict(headers or {}), json.dumps({"error": error}).encode())


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def poster() -> ScriptedPoster:
    return ScriptedPoster()
