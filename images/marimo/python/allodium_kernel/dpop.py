"""DPoP proofs (RFC 9449) signed with the pod's P-256 key, and the key's
RFC 7638 thumbprint.

The gateway verifies resource-request proofs (internal/authz/domain/proof.go)
and the IdP verifies token-request proofs; both compare htu with the URL they
were reached at after RFC 3986 scheme-based normalisation, so the proof's htu
is normalised the same way here.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from collections.abc import Mapping
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

PROOF_TYPE = "dpop+jwt"
ALGORITHM = "ES256"

# P-256 coordinates and ES256 signature halves are 32 bytes each (RFC 7518
# §3.4, §6.2.1.2); JWS needs them fixed-width, not minimal.
_COORDINATE_BYTES = 32

# The members RFC 7638 §3.2 hashes for each key type, in lexicographic order.
_THUMBPRINT_MEMBERS: Mapping[str, tuple[str, ...]] = {
    "EC": ("crv", "kty", "x", "y"),
    "RSA": ("e", "kty", "n"),
    "OKP": ("crv", "kty", "x"),
}


def b64url(data: bytes) -> str:
    """base64url without padding, the encoding every JOSE member uses."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def thumbprint(jwk: Mapping[str, str]) -> str:
    """The RFC 7638 SHA-256 thumbprint of a public JWK, base64url: the value
    of dpop_jkt in the authorization request and cnf.jkt in the token."""
    members = _THUMBPRINT_MEMBERS[jwk["kty"]]
    canonical = json.dumps({m: jwk[m] for m in members}, separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def access_token_hash(access_token: str) -> str:
    """The ath claim: base64url SHA-256 of the token's ASCII bytes."""
    return b64url(hashlib.sha256(access_token.encode("ascii")).digest())


def normalize_htu(url: str) -> str:
    """https://<host><path> for url: query and fragment dropped, the host
    lower-cased, port 443 dropped and an empty path made "/". Raises
    ValueError for anything that is not an absolute https URL."""
    parts = urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.hostname or parts.username is not None:
        raise ValueError("htu must be an absolute https URL without userinfo")
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = parts.port  # raises ValueError for a port that is not a number
    netloc = host if port in (None, 443) else f"{host}:{port}"
    return f"https://{netloc}{parts.path or '/'}"


class ProofKey:
    """The pod's DPoP key. Tokens the IdP issues are bound to it, so only a
    holder of the private half can use them."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey) -> None:
        if not isinstance(private_key.curve, ec.SECP256R1):
            raise ValueError("the DPoP key must be P-256")
        self._key = private_key
        numbers = private_key.public_key().public_numbers()
        self.jwk: dict[str, str] = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url(numbers.x.to_bytes(_COORDINATE_BYTES, "big")),
            "y": b64url(numbers.y.to_bytes(_COORDINATE_BYTES, "big")),
        }
        self.thumbprint = thumbprint(self.jwk)

    @classmethod
    def generate(cls) -> ProofKey:
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @classmethod
    def from_pem(cls, pem: bytes) -> ProofKey:
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey):
            raise ValueError("the DPoP key file does not hold an EC private key")
        return cls(key)

    def to_pem(self) -> bytes:
        return self._key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def sign_proof(
        self,
        htm: str,
        url: str,
        *,
        iat: int,
        access_token: str | None = None,
        nonce: str | None = None,
    ) -> str:
        """A compact-JWS DPoP proof for one request: ath binds it to
        access_token on resource requests, nonce answers a server's demand."""
        header = {"typ": PROOF_TYPE, "alg": ALGORITHM, "jwk": self.jwk}
        claims: dict[str, str | int] = {
            "jti": secrets.token_urlsafe(16),
            "htm": htm,
            "htu": normalize_htu(url),
            "iat": iat,
        }
        if access_token is not None:
            claims["ath"] = access_token_hash(access_token)
        if nonce is not None:
            claims["nonce"] = nonce
        signing_input = f"{_segment(header)}.{_segment(claims)}"
        return f"{signing_input}.{b64url(self._sign(signing_input.encode('ascii')))}"

    def _sign(self, data: bytes) -> bytes:
        """ES256 in the JWS encoding: r || s, fixed width (RFC 7518 §3.4),
        not the DER that cryptography returns."""
        r, s = decode_dss_signature(self._key.sign(data, ec.ECDSA(hashes.SHA256())))
        return r.to_bytes(_COORDINATE_BYTES, "big") + s.to_bytes(_COORDINATE_BYTES, "big")


def _segment(value: Mapping[str, object]) -> str:
    return b64url(json.dumps(value, separators=(",", ":")).encode("utf-8"))
