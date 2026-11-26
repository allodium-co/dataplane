"""SPIKE: a requests auth that signs a DPoP proof (RFC 9449) for every request,
so a kernel can talk to Trino through the data-plane gateway with a token bound
to the kernel's own key.

The htu is signed as https://<host><path>, which is how the gateway rebuilds
the request URL.
"""
import base64
import hashlib
import json
import os
import time
import uuid
from urllib.parse import urlsplit

import jwt
import requests
from cryptography.hazmat.primitives.asymmetric import ec


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _int_b64(n: int) -> str:
    return _b64(n.to_bytes(32, "big"))


class DPoPAuth(requests.auth.AuthBase):
    def __init__(self, token: str, private_jwk: dict):
        self._load(token, private_jwk)

    def _load(self, token: str, private_jwk: dict):
        self.token = token
        d = int.from_bytes(base64.urlsafe_b64decode(private_jwk["d"] + "=="), "big")
        self.key = ec.derive_private_key(d, ec.SECP256R1())
        nums = self.key.public_key().public_numbers()
        self.jwk = {"kty": "EC", "crv": "P-256", "x": _int_b64(nums.x), "y": _int_b64(nums.y)}
        self.ath = _b64(hashlib.sha256(token.encode()).digest())

    @staticmethod
    def _read(directory: str):
        with open(os.path.join(directory, "token")) as f:
            token = f.read().strip()
        with open(os.path.join(directory, "dpop-key.jwk")) as f:
            jwk = json.load(f)
        return token, jwk

    @classmethod
    def from_files(cls, directory: str = "/var/run/allodium/user-token"):
        """Reads the token and key, and re-reads them whenever the mounted
        Secret changes (the kubelet swaps both files atomically), so a token
        refreshed into the Secret reaches a running kernel without a restart."""
        auth = cls(*cls._read(directory))
        auth._dir = directory
        auth._stamp = os.stat(os.path.join(directory, "token")).st_mtime_ns
        return auth

    def _maybe_reload(self):
        d = getattr(self, "_dir", None)
        if d is None:
            return
        stamp = os.stat(os.path.join(d, "token")).st_mtime_ns
        if stamp != self._stamp:
            self._load(*self._read(d))
            self._stamp = stamp

    def proof(self, method: str, url: str) -> str:
        u = urlsplit(url)
        htu = f"https://{u.hostname}{u.path or '/'}"
        claims = {"jti": str(uuid.uuid4()), "htm": method.upper(), "htu": htu,
                  "iat": int(time.time()), "ath": self.ath}
        return jwt.encode(claims, self.key, algorithm="ES256",
                          headers={"typ": "dpop+jwt", "jwk": self.jwk})

    def __call__(self, r):
        self._maybe_reload()
        r.headers["Authorization"] = "DPoP " + self.token
        r.headers["DPoP"] = self.proof(r.method, r.url)
        return r


def trino_engine(warehouse_host: str, catalog: str = "lakehouse", token_dir: str = "/var/run/allodium/user-token"):
    """A SQLAlchemy engine for one warehouse behind the gateway, as the token's user."""
    import sqlalchemy

    session = requests.Session()
    session.auth = DPoPAuth.from_files(token_dir)
    # The user in the URL is a placeholder: the gateway strips X-Trino-User and
    # Trino takes the user from the verified token.
    return sqlalchemy.create_engine(
        f"trino://kernel@{warehouse_host}:443/{catalog}",
        connect_args={"http_scheme": "https", "http_session": session},
    )
