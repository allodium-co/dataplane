"""PKCE (RFC 7636) and the state parameter of the authorization request."""

from __future__ import annotations

import hashlib
import secrets

from allodium_kernel.dpop import b64url


def new_verifier() -> str:
    """A code_verifier: 64 characters from the unreserved set, inside the
    43 to 128 RFC 7636 §4.1 allows, carrying 384 bits of entropy."""
    return secrets.token_urlsafe(48)


def s256_challenge(verifier: str) -> str:
    """The S256 code_challenge for verifier (RFC 7636 §4.2)."""
    return b64url(hashlib.sha256(verifier.encode("ascii")).digest())


def new_state() -> str:
    """An unguessable state value; the callback accepts only one it issued."""
    return secrets.token_urlsafe(24)
