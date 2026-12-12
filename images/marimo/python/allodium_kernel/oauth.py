"""Token requests to the data-plane issuer, each carrying the pod's own DPoP proof.

Requests go over HTTPS directly to the in-cluster issuer's internal token
endpoint, verified against the issuer's private CA when configured. The proof's
htu matches that endpoint's URL.
"""

from __future__ import annotations

import base64
import json
import ssl
import threading
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import urlencode

from allodium_kernel.dpop import ProofKey

# A token response is a few KiB; the cap only bounds a misbehaving server.
_MAX_RESPONSE_BYTES = 64 * 1024
_NONCE_ERROR = "use_dpop_nonce"


@dataclass(frozen=True)
class HttpResponse:
    status: int
    # Header names lower-cased.
    headers: Mapping[str, str]
    body: bytes


# (url, form, headers, timeout) -> response. Raises OSError (which includes
# urllib's URLError and timeouts) when no response arrives.
Poster = Callable[[str, Mapping[str, str], Mapping[str, str], float], HttpResponse]


class TransientTokenError(Exception):
    """No usable answer — network, timeout, 5xx, a malformed body. Worth
    retrying with the same grant."""


class TokenRejected(Exception):
    """The IdP refused the grant with an OAuth error (RFC 6749 §5.2)."""

    def __init__(self, error: str, status: int) -> None:
        super().__init__(f"token request refused: {error} (HTTP {status})")
        self.error = error
        self.status = status


@dataclass(frozen=True)
class Tokens:
    access_token: str
    token_type: str
    expires_in: int
    refresh_token: str | None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A token endpoint never redirects; following one would resend the form,
    refresh token included, somewhere else."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def _build_opener(ca_file: str | None = None) -> urllib.request.OpenerDirector:
    """Build an opener with no proxy and no redirects. When ca_file is set,
    TLS trusts only that CA bundle (no system-root fallback)."""
    ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
        urllib.request.HTTPSHandler(context=ctx),
    )


def make_urllib_poster(ca_file: str | None = None) -> Poster:
    """Return a Poster that POSTs form-encoded token requests over HTTPS,
    verifying the server against ca_file exclusively when provided."""
    opener = _build_opener(ca_file)

    def post(url: str, form: Mapping[str, str], headers: Mapping[str, str], timeout: float) -> HttpResponse:
        request = urllib.request.Request(
            url,
            data=urlencode(form).encode("ascii"),
            method="POST",
            headers={
                **headers,
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
        )
        try:
            with opener.open(request, timeout=timeout) as resp:
                return HttpResponse(resp.status, _lower(resp.headers.items()), resp.read(_MAX_RESPONSE_BYTES))
        except urllib.error.HTTPError as err:
            with err:
                return HttpResponse(err.code, _lower(err.headers.items()), err.read(_MAX_RESPONSE_BYTES))

    return post


_DEFAULT_POSTER = make_urllib_poster()


def urllib_poster(url: str, form: Mapping[str, str], headers: Mapping[str, str], timeout: float) -> HttpResponse:
    """POST form as application/x-www-form-urlencoded and return the answer,
    whatever its status."""
    return _DEFAULT_POSTER(url, form, headers, timeout)


def _lower(items: Iterable[tuple[str, str]]) -> dict[str, str]:
    return {k.lower(): v for k, v in items}


class TokenClient:
    """Redeems authorization codes and refresh tokens for the kernel client."""

    def __init__(
        self,
        *,
        key: ProofKey,
        token_url: str,
        token_endpoint: str,
        client_id: str,
        clock: Callable[[], float],
        poster: Poster = urllib_poster,
        timeout: float = 10.0,
    ) -> None:
        self._key = key
        self._token_url = token_url
        self._token_endpoint = token_endpoint
        self._client_id = client_id
        self._clock = clock
        self._poster = poster
        self._timeout = timeout
        self._lock = threading.Lock()
        self._nonce: str | None = None

    def redeem(self, code: str, verifier: str, redirect_uri: str) -> Tokens:
        return self._request(
            {
                "grant_type": "authorization_code",
                "code": code,
                "code_verifier": verifier,
                "redirect_uri": redirect_uri,
                "client_id": self._client_id,
            }
        )

    def refresh(self, refresh_token: str) -> Tokens:
        return self._request(
            {
                "grant_type": "refresh_token",
                "client_id": self._client_id,
                "refresh_token": refresh_token,
            }
        )

    def _request(self, form: Mapping[str, str]) -> Tokens:
        resp = self._send(form)
        if _demands_nonce(resp):
            # RFC 9449 §8: the server wants a proof carrying its nonce. _send
            # remembered the one it sent; one retry is all that can help.
            resp = self._send(form)
        return _parse(resp)

    def _send(self, form: Mapping[str, str]) -> HttpResponse:
        with self._lock:
            nonce = self._nonce
        proof = self._key.sign_proof("POST", self._token_endpoint, iat=int(self._clock()), nonce=nonce)
        try:
            resp = self._poster(self._token_url, form, {"DPoP": proof}, self._timeout)
        except OSError as err:
            raise TransientTokenError(f"token request failed: {type(err).__name__}") from err
        latest = resp.headers.get("dpop-nonce")
        if latest:
            with self._lock:
                self._nonce = latest
        return resp


def _demands_nonce(resp: HttpResponse) -> bool:
    return resp.status in (400, 401) and bool(resp.headers.get("dpop-nonce")) and _oauth_error(resp) == _NONCE_ERROR


def _oauth_error(resp: HttpResponse) -> str | None:
    try:
        body = json.loads(resp.body)
    except ValueError:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    return error if isinstance(error, str) else None


def _parse(resp: HttpResponse) -> Tokens:
    if resp.status == 200:
        return _parse_tokens(resp.body)
    if 400 <= resp.status < 500 and resp.status != 429:
        raise TokenRejected(_oauth_error(resp) or "unknown_error", resp.status)
    raise TransientTokenError(f"token request answered HTTP {resp.status}")


def _parse_tokens(body: bytes) -> Tokens:
    try:
        data = json.loads(body)
    except ValueError as err:
        raise TransientTokenError("token response is not JSON") from err
    if not isinstance(data, dict):
        raise TransientTokenError("token response is not a JSON object")
    access, token_type, expires_in = data.get("access_token"), data.get("token_type"), data.get("expires_in")
    refresh = data.get("refresh_token")
    if not isinstance(access, str) or not access or not isinstance(token_type, str):
        raise TransientTokenError("token response has no access token")
    if not isinstance(expires_in, int) or isinstance(expires_in, bool) or expires_in <= 0:
        raise TransientTokenError("token response has no usable expires_in")
    return Tokens(access, token_type, expires_in, refresh if isinstance(refresh, str) and refresh else None)


def token_subject(access_token: str) -> str | None:
    """The sub claim of a JWT access token, unverified. The caller only
    compares it with the session owner: the PKCE verifier and the DPoP key
    already tie the token to this pod's own sign-in."""
    parts = access_token.split(".")
    if len(parts) != 3:
        return None
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        return None
    sub = payload.get("sub") if isinstance(payload, dict) else None
    return sub if isinstance(sub, str) else None
