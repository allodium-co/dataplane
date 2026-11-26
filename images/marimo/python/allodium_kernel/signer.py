"""The loopback signer: Authorization and DPoP header values for one kernel
request. The kernel never sees the private key or the refresh token, and gets
proofs only for https URLs under the gateway domain, so a proof cannot be
spent anywhere else.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from urllib.parse import urlsplit

from allodium_kernel.dpop import ProofKey
from allodium_kernel.responses import Response, json_response
from allodium_kernel.session import KernelSession

# An HTTP method is a token (RFC 9110 §9.1, §5.6.2); the length cap only
# keeps a proof's htm sane.
_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,32}")
MAX_BODY_BYTES = 8 * 1024

NOT_SIGNED_IN = "The notebook kernel is not signed in. Reopen this notebook from the workspace to sign in again."


class Signer:
    def __init__(
        self,
        *,
        key: ProofKey,
        session: KernelSession,
        gateway_domain: str,
        clock: Callable[[], float],
    ) -> None:
        self._key = key
        self._session = session
        self._suffix = "." + gateway_domain.strip(".").lower()
        self._clock = clock

    def sign(self, body: bytes) -> Response:
        request = self._parse(body)
        if isinstance(request, str):
            return json_response(400, {"error": "bad_request", "message": request})
        method, url = request
        access_token = self._session.access_token()
        if access_token is None:
            return json_response(401, {"error": "not_signed_in", "message": NOT_SIGNED_IN})
        proof = self._key.sign_proof(method, url, iat=int(self._clock()), access_token=access_token)
        return json_response(200, {"authorization": f"DPoP {access_token}", "dpop": proof})

    def status(self) -> Response:
        status = self._session.status()
        return json_response(200, {"signed_in": status.signed_in, "expires_in": status.expires_in})

    def _parse(self, body: bytes) -> tuple[str, str] | str:
        """(method, url), or why the request is refused."""
        try:
            data = json.loads(body)
        except ValueError:
            return "the body is not JSON"
        if not isinstance(data, dict):
            return "the body is not a JSON object"
        method, url = data.get("method"), data.get("url")
        if not isinstance(method, str) or not _METHOD.fullmatch(method):
            return "method is not an HTTP method"
        if not isinstance(url, str) or not self._allowed(url):
            return f"url must be https on a host under {self._suffix}"
        return method, url

    def _allowed(self, url: str) -> bool:
        try:
            parts = urlsplit(url)
            parts.port  # noqa: B018 - raises ValueError for a malformed port
        except ValueError:
            return False
        host = (parts.hostname or "").lower()
        return (
            parts.scheme == "https"
            and parts.username is None
            and host.endswith(self._suffix)
            and len(host) > len(self._suffix)
        )
