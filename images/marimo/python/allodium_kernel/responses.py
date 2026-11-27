"""The response type the sidecar's handlers return, independent of the server
that writes it, so the handlers are testable without a socket."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

# Every answer carries a code, a token, a proof or a redirect bound to one
# sign-in; none of it may be cached by the browser or anything in between.
NO_STORE = {"Cache-Control": "no-store"}

# Sent on every answer of the browser-facing listener. Its pages start and
# finish a sign-in, so no other site may frame them to steer the user through
# one (frame-ancestors, and X-Frame-Options for browsers without CSP), no
# outbound request may carry the callback URL and its code in a Referer, and
# no page that opened this one keeps a handle on its window.
BROWSER_HEADERS = {
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
}


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


def text(status: int, message: str) -> Response:
    return Response(status, {**NO_STORE, "Content-Type": "text/plain; charset=utf-8"}, (message + "\n").encode("utf-8"))


def redirect(location: str) -> Response:
    return Response(302, {**NO_STORE, "Location": location})


def json_response(status: int, value: object) -> Response:
    return Response(status, {**NO_STORE, "Content-Type": "application/json"}, json.dumps(value).encode("utf-8"))
