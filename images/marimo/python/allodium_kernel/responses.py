"""The response type the sidecar's handlers return, independent of the server
that writes it, so the handlers are testable without a socket."""

from __future__ import annotations

import json
from dataclasses import dataclass, field

# Every answer carries a code, a token, a proof or a redirect bound to one
# sign-in; none of it may be cached by the browser or anything in between.
NO_STORE = {"Cache-Control": "no-store"}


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
