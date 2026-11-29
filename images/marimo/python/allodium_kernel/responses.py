"""The response type the sidecar's handlers return, independent of the server
that writes it, so the handlers are testable without a socket."""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field

# Every answer carries a code, a token, a proof, a redirect bound to one
# sign-in or the session's state at that moment; none of it may be cached by
# the browser or anything in between.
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


# The page a sign-in in a popup window ends on. The workspace that opened the
# popup cannot watch it (this host's Cross-Origin-Opener-Policy severs its
# handle), so the workspace learns the outcome from /status; this page only
# tells the user and tries to close itself, which a browser may refuse.
# Everything on it is a constant: no user content, session ID, code, state or
# token.
CLOSE_SCRIPT = "window.close();"
CLOSE_STYLE = "body{font:16px/1.5 system-ui,sans-serif;max-width:32em;margin:4em auto;padding:0 1em}"
SIGNED_IN_TEXT = "The notebook is signed in. You can close this window."
NOT_SIGNED_IN_TEXT = "The notebook could not be signed in. Close this window and try again from the workspace."


def csp_hash(source: str) -> str:
    """The CSP hash-source that admits an inline element whose content is
    exactly source."""
    digest = hashlib.sha256(source.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


# The page's own policy, enforced alongside the frame-ancestors one in
# BROWSER_HEADERS (a browser enforces every policy it receives). Only the
# exact inline script and style above may run, and the hashes are computed
# from those constants so an edit to either cannot leave the policy stale.
CLOSE_PAGE_CSP = (
    f"default-src 'none'; script-src {csp_hash(CLOSE_SCRIPT)}; style-src {csp_hash(CLOSE_STYLE)}; "
    "base-uri 'none'; form-action 'none'"
)


def _close_body(message: str) -> bytes:
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        f'<head><meta charset="utf-8"><title>Notebook sign-in</title><style>{CLOSE_STYLE}</style></head>\n'
        f"<body><p>{message}</p><script>{CLOSE_SCRIPT}</script></body>\n"
        "</html>\n"
    ).encode("utf-8")


_CLOSE_BODIES = {True: _close_body(SIGNED_IN_TEXT), False: _close_body(NOT_SIGNED_IN_TEXT)}


def close_page(signed_in: bool) -> Response:
    return Response(
        200,
        {**NO_STORE, "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": CLOSE_PAGE_CSP},
        _CLOSE_BODIES[signed_in],
    )
