"""The identity sidecar: ``python -m allodium_kernel.identity``.

The agent runs it as a second container of a tool pod, from the tool's image
but under its own uid, with a state directory no other container mounts. It
serves three listeners:

* ``0.0.0.0:$ALLODIUM_IDENTITY_PORT``, reached only through the gateway on the
  identity host, k-<sid>.<domain>, which serves no user content, under
  /_allodium/kernel/:

  - login: a sign-in chained from the tool host, ending back on the tool;
  - popup-login: the same sign-in in a popup the workspace opens, ending on
    a page that closes the window;
  - callback: where the IdP returns either one;
  - status: whether the kernel is signed in, and nothing more, for the
    workspace to read after a popup sign-in it cannot watch;
  - healthz.

  Every answer carries the anti-framing and no-referrer headers in
  responses.BROWSER_HEADERS.
* ``127.0.0.1:$ALLODIUM_SIGNER_PORT``, for the kernel in the tool container
  (same network namespace): POST /v1/sign and GET /v1/status.
* ``0.0.0.0:$ALLODIUM_ACTIVITY_PORT``, for the agent, which reaches it by pod
  IP: GET /v1/activity, whether a cell is running and when one last was, read
  from marimo on 127.0.0.1:$ALLODIUM_TOOL_PORT (see activity.py). The agent
  stops an idle tool session on it.

Logs carry request paths and outcomes only, never a query string, code,
state, verifier or token, nor anything from marimo's answers.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from allodium_kernel.activity import Activity, MarimoProbe, Poller, route
from allodium_kernel.login import LoginConfig, LoginFlow
from allodium_kernel.oauth import TokenClient, make_urllib_poster
from allodium_kernel.responses import BROWSER_HEADERS, NO_STORE, Response, json_response, text
from allodium_kernel.session import KernelSession, Refresher
from allodium_kernel.signer import MAX_BODY_BYTES, Signer
from allodium_kernel.statefiles import load_or_create_key

log = logging.getLogger("allodium_kernel.identity")

KERNEL_PREFIX = "/_allodium/kernel/"


@dataclass(frozen=True)
class Config:
    identity_port: int
    signer_port: int
    activity_port: int
    tool_port: int
    state_dir: Path
    owner_sub: str
    tool_origin: str
    gateway_domain: str
    client_id: str
    scope: str
    redirect_uri: str
    auth_endpoint: str
    token_endpoint: str
    token_url: str
    idp_ca_file: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> Config:
        def need(name: str) -> str:
            value = env.get(name, "")
            if not value:
                raise SystemExit(f"identity sidecar: {name} is not set")
            return value

        return cls(
            identity_port=int(need("ALLODIUM_IDENTITY_PORT")),
            signer_port=int(need("ALLODIUM_SIGNER_PORT")),
            activity_port=int(need("ALLODIUM_ACTIVITY_PORT")),
            tool_port=int(need("ALLODIUM_TOOL_PORT")),
            state_dir=Path(need("ALLODIUM_IDENTITY_STATE_DIR")),
            owner_sub=need("ALLODIUM_OWNER_SUB"),
            tool_origin=need("ALLODIUM_TOOL_ORIGIN"),
            gateway_domain=need("ALLODIUM_GATEWAY_DOMAIN"),
            client_id=need("ALLODIUM_KERNEL_CLIENT_ID"),
            scope=need("ALLODIUM_KERNEL_SCOPE"),
            redirect_uri=need("ALLODIUM_KERNEL_REDIRECT_URI"),
            auth_endpoint=need("ALLODIUM_IDP_AUTH_ENDPOINT"),
            token_endpoint=need("ALLODIUM_IDP_TOKEN_ENDPOINT"),
            token_url=need("ALLODIUM_IDP_TOKEN_URL"),
            idp_ca_file=env.get("ALLODIUM_IDP_CA_FILE") or None,
        )


class Browser:
    """The routes the gateway forwards from the identity host."""

    def __init__(self, login: LoginFlow, session: KernelSession) -> None:
        self._login = login
        self._session = session

    def get(self, path: str, query: str) -> Response:
        if path == KERNEL_PREFIX + "healthz":
            return text(200, "ok")
        if path == KERNEL_PREFIX + "login":
            return self._login.login()
        if path == KERNEL_PREFIX + "popup-login":
            return self._login.popup_login()
        if path == KERNEL_PREFIX + "callback":
            return self._login.callback(parse_qs(query, keep_blank_values=True))
        if path == KERNEL_PREFIX + "status":
            return self._status()
        return text(404, "not found")

    def _status(self) -> Response:
        """Only the one bit the workspace needs. The workspace may read this
        cross-origin, so unlike the loopback signer's /v1/status it says
        nothing about the token, not even when it expires."""
        return json_response(200, {"signed_in": self._session.status().signed_in})


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "allodium-identity"
    sys_version = ""

    def _send(self, resp: Response) -> None:
        self.send_response(resp.status)
        for name, value in resp.headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(resp.body)))
        self.end_headers()
        self.wfile.write(resp.body)

    def _path(self) -> tuple[str, str]:
        parts = urlsplit(self.path)
        return parts.path, parts.query

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        log.info("%s %s %s", self.command, self._path()[0], code)

    def log_message(self, format: str, *args: object) -> None:
        # The default line includes the full request line, query and all.
        pass


class BrowserHandler(_Handler):
    browser: Browser

    def do_GET(self) -> None:
        path, query = self._path()
        self._send(self.browser.get(path, query))

    def end_headers(self) -> None:
        # Here rather than in _send, so the server's own error pages (a
        # malformed request, an unsupported method) carry them too.
        # send_header appends a line rather than replacing one, so a page's
        # own Content-Security-Policy goes out next to this one and the
        # browser enforces both.
        for name, value in BROWSER_HEADERS.items():
            self.send_header(name, value)
        super().end_headers()


class SignerHandler(_Handler):
    signer: Signer

    def do_GET(self) -> None:
        if self._path()[0] == "/v1/status":
            self._send(self.signer.status())
        else:
            self._send(text(404, "not found"))

    def do_POST(self) -> None:
        if self._path()[0] != "/v1/sign":
            self._send(text(404, "not found"))
            return
        body = self._body()
        if body is None:
            self.close_connection = True
            self._send(json_response(400, {"error": "bad_request", "message": "body missing or too large"}))
            return
        self._send(self.signer.sign(body))

    def _body(self) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return None
        if not 0 < length <= MAX_BODY_BYTES:
            return None
        return self.rfile.read(length)


class ActivityHandler(_Handler):
    """The agent is the only client; no browser reaches this listener, so it
    carries none of the browser headers. GET is the only method it serves."""

    activity: Activity

    def do_GET(self) -> None:
        self._send(route(self.activity, self._path()[0]))

    def _not_allowed(self) -> None:
        self._send(Response(405, {**NO_STORE, "Allow": "GET"}))

    do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _not_allowed


def serve(
    handler: type[_Handler], host: str, port: int, *, poll_interval: float = 0.5, **attrs: object
) -> ThreadingHTTPServer:
    """Start a server for handler on its own thread; attrs become class
    attributes of a per-server handler subclass. poll_interval bounds how
    long shutdown() waits."""
    bound = type(handler.__name__, (handler,), attrs)
    server = ThreadingHTTPServer((host, port), bound)
    server.daemon_threads = True
    threading.Thread(
        target=server.serve_forever, args=(poll_interval,), name=f"{handler.__name__}:{port}", daemon=True
    ).start()
    return server


@dataclass
class Sidecar:
    session: KernelSession
    browser: Browser
    signer: Signer
    activity: Activity


def build(config: Config, clock: Callable[[], float] = time.time) -> Sidecar:
    key = load_or_create_key(config.state_dir)
    client = TokenClient(
        key=key,
        token_url=config.token_url,
        token_endpoint=config.token_endpoint,
        client_id=config.client_id,
        clock=clock,
        poster=make_urllib_poster(config.idp_ca_file),
    )
    session = KernelSession(client=client, owner_sub=config.owner_sub, state_dir=config.state_dir, clock=clock)
    login = LoginFlow(
        config=LoginConfig(
            auth_endpoint=config.auth_endpoint,
            client_id=config.client_id,
            scope=config.scope,
            redirect_uri=config.redirect_uri,
            tool_origin=config.tool_origin,
            key_thumbprint=key.thumbprint,
        ),
        client=client,
        session=session,
        clock=clock,
    )
    signer = Signer(key=key, session=session, gateway_domain=config.gateway_domain, clock=clock)
    activity = Activity(MarimoProbe(config.tool_port), clock)
    return Sidecar(session=session, browser=Browser(login, session), signer=signer, activity=activity)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s", stream=sys.stderr)
    config = Config.from_env(os.environ)
    sidecar = build(config)
    sidecar.session.load()
    refresher = Refresher(sidecar.session)
    refresher.start()
    poller = Poller(sidecar.activity)
    poller.start()
    servers = [
        serve(SignerHandler, "127.0.0.1", config.signer_port, signer=sidecar.signer),
        serve(BrowserHandler, "0.0.0.0", config.identity_port, browser=sidecar.browser),
        serve(ActivityHandler, "0.0.0.0", config.activity_port, activity=sidecar.activity),
    ]
    log.info(
        "serving on :%d, signer on 127.0.0.1:%d, activity on :%d",
        config.identity_port,
        config.signer_port,
        config.activity_port,
    )
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    stop.wait()
    refresher.stop()
    poller.stop()
    for server in servers:
        server.shutdown()


if __name__ == "__main__":
    main()
