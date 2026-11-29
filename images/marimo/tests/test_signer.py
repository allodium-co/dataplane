from __future__ import annotations

import http.client
import json
import logging
import stat
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from allodium_kernel import identity
from allodium_kernel.dpop import access_token_hash
from allodium_kernel.oauth import Tokens
from allodium_kernel.responses import BROWSER_HEADERS, CLOSE_PAGE_CSP
from allodium_kernel.statefiles import load_or_create_key
from conftest import DOMAIN, OWNER, TOKEN_ENDPOINT, Clock, jwt, verify_proof

TOOL_ORIGIN = "https://t-s1.dp.test.example"

ENV = {
    "ALLODIUM_IDENTITY_PORT": "0",
    "ALLODIUM_SIGNER_PORT": "0",
    "ALLODIUM_ACTIVITY_PORT": "0",
    "ALLODIUM_TOOL_PORT": "9",
    "ALLODIUM_OWNER_SUB": OWNER,
    "ALLODIUM_TOOL_ORIGIN": TOOL_ORIGIN,
    "ALLODIUM_GATEWAY_DOMAIN": DOMAIN,
    "ALLODIUM_KERNEL_CLIENT_ID": "dataplane-kernel-ws1",
    "ALLODIUM_KERNEL_SCOPE": "dataplane",
    "ALLODIUM_KERNEL_REDIRECT_URI": "https://tools-callback.dp.test.example/s1",
    "ALLODIUM_IDP_AUTH_ENDPOINT": "https://idp.test.example/auth",
    "ALLODIUM_IDP_TOKEN_ENDPOINT": TOKEN_ENDPOINT,
    "ALLODIUM_IDP_TOKEN_URL": "http://127.0.0.1:9/token",
}


class Running:
    """The sidecar's two listeners on ephemeral loopback ports."""

    def __init__(self, tmp_path: Path, clock: Clock) -> None:
        self.config = identity.Config.from_env({**ENV, "ALLODIUM_IDENTITY_STATE_DIR": str(tmp_path)})
        self.sidecar = identity.build(self.config, clock)
        self.signer = identity.serve(
            identity.SignerHandler, "127.0.0.1", 0, poll_interval=0.01, signer=self.sidecar.signer
        )
        self.browser = identity.serve(
            identity.BrowserHandler, "127.0.0.1", 0, poll_interval=0.01, browser=self.sidecar.browser
        )

    def request(self, server: object, method: str, path: str, body: bytes | None = None) -> http.client.HTTPResponse:
        conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)  # type: ignore[attr-defined]
        conn.request(method, path, body=body, headers={"Content-Type": "application/json"} if body else {})
        resp = conn.getresponse()
        resp.body = resp.read()  # type: ignore[attr-defined]
        conn.close()
        return resp

    def sign(
        self, method: object = "GET", url: object = f"https://wh-x.{DOMAIN}/v1/statement"
    ) -> http.client.HTTPResponse:
        return self.request(self.signer, "POST", "/v1/sign", json.dumps({"method": method, "url": url}).encode())

    def sign_in(self, clock: Clock) -> str:
        access = jwt()
        assert self.sidecar.session.sign_in(Tokens(access, "DPoP", 300, "rt"), clock.now) is None
        return access

    def close(self) -> None:
        for server in (self.signer, self.browser):
            server.shutdown()
            server.server_close()


@pytest.fixture
def running(tmp_path: Path, clock: Clock) -> Iterator[Running]:
    r = Running(tmp_path, clock)
    yield r
    r.close()


def body(resp: http.client.HTTPResponse) -> dict[str, object]:
    return json.loads(resp.body)  # type: ignore[attr-defined]


def test_sign_returns_headers_bound_to_the_request(running: Running, clock: Clock) -> None:
    access = running.sign_in(clock)
    resp = running.sign("POST", f"https://wh-x.{DOMAIN}/v1/statement?ignored=1")
    assert resp.status == 200
    assert resp.getheader("Cache-Control") == "no-store"
    data = body(resp)
    assert data["authorization"] == f"DPoP {access}"
    header, claims = verify_proof(str(data["dpop"]))
    assert header["jwk"] == load_or_create_key(running.config.state_dir).jwk
    assert claims["htm"] == "POST"
    assert claims["htu"] == f"https://wh-x.{DOMAIN}/v1/statement"
    assert claims["ath"] == access_token_hash(access)
    assert claims["iat"] == int(clock.now)


def test_sign_without_session_is_401(running: Running) -> None:
    resp = running.sign()
    assert resp.status == 401
    assert body(resp)["error"] == "not_signed_in"


@pytest.mark.parametrize(
    ("method", "url"),
    [
        ("GET", f"http://wh-x.{DOMAIN}/v1/statement"),
        ("GET", "https://evil.example.com/v1/statement"),
        ("GET", f"https://wh-x.{DOMAIN}.evil.example/"),
        ("GET", f"https://evil{DOMAIN}/"),
        ("GET", f"https://{DOMAIN}/"),
        ("GET", f"https://user@wh-x.{DOMAIN}/"),
        ("GET", f"https://wh-x.{DOMAIN}:notaport/"),
        ("GET", "not a url"),
        ("GET", 7),
        ("GET POST", f"https://wh-x.{DOMAIN}/"),
        ("GET\r\nX: y", f"https://wh-x.{DOMAIN}/"),
        ("", f"https://wh-x.{DOMAIN}/"),
        (None, f"https://wh-x.{DOMAIN}/"),
    ],
)
def test_sign_rejects_bad_requests(running: Running, clock: Clock, method: object, url: object) -> None:
    running.sign_in(clock)
    resp = running.sign(method, url)
    assert resp.status == 400
    assert body(resp)["error"] == "bad_request"


@pytest.mark.parametrize("raw", [b"", b"[]", b"{not json", b"x" * 9000])
def test_sign_rejects_bad_bodies(running: Running, raw: bytes) -> None:
    assert running.request(running.signer, "POST", "/v1/sign", raw).status == 400


def test_sign_accepts_case_insensitive_host(running: Running, clock: Clock) -> None:
    running.sign_in(clock)
    assert running.sign("GET", f"https://WH-X.{DOMAIN.upper()}/").status == 200


def test_status_endpoint(running: Running, clock: Clock) -> None:
    assert body(running.request(running.signer, "GET", "/v1/status")) == {"signed_in": False, "expires_in": 0}
    running.sign_in(clock)
    assert body(running.request(running.signer, "GET", "/v1/status")) == {"signed_in": True, "expires_in": 300}


def test_signer_unknown_paths(running: Running) -> None:
    assert running.request(running.signer, "GET", "/v1/sign").status == 404
    assert running.request(running.signer, "POST", "/other", b"{}").status == 404


def test_browser_routes(running: Running) -> None:
    health = running.request(running.browser, "GET", "/_allodium/kernel/healthz")
    assert health.status == 200
    login = running.request(running.browser, "GET", "/_allodium/kernel/login")
    assert login.status == 302
    assert login.getheader("Location", "").startswith("https://idp.test.example/auth?")
    popup = running.request(running.browser, "GET", "/_allodium/kernel/popup-login")
    assert popup.status == 302
    assert popup.getheader("Location", "").startswith("https://idp.test.example/auth?")
    status = running.request(running.browser, "GET", "/_allodium/kernel/status")
    assert status.status == 200
    expired = running.request(running.browser, "GET", "/_allodium/kernel/callback?state=nope&code=c")
    assert expired.status == 302
    assert expired.getheader("Location") == TOOL_ORIGIN + "/#"
    missing = running.request(running.browser, "GET", "/_allodium/kernel/other")
    assert missing.status == 404
    for resp in (health, login, popup, status, expired, missing):
        assert resp.getheader("Cache-Control") == "no-store"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/_allodium/kernel/login"),
        ("GET", "/_allodium/kernel/popup-login"),
        ("GET", "/_allodium/kernel/status"),
        ("GET", "/_allodium/kernel/callback?state=nope&code=c"),
        ("GET", "/_allodium/kernel/callback?state=nope&error=access_denied"),
        ("GET", "/_allodium/kernel/healthz"),
        ("GET", "/_allodium/kernel/other"),
        # The server's own error page, which never reaches a handler method.
        ("POST", "/_allodium/kernel/callback"),
    ],
)
def test_browser_responses_refuse_framing_and_referrers(running: Running, method: str, path: str) -> None:
    resp = running.request(running.browser, method, path)
    assert BROWSER_HEADERS == {
        "Content-Security-Policy": "frame-ancestors 'none'",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Opener-Policy": "same-origin",
    }
    for name, value in BROWSER_HEADERS.items():
        assert resp.getheader(name) == value, name
        assert len(resp.headers.get_all(name) or []) == 1, name


def test_browser_status_says_only_whether_signed_in(running: Running, clock: Clock) -> None:
    def status() -> http.client.HTTPResponse:
        resp = running.request(running.browser, "GET", "/_allodium/kernel/status")
        assert resp.status == 200
        assert resp.getheader("Content-Type") == "application/json"
        assert resp.getheader("Cache-Control") == "no-store"
        for name, value in BROWSER_HEADERS.items():
            assert resp.getheader(name) == value, name
        return resp

    assert body(status()) == {"signed_in": False}
    access = running.sign_in(clock)
    resp = status()
    assert body(resp) == {"signed_in": True}
    assert set(body(resp)) == {"signed_in"}
    assert access.encode() not in resp.body  # type: ignore[attr-defined]
    clock.advance(301)
    assert body(status()) == {"signed_in": False}


def test_popup_sign_in_ends_on_the_close_page_through_the_handler(running: Running) -> None:
    login = running.request(running.browser, "GET", "/_allodium/kernel/popup-login")
    assert login.status == 302
    params = parse_qs(urlsplit(login.getheader("Location", "")).query)
    assert params["prompt"] == ["none"]
    # The token URL points at a closed loopback port, so redemption fails.
    resp = running.request(running.browser, "GET", f"/_allodium/kernel/callback?state={params['state'][0]}&code=c")
    assert resp.status == 200
    assert resp.getheader("Content-Type") == "text/html; charset=utf-8"
    assert resp.getheader("Cache-Control") == "no-store"
    assert b"could not be signed in" in resp.body  # type: ignore[attr-defined]
    # The page's own policy and the listener's frame-ancestors one both go
    # out, neither replacing the other.
    assert resp.headers.get_all("Content-Security-Policy") == [CLOSE_PAGE_CSP, "frame-ancestors 'none'"]
    for name, value in BROWSER_HEADERS.items():
        if name != "Content-Security-Policy":
            assert resp.getheader(name) == value, name
    assert body(running.request(running.browser, "GET", "/_allodium/kernel/status")) == {"signed_in": False}


def test_signer_needs_no_browser_headers(running: Running) -> None:
    resp = running.request(running.signer, "GET", "/v1/status")
    assert resp.getheader("Cache-Control") == "no-store"
    for name in BROWSER_HEADERS:
        assert resp.getheader(name) is None, name


def test_failed_callback_leaves_the_signer_signed_out(running: Running) -> None:
    login = running.request(running.browser, "GET", "/_allodium/kernel/login")
    state = parse_qs(urlsplit(login.getheader("Location", "")).query)["state"][0]
    # The token URL points at a closed loopback port, so redemption fails.
    for path in (
        "/_allodium/kernel/callback?state=forged&code=c",
        f"/_allodium/kernel/callback?state={state}&code=c",
    ):
        resp = running.request(running.browser, "GET", path)
        assert resp.status == 302
        assert resp.getheader("Location") == TOOL_ORIGIN + "/#"
    signed = running.sign()
    assert signed.status == 401
    assert body(signed)["error"] == "not_signed_in"
    assert body(running.request(running.signer, "GET", "/v1/status")) == {"signed_in": False, "expires_in": 0}


def test_logs_never_carry_the_query(running: Running, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        running.request(running.browser, "GET", "/_allodium/kernel/callback?state=SECRETSTATE&code=SECRETCODE")
    text = caplog.text
    assert "/_allodium/kernel/callback" in text
    assert "SECRET" not in text


def test_state_files_are_private(running: Running, clock: Clock) -> None:
    running.sign_in(clock)
    for name in ("key.pem", "refresh_token"):
        assert stat.S_IMODE((running.config.state_dir / name).stat().st_mode) == 0o600


def test_key_survives_a_restart(tmp_path: Path, clock: Clock) -> None:
    config = identity.Config.from_env({**ENV, "ALLODIUM_IDENTITY_STATE_DIR": str(tmp_path)})

    def login_jkt() -> str:
        location = identity.build(config, clock).browser.get(identity.KERNEL_PREFIX + "login", "").headers["Location"]
        return parse_qs(urlsplit(location).query)["dpop_jkt"][0]

    assert login_jkt() == login_jkt() == load_or_create_key(tmp_path).thumbprint


def test_config_requires_every_variable() -> None:
    with pytest.raises(SystemExit, match="ALLODIUM_OWNER_SUB"):
        identity.Config.from_env(
            {k: v for k, v in ENV.items() if k != "ALLODIUM_OWNER_SUB"} | {"ALLODIUM_IDENTITY_STATE_DIR": "/x"}
        )
