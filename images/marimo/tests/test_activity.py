from __future__ import annotations

import http.client
import json
import logging
import socket
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from allodium_kernel import identity
from allodium_kernel.activity import (
    MAX_SESSIONS,
    MAX_SESSIONS_BYTES,
    MAX_STATUS_BYTES,
    Activity,
    MarimoProbe,
    Poller,
)
from conftest import Clock
from test_signer import ENV

# What leaks if the sidecar ever passes marimo's session list on.
FILENAME = "q3_layoffs_draft.py"
NOTEBOOK_PATH = "/home/marimo/notebooks/hr/q3_layoffs_draft.py"


def session_info(session_id: str) -> dict[str, object]:
    """One value of marimo 0.26.0's GET /api/sessions answer (SessionInfo in
    marimo/_server/api/endpoints/health.py)."""
    return {"session_id": session_id, "notebook_id": None, "filename": FILENAME, "path": NOTEBOOK_PATH}


@dataclass
class Canned:
    status: int
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class FakeMarimo:
    """marimo's two endpoints as 0.26.0 answers them: states maps a session
    id to its kernel state, and every id in it is listed by /api/sessions.
    canned replaces the answer for a path; requests records (path, session
    id header) for each request."""

    states: dict[str, str] = field(default_factory=dict)
    canned: dict[str, Canned] = field(default_factory=dict)
    requests: list[tuple[str, str | None]] = field(default_factory=list)

    def answer(self, path: str, session_id: str | None) -> Canned:
        self.requests.append((path, session_id))
        if path in self.canned:
            return self.canned[path]
        if path == "/api/sessions":
            return Canned(200, json.dumps({sid: session_info(sid) for sid in self.states}).encode())
        if path == "/api/kernel/status":
            if session_id not in self.states:
                return Canned(500, b"Invalid session id")
            return Canned(200, json.dumps({"state": self.states[session_id]}).encode())
        return Canned(404, b"")

    def status_requests(self) -> list[str | None]:
        return [sid for path, sid in self.requests if path == "/api/kernel/status"]


@pytest.fixture
def marimo() -> Iterator[tuple[FakeMarimo, int]]:
    fake = FakeMarimo()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            canned = fake.answer(self.path, self.headers.get("Marimo-Session-Id"))
            self.send_response(canned.status)
            for name, value in canned.headers.items():
                self.send_header(name, value)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(canned.body)))
            self.end_headers()
            self.wfile.write(canned.body)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    yield fake, server.server_address[1]
    server.shutdown()
    server.server_close()


@pytest.fixture
def fake(marimo: tuple[FakeMarimo, int]) -> FakeMarimo:
    return marimo[0]


@pytest.fixture
def probe(marimo: tuple[FakeMarimo, int]) -> MarimoProbe:
    return MarimoProbe(marimo[1], timeout=2.0)


@pytest.mark.parametrize(("state", "busy"), [("running", True), ("idle", False), ("stopped", False)])
def test_one_session(fake: FakeMarimo, probe: MarimoProbe, state: str, busy: bool) -> None:
    fake.states = {"s_abc123": state}
    assert probe() is busy
    assert fake.status_requests() == ["s_abc123"]


def test_no_sessions_is_idle(fake: FakeMarimo, probe: MarimoProbe) -> None:
    assert probe() is False
    assert fake.status_requests() == []


def test_any_running_session_is_busy(fake: FakeMarimo, probe: MarimoProbe) -> None:
    fake.states = {"s_a": "idle", "s_b": "stopped", "s_c": "running", "s_d": "idle"}
    assert probe() is True
    fake.states["s_c"] = "idle"
    assert probe() is False


def test_a_failing_session_does_not_hide_a_running_one(fake: FakeMarimo, probe: MarimoProbe) -> None:
    # s_gone is listed but closed before its status is asked.
    fake.states = {"s_live": "running"}
    fake.canned["/api/sessions"] = Canned(
        200, json.dumps({"s_gone": session_info("s_gone"), "s_live": session_info("s_live")}).encode()
    )
    assert probe() is True
    assert fake.status_requests() == ["s_gone", "s_live"]


def test_marimo_down_is_idle() -> None:
    # A port nothing listens on, as while marimo is still starting.
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert MarimoProbe(port, timeout=2.0)() is False


@pytest.mark.parametrize("status", [404, 500, 503, 204])
def test_sessions_error_is_idle(fake: FakeMarimo, probe: MarimoProbe, status: int) -> None:
    fake.states = {"s_a": "running"}
    fake.canned["/api/sessions"] = Canned(status, b"")
    assert probe() is False
    assert fake.status_requests() == []


def test_redirect_is_not_followed(fake: FakeMarimo, probe: MarimoProbe) -> None:
    fake.states = {"s_a": "running"}
    fake.canned["/api/sessions"] = Canned(302, b"", {"Location": "/moved/api/sessions"})
    fake.canned["/moved/api/sessions"] = Canned(200, json.dumps({"s_a": session_info("s_a")}).encode())
    assert probe() is False
    assert [path for path, _ in fake.requests] == ["/api/sessions"]


def test_redirected_status_is_not_followed(fake: FakeMarimo, probe: MarimoProbe) -> None:
    fake.states = {"s_a": "idle"}
    fake.canned["/api/kernel/status"] = Canned(307, b"", {"Location": "/elsewhere"})
    fake.canned["/elsewhere"] = Canned(200, b'{"state": "running"}')
    assert probe() is False
    assert "/elsewhere" not in [path for path, _ in fake.requests]


@pytest.mark.parametrize(
    ("path", "body"),
    [
        pytest.param("/api/sessions", b"not json", id="sessions-not-json"),
        pytest.param("/api/sessions", b'["s_a"]', id="sessions-not-object"),
        pytest.param("/api/sessions", b"\xff\xfe", id="sessions-not-utf8"),
        pytest.param("/api/sessions", b"[" * 50_000, id="sessions-too-deep"),
        # Valid JSON whose padding takes it over the cap: a reader that only
        # truncated would still parse it.
        pytest.param("/api/sessions", b'{"s_a": {}}' + b" " * MAX_SESSIONS_BYTES, id="sessions-oversized"),
        pytest.param("/api/kernel/status", b"running", id="status-not-json"),
        pytest.param("/api/kernel/status", b'"running"', id="status-not-object"),
        pytest.param("/api/kernel/status", b'{"state": ["running"]}', id="status-state-not-string"),
        pytest.param("/api/kernel/status", b'{"status": "running"}', id="status-wrong-key"),
        pytest.param("/api/kernel/status", b'{"state": "running"}' + b" " * MAX_STATUS_BYTES, id="status-oversized"),
    ],
)
def test_malformed_or_oversized_answer_is_idle(fake: FakeMarimo, probe: MarimoProbe, path: str, body: bytes) -> None:
    fake.states = {"s_a": "running"}
    fake.canned[path] = Canned(200, body)
    assert probe() is False


@pytest.mark.parametrize(
    "bad_id",
    ["s a", "s_a\r\nX-Injected: 1", "../s_a", "s_a;x", "s_é", "", "x" * 129],
)
def test_session_id_with_bad_characters_is_skipped(fake: FakeMarimo, probe: MarimoProbe, bad_id: str) -> None:
    fake.canned["/api/sessions"] = Canned(
        200, json.dumps({bad_id: session_info(bad_id), "s_ok": session_info("s_ok")}).encode()
    )
    fake.states = {bad_id: "running", "s_ok": "idle"}
    assert probe() is False
    assert fake.status_requests() == ["s_ok"]


def test_longest_session_id_is_asked(fake: FakeMarimo, probe: MarimoProbe) -> None:
    fake.states = {"x" * 128: "running"}
    assert probe() is True


def test_sessions_checked_per_poll_are_capped(fake: FakeMarimo, probe: MarimoProbe) -> None:
    fake.states = {f"s_{i:03d}": "idle" for i in range(MAX_SESSIONS + 8)}
    fake.states[f"s_{MAX_SESSIONS + 7:03d}"] = "running"
    assert probe() is False
    assert fake.status_requests() == [f"s_{i:03d}" for i in range(MAX_SESSIONS)]


def test_logs_carry_nothing_from_marimo(
    fake: FakeMarimo, probe: MarimoProbe, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    fake.states = {"s_zq81x": "running"}
    probe()
    fake.canned["/api/kernel/status"] = Canned(500, json.dumps({"detail": NOTEBOOK_PATH}).encode())
    probe()
    fake.canned["/api/sessions"] = Canned(200, b"{" + json.dumps(FILENAME).encode() + b": oops")
    probe()
    fake.canned["/api/sessions"] = Canned(500, json.dumps(session_info("s_zq81x")).encode())
    probe()
    assert "marimo not answering" in caplog.text
    for secret in (FILENAME, NOTEBOOK_PATH, "s_zq81x"):
        assert secret not in caplog.text


def test_a_lasting_failure_logs_once(probe: MarimoProbe, fake: FakeMarimo, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    fake.canned["/api/sessions"] = Canned(503, b"")
    for _ in range(3):
        probe()
    del fake.canned["/api/sessions"]
    probe()
    messages = [r.getMessage() for r in caplog.records]
    assert messages == ["marimo not answering: /api/sessions answered HTTP 503", "marimo answering"]


def test_last_busy_at_is_kept_after_the_cell_finishes(fake: FakeMarimo, probe: MarimoProbe, clock: Clock) -> None:
    activity = Activity(probe, clock)
    assert activity.snapshot() == {"busy": False, "last_busy_at": 0}

    fake.states = {"s_a": "running"}
    activity.poll()
    assert activity.snapshot() == {"busy": True, "last_busy_at": int(clock.now)}
    busy_at = int(clock.now)

    clock.advance(10.7)
    fake.states["s_a"] = "idle"
    activity.poll()
    assert activity.snapshot() == {"busy": False, "last_busy_at": busy_at}

    # marimo going away keeps it too.
    clock.advance(10)
    fake.canned["/api/sessions"] = Canned(500, b"")
    activity.poll()
    assert activity.snapshot() == {"busy": False, "last_busy_at": busy_at}


def test_last_busy_at_advances_while_busy(clock: Clock) -> None:
    activity = Activity(lambda: True, clock)
    activity.poll()
    clock.advance(10.5)
    activity.poll()
    assert activity.snapshot() == {"busy": True, "last_busy_at": int(clock.now)}


def test_poller_polls_until_stopped(clock: Clock) -> None:
    polled = threading.Event()
    calls: list[int] = []

    def probe() -> bool:
        calls.append(1)
        if len(calls) >= 3:
            polled.set()
        return len(calls) == 1

    activity = Activity(probe, clock)
    poller = Poller(activity, interval=0.01)
    poller.start()
    assert polled.wait(5)
    poller.stop()
    poller.join(5)
    assert not poller.is_alive()
    assert activity.snapshot() == {"busy": False, "last_busy_at": int(clock.now)}


def test_poller_survives_a_probe_error(clock: Clock, caplog: pytest.LogCaptureFixture) -> None:
    polled = threading.Event()
    calls: list[int] = []

    def probe() -> bool:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError(NOTEBOOK_PATH)
        polled.set()
        return True

    poller = Poller(Activity(probe, clock), interval=0.01)
    poller.start()
    assert polled.wait(5)
    poller.stop()
    poller.join(5)
    assert "activity poll failed: RuntimeError" in caplog.text
    assert NOTEBOOK_PATH not in caplog.text


class Served:
    """The sidecar's activity listener, reading the fake marimo."""

    def __init__(self, port: int, clock: Clock) -> None:
        self.activity = Activity(MarimoProbe(port, timeout=2.0), clock)
        self.server = identity.serve(
            identity.ActivityHandler, "127.0.0.1", 0, poll_interval=0.01, activity=self.activity
        )

    def request(self, method: str, path: str) -> tuple[http.client.HTTPResponse, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read()
        conn.close()
        return resp, body


@pytest.fixture
def served(marimo: tuple[FakeMarimo, int], clock: Clock) -> Iterator[Served]:
    s = Served(marimo[1], clock)
    yield s
    s.server.shutdown()
    s.server.server_close()


def test_served_body_is_only_busy_and_last_busy_at(fake: FakeMarimo, served: Served, clock: Clock) -> None:
    fake.states = {"s_abc123": "running", "s_def456": "idle"}
    served.activity.poll()
    resp, body = served.request("GET", "/v1/activity")
    assert resp.status == 200
    assert resp.getheader("Content-Type") == "application/json"
    assert resp.getheader("Cache-Control") == "no-store"
    assert json.loads(body) == {"busy": True, "last_busy_at": int(clock.now)}
    for secret in (FILENAME, NOTEBOOK_PATH, "s_abc123", "s_def456", "hr/"):
        assert secret.encode() not in body


def test_served_before_the_first_poll(served: Served) -> None:
    resp, body = served.request("GET", "/v1/activity")
    assert resp.status == 200
    assert json.loads(body) == {"busy": False, "last_busy_at": 0}


@pytest.mark.parametrize("path", ["/", "/v1/activity/", "/v1/status", "/api/sessions", "/healthz"])
def test_other_paths_are_not_found(served: Served, path: str) -> None:
    resp, _ = served.request("GET", path)
    assert resp.status == 404


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
def test_other_methods_are_refused(served: Served, method: str) -> None:
    resp, body = served.request(method, "/v1/activity")
    assert resp.status == 405
    assert resp.getheader("Allow") == "GET"
    assert body == b""


def test_served_logs_path_and_status_only(served: Served, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    served.request("GET", "/v1/activity?secret=SECRET")
    assert "GET /v1/activity 200" in caplog.text
    assert "SECRET" not in caplog.text


def test_config_reads_the_activity_and_tool_ports() -> None:
    config = identity.Config.from_env(
        {**ENV, "ALLODIUM_ACTIVITY_PORT": "8790", "ALLODIUM_TOOL_PORT": "2718", "ALLODIUM_IDENTITY_STATE_DIR": "/x"}
    )
    assert (config.activity_port, config.tool_port) == (8790, 2718)


@pytest.mark.parametrize("name", ["ALLODIUM_ACTIVITY_PORT", "ALLODIUM_TOOL_PORT"])
def test_config_requires_the_activity_and_tool_ports(name: str) -> None:
    with pytest.raises(SystemExit, match=name):
        identity.Config.from_env({k: v for k, v in ENV.items() if k != name} | {"ALLODIUM_IDENTITY_STATE_DIR": "/x"})
