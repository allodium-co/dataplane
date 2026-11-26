from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from allodium_kernel.dpop import ProofKey
from allodium_kernel.oauth import HttpResponse, TokenClient
from allodium_kernel.session import BACKOFF_CAP, KernelSession, backoff_delay, refresh_delay
from allodium_kernel.signer import Signer
from conftest import (
    OWNER,
    TOKEN_ENDPOINT,
    TOKEN_URL,
    Clock,
    ScriptedPoster,
    error_response,
    jwt,
    token_response,
    verify_proof,
)


class Harness:
    def __init__(self, tmp_path: Path, clock: Clock, poster: ScriptedPoster, rand: float = 0.0) -> None:
        self.clock, self.poster, self.dir = clock, poster, tmp_path
        self.key = ProofKey.generate()
        client = TokenClient(
            key=self.key,
            token_url=TOKEN_URL,
            token_endpoint=TOKEN_ENDPOINT,
            client_id="dataplane-kernel-ws1",
            clock=clock,
            poster=poster,
        )
        self.session = KernelSession(client=client, owner_sub=OWNER, state_dir=tmp_path, clock=clock, rand=lambda: rand)
        self.signer = Signer(key=self.key, session=self.session, gateway_domain="dp.test.example", clock=clock)

    def sign_in(self, expires_in: int = 300, refresh: str = "rt-1") -> str:
        access = jwt(n=self.clock.now)
        tokens = TokenClient(
            key=self.key,
            token_url="",
            token_endpoint=TOKEN_ENDPOINT,
            client_id="c",
            clock=self.clock,
            poster=lambda *_: token_response(access, refresh=refresh, expires_in=expires_in),
        ).redeem("c", "v", "r")
        assert self.session.sign_in(tokens, self.clock.now) is None
        return access

    def sign(self) -> tuple[int, dict[str, object]]:
        resp = self.signer.sign(
            json.dumps({"method": "GET", "url": "https://wh-x.dp.test.example/v1/statement"}).encode()
        )
        return resp.status, json.loads(resp.body)

    @property
    def refresh_file(self) -> Path:
        return self.dir / "refresh_token"


@pytest.fixture
def h(tmp_path: Path, clock: Clock, poster: ScriptedPoster) -> Harness:
    return Harness(tmp_path, clock, poster)


@pytest.mark.parametrize(
    ("lifetime", "delay"),
    [(300, 200), (3600, 2400), (90, 60), (60, 30), (45, 15), (30, 10)],
)
def test_refresh_delay(lifetime: int, delay: float) -> None:
    assert refresh_delay(lifetime) == pytest.approx(delay)


def test_refresh_never_later_than_30s_before_expiry() -> None:
    for lifetime in range(45, 4000, 7):
        assert refresh_delay(lifetime) <= lifetime - 30


def test_refresh_at_two_thirds_of_lifetime(h: Harness) -> None:
    h.sign_in(expires_in=300)
    assert h.session.tick() == pytest.approx(200)
    h.clock.advance(199)
    assert h.session.tick() == pytest.approx(1)
    assert h.poster.calls == []

    h.clock.advance(1)
    h.poster.script.append(token_response(jwt(gen=2), refresh=None, expires_in=300))
    assert h.session.tick() == pytest.approx(200)
    call = h.poster.calls[0]
    assert call.url == TOKEN_URL
    assert call.form == {"grant_type": "refresh_token", "client_id": "dataplane-kernel-ws1", "refresh_token": "rt-1"}
    _, claims = verify_proof(call.headers["DPoP"])
    assert claims["htm"] == "POST" and claims["htu"] == TOKEN_ENDPOINT and "ath" not in claims
    # Without a rotated token in the answer, the current one stays.
    assert h.refresh_file.read_bytes() == b"rt-1"
    assert h.session.access_token() == jwt(gen=2)


def test_rotated_refresh_token_is_kept(h: Harness) -> None:
    h.sign_in()
    h.clock.advance(200)
    h.poster.script += [token_response(refresh="rt-2"), token_response(refresh="rt-3")]
    h.session.tick()
    assert h.refresh_file.read_bytes() == b"rt-2"
    h.clock.advance(200)
    h.session.tick()
    assert h.poster.calls[1].form["refresh_token"] == "rt-2"
    assert h.refresh_file.read_bytes() == b"rt-3"


def test_transient_failures_back_off_and_keep_signing(h: Harness) -> None:
    access = h.sign_in(expires_in=300)
    h.clock.advance(200)
    failures: list[HttpResponse | Exception] = [
        TimeoutError(),
        OSError("connection refused"),
        HttpResponse(503, {}, b"down"),
        HttpResponse(502, {}, b""),
        HttpResponse(200, {}, b"not json"),
        error_response(429, "slow_down"),
        TimeoutError(),
    ]
    h.poster.script += failures
    delays = []
    for _ in failures:
        delays.append(h.session.tick())
        status, body = h.sign()
        assert status == 200
        assert body["authorization"] == f"DPoP {access}"
        h.clock.advance(delays[-1])
    assert delays == pytest.approx([1, 2, 4, 8, 16, 30, 30])
    assert h.refresh_file.exists()

    # The next success resets the backoff and the schedule.
    h.poster.script.append(token_response(expires_in=300))
    assert h.session.tick() == pytest.approx(200)


def test_backoff_jitter_is_bounded() -> None:
    for failures in range(1, 12):
        step = min(BACKOFF_CAP, 2 ** (failures - 1))
        low, high = backoff_delay(failures, lambda: 1.0), backoff_delay(failures, lambda: 0.0)
        assert high == step
        assert 0.75 * step == pytest.approx(low)
        assert low <= backoff_delay(failures, lambda: 0.5) <= high <= BACKOFF_CAP


def test_retry_does_not_wait_before_firing(tmp_path: Path, clock: Clock, poster: ScriptedPoster) -> None:
    h = Harness(tmp_path, clock, poster, rand=1.0)
    h.sign_in()
    clock.advance(200)
    poster.script.append(TimeoutError())
    assert h.session.tick() == pytest.approx(0.75)
    # Not due yet: no request.
    clock.advance(0.5)
    assert h.session.tick() == pytest.approx(0.25)
    assert len(poster.calls) == 1


def test_after_expiry_sign_is_refused_immediately(h: Harness) -> None:
    h.sign_in(expires_in=300)
    h.clock.advance(200)
    h.poster.script += [TimeoutError()] * 10
    while h.clock.now < 1_700_000_000.0 + 300:
        h.clock.advance(h.session.tick() or 0)
    status, body = h.sign()
    assert status == 401
    assert body["error"] == "not_signed_in"
    assert "Reopen this notebook" in str(body["message"])
    # The refresh token survives transient failures; a later success recovers.
    h.poster.script[:] = [token_response()]
    h.session.tick()
    assert h.sign()[0] == 200


def test_invalid_grant_ends_the_session(h: Harness) -> None:
    h.sign_in()
    assert h.refresh_file.exists()
    h.clock.advance(200)
    h.poster.script.append(error_response(400, "invalid_grant"))
    assert h.session.tick() is None
    assert not h.refresh_file.exists()
    assert h.sign()[0] == 401
    # No more requests until the next sign-in.
    h.clock.advance(3600)
    assert h.session.tick() is None
    assert len(h.poster.calls) == 1
    assert h.session.status().signed_in is False


def test_other_client_errors_are_retried(h: Harness) -> None:
    h.sign_in()
    h.clock.advance(200)
    h.poster.script.append(error_response(400, "invalid_dpop_proof"))
    assert h.session.tick() == pytest.approx(1)
    assert h.refresh_file.exists()


def test_refreshed_token_for_another_user_ends_the_session(h: Harness) -> None:
    h.sign_in()
    h.clock.advance(200)
    h.poster.script.append(token_response(jwt(sub="intruder")))
    assert h.session.tick() is None
    assert h.session.access_token() is None
    assert not h.refresh_file.exists()


def test_saved_session_resumes_with_an_immediate_refresh(h: Harness, tmp_path: Path, clock: Clock) -> None:
    h.sign_in(refresh="saved")
    poster = ScriptedPoster([token_response(refresh="saved-2")])
    restarted = Harness(tmp_path, clock, poster)
    assert restarted.session.access_token() is None
    restarted.session.load()
    assert restarted.session.tick() == pytest.approx(200)
    assert poster.calls[0].form["refresh_token"] == "saved"
    assert restarted.sign()[0] == 200


def test_refresh_token_file_is_private(h: Harness) -> None:
    h.sign_in()
    assert stat.S_IMODE(h.refresh_file.stat().st_mode) == 0o600


def test_status(h: Harness) -> None:
    assert json.loads(h.signer.status().body) == {"signed_in": False, "expires_in": 0}
    h.sign_in(expires_in=300)
    h.clock.advance(100)
    assert json.loads(h.signer.status().body) == {"signed_in": True, "expires_in": 200}
