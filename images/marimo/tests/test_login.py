from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from allodium_kernel.dpop import ProofKey
from allodium_kernel.login import EXPIRED, STATE_CAP, STATE_TTL, WRONG_USER, LoginConfig, LoginFlow
from allodium_kernel.oauth import TokenClient
from allodium_kernel.pkce import s256_challenge
from allodium_kernel.responses import Response
from allodium_kernel.session import KernelSession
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

AUTH = "https://idp.test.example/realms/r/protocol/openid-connect/auth"
REDIRECT = "https://tools-callback.dp.test.example/s1"
ORIGIN = "https://t-s1.dp.test.example"


class Harness:
    def __init__(self, tmp_path: Path, clock: Clock, poster: ScriptedPoster) -> None:
        self.key = ProofKey.generate()
        self.poster = poster
        client = TokenClient(
            key=self.key,
            token_url=TOKEN_URL,
            token_endpoint=TOKEN_ENDPOINT,
            client_id="dataplane-kernel-ws1",
            clock=clock,
            poster=poster,
        )
        self.session = KernelSession(client=client, owner_sub=OWNER, state_dir=tmp_path, clock=clock)
        self.flow = LoginFlow(
            config=LoginConfig(
                auth_endpoint=AUTH,
                client_id="dataplane-kernel-ws1",
                scope="dataplane",
                redirect_uri=REDIRECT,
                tool_origin=ORIGIN,
                key_thumbprint=self.key.thumbprint,
            ),
            client=client,
            session=self.session,
            clock=clock,
        )

    def start(self) -> dict[str, list[str]]:
        resp = self.flow.login()
        assert resp.status == 302
        return auth_params(resp)

    def callback(self, **params: str) -> Response:
        return self.flow.callback({k: [v] for k, v in params.items()})


def auth_params(resp: Response) -> dict[str, list[str]]:
    location = resp.headers["Location"]
    assert location.startswith(AUTH + "?")
    return parse_qs(urlsplit(location).query)


@pytest.fixture
def h(tmp_path: Path, clock: Clock, poster: ScriptedPoster) -> Harness:
    return Harness(tmp_path, clock, poster)


def test_login_redirect_parameters(h: Harness) -> None:
    resp = h.flow.login()
    assert resp.headers["Cache-Control"] == "no-store"
    params = auth_params(resp)
    assert {k: v[0] for k, v in params.items() if k not in ("state", "code_challenge")} == {
        "response_type": "code",
        "client_id": "dataplane-kernel-ws1",
        "scope": "dataplane",
        "redirect_uri": REDIRECT,
        "code_challenge_method": "S256",
        "dpop_jkt": h.key.thumbprint,
        "prompt": "none",
    }
    assert len(params["state"][0]) >= 32
    assert len(params["code_challenge"][0]) == 43


def test_callback_redeems_code_and_redirects_to_tool(h: Harness) -> None:
    params = h.start()
    h.poster.script.append(token_response(refresh="rt-1"))
    resp = h.callback(state=params["state"][0], code="the-code")
    assert resp.status == 302
    assert resp.headers["Location"] == ORIGIN + "/"
    assert resp.headers["Cache-Control"] == "no-store"
    assert h.session.access_token() is not None

    call = h.poster.calls[0]
    assert call.url == TOKEN_URL
    assert set(call.form) == {"grant_type", "code", "code_verifier", "redirect_uri", "client_id"}
    assert call.form["grant_type"] == "authorization_code"
    assert call.form["code"] == "the-code"
    assert call.form["redirect_uri"] == REDIRECT
    # The verifier sent is the one the challenge in the redirect was made from.
    assert s256_challenge(call.form["code_verifier"]) == params["code_challenge"][0]
    header, claims = verify_proof(call.headers["DPoP"])
    assert claims["htm"] == "POST"
    assert claims["htu"] == TOKEN_ENDPOINT
    assert "ath" not in claims
    assert header["jwk"] == h.key.jwk


def test_state_is_single_use(h: Harness) -> None:
    state = h.start()["state"][0]
    h.poster.script.append(token_response())
    assert h.callback(state=state, code="c").status == 302
    resp = h.callback(state=state, code="c")
    assert resp.status == 400
    assert resp.body.decode().strip() == EXPIRED
    assert len(h.poster.calls) == 1


def test_state_expires(h: Harness, clock: Clock) -> None:
    state = h.start()["state"][0]
    clock.advance(STATE_TTL + 1)
    resp = h.callback(state=state, code="c")
    assert resp.status == 400
    assert resp.body.decode().strip() == EXPIRED
    assert h.poster.calls == []


def test_unknown_state(h: Harness) -> None:
    h.start()
    assert h.callback(state="forged", code="c").status == 400
    assert h.flow.callback({"code": ["c"]}).status == 400


def test_pending_states_are_capped(h: Harness) -> None:
    first = h.start()["state"][0]
    for _ in range(STATE_CAP):
        h.start()
    assert h.callback(state=first, code="c").status == 400


@pytest.mark.parametrize("error", ["login_required", "interaction_required", "consent_required"])
def test_silent_failure_reauthenticates_with_prompt(h: Harness, error: str) -> None:
    first = h.start()
    resp = h.callback(state=first["state"][0], error=error)
    assert resp.status == 302
    again = auth_params(resp)
    assert "prompt" not in again
    assert again["state"] != first["state"]
    assert again["code_challenge"] != first["code_challenge"]
    assert again["dpop_jkt"] == [h.key.thumbprint]
    # The fresh state completes the sign-in.
    h.poster.script.append(token_response())
    assert h.callback(state=again["state"][0], code="c").status == 302


def test_other_error_is_refused(h: Harness) -> None:
    resp = h.callback(state=h.start()["state"][0], error="access_denied")
    assert resp.status == 400
    assert h.poster.calls == []


def test_sub_mismatch_discards_tokens(h: Harness, tmp_path: Path) -> None:
    h.poster.script.append(token_response(jwt(sub="someone-else"), refresh="theirs"))
    resp = h.callback(state=h.start()["state"][0], code="pushed")
    assert resp.status == 403
    assert resp.body.decode().strip() == WRONG_USER
    assert h.session.access_token() is None
    assert h.session.tick() is None
    assert not (tmp_path / "refresh_token").exists()


def test_non_dpop_token_type_is_discarded(h: Harness) -> None:
    h.poster.script.append(token_response(token_type="Bearer"))
    assert h.callback(state=h.start()["state"][0], code="c").status == 403
    assert h.session.access_token() is None


def test_token_type_is_case_insensitive(h: Harness) -> None:
    h.poster.script.append(token_response(token_type="dpop"))
    assert h.callback(state=h.start()["state"][0], code="c").status == 302


def test_use_dpop_nonce_retries_once_with_nonce(h: Harness) -> None:
    h.poster.script += [
        error_response(400, "use_dpop_nonce", {"dpop-nonce": "n-1"}),
        token_response(),
    ]
    assert h.callback(state=h.start()["state"][0], code="c").status == 302
    first, second = (verify_proof(c.headers["DPoP"])[1] for c in h.poster.calls)
    assert "nonce" not in first
    assert second["nonce"] == "n-1"
    assert first["jti"] != second["jti"]
    assert h.poster.calls[0].form == h.poster.calls[1].form


def test_nonce_is_remembered_for_later_requests(h: Harness) -> None:
    h.poster.script += [error_response(401, "use_dpop_nonce", {"dpop-nonce": "n-1"}), token_response()]
    h.callback(state=h.start()["state"][0], code="c")
    h.poster.script.append(token_response())
    h.callback(state=h.start()["state"][0], code="c2")
    assert verify_proof(h.poster.calls[2].headers["DPoP"])[1]["nonce"] == "n-1"


def test_nonce_demanded_twice_fails(h: Harness) -> None:
    h.poster.script += [error_response(400, "use_dpop_nonce", {"dpop-nonce": f"n-{i}"}) for i in range(2)]
    assert h.callback(state=h.start()["state"][0], code="c").status == 400
    assert len(h.poster.calls) == 2


def test_expired_code(h: Harness) -> None:
    h.poster.script.append(error_response(400, "invalid_grant"))
    resp = h.callback(state=h.start()["state"][0], code="old")
    assert resp.status == 400
    assert resp.body.decode().strip() == EXPIRED


def test_idp_unreachable_during_redemption(h: Harness) -> None:
    h.poster.script.append(TimeoutError())
    assert h.callback(state=h.start()["state"][0], code="c").status == 502
