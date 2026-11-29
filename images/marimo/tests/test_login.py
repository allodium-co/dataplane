from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from allodium_kernel.dpop import ProofKey
from allodium_kernel.login import STATE_CAP, STATE_TTL, LoginConfig, LoginFlow
from allodium_kernel.oauth import TokenClient, Tokens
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

    def start_popup(self) -> str:
        """The state of a sign-in started from the workspace's popup."""
        resp = self.flow.popup_login()
        assert resp.status == 302
        return auth_params(resp)["state"][0]

    def callback(self, **params: str) -> Response:
        return self.flow.callback({k: [v] for k, v in params.items()})


def assert_back_to_tool(resp: Response) -> None:
    """The callback ended by sending the browser to the tool's absolute
    origin, uncached and with nothing for the user to read on the way."""
    assert resp.status == 302
    # The empty fragment keeps a code that arrived in the request's fragment
    # from being carried over to the tool's origin.
    assert resp.headers["Location"] == ORIGIN + "/#"
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.body == b""


def assert_signed_out(h: Harness, state_dir: Path) -> None:
    assert h.session.access_token() is None
    assert h.session.tick() is None
    assert not (state_dir / "refresh_token").exists()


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
    assert_back_to_tool(resp)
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
    assert_back_to_tool(h.callback(state=state, code="c"))
    assert len(h.poster.calls) == 1


def test_state_expires(h: Harness, clock: Clock, tmp_path: Path) -> None:
    state = h.start()["state"][0]
    clock.advance(STATE_TTL + 1)
    assert_back_to_tool(h.callback(state=state, code="c"))
    assert h.poster.calls == []
    assert_signed_out(h, tmp_path)


@pytest.mark.parametrize(
    "query",
    [
        {"state": ["forged"], "code": ["c"]},
        {"code": ["c"]},
        {"state": [""], "code": ["c"]},
        {"state": ["a", "b"], "code": ["c"]},
    ],
)
def test_unknown_state(h: Harness, tmp_path: Path, query: dict[str, list[str]]) -> None:
    h.start()
    assert_back_to_tool(h.flow.callback(query))
    assert h.poster.calls == []
    assert_signed_out(h, tmp_path)


def test_pending_states_are_capped(h: Harness) -> None:
    first = h.start()["state"][0]
    for _ in range(STATE_CAP):
        h.start()
    assert_back_to_tool(h.callback(state=first, code="c"))
    assert h.poster.calls == []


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


@pytest.mark.parametrize("error", ["access_denied", "server_error", "temporarily_unavailable"])
def test_other_error_is_refused(h: Harness, tmp_path: Path, error: str) -> None:
    assert_back_to_tool(h.callback(state=h.start()["state"][0], error=error, code="c"))
    assert h.poster.calls == []
    assert_signed_out(h, tmp_path)


@pytest.mark.parametrize("query", [{}, {"code": [""]}, {"code": ["a", "b"]}])
def test_missing_code_is_refused(h: Harness, tmp_path: Path, query: dict[str, list[str]]) -> None:
    state = h.start()["state"][0]
    assert_back_to_tool(h.flow.callback({"state": [state], **query}))
    assert h.poster.calls == []
    assert_signed_out(h, tmp_path)


def test_sub_mismatch_discards_tokens(h: Harness, tmp_path: Path) -> None:
    h.poster.script.append(token_response(jwt(sub="someone-else"), refresh="theirs"))
    assert_back_to_tool(h.callback(state=h.start()["state"][0], code="pushed"))
    assert_signed_out(h, tmp_path)


def test_non_dpop_token_type_is_discarded(h: Harness, tmp_path: Path) -> None:
    h.poster.script.append(token_response(token_type="Bearer"))
    assert_back_to_tool(h.callback(state=h.start()["state"][0], code="c"))
    assert_signed_out(h, tmp_path)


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


def test_nonce_demanded_twice_fails(h: Harness, tmp_path: Path) -> None:
    h.poster.script += [error_response(400, "use_dpop_nonce", {"dpop-nonce": f"n-{i}"}) for i in range(2)]
    assert_back_to_tool(h.callback(state=h.start()["state"][0], code="c"))
    assert len(h.poster.calls) == 2
    assert_signed_out(h, tmp_path)


@pytest.mark.parametrize("error", ["invalid_grant", "invalid_client", "unauthorized_client"])
def test_redemption_refused(h: Harness, tmp_path: Path, error: str) -> None:
    h.poster.script.append(error_response(400, error))
    assert_back_to_tool(h.callback(state=h.start()["state"][0], code="old"))
    assert_signed_out(h, tmp_path)


@pytest.mark.parametrize(
    "step",
    [TimeoutError(), ConnectionRefusedError(), error_response(503, "temporarily_unavailable")],
)
def test_idp_unreachable_during_redemption(h: Harness, tmp_path: Path, step: object) -> None:
    h.poster.script.append(step)  # type: ignore[arg-type]
    assert_back_to_tool(h.callback(state=h.start()["state"][0], code="c"))
    assert_signed_out(h, tmp_path)


SIGNED_IN = b"The notebook is signed in. You can close this window."
NOT_SIGNED_IN = b"The notebook could not be signed in. Close this window and try again from the workspace."


def csp_directives(policy: str) -> dict[str, str]:
    return dict(d.strip().split(" ", 1) for d in policy.split(";"))


def inline_hash(body: bytes, tag: str) -> str:
    """The CSP hash-source of the one inline <tag> element in body."""
    (content,) = re.findall(rf"<{tag}>(.*?)</{tag}>".encode(), body, re.S)
    return "'sha256-" + base64.b64encode(hashlib.sha256(content).digest()).decode() + "'"


def assert_close_page(resp: Response, *, signed_in: bool, secrets: tuple[str, ...] = ()) -> None:
    """The sign-in ended on the static page that closes the popup: uncached,
    allowed to run exactly its own inline script and style, saying whether
    the kernel is signed in and carrying nothing bound to the sign-in."""
    assert resp.status == 200
    assert "Location" not in resp.headers
    assert resp.headers["Content-Type"] == "text/html; charset=utf-8"
    assert resp.headers["Cache-Control"] == "no-store"
    assert csp_directives(resp.headers["Content-Security-Policy"]) == {
        "default-src": "'none'",
        "script-src": inline_hash(resp.body, "script"),
        "style-src": inline_hash(resp.body, "style"),
        "base-uri": "'none'",
        "form-action": "'none'",
    }
    assert b"<script>window.close();</script>" in resp.body
    assert (SIGNED_IN in resp.body) is signed_in
    assert (NOT_SIGNED_IN in resp.body) is not signed_in
    for secret in secrets:
        assert secret.encode() not in resp.body


def test_popup_login_starts_the_same_silent_sign_in(h: Harness) -> None:
    login, popup = auth_params(h.flow.login()), auth_params(h.flow.popup_login())
    assert popup["prompt"] == ["none"]
    assert popup["dpop_jkt"] == [h.key.thumbprint]
    assert set(popup) == set(login)
    assert popup["state"] != login["state"]


def test_popup_sign_in_ends_on_the_close_page(h: Harness) -> None:
    state = h.start_popup()
    h.poster.script.append(token_response(refresh="rt-1"))
    resp = h.callback(state=state, code="the-code")
    assert_close_page(resp, signed_in=True, secrets=(state, "the-code", OWNER, "rt-1"))
    assert h.session.access_token() is not None


@pytest.mark.parametrize(
    ("steps", "query"),
    [
        pytest.param([], {"error": "access_denied", "code": "c"}, id="idp-refused"),
        pytest.param([], {}, id="no-code"),
        pytest.param([error_response(400, "invalid_grant")], {"code": "c"}, id="redemption-refused"),
        pytest.param([TimeoutError()], {"code": "c"}, id="redemption-failed"),
        pytest.param([token_response(jwt(sub="someone-else"))], {"code": "c"}, id="tokens-discarded"),
    ],
)
def test_failed_popup_sign_in_ends_on_the_close_page(
    h: Harness, tmp_path: Path, steps: list[object], query: dict[str, str]
) -> None:
    state = h.start_popup()
    h.poster.script += steps  # type: ignore[arg-type]
    assert_close_page(h.callback(state=state, **query), signed_in=False, secrets=(state,))
    assert_signed_out(h, tmp_path)


def test_close_page_reports_the_kernel_state_not_the_attempt(h: Harness, clock: Clock) -> None:
    assert h.session.sign_in(Tokens(jwt(), "DPoP", 300, "rt"), clock.now) is None
    assert_close_page(h.callback(state=h.start_popup(), error="access_denied"), signed_in=True)


def test_popup_reauthentication_keeps_the_close_ending(h: Harness) -> None:
    first = h.start_popup()
    resp = h.callback(state=first, error="login_required")
    assert resp.status == 302
    again = auth_params(resp)
    assert "prompt" not in again
    assert again["state"] != [first]
    h.poster.script.append(token_response())
    assert_close_page(h.callback(state=again["state"][0], code="c"), signed_in=True)


def test_login_reauthentication_keeps_the_tool_ending(h: Harness) -> None:
    resp = h.callback(state=h.start()["state"][0], error="login_required")
    h.poster.script.append(token_response())
    assert_back_to_tool(h.callback(state=auth_params(resp)["state"][0], code="c"))


def test_popup_and_login_endings_are_kept_per_state(h: Harness) -> None:
    popup, login = h.start_popup(), h.start()["state"][0]
    h.poster.script += [token_response(), token_response()]
    assert_back_to_tool(h.callback(state=login, code="c1"))
    assert_close_page(h.callback(state=popup, code="c2"), signed_in=True)


def test_unknown_or_expired_state_from_a_popup_goes_to_the_tool(h: Harness, clock: Clock) -> None:
    state = h.start_popup()
    assert_back_to_tool(h.callback(state="forged", code="c"))
    clock.advance(STATE_TTL + 1)
    assert_back_to_tool(h.callback(state=state, code="c"))
    assert h.poster.calls == []
