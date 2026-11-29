"""Signing the session's owner in: the authorization-code flow with PKCE and
a DPoP-bound code (dpop_jkt), started and finished on the identity host,
k-<sid>.<domain>. That host serves no user content, so script running on the
tool's own origin (t-<sid>) cannot read the authorization code.

The gateway admits only the session owner's browser to these paths, and the
callback keeps tokens only for the owner's sub, so a code pushed into the pod
by anyone else is discarded.

A sign-in starts one of two ways, and the flow remembers which per state:

* /login, chained from the tool host. Every way its callback ends, other
  than the one interactive retry, sends the browser back to the tool at its
  absolute origin: these paths are on another host, so a relative redirect or
  an error page here would strand the user on a host with nothing to show.
* /popup-login, in a top-level popup the workspace opens when it frames the
  tool. Every way its callback ends, other than the one interactive retry,
  renders the close page: going to the tool would load a second session of it
  in the popup. The workspace cannot watch the popup, so it reads the outcome
  from /status.

A failed sign-in keeps no tokens; a kernel left signed out gets the signer's
not_signed_in answer, which tells the user to reopen from the workspace.
"""

from __future__ import annotations

import logging
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlencode

from allodium_kernel.oauth import TokenClient, TokenRejected, TransientTokenError
from allodium_kernel.pkce import new_state, new_verifier, s256_challenge
from allodium_kernel.responses import Response, close_page, redirect
from allodium_kernel.session import KernelSession

log = logging.getLogger(__name__)

# A sign-in that has not come back by then was abandoned; its state is useless.
STATE_TTL = 600.0
# Bounds memory against repeated /login and /popup-login requests; the oldest
# go first.
STATE_CAP = 16

# Errors meaning the silent (prompt=none) attempt needs the user: retried
# once with the IdP's own sign-in page.
REAUTH_ERRORS = frozenset({"login_required", "interaction_required", "consent_required"})


@dataclass(frozen=True)
class LoginConfig:
    auth_endpoint: str
    client_id: str
    scope: str
    redirect_uri: str
    tool_origin: str
    key_thumbprint: str


@dataclass(frozen=True)
class _Pending:
    verifier: str
    issued_at: float
    # Whether the sign-in ends on the close page rather than the tool.
    popup: bool


class LoginFlow:
    def __init__(
        self,
        *,
        config: LoginConfig,
        client: TokenClient,
        session: KernelSession,
        clock: Callable[[], float],
    ) -> None:
        self._config = config
        self._client = client
        self._session = session
        self._clock = clock
        self._lock = threading.Lock()
        # state -> its pending sign-in, oldest first.
        self._pending: OrderedDict[str, _Pending] = OrderedDict()

    def login(self) -> Response:
        """Start a silent sign-in that ends on the tool: the user already
        holds an IdP session from opening the workspace, so prompt=none
        usually comes straight back."""
        return redirect(self._authorization_url(silent=True, popup=False))

    def popup_login(self) -> Response:
        """Start the same silent sign-in, ending on the close page."""
        return redirect(self._authorization_url(silent=True, popup=True))

    def callback(self, query: Mapping[str, Sequence[str]]) -> Response:
        pending = self._take(_one(query, "state"))
        if pending is None:
            # Without its state there is no telling whether the sign-in began
            # in a popup, so it ends the way /login does, on the tool; the
            # kernel stays signed out either way.
            log.warning("sign-in callback with an unknown or expired state")
            return self._to_tool()
        error = _one(query, "error")
        if error in REAUTH_ERRORS:
            return redirect(self._authorization_url(silent=False, popup=pending.popup))
        if error is not None:
            log.warning("sign-in refused by the IdP")
            return self._end(pending)
        code = _one(query, "code")
        if code is None:
            log.warning("sign-in callback without a code")
            return self._end(pending)
        return self._redeem(code, pending)

    def _redeem(self, code: str, pending: _Pending) -> Response:
        requested_at = self._clock()
        try:
            tokens = self._client.redeem(code, pending.verifier, self._config.redirect_uri)
        except TokenRejected as err:
            log.warning("code redemption refused: %s", err.error)
            return self._end(pending)
        except TransientTokenError as err:
            log.warning("code redemption failed: %s", err)
            return self._end(pending)
        problem = self._session.sign_in(tokens, requested_at)
        if problem is not None:
            log.warning("tokens discarded: %s", problem)
        return self._end(pending)

    def _end(self, pending: _Pending) -> Response:
        """Where a sign-in that came back ends, whatever its outcome. The
        close page says what the kernel's state now is, not which way the
        attempt went: a failed attempt leaves an earlier sign-in in place."""
        if pending.popup:
            return close_page(self._session.status().signed_in)
        return self._to_tool()

    def _to_tool(self) -> Response:
        """Back to the tool, signed in or not. Absolute, because the callback
        is on the identity host and not the tool's.

        The Location ends in an empty fragment. A redirect whose Location has
        no fragment inherits the request's, and a flow started with
        response_mode=fragment brings its authorization code in the fragment:
        without one of our own, a code from a flow that script on the tool's
        origin started would land in that origin's location.hash."""
        return redirect(self._config.tool_origin.rstrip("/") + "/#")

    def _authorization_url(self, *, silent: bool, popup: bool) -> str:
        state, verifier = new_state(), new_verifier()
        self._remember(state, verifier, popup)
        c = self._config
        params = {
            "response_type": "code",
            "client_id": c.client_id,
            "scope": c.scope,
            "redirect_uri": c.redirect_uri,
            "state": state,
            "code_challenge": s256_challenge(verifier),
            "code_challenge_method": "S256",
            # Binds the code to this pod's key (RFC 9449 §10): only a token
            # request signed with it can redeem the code.
            "dpop_jkt": c.key_thumbprint,
        }
        if silent:
            params["prompt"] = "none"
        separator = "&" if "?" in c.auth_endpoint else "?"
        return c.auth_endpoint + separator + urlencode(params)

    def _remember(self, state: str, verifier: str, popup: bool) -> None:
        with self._lock:
            self._expire()
            self._pending[state] = _Pending(verifier, self._clock(), popup)
            while len(self._pending) > STATE_CAP:
                self._pending.popitem(last=False)

    def _take(self, state: str | None) -> _Pending | None:
        """The pending sign-in for state, which is then forgotten: each state
        completes at most one sign-in."""
        if state is None:
            return None
        with self._lock:
            self._expire()
            return self._pending.pop(state, None)

    def _expire(self) -> None:
        cutoff = self._clock() - STATE_TTL
        while self._pending and next(iter(self._pending.values())).issued_at <= cutoff:
            self._pending.popitem(last=False)


def _one(query: Mapping[str, Sequence[str]], name: str) -> str | None:
    """The parameter's value when given exactly once and non-empty."""
    values = query.get(name, ())
    return values[0] if len(values) == 1 and values[0] else None
