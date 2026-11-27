"""Signing the session's owner in: the authorization-code flow with PKCE and
a DPoP-bound code (dpop_jkt), started and finished on the identity host,
k-<sid>.<domain>. That host serves no user content, so script running on the
tool's own origin (t-<sid>) cannot read the authorization code.

The gateway admits only the session owner's browser to these paths, and the
callback keeps tokens only for the owner's sub, so a code pushed into the pod
by anyone else is discarded.

Every way a callback ends, other than the one interactive retry, sends the
browser back to the tool at its absolute origin: these paths are on another
host, so a relative redirect or an error page here would strand the user on a
host with nothing to show. A failed sign-in leaves the kernel signed out, and
the signer's not_signed_in answer tells the user to reopen from the workspace.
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
from allodium_kernel.responses import Response, redirect
from allodium_kernel.session import KernelSession

log = logging.getLogger(__name__)

# A sign-in that has not come back by then was abandoned; its state is useless.
STATE_TTL = 600.0
# Bounds memory against repeated /login requests; the oldest go first.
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
        # state -> (PKCE verifier, issued at), oldest first.
        self._pending: OrderedDict[str, tuple[str, float]] = OrderedDict()

    def login(self) -> Response:
        """Start a silent sign-in: the user already holds an IdP session from
        opening the workspace, so prompt=none usually comes straight back."""
        return redirect(self._authorization_url(silent=True))

    def callback(self, query: Mapping[str, Sequence[str]]) -> Response:
        verifier = self._take(_one(query, "state"))
        if verifier is None:
            log.warning("sign-in callback with an unknown or expired state")
            return self._to_tool()
        error = _one(query, "error")
        if error in REAUTH_ERRORS:
            return redirect(self._authorization_url(silent=False))
        if error is not None:
            log.warning("sign-in refused by the IdP")
            return self._to_tool()
        code = _one(query, "code")
        if code is None:
            log.warning("sign-in callback without a code")
            return self._to_tool()
        return self._redeem(code, verifier)

    def _redeem(self, code: str, verifier: str) -> Response:
        requested_at = self._clock()
        try:
            tokens = self._client.redeem(code, verifier, self._config.redirect_uri)
        except TokenRejected as err:
            log.warning("code redemption refused: %s", err.error)
            return self._to_tool()
        except TransientTokenError as err:
            log.warning("code redemption failed: %s", err)
            return self._to_tool()
        problem = self._session.sign_in(tokens, requested_at)
        if problem is not None:
            log.warning("tokens discarded: %s", problem)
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

    def _authorization_url(self, *, silent: bool) -> str:
        state, verifier = new_state(), new_verifier()
        self._remember(state, verifier)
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

    def _remember(self, state: str, verifier: str) -> None:
        with self._lock:
            self._expire()
            self._pending[state] = (verifier, self._clock())
            while len(self._pending) > STATE_CAP:
                self._pending.popitem(last=False)

    def _take(self, state: str | None) -> str | None:
        """The verifier for state, which is then forgotten: each state
        completes at most one sign-in."""
        if state is None:
            return None
        with self._lock:
            self._expire()
            entry = self._pending.pop(state, None)
        return entry[0] if entry else None

    def _expire(self) -> None:
        cutoff = self._clock() - STATE_TTL
        while self._pending and next(iter(self._pending.values()))[1] <= cutoff:
            self._pending.popitem(last=False)


def _one(query: Mapping[str, Sequence[str]], name: str) -> str | None:
    """The parameter's value when given exactly once and non-empty."""
    values = query.get(name, ())
    return values[0] if len(values) == 1 and values[0] else None
