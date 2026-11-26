"""The signed-in user's tokens and the refresher that keeps them fresh.

Everything here sits behind one lock, never held across a network call: the
signer reads the access token on every kernel request and must answer at once,
even while a refresh is waiting on the IdP.
"""

from __future__ import annotations

import logging
import random
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from allodium_kernel.oauth import TokenClient, TokenRejected, Tokens, TransientTokenError, token_subject
from allodium_kernel.statefiles import REFRESH_TOKEN_FILE, read_private, remove_private, write_private

log = logging.getLogger(__name__)

# Renew at two thirds of the token's lifetime, and at least this long before
# it expires, so a slow or failing IdP still leaves room for retries.
REFRESH_FRACTION = 2 / 3
REFRESH_MARGIN = 30.0
BACKOFF_FIRST = 1.0
BACKOFF_CAP = 30.0
# Each retry waits between (1 - BACKOFF_JITTER) and 1 times its backoff step,
# so sidecars that failed together do not retry together.
BACKOFF_JITTER = 0.25

INVALID_GRANT = "invalid_grant"


def refresh_delay(lifetime: float) -> float:
    """Seconds after issue to renew a token valid for lifetime seconds. A
    lifetime under 45 s cannot keep the 30 s margin; renewing at a third of
    it then still waits a little instead of refreshing in a tight loop."""
    return max(lifetime / 3, min(lifetime * REFRESH_FRACTION, lifetime - REFRESH_MARGIN))


def backoff_delay(failures: int, rand: Callable[[], float]) -> float:
    """The wait before retry number failures (1-based): 1 s doubling, capped
    at 30 s, shortened by up to BACKOFF_JITTER of itself."""
    step = min(BACKOFF_CAP, BACKOFF_FIRST * 2 ** (failures - 1))
    return step * (1 - BACKOFF_JITTER * rand())


@dataclass(frozen=True)
class Status:
    signed_in: bool
    expires_in: int


class KernelSession:
    """The owner's tokens. Only tokens of DPoP type whose sub is the owner's
    are ever kept, whether they come from a sign-in or a refresh."""

    def __init__(
        self,
        *,
        client: TokenClient,
        owner_sub: str,
        state_dir: Path,
        clock: Callable[[], float],
        rand: Callable[[], float] = random.random,
    ) -> None:
        self._client = client
        self._owner_sub = owner_sub
        self._refresh_path = state_dir / REFRESH_TOKEN_FILE
        self._clock = clock
        self._rand = rand
        self._lock = threading.Lock()
        self._wake: Callable[[], None] = lambda: None
        self._access: str | None = None
        self._expires_at = 0.0
        self._refresh: str | None = None
        self._next_at = 0.0
        self._failures = 0
        # Bumped by every sign-in and sign-out, so a refresh that was in
        # flight meanwhile cannot overwrite the newer state.
        self._generation = 0

    def on_change(self, wake: Callable[[], None]) -> None:
        """wake is called when a sign-in gives the refresher new work."""
        self._wake = wake

    def load(self) -> None:
        """Resume a session a previous run of the sidecar saved: refresh at
        once, which also obtains an access token."""
        saved = read_private(self._refresh_path)
        if not saved:
            return
        with self._lock:
            self._refresh = saved.decode("ascii")
            self._next_at = self._clock()
        log.info("resuming the saved session")

    def sign_in(self, tokens: Tokens, requested_at: float) -> str | None:
        """Keep tokens from a code redemption. Returns why they were refused,
        or None when they were kept."""
        problem = self._check(tokens)
        if problem is not None:
            return problem
        with self._lock:
            self._generation += 1
            self._install(tokens, requested_at)
        log.info("signed in")
        self._wake()
        return None

    def access_token(self) -> str | None:
        """The access token if it has not expired yet. Never blocks on I/O."""
        with self._lock:
            if self._access is not None and self._clock() < self._expires_at:
                return self._access
            return None

    def status(self) -> Status:
        with self._lock:
            remaining = self._expires_at - self._clock() if self._access is not None else 0.0
        return Status(remaining > 0, max(0, int(remaining)))

    def tick(self) -> float | None:
        """Refresh if one is due. Returns seconds until the next refresh, or
        None when there is no refresh token and only a sign-in can help."""
        with self._lock:
            if self._refresh is None:
                return None
            now = self._clock()
            if now < self._next_at:
                return self._next_at - now
            refresh_token, generation = self._refresh, self._generation
        return self._refresh_with(refresh_token, generation, now)

    def _refresh_with(self, refresh_token: str, generation: int, requested_at: float) -> float | None:
        try:
            tokens = self._client.refresh(refresh_token)
        except TokenRejected as err:
            if err.error == INVALID_GRANT:
                return self._end(generation, "the IdP ended the session")
            return self._retry(generation, err.error)
        except TransientTokenError as err:
            return self._retry(generation, str(err))
        problem = self._check(tokens)
        if problem is not None:
            return self._end(generation, f"refreshed tokens refused: {problem}")
        with self._lock:
            if generation != self._generation:
                return 0.0
            self._install(tokens, requested_at)
            delay = self._next_at - requested_at
        log.info("refreshed; next refresh in %.0fs", delay)
        return delay

    def _retry(self, generation: int, reason: str) -> float:
        with self._lock:
            if generation != self._generation:
                return 0.0
            self._failures += 1
            delay = backoff_delay(self._failures, self._rand)
            self._next_at = self._clock() + delay
        log.warning("refresh failed (%s); retrying in %.1fs", reason, delay)
        return delay

    def _end(self, generation: int, reason: str) -> None:
        """Forget the session. The access token goes too: the IdP has said
        the session is over, so nothing more should be signed with it."""
        with self._lock:
            if generation != self._generation:
                return None
            self._generation += 1
            self._access, self._expires_at, self._refresh, self._failures = None, 0.0, None, 0
            remove_private(self._refresh_path)
        log.warning("signed out: %s", reason)
        return None

    def _install(self, tokens: Tokens, requested_at: float) -> None:
        """Store tokens; the caller holds the lock. Times count from when the
        request was sent, so a slow answer only makes them conservative."""
        self._access = tokens.access_token
        self._expires_at = requested_at + tokens.expires_in
        self._next_at = requested_at + refresh_delay(tokens.expires_in)
        self._failures = 0
        # An IdP that does not rotate refresh tokens omits the field; the
        # current one stays valid then.
        if tokens.refresh_token is not None and tokens.refresh_token != self._refresh:
            self._refresh = tokens.refresh_token
            write_private(self._refresh_path, tokens.refresh_token.encode("ascii"))

    def _check(self, tokens: Tokens) -> str | None:
        if tokens.token_type.lower() != "dpop":
            return "the token is not DPoP-bound"
        if token_subject(tokens.access_token) != self._owner_sub:
            return "the token belongs to another user"
        return None


class Refresher(threading.Thread):
    """Runs KernelSession.tick for as long as the sidecar lives."""

    # After an unexpected error, wait this long rather than spin.
    ERROR_PAUSE = BACKOFF_CAP

    def __init__(self, session: KernelSession) -> None:
        super().__init__(name="refresher", daemon=True)
        self._session = session
        self._event = threading.Event()
        self._stopped = False
        session.on_change(self._event.set)

    def run(self) -> None:
        while not self._stopped:
            # Cleared before the tick, so a sign-in during it still wakes the wait.
            self._event.clear()
            try:
                delay = self._session.tick()
            except Exception:
                log.exception("refresher error")
                delay = self.ERROR_PAUSE
            self._event.wait(delay)

    def stop(self) -> None:
        self._stopped = True
        self._event.set()
