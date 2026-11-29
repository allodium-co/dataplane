"""Whether the tool's kernel is running a cell, for the agent's idle check.

The agent stops a tool session that has sat idle too long, but never one
whose kernel is running a cell. This sidecar shares the tool container's
network namespace, so it asks marimo over loopback and publishes two facts on
its activity listener: whether a cell is running now, and the last time it
saw one running. Nothing else marimo says leaves this module: its session
list carries notebook filenames and paths, which are never logged, stored or
served. Only the list's keys, marimo's session ids, are used, and those only
to ask each session's kernel status.

The marimo API used here was read from marimo 0.26.0's source, the version
requirements.txt pins; re-verify it when marimo is bumped:

* ``GET /api/sessions`` answers a JSON object keyed by session id, whose
  values hold ``session_id``, ``notebook_id``, ``filename`` and ``path``.
* ``GET /api/kernel/status`` with a ``Marimo-Session-Id`` header answers
  ``{"state": "running" | "idle" | "stopped"}``; ``running`` means at least
  one cell is queued or running.

Both need marimo's edit permission, which the tool's ``--no-token`` start
grants every request.
"""

from __future__ import annotations

import http.client
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping

from allodium_kernel.responses import Response, json_response, text

log = logging.getLogger(__name__)

ACTIVITY_PATH = "/v1/activity"

SESSIONS_PATH = "/api/sessions"
STATUS_PATH = "/api/kernel/status"
SESSION_HEADER = "Marimo-Session-Id"
RUNNING = "running"

# marimo answers from loopback in milliseconds; a probe that waits longer is
# talking to a marimo that is starting or wedged, and the next poll retries.
PROBE_TIMEOUT = 2.0
# Generous for the dozen-odd sessions one user opens; anything larger is not
# the answer this module expects and is refused rather than parsed.
MAX_SESSIONS_BYTES = 64 * 1024
MAX_STATUS_BYTES = 4 * 1024
# At most this many sessions are asked per poll, so the poll stays bounded
# however many sessions marimo lists.
MAX_SESSIONS = 32
# marimo's ids are short and URL-safe. An id is checked before it goes into a
# request header, so nothing else marimo's answer holds can.
SESSION_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")

# The agent's idle timeout is minutes; a cell that runs for less than this can
# be missed, and the session looks idle as long as it did before the cell ran.
POLL_INTERVAL = 10.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """marimo on loopback never redirects. Following one would send a
    session id to wherever it pointed and read that server's answer as
    marimo's, so a redirect counts as a failed probe."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


# No proxy handler: marimo is on loopback, and a proxy from the environment
# must not see the session ids.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


class _ProbeFailed(Exception):
    """marimo gave no usable answer. reason names the request and the kind
    of failure, never anything from the answer's body."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class MarimoProbe:
    """Asks marimo whether any of its sessions is running a cell. Called by
    one poller thread at a time."""

    def __init__(self, port: int, *, host: str = "127.0.0.1", timeout: float = PROBE_TIMEOUT) -> None:
        self._base = f"http://{host}:{port}"
        self._timeout = timeout
        # The last failure logged, so a marimo that is down while it starts
        # logs once, not on every poll.
        self._problem: str | None = None

    def __call__(self) -> bool:
        """True when a session's kernel is running a cell. Any failure to
        list the sessions counts as not busy for this poll."""
        try:
            ids = self._session_ids()
        except _ProbeFailed as err:
            self._report(err.reason)
            return False
        self._report(None)
        return any(self._running(sid) for sid in ids)

    def _session_ids(self) -> list[str]:
        sessions = self._get_json(SESSIONS_PATH, {}, MAX_SESSIONS_BYTES)
        if not isinstance(sessions, dict):
            raise _ProbeFailed(f"{SESSIONS_PATH} answer is not an object")
        ids = [key for key in sessions if SESSION_ID.fullmatch(key)]
        return ids[:MAX_SESSIONS]

    def _running(self, session_id: str) -> bool:
        try:
            status = self._get_json(STATUS_PATH, {SESSION_HEADER: session_id}, MAX_STATUS_BYTES)
        except _ProbeFailed as err:
            # A session can close between the two requests; the others are
            # still asked.
            log.debug("kernel status not read: %s", err.reason)
            return False
        return isinstance(status, dict) and status.get("state") == RUNNING

    def _get_json(self, path: str, headers: Mapping[str, str], cap: int) -> object:
        request = urllib.request.Request(self._base + path, headers={**headers, "Accept": "application/json"})
        try:
            with _OPENER.open(request, timeout=self._timeout) as resp:
                status, body = resp.status, resp.read(cap + 1)
        except urllib.error.HTTPError as err:
            # Redirects land here too, refused by _NoRedirect.
            err.close()
            raise _ProbeFailed(f"{path} answered HTTP {err.code}") from None
        except (OSError, http.client.HTTPException) as err:
            raise _ProbeFailed(f"{path} unreachable ({type(err).__name__})") from None
        if status != 200:
            raise _ProbeFailed(f"{path} answered HTTP {status}")
        if len(body) > cap:
            raise _ProbeFailed(f"{path} answer is over {cap} bytes")
        try:
            return json.loads(body)
        except (ValueError, RecursionError):
            # The decoder's message can quote the body; only the kind is kept.
            raise _ProbeFailed(f"{path} answer is not JSON") from None

    def _report(self, problem: str | None) -> None:
        if problem == self._problem:
            return
        if problem is None:
            log.info("marimo answering")
        else:
            log.warning("marimo not answering: %s", problem)
        self._problem = problem


class Activity:
    """What the activity listener serves: whether a cell is running now and
    when one was last seen running, in unix seconds, 0 for never."""

    def __init__(self, probe: Callable[[], bool], clock: Callable[[], float] = time.time) -> None:
        self._probe = probe
        self._clock = clock
        self._lock = threading.Lock()
        self._busy = False
        self._last_busy_at = 0

    def poll(self) -> None:
        busy = self._probe()
        # Read after the probe answered, so last_busy_at errs late: a session
        # looks idle for a little less, never more, than it was.
        now = int(self._clock())
        with self._lock:
            self._busy = busy
            if busy:
                self._last_busy_at = now

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {"busy": self._busy, "last_busy_at": self._last_busy_at}


def route(activity: Activity, path: str) -> Response:
    """The activity listener's one GET route."""
    if path == ACTIVITY_PATH:
        return json_response(200, activity.snapshot())
    return text(404, "not found")


class Poller(threading.Thread):
    """Runs Activity.poll every interval for as long as the sidecar lives."""

    def __init__(self, activity: Activity, interval: float = POLL_INTERVAL) -> None:
        super().__init__(name="activity-poller", daemon=True)
        self._activity = activity
        self._interval = interval
        self._event = threading.Event()
        self._stopped = False

    def run(self) -> None:
        while not self._stopped:
            try:
                self._activity.poll()
            except Exception as err:
                # Only the type: an unexpected error's message could carry
                # part of marimo's answer.
                log.warning("activity poll failed: %s", type(err).__name__)
            self._event.wait(self._interval)

    def stop(self) -> None:
        self._stopped = True
        self._event.set()
