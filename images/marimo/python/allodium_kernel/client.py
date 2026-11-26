"""What notebook code uses: a Trino connection to a warehouse behind the
gateway, as the notebook's owner, with no credentials in the notebook.

Each request asks the identity sidecar's loopback signer for its
Authorization and DPoP headers. The token is bound to the sidecar's key, so
it is useless outside this pod, and the kernel never holds the key or the
refresh token.
"""

from __future__ import annotations

import json
import os
import re
import socket
import urllib.error
import urllib.request
from collections.abc import Mapping

import requests
from requests.adapters import HTTPAdapter
from trino import dbapi as trino_dbapi
from urllib3.connection import HTTPSConnection
from urllib3.connectionpool import HTTPSConnectionPool
from urllib3.exceptions import ConnectTimeoutError, NewConnectionError
from urllib3.util.connection import create_connection

# The signer answers from memory; a slower answer means it is not there.
SIGNER_TIMEOUT = 3.0

NOT_SIGNED_IN = "The notebook kernel is not signed in. Reopen this notebook from the workspace to sign in again."

# Trino requires a user name; the gateway takes the identity from the token
# and does not pass this one on.
PLACEHOLDER_USER = "notebook"

# The warehouse host is wh-<id>, which must stay one DNS label (≤ 63).
_WAREHOUSE_ID = re.compile(r"[a-z0-9]([a-z0-9-]{0,58}[a-z0-9])?")
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class AllodiumError(Exception):
    """Base of the errors this package raises."""


class NotSignedIn(AllodiumError):
    """The identity sidecar holds no live token for the notebook's owner."""

    def __init__(self, message: str = NOT_SIGNED_IN) -> None:
        super().__init__(message)


class SignerUnavailable(AllodiumError):
    """The identity sidecar did not answer, or answered nonsense."""


class SignerAuth(requests.auth.AuthBase):
    """Sets Authorization and DPoP on every request from what the signer
    returns for that exact method and URL. A proof is single-use, so this
    runs per request, retries included."""

    def __init__(self, signer_url: str, timeout: float = SIGNER_TIMEOUT) -> None:
        self._sign_url = signer_url.rstrip("/") + "/v1/sign"
        self._timeout = timeout

    def __call__(self, request: requests.PreparedRequest) -> requests.PreparedRequest:
        headers = self.headers_for(str(request.method), str(request.url))
        request.headers["Authorization"] = headers["authorization"]
        request.headers["DPoP"] = headers["dpop"]
        return request

    def headers_for(self, method: str, url: str) -> dict[str, str]:
        body = json.dumps({"method": method, "url": url}).encode("utf-8")
        req = urllib.request.Request(
            self._sign_url, data=body, method="POST", headers={"Content-Type": "application/json"}
        )
        try:
            with _NO_PROXY.open(req, timeout=self._timeout) as resp:
                return _signed_headers(resp.read())
        except urllib.error.HTTPError as err:
            with err:
                raise _signer_refusal(err.code, err.read()) from None
        except (OSError, ValueError) as err:
            raise SignerUnavailable(
                f"The notebook kernel's identity service did not answer ({type(err).__name__}). "
                "Restart the notebook from the workspace if this persists."
            ) from err


def _signed_headers(body: bytes) -> dict[str, str]:
    data = json.loads(body)
    if not isinstance(data, dict) or not all(isinstance(data.get(k), str) for k in ("authorization", "dpop")):
        raise ValueError("signer response lacks authorization or dpop")
    return {"authorization": data["authorization"], "dpop": data["dpop"]}


def _signer_refusal(status: int, body: bytes) -> AllodiumError:
    if status == 401:
        return NotSignedIn()
    try:
        message = json.loads(body).get("message", "")
    except (ValueError, AttributeError):
        message = ""
    return SignerUnavailable(
        f"The notebook kernel's identity service refused the request (HTTP {status}). {message}".strip()
    )


def _under(host: str, suffix: str) -> bool:
    host = host.rstrip(".").lower()
    return host.endswith(suffix) and len(host) > len(suffix)


class GatewayHTTPSConnection(HTTPSConnection):
    """Dials the gateway's in-cluster address for hosts under the gateway
    domain, which usually do not resolve inside the cluster. urllib3 dials
    (_dns_host, port) in _new_conn but takes SNI and the certificate's
    hostname check from .host, so only the dial changes: TLS still verifies
    the warehouse's own name."""

    gateway_suffix: str = ""
    gateway_address: tuple[str, int] = ("", 0)

    def _new_conn(self) -> socket.socket:
        if not _under(self.host, self.gateway_suffix):
            return super()._new_conn()
        try:
            return create_connection(
                self.gateway_address,
                self.timeout,
                source_address=self.source_address,
                socket_options=self.socket_options,
            )
        except TimeoutError as err:
            raise ConnectTimeoutError(self, f"Connection to the gateway for {self.host} timed out") from err
        except OSError as err:
            raise NewConnectionError(self, f"Failed to connect to the gateway for {self.host}: {err}") from err


class GatewayAdapter(HTTPAdapter):
    """An HTTPAdapter whose HTTPS pools use GatewayHTTPSConnection."""

    def __init__(self, gateway_domain: str, gateway_address: tuple[str, int]) -> None:
        # init_poolmanager runs inside HTTPAdapter.__init__, so set this first.
        self._connection_cls = type(
            "BoundGatewayHTTPSConnection",
            (GatewayHTTPSConnection,),
            {"gateway_suffix": _suffix(gateway_domain), "gateway_address": gateway_address},
        )
        super().__init__()

    def init_poolmanager(self, *args: object, **kwargs: object) -> None:
        super().init_poolmanager(*args, **kwargs)  # type: ignore[arg-type]
        pool_cls = type("GatewayHTTPSConnectionPool", (HTTPSConnectionPool,), {"ConnectionCls": self._connection_cls})
        self.poolmanager.pool_classes_by_scheme = {**self.poolmanager.pool_classes_by_scheme, "https": pool_cls}


def _suffix(domain: str) -> str:
    return "." + domain.strip(".").lower()


def parse_address(address: str) -> tuple[str, int]:
    """host:port, the host optionally a bracketed IPv6 literal."""
    host, sep, port = address.rpartition(":")
    if not sep or not host or not port.isdigit():
        raise AllodiumError(f"ALLODIUM_GATEWAY_ADDRESS must be host:port, got {address!r}")
    return host.strip("[]"), int(port)


def gateway_session(
    gateway_domain: str,
    *,
    gateway_address: str | None = None,
    ca_file: str | None = None,
    auth: requests.auth.AuthBase | None = None,
) -> requests.Session:
    """A requests session for hosts under gateway_domain. Certificates are
    always verified: against ca_file when given, else the system roots."""
    session = requests.Session()
    # The environment must not redirect these requests: a proxy would bypass
    # the dial to the gateway, and REQUESTS_CA_BUNDLE would replace ca_file.
    session.trust_env = False
    session.verify = ca_file or True
    if gateway_address:
        session.mount("https://", GatewayAdapter(gateway_domain, parse_address(gateway_address)))
    session.auth = auth
    return session


def trino(warehouse_id: str, catalog: str | None = None, schema: str | None = None) -> trino_dbapi.Connection:
    """A DB-API connection to warehouse warehouse_id, as this notebook's
    owner. Hand it to a marimo SQL cell as its engine, or use cursor()."""
    return connect_trino(warehouse_id, catalog=catalog, schema=schema, env=os.environ)


def connect_trino(
    warehouse_id: str,
    *,
    catalog: str | None,
    schema: str | None,
    env: Mapping[str, str],
) -> trino_dbapi.Connection:
    if not isinstance(warehouse_id, str) or not _WAREHOUSE_ID.fullmatch(warehouse_id):
        raise ValueError(f"not a warehouse id: {warehouse_id!r}")
    signer_url, domain = env.get("ALLODIUM_KERNEL_SIGNER_URL"), env.get("ALLODIUM_GATEWAY_DOMAIN")
    if not signer_url or not domain:
        raise AllodiumError("This notebook's tool was started without kernel identity; it cannot query warehouses.")
    session = gateway_session(
        domain,
        gateway_address=env.get("ALLODIUM_GATEWAY_ADDRESS") or None,
        ca_file=env.get("ALLODIUM_GATEWAY_CA_FILE") or None,
        auth=SignerAuth(signer_url),
    )
    # trino uses http_session as given for every statement request, so its
    # auth and verify apply; auth=None keeps trino from adding its own.
    return trino_dbapi.connect(
        host=f"wh-{warehouse_id}.{domain.strip('.')}",
        port=443,
        http_scheme="https",
        user=PLACEHOLDER_USER,
        catalog=catalog,
        schema=schema,
        http_session=session,
    )
