from __future__ import annotations

import datetime
import json
import socket
import ssl
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import allodium
import pytest
import requests
from allodium_kernel.client import NOT_SIGNED_IN, SignerAuth, connect_trino, gateway_session, parse_address
from conftest import DOMAIN
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

WAREHOUSE_HOST = f"wh-x.{DOMAIN}"


# --- fakes -----------------------------------------------------------------


@dataclass
class Recorder:
    requests: list[tuple[str, str, dict[str, str], bytes]] = field(default_factory=list)


def start_server(
    handle: Callable[[BaseHTTPRequestHandler, bytes], tuple[int, dict[str, str], bytes]],
    recorder: Recorder,
    context: ssl.SSLContext | None = None,
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _serve(self) -> None:
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b""
            recorder.requests.append((self.command, self.path, dict(self.headers), raw))
            status, headers, out = handle(self, raw)
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        do_GET = do_POST = do_DELETE = _serve  # noqa: N815

        def log_message(self, *args: object) -> None:
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    if context is not None:
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    return server


def stop(server: ThreadingHTTPServer) -> None:
    server.shutdown()
    server.server_close()


def json_reply(status: int, value: object) -> tuple[int, dict[str, str], bytes]:
    return status, {"Content-Type": "application/json"}, json.dumps(value).encode()


@pytest.fixture
def signer() -> Iterator[tuple[str, Recorder, list[tuple[int, object]]]]:
    """A fake loopback signer answering from a list (the last answer repeats)."""
    recorder = Recorder()
    answers: list[tuple[int, object]] = [(200, {"authorization": "DPoP tok", "dpop": "proof"})]

    def handle(_: BaseHTTPRequestHandler, raw: bytes) -> tuple[int, dict[str, str], bytes]:
        status, value = answers[0] if len(answers) == 1 else answers.pop(0)
        return json_reply(status, value)

    server = start_server(handle, recorder)
    yield f"http://127.0.0.1:{server.server_address[1]}", recorder, answers
    stop(server)


# --- TLS material ------------------------------------------------------------


@dataclass
class Pki:
    ca_file: Path
    context: ssl.SSLContext
    sni: list[str | None]


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_pki(tmp_path: Path, dns_name: str) -> Pki:
    now = datetime.datetime.now(datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(_name("test gateway ca"))
        .issuer_name(_name("test gateway ca"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(_name(dns_name))
        .issuer_name(ca.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    ca_file = tmp_path / "ca.crt"
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    chain, key = tmp_path / "leaf.crt", tmp_path / "leaf.key"
    chain.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(chain, key)
    sni: list[str | None] = []
    context.sni_callback = lambda _sock, name, _ctx: sni.append(name)  # type: ignore[assignment]
    return Pki(ca_file, context, sni)


@pytest.fixture
def pki(tmp_path: Path) -> Pki:
    return make_pki(tmp_path, WAREHOUSE_HOST)


# --- SignerAuth ----------------------------------------------------------------


def test_auth_sets_both_headers_for_the_exact_request(signer: tuple[str, Recorder, list]) -> None:
    url, recorder, _ = signer
    prepared = requests.Request("POST", f"https://{WAREHOUSE_HOST}/v1/statement?x=1").prepare()
    SignerAuth(url)(prepared)
    assert prepared.headers["Authorization"] == "DPoP tok"
    assert prepared.headers["DPoP"] == "proof"
    method, path, _, raw = recorder.requests[0]
    assert (method, path) == ("POST", "/v1/sign")
    assert json.loads(raw) == {"method": "POST", "url": f"https://{WAREHOUSE_HOST}/v1/statement?x=1"}


def test_not_signed_in(signer: tuple[str, Recorder, list]) -> None:
    url, _, answers = signer
    answers[:] = [(401, {"error": "not_signed_in", "message": "..."})]
    with pytest.raises(allodium.NotSignedIn, match="Reopen this notebook from the workspace"):
        SignerAuth(url).headers_for("GET", f"https://{WAREHOUSE_HOST}/")
    assert str(allodium.NotSignedIn()) == NOT_SIGNED_IN


def test_signer_refusal_is_a_clear_error(signer: tuple[str, Recorder, list]) -> None:
    url, _, answers = signer
    answers[:] = [(400, {"error": "bad_request", "message": "url must be https"})]
    with pytest.raises(allodium.SignerUnavailable, match=r"HTTP 400.*url must be https"):
        SignerAuth(url).headers_for("GET", "http://x/")


def test_signer_garbage_is_a_clear_error(signer: tuple[str, Recorder, list]) -> None:
    url, _, answers = signer
    answers[:] = [(200, {"authorization": "DPoP tok"})]
    with pytest.raises(allodium.SignerUnavailable):
        SignerAuth(url).headers_for("GET", f"https://{WAREHOUSE_HOST}/")


def test_signer_not_listening() -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    with pytest.raises(allodium.SignerUnavailable, match="did not answer"):
        SignerAuth(f"http://127.0.0.1:{port}").headers_for("GET", f"https://{WAREHOUSE_HOST}/")


def test_signer_that_never_answers_times_out() -> None:
    # Listening but never accepting: the connect succeeds, the answer never comes.
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        started = time.monotonic()
        with pytest.raises(allodium.SignerUnavailable, match="did not answer"):
            SignerAuth(f"http://127.0.0.1:{s.getsockname()[1]}", timeout=0.5).headers_for("GET", "https://x/")
        assert time.monotonic() - started < 3


# --- dialing the gateway ---------------------------------------------------------


@pytest.fixture
def gateway(pki: Pki) -> Iterator[tuple[ThreadingHTTPServer, Recorder]]:
    recorder = Recorder()
    server = start_server(lambda *_: json_reply(200, {"ok": True}), recorder, pki.context)
    yield server, recorder
    stop(server)


def test_dials_the_gateway_and_verifies_the_warehouse_name(
    pki: Pki, gateway: tuple[ThreadingHTTPServer, Recorder], signer: tuple[str, Recorder, list]
) -> None:
    server, recorder = gateway
    session = gateway_session(
        DOMAIN,
        gateway_address=f"127.0.0.1:{server.server_address[1]}",
        ca_file=str(pki.ca_file),
        auth=SignerAuth(signer[0]),
    )
    resp = session.get(f"https://{WAREHOUSE_HOST}/v1/info", timeout=5)
    assert resp.json() == {"ok": True}
    assert pki.sni == [WAREHOUSE_HOST]
    _, path, headers, _ = recorder.requests[0]
    assert path == "/v1/info"
    assert headers["Host"] == WAREHOUSE_HOST
    assert headers["Authorization"] == "DPoP tok"
    assert headers["DPoP"] == "proof"


def test_wrong_certificate_name_fails_verification(pki: Pki, gateway: tuple[ThreadingHTTPServer, Recorder]) -> None:
    server, recorder = gateway
    session = gateway_session(DOMAIN, gateway_address=f"127.0.0.1:{server.server_address[1]}", ca_file=str(pki.ca_file))
    with pytest.raises(requests.exceptions.SSLError):
        session.get(f"https://wh-other.{DOMAIN}/v1/info", timeout=5)
    assert pki.sni == [f"wh-other.{DOMAIN}"]
    assert recorder.requests == []


def test_untrusted_ca_fails_verification(gateway: tuple[ThreadingHTTPServer, Recorder], tmp_path: Path) -> None:
    server, _ = gateway
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other = make_pki(other_dir, WAREHOUSE_HOST)
    session = gateway_session(
        DOMAIN, gateway_address=f"127.0.0.1:{server.server_address[1]}", ca_file=str(other.ca_file)
    )
    with pytest.raises(requests.exceptions.SSLError):
        session.get(f"https://{WAREHOUSE_HOST}/v1/info", timeout=5)


def test_gateway_down_is_a_connection_error(pki: Pki) -> None:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    session = gateway_session(DOMAIN, gateway_address=f"127.0.0.1:{port}", ca_file=str(pki.ca_file))
    with pytest.raises(requests.exceptions.ConnectionError):
        session.get(f"https://{WAREHOUSE_HOST}/", timeout=5)


def test_session_never_disables_verification(pki: Pki) -> None:
    assert gateway_session(DOMAIN).verify is True
    assert gateway_session(DOMAIN, ca_file=str(pki.ca_file)).verify == str(pki.ca_file)
    assert gateway_session(DOMAIN).trust_env is False


@pytest.mark.parametrize(("address", "parsed"), [("gw.svc:443", ("gw.svc", 443)), ("[::1]:8443", ("::1", 8443))])
def test_parse_address(address: str, parsed: tuple[str, int]) -> None:
    assert parse_address(address) == parsed


@pytest.mark.parametrize("address", ["gw.svc", ":443", "gw.svc:https"])
def test_parse_address_rejects(address: str) -> None:
    with pytest.raises(allodium.AllodiumError):
        parse_address(address)


# --- the Trino connection ----------------------------------------------------------


def fake_trino(handler: BaseHTTPRequestHandler, raw: bytes) -> tuple[int, dict[str, str], bytes]:
    return json_reply(
        200,
        {
            "id": "q1",
            "infoUri": f"https://{WAREHOUSE_HOST}/ui/query.html?q1",
            "columns": [{"name": "x", "type": "integer", "typeSignature": {"rawType": "integer", "arguments": []}}],
            "data": [[1]],
            "stats": {"state": "FINISHED"},
        },
    )


def test_trino_queries_through_the_gateway_as_the_signer_says(pki: Pki, signer: tuple[str, Recorder, list]) -> None:
    recorder = Recorder()
    server = start_server(fake_trino, recorder, pki.context)
    try:
        env = {
            "ALLODIUM_KERNEL_SIGNER_URL": signer[0],
            "ALLODIUM_GATEWAY_DOMAIN": DOMAIN,
            "ALLODIUM_GATEWAY_ADDRESS": f"127.0.0.1:{server.server_address[1]}",
            "ALLODIUM_GATEWAY_CA_FILE": str(pki.ca_file),
        }
        conn = connect_trino("x", catalog="lakehouse", schema="s", env=env)
        cur = conn.cursor()
        cur.execute("SELECT 1")
        assert cur.fetchall() == [[1]]
    finally:
        stop(server)
    method, path, headers, raw = recorder.requests[0]
    assert (method, path, raw) == ("POST", "/v1/statement", b"SELECT 1")
    assert headers["Authorization"] == "DPoP tok"
    assert headers["DPoP"] == "proof"
    assert headers["X-Trino-Catalog"] == "lakehouse"
    signed = json.loads(signer[1].requests[0][3])
    assert signed == {"method": "POST", "url": f"https://{WAREHOUSE_HOST}:443/v1/statement"}


def test_trino_not_signed_in_reaches_the_notebook(pki: Pki, signer: tuple[str, Recorder, list]) -> None:
    signer[2][:] = [(401, {"error": "not_signed_in", "message": "..."})]
    env = {
        "ALLODIUM_KERNEL_SIGNER_URL": signer[0],
        "ALLODIUM_GATEWAY_DOMAIN": DOMAIN,
        "ALLODIUM_GATEWAY_ADDRESS": "127.0.0.1:9",
        "ALLODIUM_GATEWAY_CA_FILE": str(pki.ca_file),
    }
    with pytest.raises(allodium.NotSignedIn):
        connect_trino("x", catalog=None, schema=None, env=env).cursor().execute("SELECT 1")


@pytest.mark.parametrize("warehouse_id", ["", "-x", "x-", "a.b", "A B", "x" * 61, "x/y"])
def test_trino_rejects_bad_warehouse_ids(warehouse_id: str) -> None:
    env = {"ALLODIUM_KERNEL_SIGNER_URL": "http://127.0.0.1:1", "ALLODIUM_GATEWAY_DOMAIN": DOMAIN}
    with pytest.raises(ValueError):
        connect_trino(warehouse_id, catalog=None, schema=None, env=env)


def test_trino_without_kernel_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLODIUM_KERNEL_SIGNER_URL", raising=False)
    with pytest.raises(allodium.AllodiumError, match="without kernel identity"):
        allodium.trino("x")


def test_trino_connection_targets_the_warehouse_host(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLODIUM_KERNEL_SIGNER_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("ALLODIUM_GATEWAY_DOMAIN", DOMAIN)
    conn = allodium.trino("abc-123", catalog="lakehouse")
    assert (conn.host, conn.port, conn.http_scheme) == (f"wh-abc-123.{DOMAIN}", 443, "https")
    assert isinstance(conn._http_session.auth, SignerAuth)
