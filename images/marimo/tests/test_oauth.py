from __future__ import annotations

import datetime
import ipaddress
import json
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest
from allodium_kernel import identity
from allodium_kernel.dpop import ProofKey
from allodium_kernel.oauth import TokenClient, TransientTokenError, make_urllib_poster
from conftest import OWNER, Clock, jwt, verify_proof
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _generate_ca_and_leaf(tmp_path: Path, prefix: str) -> tuple[Path, Path, Path]:
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"{prefix}-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    ca_file = tmp_path / f"{prefix}-ca.crt"
    cert_file = tmp_path / f"{prefix}-leaf.crt"
    key_file = tmp_path / f"{prefix}-leaf.key"
    ca_file.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_file.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return ca_file, cert_file, key_file


class _RecordedRequest:
    def __init__(self) -> None:
        self.paths: list[str] = []
        self.forms: list[dict[str, list[str]]] = []
        self.dpop_headers: list[str] = []


def _start_tls_token_server(cert_file: Path, key_file: Path) -> tuple[HTTPServer, _RecordedRequest]:
    recorded = _RecordedRequest()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("ascii")
            recorded.paths.append(self.path)
            recorded.forms.append(parse_qs(body))
            recorded.dpop_headers.append(self.headers.get("DPoP", ""))
            payload = json.dumps(
                {
                    "access_token": jwt(sub=OWNER, azp="dataplane-kernel-ws1"),
                    "token_type": "DPoP",
                    "expires_in": 300,
                    "refresh_token": "rt-rotated",
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, recorded


def test_private_ca_poster_verifies_internal_issuer_and_fails_closed(tmp_path: Path, clock: Clock) -> None:
    ca_file, cert_file, key_file = _generate_ca_and_leaf(tmp_path, "issuer")
    wrong_ca, _, _ = _generate_ca_and_leaf(tmp_path, "foreign")
    server, recorded = _start_tls_token_server(cert_file, key_file)
    try:
        port = server.server_address[1]
        endpoint = f"https://127.0.0.1:{port}/oauth/token"
        key = ProofKey.generate()

        client = TokenClient(
            key=key,
            token_url=endpoint,
            token_endpoint=endpoint,
            client_id="dataplane-kernel-ws1",
            clock=clock,
            poster=make_urllib_poster(str(ca_file)),
        )
        tokens = client.redeem("auth-code", "pkce-verifier", "https://tools-callback.tools.example.net/s1")
        assert tokens.token_type == "DPoP"
        assert tokens.refresh_token == "rt-rotated"
        assert recorded.paths == ["/oauth/token"]
        assert recorded.forms[0]["client_id"] == ["dataplane-kernel-ws1"]
        _, claims = verify_proof(recorded.dpop_headers[0])
        assert claims["htm"] == "POST"
        assert claims["htu"] == endpoint

        refreshed = client.refresh("rt-rotated")
        assert refreshed.refresh_token == "rt-rotated"
        assert recorded.forms[1]["grant_type"] == ["refresh_token"]

        wrong_client = TokenClient(
            key=key,
            token_url=endpoint,
            token_endpoint=endpoint,
            client_id="dataplane-kernel-ws1",
            clock=clock,
            poster=make_urllib_poster(str(wrong_ca)),
        )
        with pytest.raises(TransientTokenError):
            wrong_client.refresh("rt-rotated")

        default_client = TokenClient(
            key=key,
            token_url=endpoint,
            token_endpoint=endpoint,
            client_id="dataplane-kernel-ws1",
            clock=clock,
            poster=make_urllib_poster(None),
        )
        with pytest.raises(TransientTokenError):
            default_client.refresh("rt-rotated")
    finally:
        server.shutdown()
        server.server_close()


def test_identity_config_loads_issuer_ca_file(tmp_path: Path, clock: Clock) -> None:
    ca_file, cert_file, key_file = _generate_ca_and_leaf(tmp_path, "sidecar")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    server, recorded = _start_tls_token_server(cert_file, key_file)
    try:
        endpoint = f"https://127.0.0.1:{server.server_address[1]}/oauth/token"
        cfg = identity.Config.from_env(
            {
                "ALLODIUM_IDENTITY_PORT": "0",
                "ALLODIUM_SIGNER_PORT": "0",
                "ALLODIUM_ACTIVITY_PORT": "0",
                "ALLODIUM_TOOL_PORT": "9",
                "ALLODIUM_IDENTITY_STATE_DIR": str(state_dir),
                "ALLODIUM_OWNER_SUB": OWNER,
                "ALLODIUM_TOOL_ORIGIN": "https://t-s1.tools.example.net",
                "ALLODIUM_GATEWAY_DOMAIN": "dp.example.com",
                "ALLODIUM_KERNEL_CLIENT_ID": "dataplane-kernel-ws1",
                "ALLODIUM_KERNEL_SCOPE": "dataplane-ws1",
                "ALLODIUM_KERNEL_REDIRECT_URI": "https://tools-callback.tools.example.net/s1",
                "ALLODIUM_IDP_AUTH_ENDPOINT": "https://login.dp.example.com/oauth/authorize",
                "ALLODIUM_IDP_TOKEN_ENDPOINT": endpoint,
                "ALLODIUM_IDP_TOKEN_URL": endpoint,
                "ALLODIUM_IDP_CA_FILE": str(ca_file),
            }
        )
        assert cfg.idp_ca_file == str(ca_file)
        sidecar = identity.build(cfg, clock)
        resp = sidecar.browser.get("/_allodium/kernel/login", "")
        assert resp.status == 302
        location = resp.headers["Location"]
        assert location.startswith("https://login.dp.example.com/oauth/authorize?")
        state = parse_qs(location.split("?", 1)[1])["state"][0]
        cb = sidecar.browser.get("/_allodium/kernel/callback", f"code=c1&state={state}")
        assert cb.status == 302
        assert sidecar.session.status().signed_in is True
        assert recorded.paths == ["/oauth/token"]
    finally:
        server.shutdown()
        server.server_close()
