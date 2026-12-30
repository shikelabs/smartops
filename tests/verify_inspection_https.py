"""Opt-in local publisher. Run python -m pytest tests/verify_inspection_https.py.

The temporary TLS certificate is trusted by this process only. All data, keys,
requests and redirects stay on loopback. No system trust store is modified.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address
import json
import ssl
from threading import Thread

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from tests.test_inspection_profiles import fleet
from tests.test_inspection_updates import URL, issuer, manifest, signed


def publisher_tls(root):
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .issuer_name(name).subject_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(minutes=15))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
            .sign(key, hashes.SHA256()))
    public = root / "local-test-cert.pem"
    public.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    private = root / "local-test-key.pem"
    private.touch(mode=0o600)
    private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(public, private)
    return context, public


@contextmanager
def mirror(context, responses, reads):
    class Publisher(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            reads.append((self.path, set(k.lower() for k in self.headers)))
            body = responses.pop(0)
            if body == "redirect":
                self.send_response(307)
                self.send_header("Location", "/must-not-follow")
                self.end_headers()
                return
            self.send_response(200)
            if body == "broken":
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                self.wfile.write(b"10\r\nshort")
                return
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Publisher) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}/catalog"
        finally:
            server.shutdown()
            worker.join(timeout=5)
            assert not worker.is_alive()


def test_verified_https_updates_confine_requests_and_preserve_last_good_snapshot(fleet, issuer, tmp_path, monkeypatch):
    from center.backend.app.scheduler import service

    admin, _, sessions = fleet
    context, public = publisher_tls(tmp_path)
    reads = []
    snapshot = signed(issuer, manifest(10))
    tampered = signed(issuer, manifest(11))
    tampered["payload"]["version"] = 12
    rollback = signed(issuer, manifest(11) | {"rollback_of": 10})
    responses = [json.dumps(snapshot).encode(), "broken", "redirect",
                 json.dumps(tampered).encode(), json.dumps(rollback).encode()]
    monkeypatch.setattr(service, "SessionLocal", sessions)
    for key in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(key, raising=False)
        monkeypatch.delenv(key.upper(), raising=False)
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    with mirror(context, responses, reads) as address:
        monkeypatch.setenv("SMARTOPS_SECURITY_UPDATE_URL", address)
        # An unknown TLS issuer must fail before any HTTP payload is sent.
        assert admin.post(URL + "/sync").status_code == 502
        assert not reads and admin.get(URL).json()["status"] == "missing"
        monkeypatch.setenv("SSL_CERT_FILE", str(public))
        assert admin.post(URL + "/sync").json()["version"] == 10
        for status in (502, 502, 422):
            assert admin.post(URL + "/sync").status_code == status
            assert admin.get(URL).json()["version"] == 10
        service._scheduled_security_updates()
        assert admin.get(URL).json()["version"] == 11
    assert len(reads) == 5 and not responses
    for path, headers in reads:
        assert path == "/catalog"
        assert not headers - {"accept", "accept-encoding", "connection", "host", "user-agent"}
