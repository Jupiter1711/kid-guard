import ssl
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from agent import device, transport


def certificate(tmp_path, serial):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, f"test-{serial}")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
        .sign(key, hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM)
    bundle = tmp_path / f"server-{serial}.pem"
    bundle.write_bytes(
        pem
        + key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(bundle)
    return pem, context


def test_replaced_trusted_certificate_receives_no_http_request(tmp_path, monkeypatch):
    old, first = certificate(tmp_path, 1)
    new, second = certificate(tmp_path, 2)
    trust = tmp_path / "trusted.pem"
    trust.write_bytes(old + new)
    monkeypatch.setenv("SSL_CERT_FILE", str(trust))
    pin = tmp_path / "server_tls.pem"
    pin.write_bytes(old)
    monkeypatch.setattr(transport, "CERTIFICATE", pin)
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            received.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"version": 1}')

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        url = f"https://localhost:{server.server_port}"
        current = [first]
        first.set_servername_callback(lambda sock, *_: setattr(sock, "context", current[0]))
        server.socket = first.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            assert device.request(url, "/policy") == {"version": 1}
            current[0] = second
            with pytest.raises(ssl.SSLCertVerificationError, match="ghim"):
                device.request(url, "/policy", token="private")
            pin.write_bytes(new)
            assert device.request(url, "/policy") == {"version": 1}
            assert received == ["/api/v1/policy"] * 2
        finally:
            server.shutdown()
            thread.join()


def test_https_requires_a_pin_and_pin_disables_demo_http(tmp_path, monkeypatch):
    pin = tmp_path / "missing.pem"
    monkeypatch.setattr(transport, "CERTIFICATE", pin)
    with pytest.raises(FileNotFoundError):
        device.request("https://localhost", "/enroll", {"code": "secret"})
    pin.write_text("bad")
    with pytest.raises(ValueError):
        device.request("https://localhost", "/policy")
    with pytest.raises(ValueError):
        transport.connection("http://10.0.2.2:8000")
