"""Shared HTTP policy for the Windows agent and enrollment CLI."""

import http.client
import ssl
from pathlib import Path
from urllib.parse import urlsplit

CERTIFICATE = Path(__file__).with_name("server_tls.pem")


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        expected = ssl.PEM_cert_to_DER_cert(CERTIFICATE.read_text(encoding="ascii").strip())
        super().connect()
        if self.sock.getpeercert(binary_form=True) != expected:
            self.close()
            raise ssl.SSLCertVerificationError("Chứng chỉ TLS khác bản đã ghim")


def connection(server):
    address = urlsplit(server)
    if not address.hostname or address.username is not None:
        raise ValueError("Địa chỉ server không hợp lệ")
    if address.scheme == "https":
        return PinnedHTTPSConnection(address.hostname, address.port, timeout=5)
    if (
        address.scheme == "http"
        and address.hostname in {"127.0.0.1", "10.0.2.2", "localhost"}
        and not CERTIFICATE.exists()
    ):
        return http.client.HTTPConnection(address.hostname, address.port, timeout=5)
    raise ValueError("Cần HTTPS khi ghim chứng chỉ hoặc ở ngoài môi trường demo")
