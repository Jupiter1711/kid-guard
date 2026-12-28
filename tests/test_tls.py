import ssl

import pytest

from server import tls


def test_certificate_covers_vm_address_and_can_be_pinned(tmp_path):
    key_pem, cert_pem = tls.create(["192.168.1.10"])
    path = tmp_path / "tls.pem"
    path.write_bytes(key_pem + cert_pem)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(path)
    agent = ssl.create_default_context(cadata=cert_pem.decode())
    stranger = ssl.create_default_context(cadata=tls.create([])[1].decode())
    for host in ("10.0.2.2", "192.168.1.10", "localhost"):
        assert _handshake(server, agent, host) in ("TLSv1.2", "TLSv1.3")
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(server, agent, "192.168.1.99")
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(server, stranger, "10.0.2.2")


def _handshake(server_context, client_context, host):
    to_server, to_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_context.wrap_bio(to_client, to_server, server_hostname=host)
    server = server_context.wrap_bio(to_server, to_client, server_side=True)
    for _ in range(4):
        for side in (client, server):
            try:
                side.do_handshake()
            except ssl.SSLWantReadError:
                pass
    return client.version()
