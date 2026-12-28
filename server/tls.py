"""Chứng chỉ TLS tự ký cho môi trường phòng lab (F5).

    python -m server.tls init 192.168.1.10     tạo chứng chỉ, thêm IP hoặc tên máy nếu cần
    python -m server.tls fingerprint           in SHA-256 của chứng chỉ để so khi ghim

Khóa bí mật nằm trong server/data (không commit). Chứng chỉ công khai được xuất ra
agent/server_tls.pem để agent ghim: khác chứng chỉ này thì từ chối kết nối.
"""

import ipaddress
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = Path(__file__).resolve().parent.parent
KEY_FILE = ROOT / "server" / "data" / "tls_key.pem"
CERT_FILE = ROOT / "server" / "data" / "tls_cert.pem"
AGENT_CERT_FILE = ROOT / "agent" / "server_tls.pem"

VALID_FOR = timedelta(days=365)
# 10.0.2.2 là địa chỉ máy thật nhìn từ máy ảo VirtualBox (mạng NAT)
DEFAULT_HOSTS = ("localhost", "127.0.0.1", "10.0.2.2")


def _san(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def create(hosts: list[str]) -> tuple[bytes, bytes]:
    """Trả (khóa bí mật PEM, chứng chỉ PEM)."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OpenGuard Kids Server")])
    now = datetime.now(UTC)
    names = [_san(host) for host in dict.fromkeys([*DEFAULT_HOSTS, *hosts])]
    usage = x509.KeyUsage(
        digital_signature=True,
        key_cert_sign=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )
    public = key.public_key()
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + VALID_FOR)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
        .sign(key, hashes.SHA256())
    )
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return private_pem, certificate.public_bytes(serialization.Encoding.PEM)


def fingerprint(cert_pem: bytes) -> str:
    return x509.load_pem_x509_certificate(cert_pem).fingerprint(hashes.SHA256()).hex()


def main(argv: list[str]) -> int:
    command, hosts = (argv[1] if len(argv) > 1 else ""), argv[2:]
    if command == "init":
        if KEY_FILE.exists() or CERT_FILE.exists():
            print(f"Đã có chứng chỉ {CERT_FILE}, giữ nguyên. Muốn tạo lại thì xóa hai tệp tls_*.")
        else:
            private_pem, cert_pem = create(hosts)
            KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
            KEY_FILE.write_bytes(private_pem)
            CERT_FILE.write_bytes(cert_pem)
            print(f"Đã tạo {CERT_FILE} và khóa bí mật {KEY_FILE} (KHÔNG commit khóa).")
        AGENT_CERT_FILE.write_bytes(CERT_FILE.read_bytes())
        print(f"Đã xuất {AGENT_CERT_FILE} cho agent ghim.")
    elif command != "fingerprint" or not CERT_FILE.exists():
        print(__doc__)
        return 1
    print("SHA-256:", fingerprint(CERT_FILE.read_bytes()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
