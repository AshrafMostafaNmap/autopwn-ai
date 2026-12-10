"""TLS for the team server (T6.13).

On first start the server makes its own certificate (ECDSA P-256, valid 5
years) for its host name, `<host>.local`, localhost and its addresses, and
keeps it under `<server dir>/tls/`. Clients pin it on first connect (T7.2):
the console shows the SHA-256 fingerprint so a student can compare it with
what their client shows. An operator may bring their own certificate
(AUTOPWN_SERVER_TLS_CERT / _TLS_KEY) instead.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import os
import socket
from pathlib import Path

VALID_DAYS = 5 * 365
RENEW_BEFORE_DAYS = 30


def fingerprint_der(der: bytes) -> str:
    """SHA-256 fingerprint as AB:CD:… (how browsers and `openssl x509 -fingerprint` print it)."""
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def fingerprint_file(cert: Path) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    c = x509.load_pem_x509_certificate(cert.read_bytes())
    return fingerprint_der(c.public_bytes(Encoding.DER))


def local_addresses() -> list[str]:
    """This machine's IPv4 addresses that others on the LAN can reach (best effort, no packets sent)."""
    found: list[str] = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            found.append(info[4][0])
    except OSError:
        pass
    try:                                       # the address of the default route's interface
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 9))        # TEST-NET: connect() on UDP sends nothing
            found.append(s.getsockname()[0])
    except OSError:
        pass
    out = [a for a in dict.fromkeys(found) if not a.startswith("127.")]
    return out


def _names(extra_hosts: list[str]) -> tuple[list[str], list[str]]:
    host = socket.gethostname().split(".")[0] or "autopwn"
    dns = list(dict.fromkeys([host, f"{host}.local", "localhost", *[h for h in extra_hosts if h]]))
    ips = list(dict.fromkeys(["127.0.0.1", *local_addresses()]))
    return dns, ips


def generate(cert: Path, key: Path, *, common_name: str = "AutoPwn team server",
             extra_hosts: list[str] | None = None) -> str:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    dns, ips = _names(extra_hosts or [])
    pk = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name[:64]),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, "AutoPwn AI")])
    now = dt.datetime.now(dt.UTC)
    sans = [x509.DNSName(d) for d in dns] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(pk.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=VALID_DAYS))
         .add_extension(x509.SubjectAlternativeName(sans), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
         .sign(pk, hashes.SHA256()))
    cert.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    cert.write_bytes(c.public_bytes(serialization.Encoding.PEM))
    return fingerprint_der(c.public_bytes(serialization.Encoding.DER))


def _expires_soon(cert: Path) -> bool:
    from cryptography import x509
    c = x509.load_pem_x509_certificate(cert.read_bytes())
    return c.not_valid_after_utc - dt.datetime.now(dt.UTC) < dt.timedelta(days=RENEW_BEFORE_DAYS)


def ensure_certificate(settings) -> tuple[Path, Path, str]:
    """(certificate, key, SHA-256 fingerprint): the operator's own pair if
    configured, else the server's generated one (made or renewed as needed).
    A renewal changes the fingerprint: clients will ask to confirm it again."""
    if settings.tls_cert and settings.tls_key:
        cert, key = Path(settings.tls_cert), Path(settings.tls_key)
        if not (cert.is_file() and key.is_file()):
            raise FileNotFoundError(f"TLS certificate or key not found: {cert}, {key}")
        return cert, key, fingerprint_file(cert)
    d = Path(settings.data_dir) / "tls"
    cert, key = d / "server.crt", d / "server.key"
    if cert.is_file() and key.is_file() and not _expires_soon(cert):
        return cert, key, fingerprint_file(cert)
    extra = [settings.host] if settings.host not in ("0.0.0.0", "::", "") else []
    return cert, key, generate(cert, key, common_name=settings.name or "AutoPwn team server", extra_hosts=extra)
