"""Finding the team server and pinning its certificate (T7.1, T7.2).

    discover()        listen for `_autopwn._tcp` on the LAN for about 2 seconds
    KnownServers      the certificates this computer has accepted, per address
    open_connection() fetch the server's certificate, compare it with the pin,
                      ask the student to confirm a new one, refuse a changed one,
                      and return an SSL context that trusts that certificate only

Nothing secret is kept: the pin file holds public certificates. A changed
certificate is refused before anything is sent: no username, PIN or
password ever goes to a server whose certificate doesn't match. To accept a
new certificate (the server was reinstalled), the student removes the old
pin on purpose: `autopwnai forget-server <address>`.
"""
from __future__ import annotations

import hashlib
import json
import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PORT = 8443


class PinMismatch(ssl.SSLError):
    """The server's certificate is not the one pinned for this address."""

    def __init__(self, address: str, pinned: str, presented: str):
        super().__init__(f"the certificate of {address} changed (pinned {pinned[:23]}…, now {presented[:23]}…): "
                         "refusing to connect. If the server was reinstalled, ask your supervisor to confirm the new "
                         f"fingerprint, then run: autopwnai forget-server {address}")
        self.address, self.pinned, self.presented = address, pinned, presented


class NotConfirmed(ConnectionError):
    pass


def fingerprint(der: bytes) -> str:
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def split_address(address: str) -> tuple[str, int]:
    a = address.strip().removeprefix("https://").removeprefix("http://").rstrip("/")
    if a.startswith("["):                                   # [v6]:port
        host, _, rest = a[1:].partition("]")
        return host, int(rest.lstrip(":") or DEFAULT_PORT)
    if a.count(":") == 1:
        host, port = a.split(":")
        return host, int(port)
    return a, DEFAULT_PORT


def address_of(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


# ── T7.1 discovery ──────────────────────────────────────────────────────────

@dataclass
class ServerChoice:
    name: str
    address: str                     # host:port
    fp_hint: str = ""                # the start of the fingerprint the server announces (not a pin)
    tls: bool = True


def discover(timeout: float = 2.0) -> list[ServerChoice]:
    from ..server.mdns import browse
    out = []
    for f in browse(timeout):
        out.append(ServerChoice(name=f.name, address=address_of(f.address, f.port), fp_hint=f.txt.get("fp", ""),
                                tls=f.txt.get("tls", "1") != "0"))
    return sorted({c.address: c for c in out}.values(), key=lambda c: c.name.lower())


# ── T7.2 pinning ────────────────────────────────────────────────────────────

class KnownServers:
    def __init__(self, path: Path | None = None):
        if path is None:
            from ..core.settings import config_dir
            path = config_dir() / "known_servers.json"
        self.path = path

    def _all(self) -> dict:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}

    def get(self, address: str) -> dict | None:
        return self._all().get(address)

    def pin(self, address: str, *, pem: str, fp: str, name: str = "") -> None:
        data = self._all()
        data[address] = {"fingerprint": fp, "pem": pem, "name": name, "pinned_at": time.time()}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def forget(self, address: str) -> bool:
        data = self._all()
        if data.pop(address, None) is None:
            return False
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return True

    def addresses(self) -> list[str]:
        return sorted(self._all())


def fetch_certificate(host: str, port: int, timeout: float = 5.0) -> tuple[str, str]:
    """(PEM, SHA-256 fingerprint) of what the server presents. Nothing is sent
    but the TLS handshake."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as raw, \
            ctx.wrap_socket(raw, server_hostname=host if not host.replace(".", "").isdigit() else None) as s:
        der = s.getpeercert(binary_form=True)
    return ssl.DER_cert_to_PEM_cert(der), fingerprint(der)


def pinned_context(pem: str) -> ssl.SSLContext:
    """Trust exactly this certificate (self-made or CA-issued), nothing else."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False                    # the pin, not the name, identifies the server
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    ctx.load_verify_locations(cadata=pem)
    return ctx


@dataclass
class Connection:
    address: str
    base_url: str
    ssl: ssl.SSLContext
    fingerprint: str
    first_time: bool


@dataclass
class Probe:
    """What the server presented, compared with the pin (no credentials sent)."""
    address: str
    host: str
    port: int
    pem: str
    fingerprint: str
    pinned: bool                     # False = never seen: the student must confirm it


def probe(address: str, known: KnownServers | None = None) -> Probe:
    """Fetch the certificate; raise PinMismatch if it isn't the pinned one."""
    known = known or KnownServers()
    host, port = split_address(address)
    address = address_of(host, port)
    pem, fp = fetch_certificate(host, port)
    pin = known.get(address)
    if pin is not None and pin.get("fingerprint") != fp:
        raise PinMismatch(address, pin.get("fingerprint", ""), fp)
    return Probe(address, host, port, pin["pem"] if pin else pem, fp, pinned=pin is not None)


def accept(pr: Probe, known: KnownServers | None = None, *, name: str = "") -> Connection:
    """Pin a confirmed certificate (if new) and connect with it only."""
    known = known or KnownServers()
    if not pr.pinned:
        known.pin(pr.address, pem=pr.pem, fp=pr.fingerprint, name=name)
    url_host = f"[{pr.host}]" if ":" in pr.host else pr.host
    return Connection(address=pr.address, base_url=f"https://{url_host}:{pr.port}", ssl=pinned_context(pr.pem),
                      fingerprint=pr.fingerprint, first_time=not pr.pinned)


def open_connection(address: str, *, confirm: Callable[[str, str], bool], known: KnownServers | None = None,
                    name: str = "") -> Connection:
    """Check the certificate before anything else. `confirm(fingerprint,
    address)` is asked only for a server never seen before."""
    known = known or KnownServers()
    pr = probe(address, known)
    if not pr.pinned and not confirm(pr.fingerprint, pr.address):
        raise NotConfirmed(f"{pr.address}: certificate not confirmed, nothing was sent")
    return accept(pr, known, name=name)
