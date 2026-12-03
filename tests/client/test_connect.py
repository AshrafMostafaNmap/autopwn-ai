"""Server discovery and certificate pinning (T7.1, T7.2)."""
from __future__ import annotations

import socket
import ssl
import threading

import pytest

from autopwn.client.connect import (
    KnownServers,
    NotConfirmed,
    PinMismatch,
    discover,
    fetch_certificate,
    open_connection,
    pinned_context,
    split_address,
)
from autopwn.server.tls import generate


class TlsServer:
    """A TLS listener on 127.0.0.1 that records any application bytes it receives."""

    def __init__(self, tmp, name):
        self.cert, self.key = tmp / f"{name}.crt", tmp / f"{name}.key"
        self.fp = generate(self.cert, self.key)
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(self.cert, self.key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.received = b""
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            try:
                with self.ctx.wrap_socket(raw, server_side=True) as s:
                    s.settimeout(1)
                    try:
                        self.received += s.recv(1024)
                    except (TimeoutError, OSError):
                        pass
            except (ssl.SSLError, OSError):
                raw.close()

    def close(self):
        self.sock.close()


def test_first_use_is_confirmed_then_pinned(tmp_path):
    srv = TlsServer(tmp_path, "a")
    known = KnownServers(tmp_path / "known.json")
    asked = []
    conn = open_connection(f"127.0.0.1:{srv.port}", known=known,
                           confirm=lambda fp, addr: asked.append((fp, addr)) or True)
    assert conn.first_time and asked == [(srv.fp, f"127.0.0.1:{srv.port}")] and conn.fingerprint == srv.fp
    again = open_connection(f"127.0.0.1:{srv.port}", known=known, confirm=lambda *a: pytest.fail("asked twice"))
    assert not again.first_time
    # the pinned context really connects to it
    with socket.create_connection(("127.0.0.1", srv.port)) as raw, again.ssl.wrap_socket(raw) as s:
        assert s.getpeercert(binary_form=True)
    srv.close()


def test_declined_certificate_is_not_pinned(tmp_path):
    srv = TlsServer(tmp_path, "a")
    known = KnownServers(tmp_path / "known.json")
    with pytest.raises(NotConfirmed):
        open_connection(f"127.0.0.1:{srv.port}", known=known, confirm=lambda *a: False)
    assert known.addresses() == []
    srv.close()


def test_a_changed_certificate_is_refused_before_anything_is_sent(tmp_path):
    a = TlsServer(tmp_path, "a")
    known = KnownServers(tmp_path / "known.json")
    open_connection(f"127.0.0.1:{a.port}", known=known, confirm=lambda *x: True)
    port = a.port
    a.close()
    b = TlsServer(tmp_path, "b")                     # same address, new certificate (an impostor or a reinstall)
    entry = known.get(f"127.0.0.1:{port}")
    known.forget(f"127.0.0.1:{port}")
    known.pin(f"127.0.0.1:{b.port}", pem=entry["pem"], fp=entry["fingerprint"])
    with pytest.raises(PinMismatch) as e:
        open_connection(f"127.0.0.1:{b.port}", known=known, confirm=lambda *x: pytest.fail("must not ask"))
    assert "forget-server" in str(e.value) and b.received == b""
    # and the old pin's context refuses the new certificate at the TLS layer too
    with socket.create_connection(("127.0.0.1", b.port)) as raw, pytest.raises(ssl.SSLError):
        pinned_context(entry["pem"]).wrap_socket(raw).do_handshake()
    assert known.forget(f"127.0.0.1:{b.port}") and known.get(f"127.0.0.1:{b.port}") is None
    b.close()


def test_fetch_and_address_parsing(tmp_path):
    srv = TlsServer(tmp_path, "a")
    pem, fp = fetch_certificate("127.0.0.1", srv.port)
    assert pem.startswith("-----BEGIN CERTIFICATE-----") and fp == srv.fp
    assert split_address("https://lab.local:9443/") == ("lab.local", 9443)
    assert split_address("10.0.0.5") == ("10.0.0.5", 8443)
    assert split_address("[fe80::1]:8443") == ("fe80::1", 8443)
    srv.close()


def test_discover_finds_an_announced_server():
    from autopwn.server import mdns
    try:
        a = mdns.Announcer(name="pytest-discover", port=18444, addresses=["127.0.0.1"],
                           txt={"name": "Pytest Lab", "fp": "abcd1234abcd1234"}).start()
    except OSError as e:
        pytest.skip(f"mDNS port not available: {e}")
    try:
        found = [c for c in discover(2.0) if c.address == "127.0.0.1:18444"]
    finally:
        a.stop()
    if not found:
        pytest.skip("multicast is not delivered on this machine")
    assert found[0].name == "Pytest Lab" and found[0].fp_hint == "abcd1234abcd1234"
