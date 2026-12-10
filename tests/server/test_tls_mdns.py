"""TLS certificate and mDNS discovery (T6.13)."""
from __future__ import annotations

import ssl
import stat
import struct
import subprocess

import pytest

from autopwn.server import mdns
from autopwn.server.settings import ServerSettings
from autopwn.server.tls import ensure_certificate, fingerprint_file


def test_certificate_is_made_once_and_reused(tmp_path):
    s = ServerSettings(data_dir=tmp_path, name="Cyber Lab 1")
    cert, key, fp = ensure_certificate(s)
    assert len(fp.split(":")) == 32 and stat.S_IMODE(key.stat().st_mode) == 0o600
    assert ensure_certificate(s)[2] == fp                                    # same pair on the next start
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)                                           # a usable pair
    def openssl(*args):
        return subprocess.run(["openssl", "x509", "-in", str(cert), "-noout", *args], capture_output=True,
                              text=True, timeout=10).stdout
    try:                       # two runs: with -ext on the same line openssl prints a different "fingerprint"
        printed, sans = openssl("-fingerprint", "-sha256"), openssl("-ext", "subjectAltName")
    except FileNotFoundError:
        pytest.skip("no openssl")
    assert fp in printed and "localhost" in sans and "127.0.0.1" in sans and ".local" in sans


def test_operator_certificate_is_used_as_is(tmp_path):
    cert, key, fp = ensure_certificate(ServerSettings(data_dir=tmp_path / "a"))
    s = ServerSettings(data_dir=tmp_path / "b", tls_cert=str(cert), tls_key=str(key))
    assert ensure_certificate(s) == (cert, key, fp) == (cert, key, fingerprint_file(cert))
    with pytest.raises(FileNotFoundError):
        ensure_certificate(ServerSettings(data_dir=tmp_path, tls_cert="/nope.crt", tls_key="/nope.key"))


def _announcer():
    return mdns.Announcer(name="Cyber Lab #1", port=8443, addresses=["192.168.1.20"], hostname="labserver",
                          txt={"name": "Cyber Lab #1", "tls": "1", "fp": "ab12cd34ef567890"})


def test_query_and_answer_round_trip():
    a = _announcer()
    q = mdns.decode(mdns.Message(questions=[(mdns.SERVICE, mdns.PTR, False)]).encode())
    reply = mdns.decode(a.answer(q).encode())
    found = mdns.collect([reply])
    assert [(f.name, f.host, f.port, f.addresses, f.txt["fp"]) for f in found] == [
        ("Cyber Lab #1", "labserver.local.", 8443, ["192.168.1.20"], "ab12cd34ef567890")]
    assert a.instance == "Cyber Lab -1._autopwn._tcp.local."
    assert a.answer(mdns.decode(mdns.Message(questions=[("_ipp._tcp.local.", mdns.PTR, False)]).encode())) is None
    host = a.answer(mdns.Message(questions=[("labserver.local.", mdns.A, False)]))
    assert [r.data for r in host.answers] == ["192.168.1.20"]
    meta = a.answer(mdns.Message(questions=[(mdns.META, mdns.PTR, False)]))
    assert meta.answers[0].data == mdns.SERVICE


def test_known_answers_are_suppressed_and_goodbyes_remove():
    a = _announcer()
    ptr, extra = a.records()
    assert a.answer(mdns.Message(questions=[(mdns.SERVICE, mdns.PTR, False)], answers=ptr)) is None
    bye = mdns.Message(response=True, answers=a.records(ttl_scale=0)[0])
    hello = mdns.Message(response=True, answers=ptr, additional=extra)
    assert mdns.collect([hello]) and mdns.collect([hello, bye]) == []


def test_decoder_follows_compression_pointers_and_rejects_loops():
    # header, question "_autopwn._tcp.local" PTR, answer whose name is a pointer to offset 12
    q = mdns.encode_name(mdns.SERVICE)
    target = mdns.encode_name("X._autopwn._tcp.local.")
    pkt = (struct.pack("!HHHHHH", 0, 0x8400, 1, 1, 0, 0) + q + struct.pack("!HH", 12, 1)
           + b"\xc0\x0c" + struct.pack("!HHIH", 12, 1, 120, len(target)) + target)
    m = mdns.decode(pkt)
    assert m.answers[0].name == mdns.SERVICE and m.answers[0].data == "X._autopwn._tcp.local."
    loop = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 12, 1)
    with pytest.raises(ValueError):
        mdns.decode(loop)
    with pytest.raises(ValueError):
        mdns.decode(b"\x00\x01")


def test_announce_and_browse_on_this_machine():
    try:
        a = mdns.Announcer(name="pytest-autopwn", port=18443, addresses=["127.0.0.1"], txt={"name": "pytest lab"})
        a.start()
    except OSError as e:
        pytest.skip(f"mDNS port not available here: {e}")
    try:
        found = [f for f in mdns.browse(timeout=2.0) if f.port == 18443]
    finally:
        a.stop()
    if not found:
        pytest.skip("multicast is not delivered on this machine")
    assert found[0].name == "pytest lab" and found[0].address == "127.0.0.1"


def test_interface_addresses_lists_every_ipv4_interface():
    import ipaddress
    addrs = mdns.interface_addresses()
    assert all(ipaddress.ip_address(a).version == 4 and not a.startswith("127.") for a in addrs)
    assert len(addrs) == len(set(addrs))


def test_browse_queries_every_interface_and_ignores_other_questions(monkeypatch):
    """A second network card (Wi-Fi + a VM or VPN network) must be asked too, and the
    browser, now listening on the shared mDNS port, must not take other hosts' questions
    for answers."""
    sent: list[tuple[str, bytes]] = []

    def spy(s, data, interfaces):                      # record, send nothing
        sent.extend((i, data) for i in interfaces)

    monkeypatch.setattr(mdns, "interface_addresses", lambda: ["10.0.0.5", "192.168.122.1"])
    monkeypatch.setattr(mdns, "_join_everywhere", lambda s: ["10.0.0.5", "192.168.122.1"])
    monkeypatch.setattr(mdns, "_send_everywhere", spy)
    question = mdns.Message(questions=[(mdns.SERVICE, mdns.PTR, False)])
    assert mdns.collect([question]) == []
    mdns.browse(timeout=0.2)
    asked = {i for i, data in sent if mdns.decode(data).questions}
    assert {"10.0.0.5", "192.168.122.1"} <= asked
