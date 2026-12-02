"""Our own small mDNS / DNS-SD (RFC 6762/6763) for `_autopwn._tcp` (T6.13).

Written here rather than using python-zeroconf (LGPL, D11). It does only
what the team server and its clients need:

    Announcer   answers PTR / SRV / TXT / A queries for this server's
                instance, announces on start and says goodbye (TTL 0) on stop
    browse()    asks the LAN for `_autopwn._tcp.local` and collects answers
                for about two seconds (used by the client, T7.1)

TXT carries: v (protocol), name (shown in the client's list), path (API
root), tls (1/0), fp (the start of the certificate fingerprint, so the
client can show it before pinning; the full pin is the TLS handshake).
"""
from __future__ import annotations

import contextlib
import ipaddress
import select
import socket
import struct
import threading
import time
from dataclasses import dataclass, field

GROUP, PORT = "224.0.0.251", 5353
SERVICE = "_autopwn._tcp.local."
META = "_services._dns-sd._udp.local."
A, PTR, TXT, SRV, ANY = 1, 12, 16, 33, 255
IN, CACHE_FLUSH, QU = 1, 0x8000, 0x8000
TTL_HOST, TTL_OTHER = 120, 4500


# ── wire format ─────────────────────────────────────────────────────────────

def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("utf-8")[:63]
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def decode_name(data: bytes, off: int) -> tuple[str, int]:
    labels, end, jumps = [], None, 0
    while True:
        if off >= len(data):
            raise ValueError("truncated name")
        n = data[off]
        if n & 0xC0 == 0xC0:                        # compression pointer
            if off + 1 >= len(data) or jumps > 20:
                raise ValueError("bad pointer")
            end = off + 2 if end is None else end
            off = ((n & 0x3F) << 8) | data[off + 1]
            jumps += 1
            continue
        off += 1
        if n == 0:
            break
        labels.append(data[off:off + n].decode("utf-8", "replace"))
        off += n
    return ".".join(labels) + ".", end if end is not None else off


@dataclass
class Record:
    name: str
    rtype: int
    ttl: int
    data: object                                  # str (PTR target) | (prio, weight, port, target) | dict | ip str
    flush: bool = False

    def encode(self) -> bytes:
        if self.rtype == PTR:
            rdata = encode_name(str(self.data))
        elif self.rtype == SRV:
            prio, weight, port, target = self.data
            rdata = struct.pack("!HHH", prio, weight, port) + encode_name(target)
        elif self.rtype == TXT:
            rdata = b"".join(bytes([len(e)]) + e for e in
                             (f"{k}={v}".encode()[:255] for k, v in dict(self.data).items())) or b"\0"
        elif self.rtype == A:
            rdata = ipaddress.IPv4Address(str(self.data)).packed
        else:
            raise ValueError(f"cannot encode type {self.rtype}")
        cls = IN | (CACHE_FLUSH if self.flush else 0)
        return encode_name(self.name) + struct.pack("!HHIH", self.rtype, cls, self.ttl, len(rdata)) + rdata


@dataclass
class Message:
    id: int = 0
    response: bool = False
    questions: list[tuple[str, int, bool]] = field(default_factory=list)      # (name, type, unicast wanted)
    answers: list[Record] = field(default_factory=list)
    additional: list[Record] = field(default_factory=list)

    def encode(self) -> bytes:
        flags = 0x8400 if self.response else 0
        out = struct.pack("!HHHHHH", self.id, flags, len(self.questions), len(self.answers), 0, len(self.additional))
        for name, qtype, qu in self.questions:
            out += encode_name(name) + struct.pack("!HH", qtype, IN | (QU if qu else 0))
        for r in self.answers + self.additional:
            out += r.encode()
        return out


def decode(data: bytes) -> Message:
    if len(data) < 12:
        raise ValueError("short packet")
    mid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
    msg, off = Message(id=mid, response=bool(flags & 0x8000)), 12
    for _ in range(qd):
        name, off = decode_name(data, off)
        qtype, qcls = struct.unpack("!HH", data[off:off + 4])
        off += 4
        msg.questions.append((name.lower(), qtype, bool(qcls & QU)))
    for i in range(an + ns + ar):
        name, off = decode_name(data, off)
        rtype, rcls, ttl, rdlen = struct.unpack("!HHIH", data[off:off + 10])
        off += 10
        rd, start = data[off:off + rdlen], off
        off += rdlen
        if rtype == PTR:
            value: object = decode_name(data, start)[0]
        elif rtype == SRV:
            prio, weight, port = struct.unpack("!HHH", rd[:6])
            value = (prio, weight, port, decode_name(data, start + 6)[0])
        elif rtype == TXT:
            value, j = {}, 0
            while j < len(rd):
                n = rd[j]
                k, _, v = rd[j + 1:j + 1 + n].decode("utf-8", "replace").partition("=")
                if k:
                    value[k] = v
                j += 1 + n
        elif rtype == A and rdlen == 4:
            value = str(ipaddress.IPv4Address(rd))
        else:
            continue
        rec = Record(name, rtype, ttl, value, bool(rcls & CACHE_FLUSH))
        (msg.answers if i < an else msg.additional).append(rec)
    return msg


# ── the server side ─────────────────────────────────────────────────────────

def _label(text: str) -> str:
    return "".join(c if c.isalnum() or c in " -_" else "-" for c in text).strip()[:60] or "AutoPwn"


class Announcer:
    """Answer for this server's instance of `_autopwn._tcp` on the LAN."""

    def __init__(self, *, name: str, port: int, addresses: list[str], txt: dict | None = None,
                 hostname: str | None = None):
        self.instance = f"{_label(name)}.{SERVICE}"
        host = (hostname or socket.gethostname().split(".")[0] or "autopwn").lower()
        self.host = f"{host}.local."
        self.port, self.addresses = port, [a for a in addresses if a and ":" not in a]
        self.txt = {"v": "1", "path": "/api", **(txt or {})}
        self._sock: socket.socket | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def records(self, ttl_scale: float = 1.0) -> tuple[list[Record], list[Record]]:
        """(answers for a PTR query, the additional records that come with them)."""
        def t(seconds: int) -> int:
            return int(seconds * ttl_scale)
        ptr = Record(SERVICE, PTR, t(TTL_OTHER), self.instance)
        extra = [Record(self.instance, SRV, t(TTL_HOST), (0, 0, self.port, self.host), flush=True),
                 Record(self.instance, TXT, t(TTL_OTHER), self.txt, flush=True),
                 *[Record(self.host, A, t(TTL_HOST), a, flush=True) for a in self.addresses]]
        return [ptr], extra

    def answer(self, query: Message) -> Message | None:
        """The response to one query, or None when it isn't about us."""
        if query.response:
            return None
        ptrs, extra = self.records()
        srv_txt, a_recs = extra[:2], extra[2:]
        answers: list[Record] = []
        for name, qtype, _ in query.questions:
            if name == SERVICE.lower() and qtype in (PTR, ANY):
                answers += ptrs
            elif name == META.lower() and qtype in (PTR, ANY):
                answers.append(Record(META, PTR, TTL_OTHER, SERVICE))
            elif name == self.instance.lower() and qtype in (SRV, TXT, ANY):
                answers += [r for r in srv_txt if qtype in (ANY, r.rtype)]
            elif name == self.host.lower() and qtype in (A, ANY):
                answers += a_recs
        if not answers:
            return None
        known = {(r.name.lower(), r.rtype, str(r.data)) for r in query.answers if r.ttl > TTL_OTHER // 2}
        answers = [r for r in answers if (r.name.lower(), r.rtype, str(r.data)) not in known]     # known-answer
        if not answers:
            return None
        additional = [r for r in extra if r not in answers] if any(r.rtype == PTR for r in answers) else []
        return Message(response=True, answers=answers, additional=additional)

    # sockets
    def _open(self) -> socket.socket:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with contextlib.suppress(AttributeError, OSError):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.bind(("", PORT))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                     socket.inet_aton(GROUP) + socket.inet_aton("0.0.0.0"))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        return s

    def _announce(self, ttl_scale: float = 1.0) -> None:
        ptrs, extra = self.records(ttl_scale)
        with contextlib.suppress(OSError):
            self._sock.sendto(Message(response=True, answers=ptrs + extra).encode(), (GROUP, PORT))

    def start(self) -> Announcer:
        self._sock = self._open()
        self._thread = threading.Thread(target=self._serve, name="autopwn-mdns", daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        self._announce()
        next_announce = time.monotonic() + 1                # RFC 6762 §8.3: announce twice, a second apart
        while not self._stop.is_set():
            ready, _, _ = select.select([self._sock], [], [], 0.25)
            if next_announce and time.monotonic() >= next_announce:
                self._announce()
                next_announce = 0
            if not ready:
                continue
            try:
                data, (src, sport) = self._sock.recvfrom(9000)
                query = decode(data)
                reply = self.answer(query)
            except (OSError, ValueError, struct.error):
                continue
            if reply is None:
                continue
            with contextlib.suppress(OSError):
                if sport != PORT:                           # legacy unicast query: answer it directly
                    reply.id, reply.questions = query.id, query.questions
                    self._sock.sendto(reply.encode(), (src, sport))
                elif any(qu for *_, qu in query.questions):
                    self._sock.sendto(reply.encode(), (src, sport))
                else:
                    self._sock.sendto(reply.encode(), (GROUP, PORT))

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(2)
        if self._sock is not None:
            self._announce(ttl_scale=0)                     # goodbye: TTL 0
            self._sock.close()
            self._sock = None


# ── the client side (T7.1) ──────────────────────────────────────────────────

@dataclass
class Found:
    name: str
    host: str
    port: int
    addresses: list[str]
    txt: dict

    @property
    def address(self) -> str:
        return self.addresses[0] if self.addresses else self.host.rstrip(".")


def collect(messages: list[Message]) -> list[Found]:
    """Servers described by a set of mDNS responses."""
    recs = [r for m in messages for r in m.answers + m.additional]
    alive = {r.data for r in recs if r.rtype == PTR and r.name.lower() == SERVICE.lower() and r.ttl > 0}
    gone = {r.data for r in recs if r.rtype == PTR and r.name.lower() == SERVICE.lower() and r.ttl == 0}
    out = []
    for inst in sorted(alive - gone):
        srv = next((r.data for r in recs if r.rtype == SRV and r.name.lower() == str(inst).lower()), None)
        if srv is None:
            continue
        txt = next((r.data for r in recs if r.rtype == TXT and r.name.lower() == str(inst).lower()), {})
        addrs = list(dict.fromkeys(r.data for r in recs if r.rtype == A and r.name.lower() == srv[3].lower()))
        label = str(inst)[: -len(SERVICE) - 1] if str(inst).endswith("." + SERVICE) else str(inst)
        out.append(Found(name=txt.get("name") or label, host=srv[3], port=srv[2], addresses=addrs, txt=dict(txt)))
    return out


def browse(timeout: float = 2.0) -> list[Found]:
    """Ask the LAN for AutoPwn servers; returns what answered within `timeout`."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
        s.bind(("", 0))                                     # one-shot (legacy unicast) query: answers come back here
        s.sendto(Message(questions=[(SERVICE, PTR, False)]).encode(), (GROUP, PORT))
        got, end = [], time.monotonic() + timeout
        while (left := end - time.monotonic()) > 0:
            ready, _, _ = select.select([s], [], [], left)
            if not ready:
                break
            with contextlib.suppress(OSError, ValueError, struct.error):
                got.append(decode(s.recvfrom(9000)[0]))
        return collect(got)
    except OSError:
        return []
    finally:
        s.close()
