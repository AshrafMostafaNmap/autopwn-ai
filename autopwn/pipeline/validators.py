"""Safe validators for Stage 6: one read-only check per kind of issue.

Every validator gets a finding and returns a VerifyResult whose `conclusive`
flag decides between UNCONFIRMED (the check ran and the issue is not there)
and INCONCLUSIVE (it could not be checked). What a validator does is stored
as a recipe ({"validator": name, "params": …}) so a retest can replay it.

Nothing here writes, logs in beyond a documented default (anonymous FTP), or
sends a payload: protocol greetings, a GET, a TLS handshake, the SSH key
exchange offer, or one of the already-curated safe NSE scripts / nuclei
templates run again on its own.
"""
from __future__ import annotations

import socket
import ssl
import struct
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from ..adapters import AdapterJob, get
from ..adapters.nse import WEAK_SSH
from ..adapters.web import NUCLEI_SERVICE_PROTOCOLS
from ..core.findings import Finding
from ..detect.model import VerifyResult
from ..govern.rate import governed_client


@dataclass
class Validator:
    name: str
    applies: Callable[[Finding], bool]
    check: Callable[[Finding, dict, object], VerifyResult]
    params: Callable[[Finding], dict]


def _rules(f: Finding) -> list[str]:
    return list(f.validation.get("rules", []))


def _issue(f: Finding, key: str) -> bool:
    from .stages.normalize import CORRELATION
    return any(r in CORRELATION.get(key, ()) for r in _rules(f))


def _tcp(host: str, port: int, ctx, send: bytes | None = None, read: int = 512) -> bytes:
    ctx.governor.wait(host, kind="port")
    with socket.create_connection((host, port), timeout=ctx.governor.timeout("socket")) as s:
        s.settimeout(ctx.governor.timeout("socket"))
        data = s.recv(read) if send is None else b""
        if send is not None:
            s.sendall(send)
            data = s.recv(read)
        return data


def _run_safely(fn) -> Callable:
    """Network failures make the check inconclusive, never an error."""
    def wrapped(f: Finding, params: dict, ctx) -> VerifyResult:
        try:
            return fn(f, params, ctx)
        except (OSError, ssl.SSLError, ValueError) as e:
            return VerifyResult(False, params.get("_name", "check"), note=f"could not check: {type(e).__name__}: {e}")
    return wrapped


# ── response verification ──────────────────────────────────────────────────

@_run_safely
def _ftp_anon(f, p, ctx):
    ctx.governor.wait(p["host"], kind="port")
    with socket.create_connection((p["host"], p["port"]), timeout=ctx.governor.timeout("socket")) as s:
        s.settimeout(ctx.governor.timeout("socket"))
        hello = s.recv(512)
        s.sendall(b"USER anonymous\r\n")
        user = s.recv(512)
        s.sendall(b"PASS autopwn@lab.invalid\r\n")
        reply = s.recv(512)
        s.sendall(b"QUIT\r\n")
    code = reply[:3].decode("ascii", "replace")
    proof = (hello + user + reply).decode("latin-1", "replace")[:600]
    if code == "230":
        return VerifyResult(True, "anonymous-ftp", note="anonymous login accepted (230)", response=proof)
    return VerifyResult(False, "anonymous-ftp", note=f"anonymous login refused ({code})", response=proof,
                        conclusive=True)


@_run_safely
def _redis(f, p, ctx):
    data = _tcp(p["host"], p["port"], ctx, b"PING\r\n").decode("latin-1", "replace")
    if data.startswith("+PONG"):
        return VerifyResult(True, "redis-ping", note="PING answered without authentication", response=data[:200])
    return VerifyResult(False, "redis-ping", note=f"server answered {data[:60]!r}", response=data[:200],
                        conclusive=data.startswith("-"))


@_run_safely
def _memcached(f, p, ctx):
    data = _tcp(p["host"], p["port"], ctx, b"version\r\n").decode("latin-1", "replace")
    ok = data.startswith("VERSION")
    return VerifyResult(ok, "memcached-version", note="version answered without authentication" if ok
                        else "no unauthenticated answer", response=data[:200], conclusive=True)


@_run_safely
def _git(f, p, ctx):
    with governed_client(ctx.governor, timeout=ctx.governor.timeout("http"), verify=False,
                         follow_redirects=False) as c:
        r = c.get(p["url"])
    body = r.text[:2000]
    if r.status_code == 200 and "[core]" in body:
        return VerifyResult(True, "http-get", note="the .git file is served", request=f"GET {p['url']}",
                            response=f"HTTP {r.status_code}\n{body[:400]}")
    return VerifyResult(False, "http-get", note=f"HTTP {r.status_code}, no repository data",
                        request=f"GET {p['url']}", conclusive=r.status_code in (403, 404, 410))


# ── configuration verification ─────────────────────────────────────────────

@_run_safely
def _tls_cert(f, p, ctx):
    sctx = ssl.create_default_context()
    sctx.check_hostname, sctx.verify_mode = False, ssl.CERT_NONE
    ctx.governor.wait(p["host"], kind="port")
    with socket.create_connection((p["host"], p["port"]), timeout=ctx.governor.timeout("socket")) as raw, \
            sctx.wrap_socket(raw, server_hostname=p["host"]) as s:
        der = s.getpeercert(binary_form=True)
    from cryptography import x509
    cert = x509.load_der_x509_certificate(der)
    title = f.title.lower()
    facts = {"not_after": cert.not_valid_after_utc.isoformat(), "issuer": cert.issuer.rfc4514_string(),
             "subject": cert.subject.rfc4514_string(), "sig": cert.signature_hash_algorithm.name
             if cert.signature_hash_algorithm else "", "bits": getattr(cert.public_key(), "key_size", 0)}
    if "expired" in title:
        bad = cert.not_valid_after_utc < datetime.now(UTC)
    elif "self-signed" in title:
        bad = cert.issuer == cert.subject
    elif "key" in title:
        bad = facts["bits"] and facts["bits"] < 2048
    elif "signature" in title:
        bad = facts["sig"] in ("md5", "sha1")
    else:
        return VerifyResult(False, "tls-certificate", note="no check for this certificate issue")
    return VerifyResult(bool(bad), "tls-certificate", note=("still " if bad else "no longer ") + f.title.lower(),
                        response=str(facts), conclusive=True)


def _name_lists(payload: bytes) -> list[list[str]]:
    """Algorithm lists from an SSH_MSG_KEXINIT payload (after msg byte + cookie)."""
    pos, out = 17, []
    for _ in range(10):
        (n,) = struct.unpack(">I", payload[pos:pos + 4])
        out.append(payload[pos + 4:pos + 4 + n].decode("ascii", "replace").split(","))
        pos += 4 + n
    return out


@_run_safely
def _ssh_algos(f, p, ctx):
    ctx.governor.wait(p["host"], kind="port")
    with socket.create_connection((p["host"], p["port"]), timeout=ctx.governor.timeout("socket")) as s:
        s.settimeout(ctx.governor.timeout("socket"))
        s.sendall(b"SSH-2.0-AutoPwn_check\r\n")
        buf = b""
        while b"\n" not in buf:
            buf += s.recv(256)
        banner, _, rest = buf.partition(b"\n")
        while len(rest) < 5 or len(rest) < 4 + struct.unpack(">I", rest[:4])[0]:
            chunk = s.recv(4096)
            if not chunk:
                raise ValueError("connection closed before the key exchange offer")
            rest += chunk
    length, pad = struct.unpack(">IB", rest[:5])
    payload = rest[5:4 + length - pad]
    if not payload or payload[0] != 20:
        raise ValueError("no SSH_MSG_KEXINIT")
    lists = _name_lists(payload)
    offered = {"kex_algorithms": lists[0], "server_host_key_algorithms": lists[1],
               "encryption_algorithms": lists[2] + lists[3], "mac_algorithms": lists[4] + lists[5]}
    weak = sorted({a for kind, needles in WEAK_SSH.items() for a in offered[kind] if any(n in a for n in needles)})
    return VerifyResult(bool(weak), "ssh-kexinit", note=("server offers: " + ", ".join(weak)) if weak
                        else "no weak algorithms offered", response=banner.decode("latin-1", "replace").strip(),
                        conclusive=True)


# ── rule-based recheck with the original safe tool ─────────────────────────

def _nse_recheck(f, p, ctx):
    res = get("nse").run(AdapterJob([p["host"]], {"ports": [p["port"]] if p.get("port") else [],
                                                  "scripts": p["scripts"]}), governor=ctx.governor)
    if not res.ok:
        return VerifyResult(False, "nse-recheck", note=res.error)
    hit = f.title in {x.title for x in res.findings}
    return VerifyResult(hit, "nse-recheck", note=f"re-ran {', '.join(p['scripts'])}: "
                        + ("same result" if hit else "issue not reported again"), conclusive=True)


def _nuclei_recheck(f, p, ctx):
    res = get("nuclei").run(AdapterJob([p["target"]], {"ids": p["templates"], "protocols": NUCLEI_SERVICE_PROTOCOLS}),
                            governor=ctx.governor)
    if not res.ok:
        return VerifyResult(False, "nuclei-recheck", note=res.error)
    hit = any(x.rule_id in p["templates"] for x in res.findings)
    return VerifyResult(hit, "nuclei-recheck", note=f"re-ran template(s) {', '.join(p['templates'])}: "
                        + ("matched again" if hit else "no match"), conclusive=True)


def _intel_passive(f, p, ctx):
    """Threat-intel findings are confirmed from data, never by contacting the
    indicator: seen in the lab's traffic, or listed by two or more sources,
    or by one current (≤ 30 days) high-confidence (≥ 75) source."""
    import time

    from ..intel.pipeline import describe
    if ctx.intel is None:
        return VerifyResult(False, "intel-passive", note="no threat-intel data loaded")
    hits = ctx.intel.match(p["value"])
    if not hits:
        return VerifyResult(False, "intel-passive", note=f"{p['value']} is no longer listed in any feed",
                            conclusive=True)
    info = describe(hits)
    current = time.time() - info["last_seen"] <= 30 * 86400
    if p.get("seen"):
        why = "seen in the lab's traffic"
    elif len(info["sources"]) >= 2:
        why = f"listed by {len(info['sources'])} sources"
    elif info["confidence"] >= 75 and current:
        why = f"current high-confidence listing ({info['sources'][0]}, confidence {info['confidence']})"
    else:
        why = ""
    if why:
        return VerifyResult(True, "intel-passive", note=f"{p['value']}: {why}", response=str(info))
    return VerifyResult(False, "intel-passive", note=f"{p['value']}: single, older or low-confidence listing — "
                        "check the host's own logs", response=str(info))


def _version_only(f, p, ctx):
    return VerifyResult(False, "version-only", note="matched on the reported version only; distributions backport "
                        "fixes, so confirm the installed patch level (package changelog) by hand")


def _target(f: Finding) -> dict:
    return {"host": f.target.host, "port": f.port}


def _nse_scripts(f: Finding) -> list[str]:
    return sorted({r.split(":")[1] for r in _rules(f) if r.startswith("nse:")})


def _nuclei_templates(f: Finding) -> list[str]:
    return sorted({r.split(":", 1)[1] for r in _rules(f) if r.startswith("nuclei:")})


VALIDATORS: list[Validator] = [
    Validator("ml-hint", lambda f: "domain-classifier" in f.sources,
              lambda f, p, ctx: VerifyResult(False, "ml-hint", note="a model's guess is never a confirmation — "
                                             "a feed listing, traffic or a human check must confirm it"),
              lambda f: {}),
    Validator("intel-passive", lambda f: "threat-intel" in f.sources, _intel_passive,
              lambda f: {"value": (f.risk.get("intel") or {}).get("value") or f.target.host,
                         "seen": bool(f.risk.get("seen_in_traffic") or f.risk.get("c2_communication"))}),
    Validator("anonymous-ftp", lambda f: _issue(f, "anonymous-ftp") and bool(f.port), _ftp_anon, _target),
    Validator("redis-ping", lambda f: _issue(f, "redis-unauthenticated") and bool(f.port), _redis, _target),
    Validator("memcached-version", lambda f: "memcached" in f.title.lower() and bool(f.port), _memcached, _target),
    Validator("http-get", lambda f: _issue(f, "git-exposure") and bool(f.target.url), _git,
              lambda f: {"url": f.target.url}),
    Validator("tls-certificate", lambda f: "certificate" in f.title.lower() and bool(f.port), _tls_cert, _target),
    Validator("ssh-kexinit", lambda f: _issue(f, "weak-ssh-algorithms") and bool(f.port), _ssh_algos, _target),
    Validator("nse-recheck", lambda f: bool(_nse_scripts(f)), _nse_recheck,
              lambda f: {**_target(f), "scripts": _nse_scripts(f)}),
    Validator("nuclei-recheck", lambda f: bool(_nuclei_templates(f)), _nuclei_recheck,
              lambda f: {"target": f.target.url or f"{f.target.host}:{f.port}", "templates": _nuclei_templates(f)}),
    Validator("version-only", lambda f: f.sources == ["cve-matcher"], _version_only, lambda f: {}),
]
BY_NAME = {v.name: v for v in VALIDATORS}


# what each check does, in words an operator approves (T5.5)
DOES = {
    "ml-hint": "nothing is sent: a model's hint is never confirmed automatically",
    "intel-passive": "nothing is sent to the indicator: checks feed listings and recorded traffic",
    "anonymous-ftp": "logs in as 'anonymous' (a documented default), lists nothing, disconnects",
    "redis-ping": "sends PING and INFO server without credentials, reads the reply",
    "memcached-version": "sends 'version' and reads the reply",
    "http-get": "one GET of the exposed path (e.g. /.git/HEAD), reads the reply",
    "tls-certificate": "a TLS handshake that reads the certificate",
    "ssh-kexinit": "reads the SSH server's key-exchange offer, then disconnects before login",
    "nse-recheck": "re-runs the same safe nmap script that reported the issue",
    "nuclei-recheck": "re-runs the same nuclei template that reported the issue",
    "version-only": "nothing is sent: a version match can't be confirmed safely, so it stays inconclusive",
}


def pick(f: Finding) -> Validator | None:
    return next((v for v in VALIDATORS if v.applies(f)), None)


def applicable(f: Finding) -> list[Validator]:
    """Every safe check that fits this finding, the default (Stage 6's) first."""
    return [v for v in VALIDATORS if v.applies(f)]


def run_recipe(f: Finding, recipe: dict, ctx) -> VerifyResult:
    v = BY_NAME.get(recipe.get("validator", ""))
    if v is None:
        return VerifyResult(False, "none", note=f"unknown validator '{recipe.get('validator')}'")
    return v.check(f, {**recipe.get("params", {}), "_name": v.name}, ctx)
