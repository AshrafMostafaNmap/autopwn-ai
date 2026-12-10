"""Stage 6 (T4.2): safe validation against real local servers."""
from __future__ import annotations

import socket
import struct
import threading

import pytest

from autopwn.core.findings import Finding, SeverityInfo, Status, Target
from autopwn.govern.rate import PROFILES, RateGovernor
from autopwn.models import RulesOfEngagement, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.validate import ValidateStage
from autopwn.pipeline.validators import pick, run_recipe


def serve(handler):
    """A one-thread TCP server on 127.0.0.1; returns its port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                handler(c)
            except OSError:
                pass
            finally:
                c.close()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def ftp(anonymous_ok: bool):
    def h(c):
        c.sendall(b"220 lab ftp\r\n")
        c.recv(64)
        c.sendall(b"331 Please specify the password.\r\n")
        c.recv(64)
        c.sendall(b"230 Login successful.\r\n" if anonymous_ok else b"530 Login incorrect.\r\n")
    return serve(h)


def redis(auth: bool):
    def h(c):
        c.recv(64)
        c.sendall(b"-NOAUTH Authentication required.\r\n" if auth else b"+PONG\r\n")
    return serve(h)


def ssh(kex: list[str], ciphers: list[str]):
    def lists():
        names = [kex, ["ssh-ed25519"], ciphers, ciphers, ["hmac-sha2-256"], ["hmac-sha2-256"], ["none"], ["none"],
                 [], []]
        return b"".join(struct.pack(">I", len(",".join(n))) + ",".join(n).encode() for n in names)

    def h(c):
        c.sendall(b"SSH-2.0-OpenSSH_8.3\r\n")
        c.recv(64)
        payload = bytes([20]) + b"\x00" * 16 + lists() + b"\x00" + b"\x00\x00\x00\x00"
        pad = 8 - ((len(payload) + 5) % 8) or 8
        c.sendall(struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad)
    return serve(h)


def F(title, rules, port, status="detected", url=None, sources=("nse",)):
    return Finding(id=f"F-{port}-{title[:5]}", title=title, target=Target(host="127.0.0.1", url=url),
                   severity=SeverityInfo(5.3), status=status, port=port, sources=list(sources),
                   validation={"rules": rules})


def _ctx(**kw):
    return StageContext(scan=Scan(["127.0.0.1"]), scope=ScopeSpec(["127.0.0.1"]),
                        roe=kw.pop("roe", RulesOfEngagement(validation_needs_approval=False)),
                        governor=RateGovernor(PROFILES["aggressive"], timeouts={"socket": 2}), **kw)


def test_anonymous_ftp_confirmed_and_unconfirmed():
    yes, no = F("Anonymous FTP login allowed", ["nse:ftp-anon"], ftp(True)), \
        F("Anonymous FTP login allowed", ["nse:ftp-anon"], ftp(False))
    run, out = run_stage(ValidateStage(), [yes, no], _ctx())
    assert run.status is RunStatus.COMPLETED
    assert yes.status is Status.CONFIRMED and "230" in yes.validation["note"] and "230 Login" in yes.evidence.response
    assert no.status is Status.UNCONFIRMED and yes.validation["recipe"]["validator"] == "anonymous-ftp"
    assert yes.confidence >= 0.95 and yes.validation["approved_by"] == "rules of engagement"


def test_redis_ping():
    open_, locked = F("Redis without authentication", ["nse:redis-info"], redis(False)), \
        F("Redis without authentication", ["nse:redis-info"], redis(True))
    run_stage(ValidateStage(), [open_, locked], _ctx())
    assert open_.status is Status.CONFIRMED and locked.status is Status.UNCONFIRMED


def test_ssh_key_exchange_offer_is_read_without_logging_in():
    weak = F("Weak SSH algorithms offered", ["nse:ssh2-enum-algos"],
             ssh(["curve25519-sha256", "diffie-hellman-group1-sha1"], ["aes128-ctr", "aes128-cbc"]))
    strong = F("Weak SSH algorithms offered", ["nse:ssh2-enum-algos"], ssh(["curve25519-sha256"], ["aes128-ctr"]))
    run_stage(ValidateStage(), [weak, strong], _ctx())
    assert weak.status is Status.CONFIRMED and "diffie-hellman-group1-sha1" in weak.validation["note"]
    assert "aes128-cbc" in weak.validation["note"] and strong.status is Status.UNCONFIRMED


def test_unreachable_is_inconclusive_and_unknown_issues_say_so():
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    gone = F("Anonymous FTP login allowed", ["nse:ftp-anon"], port)
    odd = F("Something unusual", ["openvas:1.2.3"], 1234, sources=("openvas",))
    cve = F("MySQL 5.5.62: CVE-2020-1", ["cve-matcher:CVE-2020-1"], 3306, sources=("cve-matcher",))
    run_stage(ValidateStage(), [gone, odd, cve], _ctx())
    assert gone.status is Status.INCONCLUSIVE and "could not check" in gone.validation["note"]
    assert odd.status is Status.INCONCLUSIVE and "by hand" in odd.validation["note"]
    assert cve.status is Status.INCONCLUSIVE and "patch level" in cve.validation["note"]


def test_approval_gates_every_check():
    f = F("Anonymous FTP login allowed", ["nse:ftp-anon"], ftp(True))
    strict = RulesOfEngagement(validation_needs_approval=True)
    run_stage(ValidateStage(), [f], _ctx(roe=strict))                       # nobody to ask
    assert f.status is Status.DETECTED and f.validation["note"] == "awaiting approval"
    run_stage(ValidateStage(approve=lambda fi, r: False), [f], _ctx(roe=strict))
    assert f.status is Status.DETECTED and f.validation["note"] == "validation declined"
    seen = []
    run_stage(ValidateStage(approve=lambda fi, r: seen.append(r) or "doctor"), [f], _ctx(roe=strict))
    assert f.status is Status.CONFIRMED and f.validation["approved_by"] == "doctor"
    assert seen[0] == {"validator": "anonymous-ftp", "params": {"host": "127.0.0.1", "port": f.port}}


def test_validation_must_be_allowed_and_in_scope():
    f = F("Anonymous FTP login allowed", ["nse:ftp-anon"], ftp(True))
    run, _ = run_stage(ValidateStage(), [f], _ctx(roe=RulesOfEngagement(allowed=["discovery"])))
    assert run.status is RunStatus.SKIPPED and f.status is Status.DETECTED
    out_of_scope = StageContext(scan=Scan(["x"]), scope=ScopeSpec(["10.0.0.0/24"]),
                                roe=RulesOfEngagement(validation_needs_approval=False))
    run_stage(ValidateStage(), [f], out_of_scope)
    assert f.status is Status.DETECTED and "not in scope" in f.validation["note"]


def test_recipes_replay_and_confirmed_findings_are_left_alone():
    port = ftp(True)
    f = F("Anonymous FTP login allowed", ["nse:ftp-anon"], port)
    v = pick(f)
    res = run_recipe(f, {"validator": v.name, "params": v.params(f)}, _ctx())
    assert res.verified
    done = F("Anonymous FTP login allowed", ["nse:ftp-anon"], port, status="confirmed")
    _, out = run_stage(ValidateStage(), [done], _ctx())
    assert "recipe" not in done.validation and out.note == "nothing to validate"
    assert not run_recipe(f, {"validator": "rm-rf"}, _ctx()).verified


@pytest.mark.parametrize("title,validator", [
    ("Expired TLS certificate", "tls-certificate"), ("Memcached exposed without authentication",
                                                      "memcached-version"),
])
def test_pick(title, validator):
    assert pick(F(title, ["nse:x"], 443)).name == validator
