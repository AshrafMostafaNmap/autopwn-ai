"""Stage 3 (T3.3): port and service enumeration."""
from __future__ import annotations

import shutil
import socket
import threading

import pytest

import autopwn.adapters.base as ab
import autopwn.adapters.ports as aports
from autopwn.govern.rate import PROFILES, RateGovernor
from autopwn.models import Asset, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.enumeration import EnumerationOptions, EnumerationStage
from autopwn.recon.runner import CommandResult


def _xml(*hosts):
    body = ""
    for addr, ports in hosts:
        ps = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/>'
                     f'<service name="{n}" product="{prod}" version="{v}"{t}>{c}</service></port>'
                     for p, n, prod, v, t, c in ports)
        body += f'<host><status state="up"/><address addr="{addr}" addrtype="ipv4"/><ports>{ps}</ports></host>'
    return f"<nmaprun>{body}</nmaprun>"


@pytest.fixture
def fake(monkeypatch):
    calls, box = [], {"stdout": "", "rc": 0, "present": {"nmap", "naabu"}}

    def run(binary, args, **kw):
        calls.append((binary, list(args)))
        return CommandResult(ok=box["rc"] == 0, binary=binary, argv_redacted=[binary], returncode=box["rc"],
                             stdout=box["stdout"] if binary == "nmap" else box.get("naabu", ""))
    monkeypatch.setattr(ab, "run", run)
    monkeypatch.setattr(ab, "available", lambda b: b in box["present"])
    monkeypatch.setattr(aports, "nmap_privileged", lambda: (False, False))
    return calls, box


def _ctx(**kw):
    return StageContext(scan=Scan(["10.0.0.0/24"]), scope=ScopeSpec(["10.0.0.0/24"], ["10.0.0.1"]), **kw)


def test_services_with_versions_cpes_and_tls(fake):
    calls, box = fake
    box["stdout"] = _xml(("10.0.0.5", [(443, "http", "nginx", "1.18.0", ' tunnel="ssl"', "<cpe>cpe:/a:f5:nginx:1.18.0</cpe>"),
                                       (22, "ssh", "OpenSSH", "8.9p1", "", "")]))
    run, out = run_stage(EnumerationStage(), [Asset("10.0.0.5"), Asset("10.0.0.1"), "8.8.8.8"], _ctx())
    assert run.status is RunStatus.COMPLETED and run.adapters == {"nmap": "completed", "nmap[extra ports]": "completed"}
    assert [(s.port, s.name, s.product, s.cpe) for s in out.items] == [
        (22, "ssh", "OpenSSH", []), (443, "https", "nginx", ["cpe:/a:f5:nginx:1.18.0"])]   # found twice, kept once
    argv, extra = calls[0][1], calls[1][1]
    assert argv[0] == "-sT" and "-sV" in argv and argv[-1] == "10.0.0.5"         # .1 excluded, 8.8.8.8 out
    assert argv[argv.index("--top-ports") + 1] == "1000"
    # services often open without authentication that nmap's top 1000 leaves out (Redis, MongoDB…)
    assert extra[-1] == "10.0.0.5" and {"6379", "27017", "11211"} <= set(extra[extra.index("-p") + 1].split(","))


def test_ports_profile_and_syn_when_privileged(fake, monkeypatch):
    calls, _ = fake
    run_stage(EnumerationStage(EnumerationOptions(ports=[22, 80])), ["10.0.0.5"], _ctx())
    assert calls[-1][1][calls[-1][1].index("-p") + 1] == "22,80" and len(calls) == 1   # explicit ports: no extras
    run_stage(EnumerationStage(), ["10.0.0.5"], _ctx(governor=RateGovernor(PROFILES["quiet"])))
    assert calls[-2][1][calls[-2][1].index("--top-ports") + 1] == "100" and "-T2" in calls[-2][1]
    assert "-T2" in calls[-1][1] and "6379" in calls[-1][1][calls[-1][1].index("-p") + 1]   # same pace
    monkeypatch.setattr(aports, "nmap_privileged", lambda: (True, True))         # worker image with caps
    run_stage(EnumerationStage(EnumerationOptions(udp_top=20)), ["10.0.0.5"], _ctx())
    tcp, udp = calls[-3][1], calls[-2][1]                                      # then the extra ports
    assert tcp[0] == "-sS" and "--privileged" in tcp
    assert udp[0] == "-sU" and udp[udp.index("--top-ports") + 1] == "20"


def test_hosts_go_to_nmap_in_batches(fake):
    calls, box = fake
    hosts = [f"10.0.0.{i}" for i in range(2, 22)]                              # 20 hosts
    run, _ = run_stage(EnumerationStage(), hosts, _ctx())
    assert [len([a for a in c[1] if a.startswith("10.0.0.")]) for c in calls] == [16, 4, 16, 4]
    assert set(run.adapters) == {"nmap[1/2]", "nmap[2/2]", "nmap[extra ports 1/2]", "nmap[extra ports 2/2]"}


def test_without_nmap_naabu_then_connect_scan(fake):
    calls, box = fake
    box["present"] = {"naabu"}
    box["naabu"] = '{"ip": "10.0.0.5", "port": 8080}\n'
    run, out = run_stage(EnumerationStage(), ["10.0.0.5"], _ctx())
    assert [(s.port, s.source) for s in out.items] == [(8080, "naabu")]
    assert run.adapters["nmap"] == "skipped: not installed" and run.status is RunStatus.COMPLETED


def test_connect_scan_fallback_reads_banners(fake):
    _, box = fake
    box["present"] = set()
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_8.9p1\r\n")
        conn.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        ctx = StageContext(scan=Scan(["127.0.0.1"]), scope=ScopeSpec(["127.0.0.1"]))
        run, out = run_stage(EnumerationStage(EnumerationOptions(ports=[port])), ["127.0.0.1"], ctx)
        assert run.adapters["tcp-connect"] == "completed"
        assert [(s.port, s.banner) for s in out.items] == [(port, "SSH-2.0-OpenSSH_8.9p1")]
    finally:
        srv.close()


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap not installed")
def test_real_nmap_fingerprints_a_local_service():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]

    def serve():                                   # nmap's probes reset connections: never let that kill us
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.sendall(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n")
            except OSError:
                pass
            finally:
                conn.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        ctx = StageContext(scan=Scan(["127.0.0.1"]), scope=ScopeSpec(["127.0.0.1"]),
                           governor=RateGovernor(PROFILES["aggressive"]))
        run, out = run_stage(EnumerationStage(EnumerationOptions(ports=[port], scan_type="connect")),
                             ["127.0.0.1"], ctx)
        assert run.status is RunStatus.COMPLETED
        (svc,) = out.items
        assert svc.port == port and svc.name == "ssh" and "OpenSSH" in svc.product
        assert any(c.startswith("cpe:/a:openbsd:openssh") for c in svc.cpe)
    finally:
        srv.close()
