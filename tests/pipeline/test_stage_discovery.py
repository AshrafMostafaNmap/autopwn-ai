"""Stage 2 (T3.2): asset discovery with nmap -sn, and the TCP sweep fallback."""
from __future__ import annotations

import shutil
import socket

import pytest

import autopwn.adapters.base as ab
from autopwn.adapters import AdapterJob, get
from autopwn.govern.rate import PROFILES, RateGovernor
from autopwn.models import ApprovedTargets, Criticality, Exposure, RunStatus, Scan, ScopeSpec
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.discovery import DiscoveryStage, TcpSweep, flatten
from autopwn.recon.runner import CommandResult

XML = """<?xml version="1.0"?><nmaprun>
<host><status state="up" reason="arp-response"/><address addr="10.10.0.20" addrtype="ipv4"/>
 <address addr="02:42:AC:11:00:14" addrtype="mac" vendor="Docker"/><hostnames><hostname name="db.lab" type="user"/></hostnames></host>
<host><status state="up" reason="conn-refused"/><address addr="10.10.0.5" addrtype="ipv4"/><hostnames/></host>
<host><status state="down" reason="no-response"/><address addr="10.10.0.6" addrtype="ipv4"/></host>
</nmaprun>"""


@pytest.fixture
def fake_nmap(monkeypatch):
    calls, box = [], {"stdout": XML, "rc": 0, "present": True}

    def run(binary, args, **kw):
        calls.append(list(args))
        return CommandResult(ok=box["rc"] == 0, binary=binary, argv_redacted=[binary], returncode=box["rc"],
                             stdout=box["stdout"], stderr="nmap: died" if box["rc"] else "")
    monkeypatch.setattr(ab, "run", run)
    monkeypatch.setattr(ab, "available", lambda b: box["present"])
    return calls, box


def _ctx(scope=None, **kw):
    scope = scope or ScopeSpec(["10.10.0.0/24"], criticality={"10.10.0.20": Criticality.HIGH},
                               exposure=Exposure.ISOLATED)
    return StageContext(scan=Scan(["10.10.0.0/24"]), scope=scope, **kw)


def test_nmap_discovery_reads_live_hosts(fake_nmap):
    calls, _ = fake_nmap
    ctx = _ctx(governor=RateGovernor(PROFILES["quiet"]))
    run, out = run_stage(DiscoveryStage(), [ApprovedTargets(["10.10.0.0/25", "10.10.0.128/25"])], ctx)
    assert run.status is RunStatus.COMPLETED and run.adapters == {"nmap-discovery": "completed"}
    assert [a.address for a in out.items] == ["10.10.0.5", "10.10.0.20"]          # sorted numerically
    db = out.items[1]
    assert db.sources == ["arp"] and db.mac == "02:42:AC:11:00:14" and db.hostnames == ["db.lab"]
    assert db.criticality is Criticality.HIGH and db.exposure is Exposure.ISOLATED
    assert out.items[0].sources == ["tcp"] and out.items[0].criticality is Criticality.MEDIUM
    argv = calls[-1]
    assert argv[:2] == ["-sn", "-n"] and "-T2" in argv and argv[-2:] == ["10.10.0.0/25", "10.10.0.128/25"]


def test_out_of_scope_targets_never_reach_nmap(fake_nmap):
    calls, _ = fake_nmap
    run_stage(DiscoveryStage(), ["10.10.0.0/24", "10.0.0.0/8", "8.8.8.8"], _ctx())
    assert calls[-1][-1] == "10.10.0.0/24" and "8.8.8.8" not in calls[-1]


def test_falls_back_to_the_sweep_when_nmap_is_missing_or_fails(fake_nmap):
    _, box = fake_nmap

    class Sweep(TcpSweep):
        def run(self, targets, ctx):
            from autopwn.models import Asset
            return [Asset("10.10.0.9", sources=["tcp"])]
    box["present"] = False
    run, out = run_stage(DiscoveryStage(Sweep()), ["10.10.0.0/28"], _ctx())
    assert run.status is RunStatus.COMPLETED and [a.address for a in out.items] == ["10.10.0.9"]
    assert run.adapters == {"nmap-discovery": "skipped: not installed", "tcp-sweep": "completed"}
    box.update(present=True, rc=1, stdout="")
    run, _ = run_stage(DiscoveryStage(Sweep()), ["10.10.0.0/28"], _ctx())
    assert run.status is RunStatus.PARTIAL and run.adapters["nmap-discovery"].startswith("failed")


def test_unreadable_xml_is_a_failure_not_a_crash(fake_nmap):
    _, box = fake_nmap
    box["stdout"] = "<nmaprun><host>"
    res = get("nmap-discovery").run(AdapterJob(["10.10.0.5"]))
    assert not res.ok and "unreadable nmap XML" in res.error


def test_sweep_expands_ranges_and_resolves_names():
    sweep = TcpSweep()
    assert [a for a, _ in sweep.addresses("10.0.0.0/30")] == ["10.0.0.1", "10.0.0.2"]
    assert sweep.addresses("10.0.0.7/32") == [("10.0.0.7", "")]
    assert sweep.addresses("localhost")[0][1] == "localhost"
    assert sweep.addresses("no-such-host.invalid") == []


def test_sweep_finds_a_real_listener_and_treats_refusal_as_alive():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]
    try:
        ctx = _ctx(scope=ScopeSpec(["127.0.0.0/30"], ["127.0.0.2"]),
                   governor=RateGovernor(PROFILES["aggressive"], timeouts={"port_connect": 0.3}))
        found = TcpSweep(ports=(port,)).run(["127.0.0.1", "127.0.0.2"], ctx)
        assert [a.address for a in found] == ["127.0.0.1"]                      # .2 is out of scope: not probed
        closed = TcpSweep(ports=(1,)).run(["127.0.0.1"], ctx)                    # refused = a host answered
        assert [a.address for a in closed] == ["127.0.0.1"]
        silent = TcpSweep(ports=(9,)).run(["192.0.2.1"], _ctx(scope=ScopeSpec(["192.0.2.0/24"]),
                                          governor=RateGovernor(timeouts={"port_connect": 0.2})))
        assert silent == []
    finally:
        srv.close()


def test_flatten_accepts_stage1_output_and_strings():
    assert flatten([ApprovedTargets(["a", "b"]), "b", "c"]) == ["a", "b", "c"]


@pytest.mark.skipif(shutil.which("nmap") is None, reason="nmap not installed")
def test_real_nmap_finds_localhost():
    ctx = _ctx(scope=ScopeSpec(["127.0.0.1"]), governor=RateGovernor(PROFILES["aggressive"]))
    run, out = run_stage(DiscoveryStage(), ["127.0.0.1"], ctx)
    assert run.status is RunStatus.COMPLETED and [a.address for a in out.items] == ["127.0.0.1"]
