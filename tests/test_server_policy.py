"""Policy at dispatch (T6.8)."""
from __future__ import annotations

from autopwn.server.policy import technique_for_tool
from tests.test_server_auth import Server


def _setup(tmp_path, roe=None, perms=None, slice_=None):
    srv = Server(tmp_path)
    sup = srv.supervisor()
    lab = srv.call("POST", "/api/labs", sup, json={"name": "L", "roe": roe or {},
                                                   "scope": {"in_scope": ["172.30.66.0/24"],
                                                             "out_of_scope": ["172.30.66.1"]}}).json()
    otp = srv.call("POST", "/api/users", sup, json={"username": "ali"}).json()["one_time_pin"]
    data = {**({"permissions": perms} if perms else {}), **({"scope_slice": slice_} if slice_ else {})}
    srv.call("POST", f"/api/labs/{lab['id']}/members", sup, json={"username": "ali", "data": data or None})
    tok = srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "ali", "pin": otp}).json()
    srv.call("POST", "/api/auth/pin", tok["access_token"], json={"old_pin": otp, "new_pin": "520741"})
    return srv, sup, lab, tok["access_token"]


def ask(srv, tok, **body):
    return srv.call("POST", "/api/policy/check", tok, json=body).json()


def test_order_of_checks(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, perms={"vuln_scan": False}, slice_=["172.30.66.10"])
    ok = ask(srv, tok, technique="port_scan", targets=["172.30.66.10"])
    assert ok == {"allowed": True, "rate": "balanced", "needs_approval": False, "technique": "port_scan"}
    assert ask(srv, tok, technique="vuln_scan", targets=["172.30.66.10"])["step"] == "permission"
    out = ask(srv, tok, technique="port_scan", targets=["172.30.66.11", "172.30.66.1"])
    assert out["step"] == "scope" and len(out["rejected"]) == 2            # outside the slice / excluded
    assert ask(srv, tok, tool="verify_findings", category="verify")["needs_approval"] is True
    assert ask(srv, tok, tool="intel_lookup", category="intel")["allowed"] is True
    other = ask(srv, tok, lab_id="LAB-OTHER2", technique="discovery")
    assert other["step"] == "identity"
    srv.call("PATCH", f"/api/labs/{lab['id']}", sup, json={"open": False})
    assert ask(srv, tok, technique="discovery")["step"] == "lab"


def test_time_window(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path, roe={"windows": [{"days": [0], "start": "00:00", "end": "00:01"}]})
    srv.ctx.policy.clock = lambda: 1_801_000_000.0 + 3 * 86400                   # not that minute on a Monday
    out = ask(srv, tok, technique="discovery")
    assert out["step"] == "window" and "00:00–00:01" in out["reason"]


def test_repeated_scope_violations_alert_once(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    for _ in range(4):
        ask(srv, tok, technique="port_scan", targets=["8.8.8.8"])
    alerts = [a for a in srv.call("GET", "/api/alerts", sup).json() if a["kind"] == "scope.violations"]
    assert len(alerts) == 1 and "8.8.8.8" in alerts[0]["message"]


def test_supervisor_and_viewer(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    assert ask(srv, sup, lab_id=lab["id"], technique="validation", targets=["172.30.66.5"])["allowed"]
    assert ask(srv, sup, lab_id=lab["id"], technique="port_scan", targets=["10.0.0.1"])["step"] == "scope"
    srv.call("POST", "/api/users", sup, json={"username": "eve", "role": "viewer", "password": "viewer password ok"})
    vt = srv.call("POST", "/api/auth/supervisor", json={"username": "eve", "password": "viewer password ok"}).json()
    assert ask(srv, vt["access_token"], lab_id=lab["id"], technique="discovery")["step"] == "identity"


def test_tool_mapping():
    assert technique_for_tool("network_scan", "recon") == "port_scan"
    assert technique_for_tool("browser_open", "browser") == "browser"
    assert technique_for_tool("mcp__github__search", "") == "mcp"
    assert technique_for_tool("brand_new_tool", "") == "vuln_scan"
