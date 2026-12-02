"""Per-student permissions and scope slices (T6.7)."""
from __future__ import annotations

import pytest

from autopwn.models import Lab, RulesOfEngagement, ScopeSpec
from autopwn.server.permissions import Permissions, PermissionError_, check_slice, effective, student_scope
from tests.test_server_auth import Server

LAB = Lab("L", scope=ScopeSpec(["172.30.66.0/24"], ["172.30.66.1"]))


def test_defaults_and_validation():
    p = Permissions()
    assert p.allows("discovery") and p.validation == "approval" and not p.mcp
    for bad in ({"validation": "yes"}, {"nmap": True}, {"token_budget": -1}, {"mcp": "on"}, {"models": "gpt"}):
        with pytest.raises(PermissionError_):
            Permissions.from_dict(bad)


def test_lab_rules_cap_member_permissions():
    lab = Lab("L", scope=LAB.scope, roe=RulesOfEngagement(allowed=["discovery", "port_scan", "validation"],
                                                         validation_needs_approval=True))
    p = effective(lab, {"permissions": {"vuln_scan": True, "validation": "allowed"}})
    assert p.discovery and not p.vuln_scan and not p.web and p.validation == "approval"
    lab.roe.allowed = ["discovery"]
    assert effective(lab, {}).validation == "off"


def test_scope_slice_must_be_inside_the_lab():
    assert check_slice(LAB, ["172.30.66.10", "172.30.66.16/28", "172.30.66.10"]) == ["172.30.66.10", "172.30.66.16/28"]
    for bad in (["10.0.0.5"], ["172.30.66.0/23"], ["172.30.66.1"]):
        with pytest.raises(PermissionError_, match="outside"):
            check_slice(LAB, bad)
    sc = student_scope(LAB, {"scope_slice": ["172.30.66.10"]})
    assert sc.in_scope == ["172.30.66.10"] and sc.out_of_scope == ["172.30.66.1"]
    assert student_scope(LAB, {}).in_scope == ["172.30.66.0/24"]


def test_api(tmp_path):
    srv = Server(tmp_path)
    sup = srv.supervisor()
    lab = srv.call("POST", "/api/labs", sup, json={"name": "L", "scope": {"in_scope": ["172.30.66.0/24"]}}).json()
    otp = srv.call("POST", "/api/users", sup, json={"username": "ali"}).json()["one_time_pin"]
    srv.call("POST", f"/api/labs/{lab['id']}/members", sup, json={"username": "ali"})
    base = f"/api/labs/{lab['id']}/members/ali"
    r = srv.call("PUT", f"{base}/permissions", sup, json={"vuln_scan": False, "validation": "allowed",
                                                          "token_budget": 50000})
    assert r.status_code == 200 and r.json()["permissions"]["token_budget"] == 50000
    assert r.json()["effective"]["validation"] == "approval"           # lab default: validation needs approval
    assert srv.call("PUT", f"{base}/permissions", sup, json={"validation": "maybe"}).status_code == 400
    assert srv.call("PUT", f"{base}/scope", sup, json={"targets": ["10.0.0.1"]}).status_code == 400
    assert srv.call("PUT", f"{base}/scope", sup, json={"targets": ["172.30.66.10"]}).json()["scope_slice"] == [
        "172.30.66.10"]
    assert srv.call("PUT", f"/api/labs/{lab['id']}/members/nobody/scope", sup, json={"targets": []}).status_code == 404

    tok = srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "ali", "pin": otp}).json()
    srv.call("POST", "/api/auth/pin", tok["access_token"], json={"old_pin": otp, "new_pin": "520741"})
    me = srv.call("GET", "/api/me", tok["access_token"]).json()
    assert me["permissions"]["vuln_scan"] is False and me["scope"]["in_scope"] == ["172.30.66.10"]
