"""The student view (T8.6): what /api/me tells a student about their lab,
their own requests, and that they see nothing of anyone else."""
from __future__ import annotations

from tests.test_server_findings import scan, setup


def test_me_describes_the_lab_for_the_student(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    srv.call("PUT", f"/api/labs/{lab['id']}/members/ali/permissions", sup,
             json={"validation": "allowed", "token_budget": 50_000, "vuln_scan": False})
    srv.call("PUT", f"/api/labs/{lab['id']}/members/ali/scope", sup, json={"targets": ["172.30.66.10"]})
    me = srv.call("GET", "/api/me", ali).json()
    assert me["lab"]["id"] == lab["id"] and me["lab"]["open"] is True and me["lab"]["window_open"] is True
    assert me["lab"]["roe"]["rate"] == "balanced" and me["lab"]["roe"]["validation_needs_approval"] is False
    assert me["scope"]["in_scope"] == ["172.30.66.10"] and "172.30.66.1" in me["scope"]["out_of_scope"]
    assert me["permissions"]["vuln_scan"] is False and me["permissions"]["token_budget"] == 50_000
    assert me["budget"]["student_limit"] == 50_000 and me["budget"]["student_used"] == 0
    assert "lab" not in srv.call("GET", "/api/me", sup).json()                 # staff: no lab session


def test_student_sees_only_their_own(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    scan(srv, lab, ali)
    scan(srv, lab, sara)
    for tok, name in ((ali, "ali"), (sara, "sara")):
        assert [s["created_by"] for s in srv.call("GET", f"/api/labs/{lab['id']}/scans", tok).json()] == [name]
        assert {f["owner"] for f in srv.call("GET", "/api/findings", tok).json()["items"]} == {name}
        assert set(srv.call("GET", "/api/findings/stats", tok).json()["owners"]) == {name}
    for path in ("/api/labs", f"/api/labs/{lab['id']}", "/api/users", "/api/audit", "/api/alerts",
                 f"/api/labs/{lab['id']}/workspaces"):
        assert srv.call("GET", path, ali).status_code == 403, path


def test_student_sees_every_answer_to_their_requests(tmp_path):
    srv, sup, lab, ali, sara = setup(tmp_path)
    ask = lambda tok, what: srv.call("POST", "/api/approvals", tok, json={"what": what}).json()  # noqa: E731
    first, _ = ask(ali, "ftp-anon on 172.30.66.10:21"), ask(ali, "http-get on 172.30.66.12:80")
    ask(sara, "smb on 172.30.66.15:445")
    srv.call("POST", f"/api/approvals/{first['id']}/decide", sup, json={"approve": False, "note": "not today"})
    mine = srv.call("GET", "/api/approvals", ali, params={"status": "all"}).json()
    assert sorted(a["status"] for a in mine) == ["denied", "pending"] and {a["requested_by"] for a in mine} == {"ali"}
    assert len(srv.call("GET", "/api/approvals", ali).json()) == 1                      # default: waiting only
    assert len(srv.call("GET", "/api/approvals", sup, params={"status": "all"}).json()) == 3
