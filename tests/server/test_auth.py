"""Sessions, tokens and the sign-in API (T6.6), end to end over HTTP."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from autopwn.server import ServerSettings, create_app

CID = "client-instance-0001"
SCOPE = {"in_scope": ["172.30.66.0/24"]}


class Server:
    def __init__(self, tmp_path, **settings):
        self.app = create_app(ServerSettings(data_dir=tmp_path / "srv", announce=False, **settings))
        self.ctx = self.app.state.ctx
        self.http = TestClient(self.app)
        self.ctx.accounts.create("doctor", "supervisor", password="a long admin password")

    def call(self, method, url, token=None, cid=CID, headers=None, **kw):
        headers = {"X-AutoPwn-Client": cid, **({"Authorization": f"Bearer {token}"} if token else {}),
                   **(headers or {})}
        return self.http.request(method, url, headers=headers, **kw)

    def supervisor(self):
        r = self.call("POST", "/api/auth/supervisor", json={"username": "doctor", "password": "a long admin password"})
        assert r.status_code == 200, r.text
        return r.json()["access_token"]


@pytest.fixture
def srv(tmp_path):
    return Server(tmp_path)


def _lab_with_student(srv):
    sup = srv.supervisor()
    lab = srv.call("POST", "/api/labs", sup, json={"name": "Week 3", "scope": SCOPE}).json()
    new = srv.call("POST", "/api/users", sup, json={"username": "ali", "display_name": "Ali"}).json()
    assert len(new["one_time_pin"]) == 8 and new["must_change"]
    assert srv.call("POST", f"/api/labs/{lab['id']}/members", sup, json={"username": "ali"}).status_code == 201
    return sup, lab, new["one_time_pin"]


def test_full_student_flow(srv):
    sup, lab, otp = _lab_with_student(srv)
    labs = srv.call("GET", "/api/labs/public").json()
    assert labs == [{"id": lab["id"], "name": "Week 3", "open": True}]            # no scope on the public list

    r = srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "ali", "pin": otp})
    assert r.status_code == 200 and r.json()["must_change_pin"] and r.json()["lab"]["scope"]["in_scope"]
    tok = r.json()["access_token"]
    assert srv.call("GET", f"/api/labs/{lab['id']}", tok).status_code == 403     # students: not supervisor API
    blocked = srv.call("GET", "/api/users", tok)
    assert blocked.status_code == 403 and "one-time PIN" in blocked.json()["detail"]
    assert srv.call("POST", "/api/auth/pin", tok, json={"old_pin": otp, "new_pin": "123456"}).status_code == 400
    assert srv.call("POST", "/api/auth/pin", tok, json={"old_pin": otp, "new_pin": "520741"}).json() == {"ok": True}
    me = srv.call("GET", "/api/me", tok).json()
    assert me["lab_id"] == lab["id"] and me["user"]["username"] == "ali" and me["ip"] == "testclient"
    assert me["membership"]["added_by"] == "doctor"

    assert srv.call("POST", "/api/auth/logout", tok).json() == {"ok": True}
    assert srv.call("GET", "/api/me", tok).status_code == 401


def test_wrong_pins_lock_and_alert_the_supervisor(srv):
    sup, lab, otp = _lab_with_student(srv)
    body = {"lab_id": lab["id"], "username": "ali", "pin": "999000"}
    codes = [srv.call("POST", "/api/auth/lab", json=body).status_code for _ in range(5)]
    assert codes == [401, 401, 401, 401, 423]
    right = srv.call("POST", "/api/auth/lab", json={**body, "pin": otp})
    assert right.status_code == 423                                   # locked even with the right PIN
    alerts = srv.call("GET", "/api/alerts", sup).json()
    assert alerts[0]["kind"] == "login.locked" and alerts[0]["lab_id"] == lab["id"]
    assert srv.call("POST", f"/api/labs/{lab['id']}/unlock", sup, json={"username": "ali"}).json()["unlocked"]
    assert srv.call("POST", "/api/auth/lab", json={**body, "pin": otp}).status_code == 200


def test_tokens_are_bound_to_the_client_and_refresh_rotates(srv):
    sup, lab, otp = _lab_with_student(srv)
    r = srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "ali", "pin": otp}).json()
    assert srv.call("GET", "/api/me", r["access_token"], cid="another-client-9999").status_code == 401
    assert srv.call("POST", "/api/auth/lab", cid="short",
                    json={"lab_id": lab["id"], "username": "ali", "pin": otp}).status_code == 400

    first = r["refresh_token"]
    new = srv.call("POST", "/api/auth/refresh", json={"refresh_token": first}).json()
    assert new["refresh_token"] != first and new["session_id"] == r["session_id"]
    stolen = srv.call("POST", "/api/auth/refresh", json={"refresh_token": first})      # replay of the old one
    assert stolen.status_code == 401 and "already used" in stolen.json()["detail"]
    assert srv.call("POST", "/api/auth/refresh", json={"refresh_token": new["refresh_token"]}).status_code == 401
    assert srv.call("GET", "/api/me", new["access_token"]).status_code == 401          # session revoked


def test_idle_timeout_and_expiry(srv):
    sup = srv.supervisor()
    sessions = srv.ctx.sessions
    real = sessions.clock
    try:
        t0 = real()
        sessions.clock = lambda: t0 + 16 * 60                                         # idle 16 min
        r = srv.call("GET", "/api/users", sup)
        assert r.status_code == 401                                                   # access expired too
    finally:
        sessions.clock = real
    assert srv.call("GET", "/api/users", sup).status_code == 401                      # session closed for good


def test_supervisor_management_and_viewer_read_only(srv):
    sup = srv.supervisor()
    assert srv.call("POST", "/api/users", sup, json={"username": "eve", "role": "viewer",
                                                     "password": "viewer password ok"}).status_code == 201
    view = srv.call("POST", "/api/auth/supervisor", json={"username": "eve", "password": "viewer password ok"}).json()
    vt = view["access_token"]
    assert srv.call("GET", "/api/labs", vt).status_code == 200
    assert srv.call("POST", "/api/labs", vt, json={"name": "x", "scope": SCOPE}).status_code == 403

    rows = srv.call("POST", "/api/users/import", sup, content="username,name\nmona,Mona\nbad name,X\n",
                    headers={"Content-Type": "text/csv"}).json()
    assert rows[0]["username"] == "mona" and "one_time_pin" in rows[0] and "error" in rows[1]
    assert srv.call("POST", "/api/labs", sup, json={"name": "x", "scope": {"in_scope": []}}).status_code == 400
    lab = srv.call("POST", "/api/labs", sup, json={"name": "L", "scope": SCOPE}).json()
    ch = srv.call("PATCH", f"/api/labs/{lab['id']}", sup, json={"open": False, "roe": {"rate": "quiet"}}).json()
    assert ch["open"] is False and ch["roe"]["rate"] == "quiet"
    assert srv.call("GET", "/api/labs/public").json() == []
    assert srv.call("DELETE", f"/api/labs/{lab['id']}", sup).json() == {"deleted": lab["id"]}


def test_disabling_a_student_ends_their_sessions(srv):
    sup, lab, otp = _lab_with_student(srv)
    tok = srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "ali", "pin": otp}).json()
    srv.call("POST", "/api/users/ali/active", sup, json={"active": False})
    assert srv.call("GET", "/api/me", tok["access_token"]).status_code == 401
    assert srv.call("POST", "/api/auth/lab", json={"lab_id": lab["id"], "username": "ali",
                                                   "pin": otp}).status_code == 401


def test_login_rate_limit_per_ip(tmp_path):
    srv = Server(tmp_path, login_per_minute=3)
    for _ in range(3):
        srv.call("POST", "/api/auth/supervisor", json={"username": "x", "password": "y"})
    r = srv.call("POST", "/api/auth/supervisor", json={"username": "x", "password": "y"})
    assert r.status_code == 429 and int(r.headers["Retry-After"]) > 0
