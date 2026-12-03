"""The dashboard is served by the API server (T8.1): the app for every
non-API path, strict security headers, no file outside the build."""
from __future__ import annotations

from tests.server.test_auth import Server


def test_app_routes_and_headers(tmp_path):
    srv = Server(tmp_path)
    for path in ("/", "/labs", "/labs/LAB-ABC123/findings", "/student"):
        r = srv.http.get(path)
        assert r.status_code == 200 and '<div id="root">' in r.text, path
        assert r.headers["cache-control"] == "no-store"
        csp = r.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
        assert r.headers["x-frame-options"] == "DENY" and r.headers["referrer-policy"] == "no-referrer"
    assert srv.http.get("/favicon.svg").headers["content-type"].startswith("image/svg")
    asset = next(p for p in (srv.app.routes) if getattr(p, "name", "") == "assets")
    assert asset is not None
    js = srv.http.get("/").text.split('src="')[1].split('"')[0]
    assert srv.http.get(js).status_code == 200
    r = srv.http.get("/api/nope")
    assert r.status_code == 404 and r.json()["detail"] in ("Not Found", "no such endpoint")
    assert srv.http.get("/api/health").json()["status"] == "ok"                        # the API still wins
    assert srv.http.get("/api/health").headers["x-content-type-options"] == "nosniff"
    leak = srv.http.get("/..%2f..%2fsettings.py")
    assert leak.status_code == 200 and '<div id="root">' in leak.text                  # the app, never the file


def test_without_a_build(tmp_path):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from autopwn.server import web
    app = FastAPI()
    web.setup(app, tmp_path / "nothing")
    assert "dashboard is not built" in TestClient(app).get("/labs").text
