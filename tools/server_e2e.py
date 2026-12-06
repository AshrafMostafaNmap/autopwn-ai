"""End-to-end check of a deployed AutoPwn team server, through its HTTP API.

It plays every role the way the dashboard and the client do:

1. the supervisor signs in, creates a lab and opens it;
2. enrols a student (one-time PIN), adds them to the lab with scan permissions;
3. the student opens the lab with the one-time PIN, changes it, opens it again;
4. a scan outside the lab's scope is refused by the policy;
5. a scan inside it runs on the workers, the supervisor approving each validation;
6. it prints every stage, every scanner's result and the findings.

Usage (the supervisor's password comes from the environment, never the command line):

    AUTOPWN_E2E_PASSWORD=… python tools/server_e2e.py https://192.168.122.63:8443 \\
        --user supervisor --scope 172.30.66.0/24 --targets 172.30.66.10 172.30.66.11 172.30.66.13

Exit status: 0 when every step passed and the scan finished (completed or partial),
1 otherwise. `--require-adapters nuclei openvas` also fails the run when one of those
scanners failed or was skipped (`partial`, a time limit with results kept, passes).
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
import time

import httpx

CLIENT_HEADER = "X-AutoPwn-Client"


class Api:
    """A client session that refreshes its 10-minute access token when it expires."""

    def __init__(self, http: httpx.Client, tokens: dict | None = None):
        self.http, self.tokens = http, tokens

    def call(self, method: str, path: str, **kw):
        for _ in range(2):
            headers = {"Authorization": f"Bearer {self.tokens['access_token']}"} if self.tokens else {}
            r = self.http.request(method, path, headers=headers, **kw)
            if r.status_code == 401 and self.tokens:
                self.tokens = self.http.post("/api/auth/refresh",
                                             json={"refresh_token": self.tokens["refresh_token"]}).json()
                continue
            return r
        return r

    def ok(self, method: str, path: str, **kw):
        r = self.call(method, path, **kw)
        if r.status_code >= 400:
            fail(f"{method} {path} → {r.status_code}: {r.text[:400]}")
        return r.json()


def fail(msg: str) -> None:
    print(f"  ✗ {msg}", flush=True)
    raise SystemExit(1)


def step(msg: str) -> None:
    print(f"  ✓ {msg}", flush=True)


def new_pin() -> str:
    while True:                      # 8 digits with enough variety to pass the server's PIN rules
        pin = "".join(secrets.choice("0123456789") for _ in range(8))
        if len(set(pin)) >= 5:
            return pin


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("base", help="https://<server>:8443")
    ap.add_argument("--user", default="supervisor", help="supervisor username")
    ap.add_argument("--scope", default="172.30.66.0/24", help="the lab's in-scope range")
    ap.add_argument("--targets", nargs="+", default=["172.30.66.10", "172.30.66.11", "172.30.66.13"])
    ap.add_argument("--outside", default="8.8.8.8", help="a target that must be refused")
    ap.add_argument("--stop-after", default="evidence")
    ap.add_argument("--scan-wait", type=int, default=2400, help="seconds to wait for the scan")
    ap.add_argument("--no-scan", action="store_true", help="stop after the policy check")
    ap.add_argument("--require-adapters", nargs="*", default=[], help="scanners that must complete")
    a = ap.parse_args()
    password = os.environ.get("AUTOPWN_E2E_PASSWORD") or fail("set AUTOPWN_E2E_PASSWORD")

    http = httpx.Client(base_url=a.base, verify=False, timeout=60, headers={CLIENT_HEADER: secrets.token_hex(16)})
    print("health:", http.get("/api/health").json(), flush=True)

    sup = Api(http)
    sup.tokens = sup.ok("POST", "/api/auth/supervisor", json={"username": a.user, "password": password})
    step("supervisor signed in")

    tag = secrets.token_hex(2)
    lab = sup.ok("POST", "/api/labs", json={"name": f"e2e {tag}", "scope": {"in_scope": [a.scope]}})["id"]
    sup.ok("PATCH", f"/api/labs/{lab}", json={"open": True})
    step(f"lab {lab} created and opened (scope {a.scope})")

    user = f"e2e{tag}"
    otp = sup.ok("POST", "/api/users", json={"username": user, "role": "student",
                                             "display_name": "E2E student"})["one_time_pin"]
    sup.ok("POST", f"/api/labs/{lab}/members", json={"username": user})
    sup.ok("PUT", f"/api/labs/{lab}/members/{user}/permissions",
           json={"discovery": True, "port_scan": True, "vuln_scan": True})
    step(f"student {user} enrolled (one-time PIN) and added with scan permissions")

    listed = http.get("/api/labs/public", params={"username": user}).json()
    if not any(x["id"] == lab for x in listed):
        fail("the public lab list does not show the open lab")
    if any("member" in x for x in listed):
        fail("the public lab list reveals who is a member (it must not)")
    step("the public lab list shows the open lab and reveals no membership")

    first = Api(http, Api(http).ok("POST", "/api/auth/lab", json={"lab_id": lab, "username": user, "pin": otp}))
    pin = new_pin()
    first.ok("POST", "/api/auth/pin", json={"old_pin": otp, "new_pin": pin})
    stu = Api(http, Api(http).ok("POST", "/api/auth/lab", json={"lab_id": lab, "username": user, "pin": pin}))
    if stu.ok("GET", "/api/me")["user"]["username"] != user:
        fail("/api/me names someone else")
    step("student opened the lab with the one-time PIN, changed it, opened it again")

    r = stu.call("POST", f"/api/labs/{lab}/scans", json={"targets": [a.outside], "stop_after": "discovery"})
    if r.status_code not in (400, 403):
        fail(f"a scan of {a.outside} (outside the scope) was not refused: {r.status_code}")
    step(f"out-of-scope scan refused ({r.status_code}: {str(r.json().get('detail'))[:140]})")
    if a.no_scan:
        return 0

    scan = stu.ok("POST", f"/api/labs/{lab}/scans", json={"targets": a.targets, "stop_after": a.stop_after})
    sid = scan.get("id") or scan.get("scan_id")
    step(f"scan {sid} queued for the workers")
    t0, last, s = time.time(), None, {}
    while time.time() - t0 < a.scan_wait:
        s = stu.ok("GET", f"/api/scans/{sid}")
        stages = " · ".join(f"{x['stage']}={x['status']}" for x in s.get("stages", []))
        if (s["status"], stages) != last:
            print(f"    [{int(time.time() - t0):>4}s] {s['status']}: {stages}", flush=True)
            last = (s["status"], stages)
        if s["status"] not in ("queued", "running"):
            break
        for appr in sup.ok("GET", "/api/approvals", params={"status": "pending"}):
            if appr.get("lab_id") == lab:
                sup.ok("POST", f"/api/approvals/{appr['id']}/decide", json={"approve": True, "note": "e2e"})
                print(f"    supervisor approved: {appr.get('what')}", flush=True)
        time.sleep(10)
    else:
        fail(f"the scan did not finish in {a.scan_wait}s")

    adapters = {}
    for st in s.get("stages", []):
        for name, state in (st.get("adapters") or {}).items():
            adapters[name] = state
            print(f"    {st['stage']:<12} {name:<15} {state}", flush=True)
    found = stu.ok("GET", f"/api/scans/{sid}/findings")
    items = found if isinstance(found, list) else found.get("findings", [])
    print(f"  findings: {len(items)}")
    for x in items:
        print(f"    - {(x.get('severity') or {}).get('rating', ''):<8} {x.get('status', ''):<13} "
              f"{(x.get('title') or '')[:64]:<64} {(x.get('asset') or {}).get('host', '')} {x.get('sources')}")
    # "partial: timed out … kept N result(s)" ran and produced results; failed/skipped did not
    # a name also covers its runs: "nuclei" means nuclei[web] and nuclei[network], each must have run
    def ran(name: str) -> bool:
        runs = [v for k, v in adapters.items() if k == name or k.startswith(name + "[")]
        return bool(runs) and all((v or "").startswith(("completed", "partial")) for v in runs)
    bad = [n for n in a.require_adapters if not ran(n)]
    if s["status"] not in ("completed", "partial") or bad:
        fail(f"scan {s['status']}" + (f"; did not complete: {', '.join(bad)}" if bad else ""))
    step(f"scan {s['status']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
