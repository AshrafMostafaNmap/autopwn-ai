"""The team server's HTTP API, as the student client uses it (T7.3).

Tokens live in this object only (memory), never on disk; the client id is
random per launch and binds the tokens to this process. A 401 refreshes the
access token once (rotating the refresh token) and retries.
"""
from __future__ import annotations

import secrets
import threading
from typing import Any

import httpx

CLIENT_HEADER = "X-AutoPwn-Client"


class ApiError(Exception):
    def __init__(self, status: int, detail: Any):
        self.status, self.detail = status, detail
        if isinstance(detail, dict):
            text = detail.get("reason") or detail.get("detail") or str(detail)
        else:
            text = str(detail)
        super().__init__(text)


class Offline(ApiError):
    def __init__(self, reason: str):
        super().__init__(0, f"the server can't be reached: {reason}")


class ApiClient:
    def __init__(self, base_url: str = "", *, ssl_context=None, http: httpx.Client | None = None,
                 timeout: float = 20.0):
        self.http = http or httpx.Client(base_url=base_url, verify=ssl_context if ssl_context is not None else True,
                                         timeout=timeout)
        self.ssl_context = ssl_context                       # the pinned certificate, for the workspace socket
        self.client_id = secrets.token_hex(16)
        self.access: str | None = None
        self.refresh_token: str | None = None
        self.session_id = ""
        self.user: dict = {}
        self.lab: dict = {}
        self.must_change_pin = False
        self._refresh_lock = threading.Lock()

    # ── plumbing ───────────────────────────────────────────────────────
    def _headers(self, auth: bool) -> dict:
        h = {CLIENT_HEADER: self.client_id}
        if auth and self.access:
            h["Authorization"] = f"Bearer {self.access}"
        return h

    def request(self, method: str, path: str, *, auth: bool = True, retry: bool = True, **kw) -> Any:
        try:
            r = self.http.request(method, path, headers={**self._headers(auth), **kw.pop("headers", {})}, **kw)
        except httpx.TransportError as e:
            raise Offline(type(e).__name__) from e
        if r.status_code == 401 and auth and retry and self.refresh_token:
            used = self.access
            with self._refresh_lock:
                if self.access == used:              # another thread may have refreshed already
                    self.refresh()
            return self.request(method, path, auth=auth, retry=False, **kw)
        if r.status_code >= 400:
            try:
                detail = r.json().get("detail", r.text)
            except ValueError:
                detail = r.text
            raise ApiError(r.status_code, detail)
        return r.json() if r.content else None

    def get(self, path: str, **kw) -> Any:
        return self.request("GET", path, **kw)

    def post(self, path: str, body: Any = None, **kw) -> Any:
        return self.request("POST", path, json=body, **kw)

    # ── signing in ─────────────────────────────────────────────────────
    def health(self) -> dict:
        return self.get("/api/health", auth=False)

    def labs(self, username: str | None = None) -> list[dict]:
        params = {"username": username} if username else None
        return self.get("/api/labs/public", auth=False, params=params)

    def open_lab(self, lab_id: str, username: str, pin: str) -> dict:
        out = self.post("/api/auth/lab", {"lab_id": lab_id, "username": username, "pin": pin}, auth=False)
        self.access, self.refresh_token = out["access_token"], out["refresh_token"]
        self.session_id = out.get("session_id", "")
        self.user, self.lab, self.must_change_pin = out["user"], out["lab"], bool(out.get("must_change_pin"))
        return out

    def change_pin(self, old_pin: str, new_pin: str) -> None:
        self.post("/api/auth/pin", {"old_pin": old_pin, "new_pin": new_pin})
        self.must_change_pin = False

    def refresh(self) -> None:
        try:
            out = self.post("/api/auth/refresh", {"refresh_token": self.refresh_token}, auth=False)
        except ApiError:
            self.access = self.refresh_token = None           # signed out: the app asks for the PIN again
            raise
        self.access, self.refresh_token = out["access_token"], out["refresh_token"]

    def me(self) -> dict:
        return self.get("/api/me")

    def logout(self) -> None:
        if self.access:
            try:
                self.post("/api/auth/logout")
            except ApiError:
                pass
        self.access = self.refresh_token = None

    @property
    def signed_in(self) -> bool:
        return bool(self.access)

    def close(self) -> None:
        self.logout()
        self.http.close()
