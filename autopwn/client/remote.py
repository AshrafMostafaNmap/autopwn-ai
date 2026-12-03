"""The lab workspace from the student's side (T7.4): the T5.2 service frames
over a WebSocket to the team server, so the app runs unchanged on top.

    RemoteTransport(api, downloads=…)   request(cmd, args) / subscribe(sink), like LocalTransport

Requests are multiplexed by id (a chat turn and `cancel` can be in flight
together). Local events the app reacts to:

    connection.lost       the server is unreachable: actions are paused, reconnecting
    connection.restored   back: the app re-reads the conversation
    connection.signed_out the sign-in ended (idle, revoked, PIN changed): ask for the PIN again

Reports and chat exports arrive as file contents and are saved under
`downloads`; the app sees local paths.
"""
from __future__ import annotations

import base64
import itertools
import json
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .api import ApiClient, ApiError

SIGNED_OUT = 4401
BACKOFF = (1, 2, 4, 8, 15)


class Closed(Exception):
    def __init__(self, code: int | None = None, reason: str = ""):
        super().__init__(reason or f"closed ({code})")
        self.code, self.reason = code, reason


class _WebSocket:
    """The real connection (the `websockets` library, BSD), normalised to
    send / recv / close raising Closed."""

    def __init__(self, url: str, ssl_context):
        from websockets.sync.client import connect
        self._ws = connect(url, ssl=ssl_context, open_timeout=10, close_timeout=2, max_size=64 * 1024 * 1024)

    def send(self, text: str) -> None:
        from websockets.exceptions import ConnectionClosed
        try:
            self._ws.send(text)
        except ConnectionClosed as e:
            raise Closed(getattr(e.rcvd, "code", None), getattr(e.rcvd, "reason", "")) from e

    def recv(self) -> str:
        from websockets.exceptions import ConnectionClosed
        try:
            return self._ws.recv()
        except ConnectionClosed as e:
            raise Closed(getattr(e.rcvd, "code", None), getattr(e.rcvd, "reason", "")) from e

    def close(self) -> None:
        self._ws.close()


def _offline(message: str) -> dict:
    return {"ok": False, "error": {"type": "ConnectionError", "message": message,
                                   "kinds": ["ConnectionError", "OSError", "Exception"]}}


class RemoteTransport:
    def __init__(self, api: ApiClient, *, downloads: Path, url: str | None = None, ssl_context=None,
                 opener: Callable[[str, Any], Any] | None = None, timeout: float = 3600.0):
        self.api = api
        self.downloads = downloads
        base = str(api.http.base_url).rstrip("/")
        self.url = url or base.replace("https://", "wss://", 1).replace("http://", "ws://", 1) + "/api/workspace"
        self.ssl = ssl_context if ssl_context is not None else getattr(api, "ssl_context", None)
        self._open = opener or _WebSocket
        self.timeout = timeout
        self._ids = itertools.count(1)
        self._sinks: list[Callable[[dict], None]] = []
        self._pending: dict[int, dict] = {}
        self._lock = threading.Lock()
        self._ws = None
        self._closing = False
        self._reconnecting = False
        self.online = False

    # ── connection ─────────────────────────────────────────────────────
    def connect(self) -> None:
        """Open (or reopen) the workspace; raises ApiError when signed out."""
        self._closing = False
        for attempt in (1, 2):
            ws = self._open(self.url, self.ssl)
            try:
                ws.send(json.dumps({"token": self.api.access or "", "client": self.api.client_id}))
                hello = json.loads(ws.recv())
            except Closed as e:
                if e.code == SIGNED_OUT and attempt == 1 and self.api.refresh_token:
                    self.api.refresh()            # an expired access token: refresh once (ApiError if signed out)
                    continue
                raise ApiError(403 if e.code == 4403 else 401, e.reason or "the server closed the workspace") from e
            if hello.get("type") != "hello":
                ws.close()
                raise ApiError(0, "unexpected answer from the server")
            break
        with self._lock:
            self._ws, self.online = ws, True
        threading.Thread(target=self._reader, args=(ws,), daemon=True, name="workspace-reader").start()

    def close(self) -> None:
        """Deliberately (lock, quit): no reconnecting."""
        self._closing = True
        with self._lock:
            ws, self._ws, self.online = self._ws, None, False
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        self._fail_pending("the workspace is closed")

    def _reader(self, ws) -> None:
        code = None
        try:
            while True:
                msg = json.loads(ws.recv())
                if "event" in msg:
                    self._emit(msg["event"])
                elif msg.get("type") == "signed_out":
                    code = SIGNED_OUT
                elif "id" in msg:
                    with self._lock:
                        box = self._pending.get(msg["id"])
                    if box is not None:
                        box["resp"] = msg
                        box["done"].set()
        except Closed as e:
            code = code or e.code
        except Exception:
            pass
        with self._lock:
            if self._ws is not ws:
                return                            # replaced or closed on purpose
            self._ws, self.online = None, False
        self._fail_pending("the connection to the server was lost — actions are paused")
        if self._closing:
            return
        if code == SIGNED_OUT:
            self._emit({"kind": "connection.signed_out"})
            return
        self._emit({"kind": "connection.lost"})
        self._start_reconnect()

    def _start_reconnect(self) -> None:
        with self._lock:
            if self._reconnecting:
                return
            self._reconnecting = True
        threading.Thread(target=self._reconnect, daemon=True, name="workspace-reconnect").start()

    def _reconnect(self) -> None:
        try:
            for n in itertools.count():
                if self._closing:
                    return
                time.sleep(BACKOFF[min(n, len(BACKOFF) - 1)])
                try:
                    self.connect()
                except ApiError as e:
                    if e.status in (401, 403):
                        self._emit({"kind": "connection.signed_out", "reason": str(e)})
                        return
                    continue
                except (OSError, Closed):
                    continue
                self._emit({"kind": "connection.restored"})
                return
        finally:
            self._reconnecting = False

    # ── requests and events ────────────────────────────────────────────
    def subscribe(self, sink: Callable[[dict], None]) -> None:
        self._sinks.append(sink)

    def _emit(self, ev: dict) -> None:
        for sink in list(self._sinks):
            try:
                sink(ev)
            except Exception:
                pass

    def _fail_pending(self, message: str) -> None:
        with self._lock:
            boxes = list(self._pending.values())
        for box in boxes:
            box["resp"] = _offline(message)
            box["done"].set()

    def request(self, cmd: str, args: dict) -> dict:
        rid = next(self._ids)
        box = {"done": threading.Event(), "resp": None}
        with self._lock:
            ws = self._ws
            if ws is None:
                return _offline("offline — actions are paused until the server is reachable again")
            self._pending[rid] = box
        try:
            try:
                ws.send(json.dumps({"id": rid, "cmd": cmd, "args": args}, default=str))
            except (Closed, OSError):
                return _offline("the connection to the server was lost — actions are paused")
            if not box["done"].wait(self.timeout):
                return _offline("the server did not answer in time")
            resp = box["resp"]
        finally:
            with self._lock:
                self._pending.pop(rid, None)
        if resp.get("ok") and cmd in ("export_chat", "generate_report"):
            resp = {**resp, "result": self._save_files(cmd, resp.get("result"))}
        return resp

    def _save_files(self, cmd: str, result: Any) -> Any:
        def save(entry: dict) -> str:
            self.downloads.mkdir(parents=True, exist_ok=True)
            name = Path(entry.get("name") or "file").name             # never a path from the server
            dest = self.downloads / name
            dest.write_bytes(base64.b64decode(entry["content_b64"]))
            return str(dest)
        if cmd == "export_chat":
            if "content_b64" not in (result or {}):
                raise ApiError(0, (result or {}).get("error", "the export could not be sent"))
            return save(result)
        out = {}
        for fmt, r in (result or {}).items():
            if isinstance(r, dict) and "content_b64" in r:
                r = {k: v for k, v in r.items() if k != "content_b64"} | {"path": save(r)}
            elif isinstance(r, dict) and r.get("ok") and "error" in r:
                r = {**r, "ok": False}
            out[fmt] = r
        return out
