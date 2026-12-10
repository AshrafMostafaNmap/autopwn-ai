"""Live events over WebSocket (T6.10).

    connect  wss://server/api/events
    send     {"token": "<access token>", "client": "<client id>", "lab_id": "LAB-…", "since": 0}
    receive  {"type": "hello", "lab_id": …, "last_seq": n}, then {"type": "event", …} in order

Browsers cannot put a token in WebSocket headers, so it is the first message.
A student gets their own lab only, and in it only the events meant for them
(their scans, findings, approvals, workspace) or for the whole lab; staff get
everything in the labs they supervise; "_server" is the admin's.
"""
from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect

from ..deps import STAFF, lab_role, principal
from ..events import SERVER
from ..sessions import AuthError, Principal


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["events"])

    def watch(p: Principal, lab_id: str) -> tuple[bool, str | None]:
        """(may watch, viewer for filtering: None = staff, sees all)."""
        if p.role in STAFF:
            if lab_id == SERVER:
                return p.role == "admin", None
            return lab_role(ctx, p, lab_id) is not None, None
        return lab_id == p.lab_id and not p.user.must_change, p.user.id

    @r.get("/events")
    def backlog(lab_id: str, since: int = 0, p: Principal = Depends(principal)) -> dict:
        """The same stream without a WebSocket (polling / resync)."""
        ok, viewer = watch(p, lab_id)
        if not ok:
            raise HTTPException(403, "not your lab")
        return {"lab_id": lab_id, "last_seq": ctx.events.last_seq(lab_id),
                "events": ctx.events.since(lab_id, since, viewer=viewer)}

    @r.websocket("/events")
    async def stream(ws: WebSocket):
        await ws.accept()
        try:
            hello = json.loads(await asyncio.wait_for(ws.receive_text(), timeout=10))
            ip = ws.client.host if ws.client else ""
            p = await asyncio.to_thread(ctx.sessions.verify, str(hello.get("token", "")),
                                        client=str(hello.get("client", "")), ip=ip)
            lab_id = str(hello.get("lab_id") or p.lab_id or SERVER)
            ok, viewer = await asyncio.to_thread(watch, p, lab_id)
            if not ok:
                await ws.close(code=4403, reason="not your lab")
                return
        except (AuthError, ValueError, TimeoutError, json.JSONDecodeError):
            await ws.close(code=4401, reason="sign in first: send {token, client, lab_id, since}")
            return
        since = int(hello.get("since") or 0)
        await ws.send_json({"type": "hello", "lab_id": lab_id, "last_seq": ctx.events.last_seq(lab_id)})
        stream = ctx.events.subscribe(lab_id, since, viewer=viewer)
        try:
            async for ev in stream:
                await ws.send_json({"type": "event", **ev})
        except WebSocketDisconnect:
            pass
        finally:
            await stream.aclose()

    app.include_router(r)
