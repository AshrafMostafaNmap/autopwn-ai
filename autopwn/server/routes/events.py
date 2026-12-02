"""Live events over WebSocket (T6.10).

    connect  wss://server/api/events
    send     {"token": "<access token>", "client": "<client id>", "lab_id": "LAB-…", "since": 0}
    receive  {"type": "hello", "lab_id": …, "last_seq": n}, then {"type": "event", …} in order

Browsers cannot put a token in WebSocket headers, so it is the first message.
Students get their own lab only; staff any lab, or "_server".
"""
from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, Depends, FastAPI, WebSocket, WebSocketDisconnect

from ..deps import principal
from ..events import SERVER
from ..sessions import AuthError, Principal


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["events"])

    def may_watch(p: Principal, lab_id: str) -> bool:
        if p.role in ("supervisor", "viewer"):
            return True
        return lab_id == p.lab_id and not p.user.must_change

    @r.get("/events")
    def backlog(lab_id: str, since: int = 0, p: Principal = Depends(principal)) -> dict:
        """The same stream without a WebSocket (polling / resync)."""
        if not may_watch(p, lab_id):
            from fastapi import HTTPException
            raise HTTPException(403, "not your lab")
        return {"lab_id": lab_id, "last_seq": ctx.events.last_seq(lab_id), "events": ctx.events.since(lab_id, since)}

    @r.websocket("/events")
    async def stream(ws: WebSocket):
        await ws.accept()
        try:
            hello = json.loads(await asyncio.wait_for(ws.receive_text(), timeout=10))
            ip = ws.client.host if ws.client else ""
            p = await asyncio.to_thread(ctx.sessions.verify, str(hello.get("token", "")),
                                        client=str(hello.get("client", "")), ip=ip)
            lab_id = str(hello.get("lab_id") or p.lab_id or SERVER)
            if not may_watch(p, lab_id):
                await ws.close(code=4403, reason="not your lab")
                return
        except (AuthError, ValueError, TimeoutError, json.JSONDecodeError):
            await ws.close(code=4401, reason="sign in first: send {token, client, lab_id, since}")
            return
        since = int(hello.get("since") or 0)
        await ws.send_json({"type": "hello", "lab_id": lab_id, "last_seq": ctx.events.last_seq(lab_id)})
        stream = ctx.events.subscribe(lab_id, since)
        try:
            async for ev in stream:
                await ws.send_json({"type": "event", **ev})
        except WebSocketDisconnect:
            pass
        finally:
            await stream.aclose()

    app.include_router(r)
