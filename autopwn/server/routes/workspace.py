"""The student's lab workspace over WebSocket (T7.4).

    connect  wss://server/api/workspace
    send     {"token": "<access token>", "client": "<client id>"}
    receive  {"type": "hello", "lab_id": …, "user": …}
    then     requests  {"id", "cmd", "args"}  →  responses {"id", "ok", "result" | "error"}
             and events {"event": {...}} at any time (approval requests, tool progress, notices)

Requests run concurrently (a chat turn doesn't block `cancel`). Every
request first checks that the sign-in session is still alive; when it isn't,
the server sends {"type": "signed_out"} and closes with 4401. The engine
session stays on the server across disconnects.
"""
from __future__ import annotations

import asyncio
import json

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect

from ..deps import lab_reader, lab_writer
from ..sessions import AuthError, Principal

SIGNED_OUT, FORBIDDEN = 4401, 4403


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["workspace"])

    @r.websocket("/workspace")
    async def workspace(ws: WebSocket):
        await ws.accept()
        ip = ws.client.host if ws.client else ""
        try:
            hello = json.loads(await asyncio.wait_for(ws.receive_text(), timeout=10))
            p = await asyncio.to_thread(ctx.sessions.verify, str(hello.get("token", "")),
                                        client=str(hello.get("client", "")), ip=ip)
        except (AuthError, ValueError, TimeoutError, json.JSONDecodeError) as e:
            await ws.close(code=SIGNED_OUT, reason=str(e)[:120] if isinstance(e, AuthError) else "sign in first")
            return
        if p.role != "student" or not p.lab_id:
            await ws.close(code=FORBIDDEN, reason="supervisors and viewers use the web dashboard")
            return
        if p.user.must_change:
            await ws.close(code=FORBIDDEN, reason="change your one-time PIN first")
            return
        d = await asyncio.to_thread(ctx.policy.check, p, lab_id=p.lab_id)
        if not d.allowed:
            await ws.close(code=FORBIDDEN, reason=d.reason[:120])
            return
        space = ctx.workspaces.get(p)
        space.attach(p)
        ctx.audit.record("workspace.attach", **p.tags())
        loop = asyncio.get_running_loop()
        out: asyncio.Queue[str | None] = asyncio.Queue()

        def sink(ev: dict) -> None:
            loop.call_soon_threadsafe(out.put_nowait, json.dumps({"event": ev}, default=str))

        async def sender():
            while (msg := await out.get()) is not None:
                await ws.send_text(msg)

        signed_out = []

        async def run(frame: str):
            if not await asyncio.to_thread(ctx.sessions.alive, p.session_id):
                signed_out.append(True)
                await out.put(json.dumps({"type": "signed_out"}))
                await out.put(None)
                return
            await out.put(await asyncio.to_thread(space.handle_frame, frame))

        await ws.send_text(json.dumps({"type": "hello", "lab_id": p.lab_id, "user": p.user.username}))
        space.service.subscribe(sink)
        for req in space.service.pending_requests():          # unanswered while this client was away
            sink(req)
        send_task = asyncio.create_task(sender())
        running: set[asyncio.Task] = set()
        try:
            while not send_task.done():
                recv = asyncio.create_task(ws.receive_text())
                done, _ = await asyncio.wait({recv, send_task}, return_when=asyncio.FIRST_COMPLETED)
                if recv not in done:
                    recv.cancel()
                    break
                t = asyncio.create_task(run(recv.result()))
                running.add(t)
                t.add_done_callback(running.discard)
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            space.service.unsubscribe(sink)
            space.detach()
            ctx.audit.record("workspace.detach", **p.tags())
            send_task.cancel()
            for t in running:                     # the engine keeps working; only the replies are dropped
                t.cancel()
            if signed_out:
                try:
                    await ws.close(code=SIGNED_OUT, reason="signed out")
                except RuntimeError:
                    pass

    # ── supervision (T8.2): who is working, what their agent did, pause / stop ──
    def member_or_404(lab_id: str, username: str):
        lab = ctx.labs.get(lab_id)
        u = ctx.accounts.by_username(username)
        if lab is None or u is None or ctx.labs.member(lab.id, u.id) is None:
            raise HTTPException(404, f"{username} is not a member of {lab_id}")
        return lab, u

    @r.get("/labs/{lab_id}/workspaces")
    def workspaces(lab_id: str, _: Principal = Depends(lab_reader)) -> list[dict]:
        lab = ctx.labs.get(lab_id)
        if lab is None:
            raise HTTPException(404, "no such lab")
        signed_in: dict[str, list] = {}
        for s in ctx.sessions.active(lab_id=lab.id):
            signed_in.setdefault(s["user_id"], []).append(s)
        out = []
        for m in ctx.labs.members(lab.id):
            ws = ctx.workspaces.find(lab.id, m.user.id)
            out.append({"username": m.user.username, "display_name": m.user.display_name, "active": m.user.active,
                        "sessions": signed_in.get(m.user.id, []),
                        "workspace": ws.summary() if ws is not None else None})
        return out

    @r.get("/labs/{lab_id}/workspaces/{username}")
    def transcript(lab_id: str, username: str, limit: int = 400, p: Principal = Depends(lab_reader)) -> dict:
        lab, u = member_or_404(lab_id, username)
        ws = ctx.workspaces.find(lab.id, u.id)
        ctx.audit.record("workspace.view", **p.tags() | {"lab_id": lab.id}, student=u.username)
        return {"workspace": ws.summary() if ws else None,
                "messages": ws.transcript(max(1, min(limit, 2000))) if ws else []}

    @r.post("/labs/{lab_id}/workspaces/{username}/pause")
    def pause(lab_id: str, username: str, paused: bool = Body(..., embed=True),
              p: Principal = Depends(lab_writer)) -> dict:
        lab, u = member_or_404(lab_id, username)
        ws = ctx.workspaces.find(lab.id, u.id)
        if ws is None:
            raise HTTPException(409, f"{username} has no workspace open")
        (ws.pause if paused else ws.resume)(p.user.username)
        ctx.events.publish(lab.id, "workspace.paused" if paused else "workspace.resumed", to_user=u.id,
                           username=u.username, by=p.user.username)
        return ws.summary()

    @r.post("/labs/{lab_id}/workspaces/{username}/stop")
    def stop(lab_id: str, username: str, p: Principal = Depends(lab_writer)) -> dict:
        """Stop the agent, save and close the workspace, and sign the student out of this lab."""
        lab, u = member_or_404(lab_id, username)
        closed = ctx.workspaces.close(lab.id, u.id)
        ended = ctx.sessions.end_all(u.id, lab_id=lab.id)
        ctx.events.publish(lab.id, "workspace.stopped", to_user=u.id, username=u.username, by=p.user.username)
        return {"closed": bool(closed), "sessions_ended": ended}

    app.include_router(r)
