"""The audit trail for staff (T6.9): browse, verify, export. A supervisor
or viewer sees the entries of the labs they are staff of; entries tied to no
lab (sign-ins, server events) and the full export are the admin's."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

from ..deps import lab_filter, require_lab_staff, staff, supervisor
from ..sessions import Principal


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api/audit", tags=["audit"])

    @r.get("")
    def entries(lab_id: str | None = None, actor: str | None = None, action: str | None = None,
                since: float | None = None, limit: int = 200, p: Principal = Depends(staff)) -> list[dict]:
        lab_id, allowed = lab_filter(ctx, p, lab_id)
        return ctx.audit.entries(lab_id=lab_id, lab_ids=allowed, actor=actor, action=action, since=since,
                                 limit=limit)

    @r.get("/verify")
    def verify(_: Principal = Depends(staff)) -> dict:
        return ctx.audit.verify()

    @r.get("/export")
    def export(fmt: str = "jsonl", lab_id: str | None = None, p: Principal = Depends(supervisor)):
        if fmt not in ("jsonl", "csv"):
            raise HTTPException(400, "fmt is jsonl or csv")
        if p.role != "admin":
            if not lab_id:
                raise HTTPException(403, "the whole trail is the admin's: export one of your labs (?lab_id=)")
            require_lab_staff(ctx, p, lab_id, write=True)
        ctx.audit.record("audit.export", **p.tags(), fmt=fmt, lab=lab_id)
        media = "text/csv" if fmt == "csv" else "application/x-ndjson"
        return PlainTextResponse(ctx.audit.export(lab_id=lab_id, fmt=fmt), media_type=media,
                                 headers={"Content-Disposition": f'attachment; filename="autopwn-audit.{fmt}"'})

    app.include_router(r)
