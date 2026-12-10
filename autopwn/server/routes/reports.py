"""Reports and exports (T8.5): lab reports (technical / executive, HTML /
PDF), aggregates and CSV. Staff: the labs they supervise (an admin: any),
any student in them. A student: their own findings, if their permissions
allow report export."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Response

from ..deps import lab_filter, principal, require_lab_staff
from ..reports import ReportUnavailable, aggregates, lab_report, to_csv
from ..sessions import Principal
from .findings import _split

MEDIA = {"html": "text/html; charset=utf-8", "pdf": "application/pdf"}


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api/reports", tags=["reports"])

    def scope(p: Principal, lab_id: str | None, owner: str | None, *, export: bool = False,
              one_lab: bool = False) -> dict:
        """The findings filters the caller is limited to."""
        if p.role != "student":
            if one_lab:
                require_lab_staff(ctx, p, lab_id)
            lab_id, allowed = lab_filter(ctx, p, lab_id)
            return {"lab_id": lab_id, "owner": owner, "lab_ids": allowed}
        if lab_id and lab_id != p.lab_id:
            raise HTTPException(403, "not your lab")
        if export:
            d = ctx.policy.check(p, lab_id=p.lab_id, technique="report_export")
            if not d.allowed:
                raise HTTPException(403, d.reason)
        return {"lab_id": p.lab_id, "owner_id": p.user.id, "owner": None}

    @r.get("/aggregates")
    def aggregate(lab_id: str | None = None, owner: str | None = None, p: Principal = Depends(principal)) -> dict:
        f = scope(p, lab_id, owner)
        try:
            return aggregates(ctx.findings.list(**f, limit=5000)["items"])
        except ReportUnavailable as e:
            raise HTTPException(501, str(e)) from e

    @r.get("/findings.csv")
    def csv(lab_id: str | None = None, owner: str | None = None, severity: str | None = None,
            status: str | None = None, remediation: str | None = None, address: str | None = None,
            q: str | None = None, signed_off: bool | None = None, p: Principal = Depends(principal)) -> Response:
        f = scope(p, lab_id, owner, export=True)
        items = ctx.findings.list(**f, severity=_split(severity), status=_split(status),
                                  remediation=_split(remediation), address=address, q=q, signed_off=signed_off,
                                  limit=5000)["items"]
        try:
            body = to_csv(items)
        except ReportUnavailable as e:
            raise HTTPException(501, str(e)) from e
        who = p.user.username if p.role == "student" else f["owner"]
        ctx.audit.record("report.export", actor=p.user.username, lab_id=f["lab_id"], session_id=p.session_id,
                         ip=p.ip, what="findings.csv", owner=who, rows=len(items))
        name = f"findings-{f['lab_id'] or 'all'}{'-' + who if who else ''}.csv"
        return Response(body, media_type="text/csv; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="{name}"'})

    @r.get("/labs/{lab_id}")
    def report(lab_id: str, style: str = "technical", fmt: str = "html", owner: str | None = None,
               signed_only: bool = False, p: Principal = Depends(principal)) -> Response:
        f = scope(p, lab_id, owner, export=True, one_lab=True)
        lab = ctx.labs.get(f["lab_id"])
        if lab is None:
            raise HTTPException(404, "no such lab")
        who = p.user.username if p.role == "student" else f["owner"]
        found = ctx.findings.rows(**f, signed_off=True if signed_only else None)
        try:
            body, name = lab_report(ctx, lab, found, style=style, fmt=fmt, owner=who, by=p.user.username)
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
        except ReportUnavailable as e:
            raise HTTPException(501, str(e)) from e
        ctx.audit.record("report.export", actor=p.user.username, lab_id=lab.id, session_id=p.session_id, ip=p.ip,
                         what=f"{style}.{fmt}", owner=who, findings=len(found), signed_only=signed_only)
        return Response(body, media_type=MEDIA[fmt], headers={"Content-Disposition": f'attachment; filename="{name}"'})

    app.include_router(r)
