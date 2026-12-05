"""Scans (T6.2): start the pipeline on the workers, follow it, cancel it.
A student sees and cancels their own scans; staff the scans of the labs they
supervise."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from ...models.serde import to_dict
from .. import jobs
from ..deps import STAFF, lab_role, principal, require_lab_staff
from ..sessions import Principal


class NewScan(BaseModel):
    targets: list[str] = Field(min_length=1, max_length=256)
    ports: list[int] = Field(default_factory=list, max_length=1000)
    scanners: list[str] | None = None
    stop_after: str = "evidence"
    scan_type: str = "auto"


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["scans"])

    def visible(p: Principal, scan, owner_id: str | None) -> bool:
        if p.role in STAFF:
            return bool(scan.lab_id) and lab_role(ctx, p, scan.lab_id) is not None
        return scan.lab_id == p.lab_id and owner_id == p.user.id

    def scan_or_404(p: Principal, scan_id: str):
        scan = ctx.store.get_scan(scan_id)
        if scan is None or not visible(p, scan, jobs.owner_of(ctx, scan_id)):
            raise HTTPException(404, "no such scan")
        return scan

    @r.post("/labs/{lab_id}/scans", status_code=202)
    def start(lab_id: str, body: NewScan, p: Principal = Depends(principal)) -> dict:
        if p.role in STAFF:
            require_lab_staff(ctx, p, lab_id, write=True)
        opts = jobs.JobOptions.from_dict(body.model_dump())
        d = ctx.policy.check(p, lab_id=lab_id, technique=opts.technique(), targets=body.targets)
        if not d.allowed:
            ctx.audit.record("policy.denied", actor=p.user.username, actor_type="rule", lab_id=lab_id,
                             session_id=p.session_id, ip=p.ip, result=d.step, technique=opts.technique(),
                             reason=d.reason, rejected=d.rejected[:20])
            raise HTTPException(403, {"step": d.step, "reason": d.reason, "rejected": d.rejected})
        scan = jobs.submit(ctx, lab_id=lab_id, requested_by=p.user.username, targets=body.targets, options=opts,
                           rate=d.rate, owner_id=p.user.id)
        return {"scan_id": scan.id, "status": scan.status.value, "rate": d.rate,
                "follow": f"/api/events (lab {lab_id})"}

    @r.get("/labs/{lab_id}/scans")
    def list_scans(lab_id: str, p: Principal = Depends(principal)) -> list[dict]:
        if p.role == "student":
            if lab_id != p.lab_id:
                raise HTTPException(403, "not your lab")
            return jobs.scans(ctx, lab_id=lab_id, owner_id=p.user.id)
        require_lab_staff(ctx, p, lab_id)
        return jobs.scans(ctx, lab_id=lab_id)

    @r.get("/scans/{scan_id}")
    def get_scan(scan_id: str, p: Principal = Depends(principal)) -> dict:
        scan = scan_or_404(p, scan_id)
        return to_dict(scan)

    @r.get("/scans/{scan_id}/findings")
    def findings(scan_id: str, p: Principal = Depends(principal)) -> list[dict]:
        scan_or_404(p, scan_id)
        return [to_dict(f) for f in ctx.store.findings_of_scan(scan_id)]

    @r.post("/scans/{scan_id}/cancel")
    def cancel(scan_id: str, p: Principal = Depends(principal)) -> dict:
        scan = scan_or_404(p, scan_id)
        if p.role in STAFF:
            require_lab_staff(ctx, p, scan.lab_id, write=True)
        jobs.cancel(ctx, scan.id)
        ctx.events.publish(scan.lab_id, "scan.cancel_requested", scan=scan.id, by=p.user.username)
        return {"scan_id": scan.id, "cancel": True}

    app.include_router(r)
