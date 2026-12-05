"""Lab findings (T8.3, T8.4): list, statistics, detail with evidence and
hashes, supervisor sign-off, remediation tracking and retest.

Staff see the labs they supervise (an admin every lab); a student sees only
their own findings in the lab they signed in to, and cannot change their
status. Evidence is served only for a finding the caller may see, and only
from where that finding's owner stored it.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

from .. import jobs
from ..deps import STAFF, lab_filter, lab_role, principal, require_lab_staff, supervisor
from ..findings import FindingError
from ..sessions import Principal

EVIDENCE_PATH = re.compile(r"^[0-9a-f]{2}/[0-9a-f]{64}\.[a-z0-9]{1,8}$")
TEXT_KINDS = {"txt", "json", "log", "xml", "html", "csv", "http"}


class SignOff(BaseModel):
    note: str = Field(default="", max_length=1000)
    withdraw: bool = False


class Remediation(BaseModel):
    status: str
    note: str = Field(default="", max_length=1000)


def _split(v: str | None) -> list[str] | None:
    return [x.strip() for x in v.split(",") if x.strip()] if v else None


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api/findings", tags=["findings"])

    def mine(p: Principal, lab_id: str | None, owner: str | None) -> dict:
        """Filters for a listing: a student's are pinned to their own lab and
        account; staff's to the labs they supervise."""
        if p.role == "student":
            if lab_id and lab_id != p.lab_id:
                raise HTTPException(403, "not your lab")
            return {"lab_id": p.lab_id, "owner_id": p.user.id}
        lab_id, allowed = lab_filter(ctx, p, lab_id)
        return {"lab_id": lab_id, "owner": owner, "lab_ids": allowed}

    def row_or_404(p: Principal, rid: int, *, write: bool = False) -> dict:
        f = ctx.findings.get(rid)
        if f is None:
            raise HTTPException(404, "no such finding")
        if p.role in STAFF:
            if lab_role(ctx, p, f["lab_id"]) is None:
                raise HTTPException(404, "no such finding")
            if write:
                require_lab_staff(ctx, p, f["lab_id"], write=True)
        elif f["owner_id"] != p.user.id or f["lab_id"] != p.lab_id:
            raise HTTPException(404, "no such finding")
        return f

    @r.get("")
    def list_findings(lab_id: str | None = None, owner: str | None = None, severity: str | None = None,
                      status: str | None = None, remediation: str | None = None, address: str | None = None,
                      q: str | None = None, signed_off: bool | None = None, sort: str = "severity",
                      order: str = "desc", limit: int = 500, offset: int = 0,
                      p: Principal = Depends(principal)) -> dict:
        return ctx.findings.list(**mine(p, lab_id, owner), severity=_split(severity), status=_split(status),
                                 remediation=_split(remediation), address=address, q=q, signed_off=signed_off,
                                 sort=sort, order=order, limit=limit, offset=max(0, offset))

    @r.get("/stats")
    def stats(lab_id: str | None = None, owner: str | None = None, p: Principal = Depends(principal)) -> dict:
        return ctx.findings.stats(**mine(p, lab_id, owner))

    @r.get("/{rid}")
    def detail(rid: int, p: Principal = Depends(principal)) -> dict:
        f = row_or_404(p, rid)
        for e in f["evidence"]:
            e["verified"] = _locate(ctx, f, e) is not None
        return f

    @r.get("/{rid}/evidence/{sha256}")
    def evidence(rid: int, sha256: str, p: Principal = Depends(principal)) -> Response:
        f = row_or_404(p, rid)
        rec = next((e for e in f["evidence"] if e.get("sha256") == sha256), None)
        if rec is None:
            raise HTTPException(404, "no such evidence on this finding")
        path = _locate(ctx, f, rec)
        if path is None:
            raise HTTPException(410, "the evidence file is missing or no longer matches its hash")
        ext = path.suffix.lstrip(".")
        ctx.audit.record("evidence.read", actor=p.user.username, lab_id=f["lab_id"], session_id=p.session_id,
                         ip=p.ip, finding=f["finding_id"], sha256=sha256)
        return Response(path.read_bytes(),
                        media_type="text/plain; charset=utf-8" if ext in TEXT_KINDS else "application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{sha256[:16]}.{ext}"',
                                 "X-Content-SHA256": sha256})

    @r.post("/{rid}/signoff")
    def sign_off(rid: int, body: SignOff, p: Principal = Depends(supervisor)) -> dict:
        row_or_404(p, rid, write=True)
        try:
            out = ctx.findings.sign_off(rid, by=p.user.username, note=body.note, withdraw=body.withdraw)
        except FindingError as e:
            raise HTTPException(409, str(e)) from e
        ctx.events.publish(out["lab_id"], "finding.signoff", to_user=out["owner_id"], id=rid, by=p.user.username,
                           withdrawn=body.withdraw)
        return out

    @r.post("/{rid}/remediation")
    def remediation(rid: int, body: Remediation, p: Principal = Depends(supervisor)) -> dict:
        row_or_404(p, rid, write=True)
        try:
            out = ctx.findings.set_remediation(rid, body.status, by=p.user.username, note=body.note)
        except FindingError as e:
            raise HTTPException(409, str(e)) from e
        ctx.events.publish(out["lab_id"], "finding.remediation", to_user=out["owner_id"], id=rid,
                           to=out["remediation_status"], by=p.user.username)
        return out

    @r.post("/{rid}/retest", status_code=202)
    def retest(rid: int, p: Principal = Depends(supervisor)) -> dict:
        f = row_or_404(p, rid, write=True)
        if not (f["finding"].get("validation") or {}).get("recipe"):
            raise HTTPException(409, "this finding has no stored check to replay: it was never validated")
        ctx.findings.record(rid, "retest.requested", by=p.user.username)
        jobs.dispatcher(ctx).retest(rid, p.user.username)
        return {"id": rid, "retest": "queued", "follow": f"/api/events (lab {f['lab_id']})"}

    app.include_router(r)


def _locate(ctx, f: dict, rec: dict) -> Path | None:
    """The evidence file, if it still matches its SHA-256. Scan evidence is kept
    under the server's data directory; the agent's in the owner's own
    workspace (never another student's, never the engine's shared folder)."""
    from ..workspace import workspace_dir
    rel = str(rec.get("path") or "")
    if not EVIDENCE_PATH.match(rel) or not rel.startswith(str(rec.get("sha256", ""))[:2] + "/"):
        return None
    roots = [ctx.settings.data_dir / "evidence"]          # server scans and retests
    if f.get("owner_id"):
        roots.append(workspace_dir(ctx, f["lab_id"], f["owner_id"]) / "evidence")
    for root in roots:
        p = root / rel
        if p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == rec.get("sha256"):
            return p
    return None
