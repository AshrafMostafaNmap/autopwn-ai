"""Your profile, for every role: personal data, preferences that carry
across labs, changing your password (staff; students change their PIN under
/api/auth/pin) and a cross-lab history of your own work.

    GET   /api/me/profile        who you are, your labs, your preferences
    PATCH /api/me/profile        display name, email, preferences
    POST  /api/me/password       staff: change your password (also a one-time one)
    GET   /api/me/history        your labs, scans, findings, reports and AI use, across labs

Student number and group are set by staff (PATCH /api/users/{username}).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from .. import jobs
from ..accounts import AccountError
from ..deps import STAFF, principal, visible_labs
from ..sessions import Principal


class ProfileChange(BaseModel):
    display_name: str | None = Field(default=None, max_length=200)
    email: str | None = Field(default=None, max_length=254)
    preferences: dict | None = None


class PasswordChange(BaseModel):
    old_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api/me", tags=["profile"])

    def labs_of(p: Principal) -> list[dict]:
        if p.role in STAFF:
            allowed = visible_labs(ctx, p)
            return [{"id": lab.id, "name": lab.name, "open": lab.open, "role": ctx.labs.staff_role(lab.id, p.user)}
                    for lab in ctx.labs.list() if allowed is None or lab.id in allowed]
        return [{"id": lab.id, "name": lab.name, "open": lab.open, "role": "student"}
                for lab in ctx.labs.labs_of(p.user.id)]

    def fresh(p: Principal):
        u = ctx.accounts.get(p.user.id)
        if u is None:
            raise HTTPException(404, "account removed")
        return u

    @r.get("/profile")
    def profile(p: Principal = Depends(principal)) -> dict:
        return {**fresh(p).profile(), "labs": labs_of(p), "offered_models": ctx.llm.offered()}

    @r.patch("/profile")
    def change_profile(body: ProfileChange, p: Principal = Depends(principal)) -> dict:
        try:
            if body.display_name is not None or body.email is not None:
                ctx.accounts.update_profile(p.user.id, display_name=body.display_name, email=body.email)
            if body.preferences is not None:
                ctx.accounts.set_preferences(p.user.id, body.preferences)
        except AccountError as e:
            raise HTTPException(400, str(e)) from e
        ctx.audit.record("profile.change", **p.tags(),
                         fields=sorted(k for k, v in body.model_dump().items() if v is not None))
        return {**fresh(p).profile(), "labs": labs_of(p), "offered_models": ctx.llm.offered()}

    @r.post("/password")
    def change_password(body: PasswordChange, p: Principal = Depends(principal)) -> dict:
        if p.role not in STAFF:
            raise HTTPException(403, "students change their PIN (POST /api/auth/pin)")
        try:
            ctx.accounts.set_password(p.user.id, body.new_password, old_password=body.old_password)
        except AccountError as e:
            ctx.audit.record("auth.password_change", **p.tags(), result="refused", reason=str(e))
            raise HTTPException(400, str(e)) from e
        ctx.audit.record("auth.password_change", **p.tags())
        return {"ok": True}

    @r.get("/history")
    def history(p: Principal = Depends(principal)) -> dict:
        """Your own work across every lab: never anyone else's."""
        u = fresh(p)
        exports = [{"ts": e["ts"], "lab_id": e["lab_id"], "what": e["data"].get("what"),
                    "formats": e["data"].get("formats")}
                   for e in ctx.audit.entries(actor=u.username, action="*export*", limit=100)
                   if e["action"] in ("report.export", "workspace.export", "audit.export")]
        usage = ctx.llm.usage(user_id=u.id)
        scans = jobs.scans(ctx, owner_id=u.id, limit=200)
        labs: dict[str, dict] = {}

        def lab_entry(lab_id: str) -> dict:
            if lab_id not in labs:
                lab = ctx.labs.get(lab_id)
                labs[lab_id] = {"id": lab_id, "name": lab.name if lab else "(deleted lab)", "exists": lab is not None,
                                "role": None, "scans": [], "findings": None, "ai": {"calls": 0, "tokens": 0,
                                                                                   "cost_usd": 0.0},
                                "sessions": []}
            return labs[lab_id]

        for lab in labs_of(p):
            lab_entry(lab["id"])["role"] = lab["role"]
        for s in scans:
            if s["lab_id"]:
                lab_entry(s["lab_id"])["scans"].append(s)
        for row in usage:
            ai = lab_entry(row["lab_id"])["ai"] if row["lab_id"] else None
            if ai is not None:
                ai["calls"] += row["calls"]
                ai["tokens"] += row["prompt_tokens"] + row["completion_tokens"]
                ai["cost_usd"] = round(ai["cost_usd"] + row["cost_usd"], 6)
        if p.role == "student":
            for row in ctx.findings.list(owner_id=u.id, limit=5000)["items"]:
                lab_entry(row["lab_id"])
            for lab_id, entry in labs.items():
                st = ctx.findings.stats(lab_id=lab_id, owner_id=u.id)
                entry["findings"] = {k: st[k] for k in ("total", "severity", "status", "remediation", "signed_off")}
                entry["sessions"] = _saved_sessions(ctx, lab_id, u.id)
        else:
            for row in ctx.approvals.list(status=None, lab_ids=None):
                if row["decided_by"] == u.username and row["lab_id"]:
                    lab_entry(row["lab_id"]).setdefault("decisions", 0)
                    labs[row["lab_id"]]["decisions"] += 1
        totals = {"labs": len(labs), "scans": len(scans),
                  "findings": sum((x["findings"] or {}).get("total", 0) for x in labs.values()),
                  "ai_calls": sum(x["ai"]["calls"] for x in labs.values()),
                  "ai_tokens": sum(x["ai"]["tokens"] for x in labs.values()),
                  "ai_cost_usd": round(sum(x["ai"]["cost_usd"] for x in labs.values()), 6),
                  "exports": len(exports)}
        return {"user": u.profile(), "totals": totals, "labs": sorted(labs.values(), key=lambda x: x["id"]),
                "exports": exports}

    app.include_router(r)


def _saved_sessions(ctx, lab_id: str, user_id: str, limit: int = 30) -> list[dict]:
    """The student's saved agent conversations in a lab: title, turns, when (no server paths)."""
    import json
    from pathlib import Path

    from ..workspace import workspace_dir
    root = workspace_dir(ctx, lab_id, user_id) / "runs"
    rows = []
    for f in root.glob("*/session.json") if root.is_dir() else []:
        try:
            st = json.loads(Path(f).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if st.get("turns"):
            rows.append({"id": f.parent.name, "title": st.get("title") or "(untitled)", "turns": st.get("turns", 0),
                         "updated": st.get("updated", 0), "model": st.get("model", ""),
                         "verified": st.get("verified", 0)})
    return sorted(rows, key=lambda x: x["updated"], reverse=True)[:limit]
