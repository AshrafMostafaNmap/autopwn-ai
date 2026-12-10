"""Ask the policy before acting (T6.8): the client's agent calls this for
every tool it wants to run; jobs (T6.2) are checked the same way."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI
from pydantic import BaseModel, Field

from ..deps import principal
from ..policy import technique_for_tool
from ..sessions import Principal


class Check(BaseModel):
    lab_id: str | None = None
    technique: str | None = None
    tool: str | None = None
    category: str = ""
    targets: list[str] = Field(default_factory=list, max_length=256)
    model: str | None = None


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api", tags=["policy"])

    @r.post("/policy/check")
    def check(body: Check, p: Principal = Depends(principal)) -> dict:
        technique = body.technique or (technique_for_tool(body.tool, body.category) if body.tool else None)
        d = ctx.policy.check(p, lab_id=body.lab_id, technique=technique, targets=body.targets, model=body.model)
        if not d.allowed:
            ctx.audit.record("policy.denied", actor=p.user.username, actor_type="rule",
                             lab_id=body.lab_id or p.lab_id, session_id=p.session_id, ip=p.ip, result=d.step,
                             technique=technique, tool=body.tool, reason=d.reason, rejected=d.rejected[:20])
        return {**d.public(), "technique": technique}

    app.include_router(r)
