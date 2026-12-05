"""LLM gateway API (T6.12). Keys never leave the server."""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from ..deps import lab_filter, lab_writer, principal, staff
from ..llm import BudgetExceeded, GatewayError
from ..permissions import effective
from ..sessions import Principal


class Chat(BaseModel):
    model: str
    messages: list[dict] = Field(min_length=1, max_length=2000)
    tools: list[dict] = Field(default_factory=list, max_length=256)
    max_tokens: int = 2048


class Budget(BaseModel):
    tokens: int


def setup(app: FastAPI, ctx) -> None:
    r = APIRouter(prefix="/api/llm", tags=["llm"])

    def student_budget(p: Principal) -> tuple[str, int, list[str]]:
        """(lab, the member's own token budget, allowed models) for a student session."""
        if p.role != "student" or not p.lab_id:
            raise HTTPException(403, "models are used from a student's lab session")
        lab = ctx.labs.get(p.lab_id)
        member = ctx.labs.member(p.lab_id, p.user.id) if lab else None
        if member is None:
            raise HTTPException(403, "not a member of this lab")
        perms = effective(lab, member.data)
        return lab.id, perms.token_budget, perms.models

    @r.get("/models")
    def models(p: Principal = Depends(principal)) -> dict:
        offered = ctx.llm.offered()
        if p.role != "student":
            return {"models": offered}
        lab_id, budget, allowed = student_budget(p)
        return {"models": [m for m in offered if not allowed or m in allowed],
                "budget": ctx.llm.budget(lab_id=lab_id, user_id=p.user.id, token_budget=budget, own_only=True)}

    @r.post("/chat")
    def chat(body: Chat, p: Principal = Depends(principal)) -> dict:
        lab_id, budget, _ = student_budget(p)
        d = ctx.policy.check(p, lab_id=lab_id, model=body.model)
        if not d.allowed:
            raise HTTPException(403, {"step": d.step, "reason": d.reason})
        try:
            out = ctx.llm.chat(user_id=p.user.id, lab_id=lab_id, session_id=p.session_id, token_budget=budget,
                               model=body.model, messages=body.messages, tools=body.tools,
                               max_tokens=body.max_tokens)
        except BudgetExceeded as e:
            ctx.audit.record("llm.chat", actor=body.model, actor_type="model", lab_id=lab_id,
                             session_id=p.session_id, ip=p.ip, result="budget", user=p.user.username, reason=str(e))
            ctx.alerts.raise_("llm.budget", f"{p.user.username}: {e}", lab_id=lab_id, username=p.user.username)
            raise HTTPException(429, str(e)) from e
        except GatewayError as e:
            ctx.audit.record("llm.chat", actor=body.model, actor_type="model", lab_id=lab_id,
                             session_id=p.session_id, ip=p.ip, result="error", user=p.user.username, reason=str(e))
            raise HTTPException(502, str(e)) from e
        ctx.audit.record("llm.chat", actor=body.model, actor_type="model", lab_id=lab_id, session_id=p.session_id,
                         ip=p.ip, user=p.user.username, tools=[c["name"] for c in out["tool_calls"]], **out["usage"])
        return {**out, "budget": ctx.llm.budget(lab_id=lab_id, user_id=p.user.id, token_budget=budget,
                                                own_only=True)}

    @r.get("/usage")
    def usage(lab_id: str | None = None, p: Principal = Depends(staff)) -> list[dict]:
        lab_id, allowed = lab_filter(ctx, p, lab_id)
        names = {u.id: u.username for u in ctx.accounts.list()}
        return [{**row, "username": names.get(row["user_id"], row["user_id"])}
                for row in ctx.llm.usage(lab_id=lab_id, lab_ids=allowed)]

    @r.put("/budget/{lab_id}")
    def set_budget(lab_id: str, body: Budget, _: Principal = Depends(lab_writer)) -> dict:
        ctx.labs.require(lab_id)
        try:
            ctx.llm.set_lab_budget(lab_id, body.tokens)
        except GatewayError as e:
            raise HTTPException(400, str(e)) from e
        return {"lab_id": lab_id, "lab_budget": body.tokens}

    app.include_router(r)
