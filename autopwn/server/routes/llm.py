"""LLM gateway API (T6.12). Keys never leave the server.

Admins also manage the models and keys here (T8.8, the dashboard's Models
page): what is written goes to the same llm.json `autopwn-server models`
installs. A key is sent once and never returned, logged or audited: the
config shows only whether it is set and its last four characters.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field

from ..deps import admin, lab_filter, lab_writer, principal, staff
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


class ModelSpec(BaseModel):
    api_base: str | None = Field(default=None, max_length=300)
    api_key_env: str | None = Field(default=None, max_length=64)


class KeyValue(BaseModel):
    value: str                                  # checked by the gateway: a 422 would echo it back

    def __repr__(self) -> str:                  # never in a traceback or a log line
        return "KeyValue(value=…)"

    __str__ = __repr__


class Defaults(BaseModel):
    student_budget: int | None = Field(default=None, ge=0)
    lab_budget: int | None = Field(default=None, ge=0)


class TestModel(BaseModel):
    model: str = Field(min_length=1, max_length=240)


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

    # ── the server's models and keys (admin) ───────────────────────────
    def audit(p: Principal, action: str, **data) -> None:
        ctx.audit.record(action, actor=p.user.username, session_id=p.session_id, ip=p.ip, **data)

    @r.get("/config")
    def config(_: Principal = Depends(admin)) -> dict:
        return ctx.llm.admin_view()

    @r.put("/models/{model_id:path}")
    def set_model(model_id: str, body: ModelSpec, p: Principal = Depends(admin)) -> dict:
        try:
            out = ctx.llm.set_model(model_id, api_base=body.api_base, api_key_env=body.api_key_env)
        except GatewayError as e:
            raise HTTPException(400, str(e)) from e
        audit(p, "llm.model.set", model=out["id"], api_base=out.get("api_base", ""),
              api_key_env=out.get("api_key_env", ""))
        return out

    @r.delete("/models/{model_id:path}")
    def remove_model(model_id: str, p: Principal = Depends(admin)) -> dict:
        try:
            ctx.llm.remove_model(model_id)
        except KeyError as e:
            raise HTTPException(404, "no such model") from e
        except GatewayError as e:
            raise HTTPException(409, str(e)) from e
        audit(p, "llm.model.remove", model=model_id)
        return {"ok": True}

    @r.put("/keys/{name}")
    def set_key(name: str, body: KeyValue, p: Principal = Depends(admin)) -> dict:
        try:
            ctx.llm.set_key(name, body.value)
        except GatewayError as e:
            raise HTTPException(400, str(e)) from e
        audit(p, "llm.key.set", name=name)                  # the name only, never the value
        return {"name": name, "set": True}

    @r.delete("/keys/{name}")
    def remove_key(name: str, p: Principal = Depends(admin)) -> dict:
        try:
            ctx.llm.remove_key(name)
        except KeyError as e:
            raise HTTPException(404, "no such key on the server (one from the environment is removed there)") from e
        audit(p, "llm.key.remove", name=name)
        return {"name": name, "set": False}

    @r.put("/defaults")
    def set_defaults(body: Defaults, p: Principal = Depends(admin)) -> dict:
        try:
            ctx.llm.set_defaults(student_budget=body.student_budget, lab_budget=body.lab_budget)
        except GatewayError as e:
            raise HTTPException(400, str(e)) from e
        cfg = ctx.llm.config
        audit(p, "llm.defaults", student_budget=cfg.student_budget, lab_budget=cfg.lab_budget)
        return {"student_budget": cfg.student_budget, "lab_budget": cfg.lab_budget}

    @r.post("/test")
    def test(body: TestModel, p: Principal = Depends(admin)) -> dict:
        try:
            out = ctx.llm.test(body.model)
        except KeyError as e:
            raise HTTPException(404, "no such model on this server") from e
        audit(p, "llm.test", result="ok" if out["ok"] else "error", model=body.model,
              latency_ms=out["latency_ms"], **({} if out["ok"] else {"reason": out["error"]}))
        return out

    app.include_router(r)
