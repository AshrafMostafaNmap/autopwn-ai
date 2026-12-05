"""LLM gateway (T6.12): students' agents reach models only through the server.

Provider keys live on the server only, in its environment or in
`<server dir>/llm.json` (mode 600), and are never sent to a client. Each
call is checked by the policy (lab open, time window, model allowed for the
student) and against two token budgets:

    student   the member's permission `token_budget`, else the default per student
    lab       the lab's total across all its students (0 = no lab limit)

Tokens are reserved before the call (prompt estimate + max_tokens) and
settled to the real usage afterwards, so concurrent calls can't overspend.
Every call is stored in `llm_usage` with its cost and audited (actor type
"model").

llm.json:
    {"models": {"anthropic/claude-sonnet-5-5": {"api_key_env": "ANTHROPIC_API_KEY"},
                "ollama/llama3.1": {"api_base": "http://ollama:11434"}},
     "keys": {"ANTHROPIC_API_KEY": "sk-…"},         # optional: instead of the environment
     "student_budget": 200000, "lab_budget": 0, "lab_budgets": {"LAB-…": 2000000}}
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy import func, select

from ..db import Database
from ..db.tables import LlmUsageRow

DEFAULT_STUDENT_BUDGET = 200_000
MAX_TOKENS_CAP = 8192
CHARS_PER_TOKEN = 4


class BudgetExceeded(PermissionError):
    pass


class GatewayError(ValueError):
    pass


@dataclass
class GatewayConfig:
    models: dict[str, dict] = field(default_factory=dict)
    keys: dict[str, str] = field(default_factory=dict, repr=False)
    student_budget: int = DEFAULT_STUDENT_BUDGET
    lab_budget: int = 0
    lab_budgets: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, path: Path) -> GatewayConfig:
        cfg = cls()
        if path.is_file():
            d = json.loads(path.read_text(encoding="utf-8"))
            cfg = cls(models={str(k): dict(v or {}) for k, v in (d.get("models") or {}).items()},
                      keys={str(k): str(v) for k, v in (d.get("keys") or {}).items()},
                      student_budget=int(d.get("student_budget", DEFAULT_STUDENT_BUDGET)),
                      lab_budget=int(d.get("lab_budget", 0)),
                      lab_budgets={str(k): int(v) for k, v in (d.get("lab_budgets") or {}).items()})
        for m in filter(None, (x.strip() for x in os.environ.get("AUTOPWN_SERVER_MODELS", "").split(","))):
            cfg.models.setdefault(m, {})
        return cfg

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"models": self.models, "keys": self.keys, "student_budget": self.student_budget,
                                   "lab_budget": self.lab_budget, "lab_budgets": self.lab_budgets}, indent=2))
        tmp.chmod(0o600)
        tmp.replace(path)


def _estimate(messages: list[dict], tools: list[dict]) -> int:
    return len(json.dumps(messages, default=str)) // CHARS_PER_TOKEN + len(json.dumps(tools)) // CHARS_PER_TOKEN


def _cost(model: str, prompt: int, completion: int, reported: float | None) -> float:
    if reported is not None:
        return float(reported)
    from ..llm.catalog import model_info
    info = model_info(model) or {}
    return prompt * float(info.get("input_cost_per_token") or 0) + completion * float(
        info.get("output_cost_per_token") or 0)


class LlmGateway:
    def __init__(self, db: Database, path: Path, *, provider_factory=None, clock=time.time):
        self.db, self.path, self.clock = db, path, clock
        self.config = GatewayConfig.load(path)
        self._provider_factory = provider_factory or self._provider
        self._lock = threading.Lock()

    # ── configuration (supervisor) ─────────────────────────────────────
    def offered(self) -> list[str]:
        return sorted(self.config.models)

    def set_lab_budget(self, lab_id: str, tokens: int) -> None:
        if tokens < 0:
            raise GatewayError("a budget is a whole number ≥ 0 (0 = no lab limit)")
        with self._lock:
            self.config.lab_budgets[lab_id] = int(tokens)
            self.config.save(self.path)

    def _provider(self, model: str):
        from ..core.config import LLMConfig
        from ..llm.provider import LLMProvider
        spec = self.config.models[model]
        env = spec.get("api_key_env") or ""
        cfg = LLMConfig(model=model, provider=model.split("/", 1)[0], api_key_env=env, api_base=spec.get("api_base"),
                        max_tokens=MAX_TOKENS_CAP, require_tool_calling=False)
        cfg.api_key_value = self.config.keys.get(env) or None
        return LLMProvider(cfg)

    # ── budgets ────────────────────────────────────────────────────────
    def limits(self, lab_id: str, token_budget: int) -> tuple[int, int]:
        """(student limit, lab limit); 0 = unlimited."""
        return (token_budget or self.config.student_budget,
                self.config.lab_budgets.get(lab_id, self.config.lab_budget))

    def used(self, *, lab_id: str, user_id: str | None = None) -> int:
        with self.db.session() as s:
            q = select(func.coalesce(func.sum(LlmUsageRow.prompt_tokens + LlmUsageRow.completion_tokens), 0)).where(
                LlmUsageRow.lab_id == lab_id)
            if user_id is not None:
                q = q.where(LlmUsageRow.user_id == user_id)
            return int(s.scalar(q) or 0)

    def budget(self, *, lab_id: str, user_id: str, token_budget: int, own_only: bool = False) -> dict:
        """What is left. `own_only` (a student asking): just their own use,
        not the lab's total, which would show what the others are doing."""
        student, lab = self.limits(lab_id, token_budget)
        mine = self.used(lab_id=lab_id, user_id=user_id)
        if own_only:
            return {"student_limit": student, "student_used": mine,
                    "student_left": max(0, student - mine) if student else None}
        all_ = self.used(lab_id=lab_id)
        return {"student_limit": student, "student_used": mine,
                "student_left": max(0, student - mine) if student else None,
                "lab_limit": lab, "lab_used": all_, "lab_left": max(0, lab - all_) if lab else None}

    def usage(self, *, lab_id: str | None = None, lab_ids: set[str] | None = None,
              user_id: str | None = None) -> list[dict]:
        """Totals per (lab, user, model): one lab, a set of labs (None = all), one user."""
        with self.db.session() as s:
            q = (select(LlmUsageRow.lab_id, LlmUsageRow.user_id, LlmUsageRow.model, func.count(),
                        func.sum(LlmUsageRow.prompt_tokens), func.sum(LlmUsageRow.completion_tokens),
                        func.sum(LlmUsageRow.cost))
                 .group_by(LlmUsageRow.lab_id, LlmUsageRow.user_id, LlmUsageRow.model))
            if lab_id:
                q = q.where(LlmUsageRow.lab_id == lab_id)
            if lab_ids is not None:
                q = q.where(LlmUsageRow.lab_id.in_(sorted(lab_ids)))
            if user_id:
                q = q.where(LlmUsageRow.user_id == user_id)
            return [{"lab_id": r[0], "user_id": r[1], "model": r[2], "calls": r[3], "prompt_tokens": int(r[4] or 0),
                     "completion_tokens": int(r[5] or 0), "cost_usd": round(float(r[6] or 0), 6)}
                    for r in s.execute(q)]

    # ── the call ───────────────────────────────────────────────────────
    def chat(self, *, user_id: str, lab_id: str, session_id: str, token_budget: int, model: str,
             messages: list[dict], tools: list[dict] | None = None, max_tokens: int = 2048) -> dict:
        from ..llm.provider import Message, ToolSpec
        if model not in self.config.models:
            raise GatewayError(f"model {model} is not offered by this server")
        tools = tools or []
        max_tokens = max(1, min(int(max_tokens), MAX_TOKENS_CAP))
        reserve = _estimate(messages, tools) + max_tokens
        student, lab = self.limits(lab_id, token_budget)
        with self._lock, self.db.session() as s:       # check and reserve together
            mine, all_ = self.used(lab_id=lab_id, user_id=user_id), self.used(lab_id=lab_id)
            if student and mine + reserve > student:
                raise BudgetExceeded(f"your token budget for this lab is used up ({mine:,} of {student:,})")
            if lab and all_ + reserve > lab:
                raise BudgetExceeded("the lab's token budget is used up: ask your supervisor")
            row = LlmUsageRow(ts=self.clock(), user_id=user_id, lab_id=lab_id, session_id=session_id, model=model,
                              prompt_tokens=reserve - max_tokens, completion_tokens=max_tokens, cost=0.0)
            s.add(row)
            s.flush()
            row_id = row.id
        try:
            msgs = [Message.from_dict({"content": None, **m}) for m in messages]
            specs = [ToolSpec(t["name"], t.get("description", ""), t.get("parameters") or {"type": "object",
                                                                                         "properties": {}})
                     for t in tools]
            resp = self._provider_factory(model).complete(msgs, specs or None, max_tokens=max_tokens)
        except Exception as e:                         # LLMError or anything else from the provider
            with self.db.session() as s:
                s.delete(s.get(LlmUsageRow, row_id))   # nothing used: release the reservation
            raise GatewayError(str(e)[:500]) from e
        u = resp.usage
        prompt, completion = u.prompt_tokens or reserve - max_tokens, u.completion_tokens or 0
        cost = _cost(model, prompt, completion, u.cost_usd)
        with self.db.session() as s:                   # settle to what was really used
            r = s.get(LlmUsageRow, row_id)
            r.prompt_tokens, r.completion_tokens, r.cost = prompt, completion, cost
        return {"content": resp.content, "finish_reason": resp.finish_reason, "model": resp.model or model,
                "tool_calls": [{"id": c.id, "name": c.name, "arguments": c.arguments} for c in resp.tool_calls],
                "usage": {"prompt_tokens": prompt, "completion_tokens": completion, "cost_usd": round(cost, 6)}}
