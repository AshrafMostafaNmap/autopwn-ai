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

The file is written by `autopwn-server models llm.json` or by an admin from
the dashboard's Models page (T8.8). Every process re-reads it when it changes
(its size, mtime or inode), so a change takes effect without a restart.
Writes are atomic (a private temp file, then a rename) and the file is mode 600.
"""
from __future__ import annotations

import json
import logging
import os
import re
import tempfile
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
MANAGED = ("models", "keys", "student_budget", "lab_budget", "lab_budgets")
MODEL_ID = re.compile(r"^[a-z][a-z0-9_]{1,39}/[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")
KEY_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{1,63}$")
_KEYLIKE = re.compile(r"\b(sk|pk|key|gsk|xai|AIza)[-_A-Za-z0-9*.]{10,}")

log = logging.getLogger(__name__)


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
    extra: dict = field(default_factory=dict)                 # fields of llm.json this code doesn't manage
    env_models: set[str] = field(default_factory=set)         # offered by AUTOPWN_SERVER_MODELS only

    @classmethod
    def load(cls, path: Path) -> GatewayConfig:
        cfg = cls()
        if path.is_file():
            d = json.loads(path.read_text(encoding="utf-8"))
            cfg = cls(models={str(k): dict(v or {}) for k, v in (d.get("models") or {}).items()},
                      keys={str(k): str(v) for k, v in (d.get("keys") or {}).items()},
                      student_budget=int(d.get("student_budget", DEFAULT_STUDENT_BUDGET)),
                      lab_budget=int(d.get("lab_budget", 0)),
                      lab_budgets={str(k): int(v) for k, v in (d.get("lab_budgets") or {}).items()},
                      extra={k: v for k, v in d.items() if k not in MANAGED})
        for m in filter(None, (x.strip() for x in os.environ.get("AUTOPWN_SERVER_MODELS", "").split(","))):
            if m not in cfg.models:
                cfg.models[m] = {}
                cfg.env_models.add(m)
        return cfg

    def save(self, path: Path) -> None:
        """Atomically, mode 600 from the start: a private temp file in the same
        folder, then a rename over llm.json. Models that come only from the
        environment stay out of the file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        models = {m: spec for m, spec in self.models.items() if m not in self.env_models}
        data = {**self.extra, "models": models, "keys": self.keys, "student_budget": self.student_budget,
                "lab_budget": self.lab_budget, "lab_budgets": self.lab_budgets}
        fd, tmp = tempfile.mkstemp(prefix=".llm-", suffix=".tmp", dir=path.parent)   # created 0600
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise


def _signature(path: Path) -> tuple | None:
    """What changes when llm.json is rewritten (a rename gives a new inode)."""
    try:
        st = path.stat()
    except OSError:
        return None
    return st.st_ino, st.st_size, st.st_mtime_ns


def _hint(value: str) -> str:
    return f"…{value[-4:]}" if len(value) >= 12 else ""


def check_model_id(model: str) -> str:
    from ..llm.catalog import PROVIDERS
    model = (model or "").strip()
    if not MODEL_ID.match(model) or ".." in model or "//" in model:
        raise GatewayError("a model id is provider/model, e.g. anthropic/claude-sonnet-5-5 "
                           "(letters, digits and . _ - : / @ + only)")
    if model.split("/", 1)[0] not in PROVIDERS:
        raise GatewayError(f"unknown provider {model.split('/', 1)[0]!r}: use one of {', '.join(PROVIDERS)} "
                           "(any OpenAI-compatible server: openai_compatible/<model> with its API base)")
    return model


def check_key_name(name: str) -> str:
    if not KEY_NAME.match(name or ""):
        raise GatewayError("a key name looks like an environment variable: letters, digits and _ "
                           "(e.g. ANTHROPIC_API_KEY)")
    return name


def check_api_base(url: str) -> str:
    from urllib.parse import urlparse
    url = (url or "").strip()
    u = urlparse(url)
    if len(url) > 300 or u.scheme not in ("http", "https") or not u.hostname or any(c.isspace() for c in url):
        raise GatewayError("the API base is an http(s) URL, e.g. http://ollama:11434")
    return url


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
        self._cfg_lock = threading.RLock()
        self._sig = _signature(path)
        self._config = GatewayConfig.load(path)
        self._provider_factory = provider_factory or self._provider
        self._lock = threading.Lock()

    # ── the configuration, always as on disk ───────────────────────────
    @property
    def config(self) -> GatewayConfig:
        """llm.json as it is now: re-read when another process (the API of a
        sibling worker, `autopwn-server models`) has rewritten it."""
        sig = _signature(self.path)
        if sig != self._sig:
            with self._cfg_lock:
                sig = _signature(self.path)
                if sig != self._sig:
                    try:
                        self._config = GatewayConfig.load(self.path)
                    except (OSError, ValueError, TypeError) as e:     # half-written by hand: keep what works
                        log.warning("llm.json not reloaded: %s", type(e).__name__)
                    self._sig = sig
        return self._config

    @config.setter
    def config(self, cfg: GatewayConfig) -> None:
        self._config = cfg

    def _write(self, change) -> None:
        """Read-modify-write under the lock, then save; this process's copy
        is current at once, the others see the new file on their next call."""
        with self._cfg_lock:
            cfg = self.config
            change(cfg)
            cfg.save(self.path)
            self._sig = _signature(self.path)

    # ── configuration (supervisor) ─────────────────────────────────────
    def offered(self) -> list[str]:
        return sorted(self.config.models)

    def set_lab_budget(self, lab_id: str, tokens: int) -> None:
        if tokens < 0:
            raise GatewayError("a budget is a whole number ≥ 0 (0 = no lab limit)")
        self._write(lambda c: c.lab_budgets.__setitem__(lab_id, int(tokens)))

    # ── configuration (admin: the dashboard's Models page) ─────────────
    def _key_status(self, cfg: GatewayConfig, name: str) -> tuple[bool, str, str]:
        """(set, source, masked hint) for a key slot; never the value."""
        if cfg.keys.get(name):
            return True, "server", _hint(cfg.keys[name])
        if os.environ.get(name):
            return True, "environment", _hint(os.environ[name])
        return False, "", ""

    def admin_view(self) -> dict:
        from ..llm.catalog import PROVIDERS
        cfg = self.config
        models = []
        for m in sorted(cfg.models):
            spec = cfg.models[m]
            prov = PROVIDERS.get(m.split("/", 1)[0])
            env = spec.get("api_key_env") or ""
            key_set = self._key_status(cfg, env)[0] if env else False
            models.append({"id": m, "provider": m.split("/", 1)[0], "provider_label": prov.label if prov else "",
                           "api_base": spec.get("api_base") or "", "api_key_env": env, "key_set": key_set,
                           "key_required": prov.requires_key if prov else True,
                           "source": "environment" if m in cfg.env_models else "server"})
        names = set(cfg.keys) | {s.get("api_key_env") for s in cfg.models.values() if s.get("api_key_env")}
        keys = []
        for n in sorted(names):
            ok, source, hint = self._key_status(cfg, n)
            keys.append({"name": n, "set": ok, "source": source, "hint": hint,
                         "used_by": sorted(m for m, s in cfg.models.items() if s.get("api_key_env") == n)})
        providers = [{"id": p.id, "label": p.label, "env_var": p.env_var, "requires_key": p.requires_key,
                      "api_base": p.api_base or "", "needs_api_base": p.needs_api_base,
                      "featured": list(p.featured), "note": p.note} for p in PROVIDERS.values()]
        return {"models": models, "keys": keys, "student_budget": cfg.student_budget, "lab_budget": cfg.lab_budget,
                "providers": providers}

    def set_model(self, model: str, *, api_base: str | None = None, api_key_env: str | None = None) -> dict:
        """Add or update a model. None leaves a field as it is (a new model:
        the provider's defaults); "" clears it."""
        from ..llm.catalog import PROVIDERS
        model = check_model_id(model)
        prov = PROVIDERS[model.split("/", 1)[0]]
        if api_base:
            api_base = check_api_base(api_base)
        if api_key_env:
            api_key_env = check_key_name(api_key_env.strip())
        out: dict = {}

        def change(cfg: GatewayConfig) -> None:
            new = model not in cfg.models
            spec = dict(cfg.models.get(model) or {})
            for name, given, default in (("api_base", api_base, prov.api_base),
                                         ("api_key_env", api_key_env, prov.env_var)):
                value = default if given is None and new else given
                if value:
                    spec[name] = value
                elif value is not None:
                    spec.pop(name, None)
            if prov.needs_api_base and not spec.get("api_base"):
                raise GatewayError(f"{prov.label} needs an API base URL")
            cfg.models[model] = spec
            cfg.env_models.discard(model)                        # now in the file
            out.update(spec)
        self._write(change)
        return {"id": model, **out}

    def remove_model(self, model: str) -> None:
        def change(cfg: GatewayConfig) -> None:
            if model not in cfg.models:
                raise KeyError(model)
            if model in cfg.env_models:
                raise GatewayError("this model comes from AUTOPWN_SERVER_MODELS in the server's environment: "
                                   "remove it there")
            del cfg.models[model]
        self._write(change)

    def set_key(self, name: str, value: str) -> None:
        name = check_key_name(name)
        value = (value or "").strip()
        if not value or len(value) > 4096 or any(c.isspace() for c in value):
            raise GatewayError("a key is one line of text, without spaces")
        self._write(lambda c: c.keys.__setitem__(name, value))

    def remove_key(self, name: str) -> None:
        def change(cfg: GatewayConfig) -> None:
            if name not in cfg.keys:
                raise KeyError(name)
            del cfg.keys[name]
        self._write(change)

    def set_defaults(self, *, student_budget: int | None = None, lab_budget: int | None = None) -> None:
        for v in (student_budget, lab_budget):
            if v is not None and (not isinstance(v, int) or v < 0):
                raise GatewayError("a budget is a whole number of tokens ≥ 0 (0 = no limit)")

        def change(cfg: GatewayConfig) -> None:
            if student_budget is not None:
                cfg.student_budget = student_budget
            if lab_budget is not None:
                cfg.lab_budget = lab_budget
        self._write(change)

    def redact(self, text: str) -> str:
        """A provider's message without any key in it."""
        cfg = self.config
        names = set(cfg.keys) | {s.get("api_key_env") for s in cfg.models.values() if s.get("api_key_env")}
        secrets = {v for v in cfg.keys.values() if len(v) >= 6}
        secrets |= {os.environ[n] for n in names if n and len(os.environ.get(n, "")) >= 6}
        for v in sorted(secrets, key=len, reverse=True):
            text = text.replace(v, "[key]")
        return _KEYLIKE.sub("[key]", text)

    def test(self, model: str) -> dict:
        """One tiny prompt to the provider, as the gateway would send it (no
        student, no budget): ok and how long it took, or the provider's error."""
        from ..core.config import LLMConfig
        from ..llm.provider import Message
        if model not in self.config.models:
            raise KeyError(model)
        t0 = time.monotonic()
        try:
            prov = self._provider_factory(model)
            if isinstance(getattr(prov, "config", None), LLMConfig):
                prov.config.retries, prov.config.timeout = 0, 30      # an answer now, not after retries
            ready = getattr(prov, "ensure_ready", None)
            if ready is not None:
                ready()
            resp = prov.complete([Message("system", "You are a connectivity check."),
                                  Message("user", "Reply with the single word: ok")], None, max_tokens=16)
        except Exception as e:
            return {"model": model, "ok": False, "latency_ms": round((time.monotonic() - t0) * 1000),
                    "error": self.redact(str(e) or type(e).__name__)[:500]}
        u = resp.usage
        return {"model": model, "ok": True, "latency_ms": round((time.monotonic() - t0) * 1000),
                "reply": self.redact((resp.content or "").strip())[:200],
                "usage": {"prompt_tokens": u.prompt_tokens or 0, "completion_tokens": u.completion_tokens or 0}}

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
