"""The client side: what the TUI holds instead of an EngineSession.

Every method is one command over the transport (the lab workspace on the
team server); results come back as JSON and are turned into the small value
types the TUI renders (Finding, ReadyState, ...), all from `service.types`,
so the student client never imports the engine or its dependencies.
"""
from __future__ import annotations

import builtins
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .types import AgentResult, ExportMeta, Finding, Message, ReadyState

# errors the TUI handles by type are re-raised as themselves
_PASSTHROUGH = ("ValueError", "KeyError", "PermissionError", "FileNotFoundError", "TimeoutError")


class ServiceError(RuntimeError):
    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind

    def __str__(self) -> str:
        return f"{self.kind}: {self.args[0]}" if self.kind else str(self.args[0])


class EngineClient:
    def __init__(self, transport):
        self.transport = transport

    # ── plumbing ───────────────────────────────────────────────────────
    def call(self, cmd: str, **args) -> Any:
        r = self.transport.request(cmd, args)
        if r.get("ok"):
            return r.get("result")
        err = r.get("error") or {}
        kinds = err.get("kinds") or [err.get("type", "")]
        for k in kinds:                                # the most specific type the TUI knows
            if k in _PASSTHROUGH:
                raise getattr(builtins, k)(err.get("message", ""))
        raise ServiceError(err.get("type", ""), err.get("message", ""))

    def subscribe(self, sink: Callable[[dict], None]) -> None:
        self.transport.subscribe(sink)

    # ── session lifecycle ──────────────────────────────────────────────
    def start(self, resume: str | None = None) -> dict:
        return self.call("session.start", resume=resume)

    def new_session(self, resume: str | None = None) -> dict:
        """Close this session and open a new (or resumed) one; returns what the
        closed one saved to memory."""
        return self.call("session.new", resume=resume)["saved"]

    def close(self, status: str = "completed") -> dict:
        return self.call("session.close", status=status)

    # ── state ──────────────────────────────────────────────────────────
    def state(self) -> dict:
        return self.call("state")

    def __getattr__(self, name: str) -> Any:
        # read-only state fields: client.model, client.targets, client.busy, ...
        if name in _STATE_FIELDS:
            return self.state()[name]
        raise AttributeError(name)

    # ── commands with typed results ────────────────────────────────────
    def ready(self) -> ReadyState:
        return ReadyState(**self.call("ready"))

    def set_model(self, model_id: str) -> ReadyState:
        return ReadyState(**self.call("set_model", model_id=model_id))

    def offered_models(self) -> list[str]:
        """The models this lab offers ("provider/model"): the server decides."""
        return list((self.call("offered_models") or {}).get("models") or [])

    def chat(self, message: str) -> AgentResult:
        return AgentResult(**self.call("chat", message=message))

    def findings(self) -> list[Finding]:
        return [Finding.from_dict(d) for d in self.call("findings")]

    def chat_meta(self) -> ExportMeta:
        return ExportMeta(**self.call("chat_meta"))

    def conversation(self) -> list[Message]:
        return [Message.from_dict(d) for d in self.call("conversation")]

    # ── plain pass-through commands ────────────────────────────────────
    def cancel(self) -> None:
        self.call("cancel")

    def wait_idle(self, timeout: float = 5.0) -> bool:
        return self.call("wait_idle", timeout=timeout)

    def answer_approval(self, approval_id: str, approved: bool) -> bool:
        return self.call("approval.answer", id=approval_id, approved=approved)

    def set_mode(self, mode: str) -> str:
        return self.call("set_mode", mode=mode)

    def audit(self, action: str, **fields) -> None:
        self.call("audit", action=action, **fields)

    def tools_info(self) -> list[dict]:
        return self.call("tools_info")

    def context_stats(self) -> dict:
        return self.call("context_stats")

    def chat_entries(self) -> list[dict]:
        return self.call("chat_entries")

    def answer_count(self) -> int:
        return self.call("answer_count")

    def export_chat(self, fmt: str = "txt", *, tools: bool = True) -> Path:
        return Path(self.call("export_chat", fmt=fmt, tools=tools))

    def compact(self) -> bool:
        return self.call("compact")

    def generate_report(self, formats: list[str], style: str = "technical") -> dict:
        return self.call("generate_report", formats=formats, style=style)

    def memory_overview(self) -> list[dict]:
        return self.call("memory_overview")

    def sessions(self, limit: int = 30) -> list[dict]:
        return self.call("sessions", limit=limit)


_STATE_FIELDS = {"model", "provider_id", "mode", "rate_profile", "targets", "out_of_scope", "authorized", "domain",
                 "methodology", "title", "turns", "busy", "fallback_models", "auto_selected", "last_answer"}
