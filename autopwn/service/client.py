"""The client side: what the TUI holds instead of an EngineSession.

Every method is one command over the transport; results come back as JSON
and are turned into the small value types the TUI already renders (Finding,
ReadyState, ...). The client keeps no engine object, so the same TUI code
works with the embedded service (solo) or a remote one (Phase 7).
"""
from __future__ import annotations

import builtins
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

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

    @property
    def settings(self) -> SimpleNamespace:
        return SimpleNamespace(**self.state()["settings"])

    # ── commands with typed results ────────────────────────────────────
    def ready(self):
        from ..session.engine import ReadyState
        return ReadyState(**self.call("ready"))

    def set_model(self, model_id: str, *, api_base: str | None = None):
        from ..session.engine import ReadyState
        return ReadyState(**self.call("set_model", model_id=model_id, api_base=api_base))

    def connect_provider(self, provider_id: str, key: str | None = None, *, api_base: str | None = None):
        from ..session.engine import ReadyState
        return ReadyState(**self.call("connect_provider", provider_id=provider_id, key=key, api_base=api_base))

    def chat(self, message: str):
        from ..agent.loop import AgentResult
        return AgentResult(**self.call("chat", message=message))

    def findings(self) -> list:
        from ..core.findings import Finding
        return [Finding.from_dict(d) for d in self.call("findings")]

    def chat_meta(self):
        from ..session.transcript import ExportMeta
        return ExportMeta(**self.call("chat_meta"))

    def conversation(self) -> list:
        from ..llm.provider import Message
        return [Message.from_dict(d) for d in self.call("conversation")]

    def mcp_configs(self) -> list:
        from ..mcp.config import MCPServerConfig
        return [MCPServerConfig.from_dict(d) for d in self.call("mcp_configs")]

    def add_mcp_server(self, name: str, command: str = "", args: list[str] | None = None, **kw):
        from ..mcp.config import MCPServerConfig
        return MCPServerConfig.from_dict(self.call("add_mcp_server", name=name, command=command, args=args, **kw))

    def add_mcp_preset(self, name: str, *, directory: str | None = None):
        from ..mcp.config import MCPServerConfig
        return MCPServerConfig.from_dict(self.call("add_mcp_preset", name=name, directory=directory))

    # ── plain pass-through commands ────────────────────────────────────
    def disconnect_provider(self, provider_id: str) -> bool:
        return self.call("disconnect_provider", provider_id=provider_id)

    def provider_status(self) -> list[dict]:
        return self.call("provider_status")

    def connected_providers(self) -> list[str]:
        return self.call("connected_providers")

    def cancel(self) -> None:
        self.call("cancel")

    def wait_idle(self, timeout: float = 5.0) -> bool:
        return self.call("wait_idle", timeout=timeout)

    def answer_approval(self, approval_id: str, approved: bool) -> bool:
        return self.call("approval.answer", id=approval_id, approved=approved)

    def set_mode(self, mode: str) -> str:
        return self.call("set_mode", mode=mode)

    def set_scope(self, **kw) -> dict:
        return self.call("set_scope", **kw)

    def set_rate_profile(self, name: str) -> str:
        return self.call("set_rate_profile", name=name)

    def set_fallbacks(self, models: list[str]) -> list[str]:
        return self.call("set_fallbacks", models=models)

    def update_settings(self, **fields) -> dict:
        return self.call("update_settings", **fields)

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

    def export_chat(self, fmt: str = "txt", *, tools: bool = True):
        from pathlib import Path
        return Path(self.call("export_chat", fmt=fmt, tools=tools))

    def compact(self) -> bool:
        return self.call("compact")

    def generate_report(self, formats: list[str], style: str = "technical") -> dict:
        return self.call("generate_report", formats=formats, style=style)

    def memory_overview(self) -> list[dict]:
        return self.call("memory_overview")

    def sessions(self, limit: int = 30) -> list[dict]:
        return self.call("sessions", limit=limit)

    def mcp_status(self) -> list[dict]:
        return self.call("mcp_status")

    def mcp_presets(self) -> list[dict]:
        return self.call("mcp_presets")

    def remove_mcp_server(self, name: str) -> bool:
        return self.call("remove_mcp_server", name=name)

    def connect_mcp(self, name: str) -> list[str]:
        return self.call("connect_mcp", name=name)

    def disconnect_mcp(self, name: str) -> None:
        self.call("disconnect_mcp", name=name)

    def connect_enabled_mcp(self) -> dict[str, str]:
        return self.call("connect_enabled_mcp")


_STATE_FIELDS = {"model", "provider_id", "mode", "rate_profile", "targets", "out_of_scope", "authorized", "domain",
                 "methodology", "title", "turns", "busy", "fallback_models", "auto_selected", "last_answer"}
