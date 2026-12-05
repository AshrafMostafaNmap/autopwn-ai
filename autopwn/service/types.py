"""The value types the client gets back from the server, standard library only.

The student client never imports the engine (litellm, sqlalchemy, jsonschema,
mcp, playwright live on the team server). These are the small shapes the TUI
renders; their fields match the engine's own types (a test keeps them in step):

    ReadyState   session.engine.ReadyState
    AgentResult  agent.loop.AgentResult
    ToolCall     llm.provider.ToolCall
    Message      llm.provider.Message

Finding and ExportMeta are already standard-library-only modules, so they are
re-exported as they are.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..core.findings import Finding
from ..session.transcript import ExportMeta


@dataclass
class ReadyState:
    ok: bool
    message: str = ""
    warnings: list[str] = field(default_factory=list)


@dataclass
class AgentResult:
    final: str | None
    reason: str                 # stop | finish | max_steps | max_tokens | max_seconds | cancelled | error | loop
    steps: int
    tokens: int
    phase: str
    tool_calls: int = 0
    error: str = ""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)


@dataclass
class Message:
    role: str                   # system | user | assistant | tool
    content: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None

    @classmethod
    def from_dict(cls, d: dict) -> Message:
        return cls(d["role"], d.get("content"),
                   [ToolCall(c["id"], c["name"], c.get("arguments") or {}) for c in d.get("tool_calls") or []],
                   d.get("tool_call_id"), d.get("name"))


__all__ = ["AgentResult", "ExportMeta", "Finding", "Message", "ReadyState", "ToolCall"]
