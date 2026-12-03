"""The engine's service boundary (T5.2).

The TUI never touches EngineSession: it sends named commands with JSON
arguments and gets JSON results back, and it receives the engine's events
as JSON. Solo mode runs the service embedded in the same process
(`LocalTransport`), but every message still crosses the boundary as JSON
frames, the same frames a network transport carries (Phase 7).

    request   {"id": 7, "cmd": "set_scope", "args": {...}}
    response  {"id": 7, "ok": true, "result": ...}
              {"id": 7, "ok": false, "error": {"type": "ValueError", "message": "..."}}
    event     {"event": {"kind": "tool.call", ...}}

Approvals are events too: the engine asks with `approval.request` and
waits until the client answers with the `approval.answer` command.
"""
from .client import EngineClient, ServiceError
from .service import COMMANDS, EngineService, LocalTransport

__all__ = ["COMMANDS", "EngineClient", "EngineService", "LocalTransport", "ServiceError"]
