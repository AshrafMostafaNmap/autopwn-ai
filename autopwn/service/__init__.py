"""The engine's service boundary (T5.2).

The TUI never touches EngineSession: it sends named commands with JSON
arguments and gets JSON results back, and it receives the engine's events
as JSON. The engine runs on the team server (`EngineService`, one per lab
workspace); the student's app reaches it over the pinned TLS WebSocket
(`client.remote.RemoteTransport`) through `EngineClient`.

    request   {"id": 7, "cmd": "set_mode", "args": {...}}
    response  {"id": 7, "ok": true, "result": ...}
              {"id": 7, "ok": false, "error": {"type": "ValueError", "message": "..."}}
    event     {"event": {"kind": "tool.call", ...}}

Approvals are events too: the engine asks with `approval.request` and
waits until the client answers with the `approval.answer` command.

`EngineClient` and the value types are standard library only; the service
side (`EngineService`, `COMMANDS`) is imported on first use, on the server.
"""
from .client import EngineClient, ServiceError

__all__ = ["COMMANDS", "EngineClient", "EngineService", "ServiceError"]


def __getattr__(name: str):
    if name in ("COMMANDS", "EngineService"):
        from . import service
        return getattr(service, name)
    raise AttributeError(name)
