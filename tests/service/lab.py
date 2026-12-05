"""A lab workspace in process, for tests of the client side.

`LabTransport` speaks the same JSON frames as `client.remote.RemoteTransport`
and answers like the team server's workspace: only the student commands are
accepted, a model must be one the lab offers, and `offered_models` lists
them. Behind it runs a real EngineService over a real EngineSession (with a
scripted model), so the app is exercised end to end without a network.
"""
from __future__ import annotations

import itertools
import json
from collections.abc import Callable

from autopwn.server.workspace import STUDENT_COMMANDS
from autopwn.service import EngineService

MODELS = ("anthropic/claude-sonnet-5-5", "openai/gpt-4.1-mini", "openrouter/openrouter/free")


def _error(e: Exception) -> dict:
    return {"ok": False, "error": {"type": type(e).__name__, "message": str(e),
                                   "kinds": [c.__name__ for c in type(e).__mro__]}}


class LabTransport:
    def __init__(self, factory: Callable, *, models: tuple[str, ...] = MODELS):
        self.service = EngineService(factory)
        self.models = list(models)
        self.frames: list[str] = []
        self.closed = False
        self._ids = itertools.count(1)

    @property
    def session(self):
        """The engine session on the 'server' (tests look inside it)."""
        return self.service.session

    def request(self, cmd: str, args: dict) -> dict:
        frame = json.dumps({"id": next(self._ids), "cmd": cmd, "args": args}, default=str)
        self.frames.append(frame)
        req = json.loads(frame)
        cmd, args = req["cmd"], req["args"]
        if cmd == "offered_models":
            return {"id": req["id"], "ok": True, "result": {"models": list(self.models)}}
        if cmd not in STUDENT_COMMANDS:
            return _error(PermissionError(f"{cmd} is not available in a lab workspace"))
        if cmd == "set_model" and args.get("model_id") not in self.models:
            return _error(PermissionError(f"model {args.get('model_id')} is not offered to you in this lab"))
        return json.loads(self.service.handle_frame(frame))

    def subscribe(self, sink: Callable[[dict], None]) -> None:
        self.service.subscribe(lambda ev: sink(json.loads(json.dumps({"event": ev}))["event"]))

    def close(self) -> None:
        self.closed = True
