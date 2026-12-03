"""The service side: commands over one EngineSession at a time."""
from __future__ import annotations

import itertools
import json
import threading
from collections.abc import Callable
from typing import Any

from ..models.serde import to_dict

COMMANDS: dict[str, Callable] = {}
APPROVAL_POLL = 0.2


def command(name: str):
    def deco(fn):
        COMMANDS[name] = fn
        return fn
    return deco


def _jsonable(value: Any) -> Any:
    return json.loads(json.dumps(value, default=str))


class EngineService:
    """Owns the session (and replaces it on new / resume); runs commands;
    turns engine events and approval requests into JSON events."""

    def __init__(self, factory: Callable[..., Any]):
        self.factory = factory
        self.session = None
        self._sinks: list[Callable[[dict], None]] = []
        self._pending: dict[str, dict] = {}
        self._ids = itertools.count(1)
        self._lock = threading.Lock()
        self.deny_approvals = False              # set when the client leaves: nobody can answer

    # ── lifecycle ──────────────────────────────────────────────────────
    def start(self, resume: str | None = None) -> None:
        self.session = self.factory(resume=resume) if resume else self.factory()
        self.session.subscribe(self._emit)
        self.session.set_approver(self._approve)

    def subscribe(self, sink: Callable[[dict], None]) -> None:
        self._sinks.append(sink)

    def unsubscribe(self, sink: Callable[[dict], None]) -> None:
        if sink in self._sinks:
            self._sinks.remove(sink)

    def pending_requests(self) -> list[dict]:
        """Approval requests still waiting for an answer (a client that
        reconnects gets them again)."""
        with self._lock:
            return [dict(box["request"]) for box in self._pending.values()]

    def _emit(self, rec: dict) -> None:
        ev = _jsonable(rec)
        for sink in list(self._sinks):
            try:
                sink(ev)
            except Exception:
                pass

    # ── approvals as events ────────────────────────────────────────────
    def _approve(self, call, tool) -> bool:
        if self.deny_approvals:
            return False
        aid = f"A{next(self._ids)}"
        request = _jsonable({"kind": "approval.request", "id": aid, "tool": tool.name,
                             "source": getattr(tool, "source", ""), "arguments": dict(call.arguments or {})})
        box = {"event": threading.Event(), "ok": False, "request": request}
        with self._lock:
            self._pending[aid] = box
        self._emit(request)
        session = self.session
        try:
            while not box["event"].wait(APPROVAL_POLL):
                if self.deny_approvals or session is not self.session or session.agent.cancelled:
                    self._emit({"kind": "approval.withdrawn", "id": aid})
                    return False
            return bool(box["ok"])
        finally:
            with self._lock:
                self._pending.pop(aid, None)

    def answer(self, aid: str, approved: bool) -> bool:
        with self._lock:
            box = self._pending.get(aid)
        if box is None:
            return False
        box["ok"] = bool(approved)
        box["event"].set()
        return True

    # ── dispatch ───────────────────────────────────────────────────────
    def handle(self, cmd: str, args: dict) -> Any:
        fn = COMMANDS.get(cmd)
        if fn is None:
            raise NotImplementedError(f"unknown command {cmd!r}")
        return fn(self, **args)

    def handle_frame(self, frame: str) -> str:
        """One JSON request frame → one JSON response frame."""
        req = json.loads(frame)
        try:
            result = self.handle(str(req["cmd"]), dict(req.get("args") or {}))
            out = {"id": req.get("id"), "ok": True, "result": result}
        except Exception as e:
            out = {"id": req.get("id"), "ok": False, "error": {"type": type(e).__name__, "message": str(e),
                                                               "kinds": [c.__name__ for c in type(e).__mro__]}}
        return json.dumps(out, default=str)


class LocalTransport:
    """The embedded local server: the same JSON frames, in process."""

    def __init__(self, service: EngineService):
        self.service = service
        self._ids = itertools.count(1)

    def request(self, cmd: str, args: dict) -> dict:
        frame = json.dumps({"id": next(self._ids), "cmd": cmd, "args": args}, default=str)
        return json.loads(self.service.handle_frame(frame))

    def subscribe(self, sink: Callable[[dict], None]) -> None:
        self.service.subscribe(lambda ev: sink(json.loads(json.dumps({"event": ev}))["event"]))


# ── commands ───────────────────────────────────────────────────────────────
# Each takes the service and JSON arguments and returns JSON-able data.

@command("session.start")
def _start(svc: EngineService, resume: str | None = None) -> dict:
    svc.start(resume)
    return _state(svc)


@command("session.new")
def _new(svc: EngineService, resume: str | None = None) -> dict:
    """Close the current session, open a new (or resumed) one. Returns what
    the closed session saved to memory, per target."""
    deltas = svc.session.close() if svc.session is not None else {}
    svc.start(resume)
    return {"saved": deltas, "state": _state(svc)}


@command("session.close")
def _close(svc: EngineService, status: str = "completed") -> dict:
    svc.deny_approvals = True
    s = svc.session
    if s is None:
        return {}
    if s.busy:
        s.cancel()
        s.wait_idle(timeout=5.0)
    return s.close(status) or {}


@command("state")
def _state(svc: EngineService) -> dict:
    s = svc.session
    st = s.settings
    return _jsonable({
        "model": s.model, "provider_id": s.provider_id, "mode": s.mode, "rate_profile": s.rate_profile,
        "targets": list(s.targets), "out_of_scope": list(s.config.scope.out_of_scope),
        "authorized": s.authorized, "domain": s.planner.domain or "", "methodology": s.planner.methodology.value,
        "title": s.title, "turns": s.turns, "busy": s.busy, "fallback_models": list(s.fallback_models),
        "auto_selected": s.auto_selected or "", "last_answer": s.last_answer or "",
        "settings": {"setup_done": st.setup_done, "api_bases": dict(st.api_bases), "operator": st.operator or "",
                     "terms_accepted": st.terms_accepted or "", "mode": st.mode}})


@command("ready")
def _ready(svc: EngineService) -> dict:
    return to_dict(svc.session.ready())


@command("set_model")
def _set_model(svc: EngineService, model_id: str, api_base: str | None = None) -> dict:
    return to_dict(svc.session.set_model(model_id, api_base=api_base))


@command("connect_provider")
def _connect(svc: EngineService, provider_id: str, key: str | None = None, api_base: str | None = None) -> dict:
    return to_dict(svc.session.connect_provider(provider_id, key, api_base=api_base))


@command("disconnect_provider")
def _disconnect(svc: EngineService, provider_id: str) -> bool:
    return bool(svc.session.disconnect_provider(provider_id))


@command("provider_status")
def _provider_status(svc: EngineService) -> list:
    return _jsonable(svc.session.provider_status())


@command("connected_providers")
def _connected(svc: EngineService) -> list:
    return sorted(svc.session.creds.providers())


@command("chat")
def _chat(svc: EngineService, message: str) -> dict:
    return to_dict(svc.session.chat(message))


@command("cancel")
def _cancel(svc: EngineService) -> None:
    svc.session.cancel()


@command("wait_idle")
def _wait_idle(svc: EngineService, timeout: float = 5.0) -> bool:
    return svc.session.wait_idle(timeout=timeout)


@command("approval.answer")
def _answer(svc: EngineService, id: str, approved: bool) -> bool:
    return svc.answer(id, approved)


@command("set_mode")
def _set_mode(svc: EngineService, mode: str) -> str:
    svc.session.set_mode(mode)
    return svc.session.mode


@command("set_scope")
def _set_scope(svc: EngineService, **kw) -> dict:
    svc.session.set_scope(**kw)
    return _state(svc)


@command("set_rate_profile")
def _set_rate(svc: EngineService, name: str) -> str:
    svc.session.set_rate_profile(name)
    return svc.session.rate_profile


@command("set_fallbacks")
def _set_fallbacks(svc: EngineService, models: list[str]) -> list:
    return _jsonable(svc.session.set_fallbacks(models))


@command("update_settings")
def _update_settings(svc: EngineService, **fields) -> dict:
    allowed = {"operator", "terms_accepted", "setup_done"}
    st = svc.session.settings
    for k, v in fields.items():
        if k not in allowed:
            raise ValueError(f"setting {k!r} can't be changed this way")
        setattr(st, k, v)
    st.save()
    return _state(svc)["settings"]


@command("audit")
def _audit(svc: EngineService, action: str, **fields) -> None:
    svc.session.audit.record(action, **fields)


@command("tools_info")
def _tools_info(svc: EngineService) -> list:
    return _jsonable(svc.session.tools_info())


@command("context_stats")
def _context_stats(svc: EngineService) -> dict:
    return _jsonable(svc.session.context_stats())


@command("findings")
def _findings(svc: EngineService) -> list:
    return [f.to_dict() for f in svc.session.findings()]


@command("chat_entries")
def _chat_entries(svc: EngineService) -> list:
    return _jsonable(svc.session.chat_entries())


@command("chat_meta")
def _chat_meta(svc: EngineService) -> dict:
    return to_dict(svc.session.chat_meta())


@command("conversation")
def _conversation(svc: EngineService) -> list:
    return [m.to_dict() for m in svc.session.agent.conversation.messages]


@command("answer_count")
def _answer_count(svc: EngineService) -> int:
    return svc.session.answer_count()


@command("export_chat")
def _export_chat(svc: EngineService, fmt: str = "txt", tools: bool = True) -> str:
    return str(svc.session.export_chat(fmt, tools=tools))


@command("compact")
def _compact(svc: EngineService) -> bool:
    return bool(svc.session.compact())


@command("generate_report")
def _report(svc: EngineService, formats: list[str], style: str = "technical") -> dict:
    return _jsonable(svc.session.generate_report(formats, style))


@command("memory_overview")
def _memory(svc: EngineService) -> list:
    return _jsonable(svc.session.memory_overview())


@command("sessions")
def _sessions(svc: EngineService, limit: int = 30) -> list:
    return _jsonable(svc.session.sessions(limit))


@command("mcp_configs")
def _mcp_configs(svc: EngineService) -> list:
    return [c.to_dict() for c in svc.session.mcp_configs()]


@command("mcp_status")
def _mcp_status(svc: EngineService) -> list:
    return _jsonable(svc.session.mcp_status())


@command("mcp_presets")
def _mcp_presets(svc: EngineService) -> list:
    return _jsonable(svc.session.mcp_presets())


@command("add_mcp_server")
def _add_mcp(svc: EngineService, **entry) -> dict:
    return svc.session.add_mcp_server(**entry).to_dict()


@command("add_mcp_preset")
def _add_preset(svc: EngineService, name: str, directory: str | None = None) -> dict:
    return svc.session.add_mcp_preset(name, directory=directory).to_dict()


@command("remove_mcp_server")
def _remove_mcp(svc: EngineService, name: str) -> bool:
    return bool(svc.session.remove_mcp_server(name))


@command("connect_mcp")
def _connect_mcp(svc: EngineService, name: str) -> list:
    return _jsonable(svc.session.connect_mcp(name))


@command("disconnect_mcp")
def _disconnect_mcp(svc: EngineService, name: str) -> None:
    svc.session.disconnect_mcp(name)


@command("connect_enabled_mcp")
def _connect_enabled(svc: EngineService) -> dict:
    return _jsonable(svc.session.connect_enabled_mcp())
