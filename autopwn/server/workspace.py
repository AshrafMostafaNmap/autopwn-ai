"""Lab workspaces (T7.4): the student's agent runs on the server.

One engine session per (lab, student), behind the JSON command service
(autopwn.service). The student's client attaches over a WebSocket and detaches
when it goes offline or locks; the session (a running turn included) stays
on the server, so the supervisor sees one transcript and nothing depends on
the student's machine.

On the server the session is fenced in:
- the model is reached only through the LLM gateway (server keys, budgets);
- the scope is the lab's scope ∩ the student's slice, and can't be changed;
- every tool call first passes the lab policy (identity, lab open,
  permission, window, scope) and is audited centrally;
- every validation check passes the lab's validation rule: off, allowed,
  or a supervisor approval per check;
- only a list of student commands is accepted: no provider keys, no MCP
  servers (they would run programs on the server), no settings.

Each (lab, student) workspace is a world of its own under
<server dir>/workspaces/<lab>/<user id>/: run folders, the v2 database
(the agent's own inventory, findings, evidence index), evidence files,
memory, keys, settings, and work/ where its scanners run (their cwd and
TMPDIR). Nothing is shared with another student, environment variables
such as AUTOPWN_RUN_ROOT cannot move it, a session is resumed only by its
run id from inside this folder, and the client is never sent a server path.
"""
from __future__ import annotations

import base64
import json
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from ..llm.provider import LLMError, LLMResponse, ToolCall, Usage
from .policy import technique_for_tool
from .sessions import Principal

STUDENT_COMMANDS = frozenset({
    "session.start", "session.new", "session.close", "state", "ready", "chat", "cancel", "wait_idle",
    "approval.answer", "set_mode", "set_model", "tools_info", "context_stats", "findings", "chat_entries",
    "chat_meta", "conversation", "answer_count", "compact", "memory_overview", "sessions", "audit",
    "provider_status", "connected_providers", "mcp_configs", "mcp_status", "export_chat", "generate_report",
    "offered_models"})
# what a paused student may still do: look, not act
READ_ONLY = frozenset({"state", "ready", "wait_idle", "cancel", "tools_info", "context_stats", "findings",
                       "chat_entries", "chat_meta", "conversation", "answer_count", "memory_overview", "sessions",
                       "audit", "provider_status", "connected_providers", "mcp_configs", "mcp_status",
                       "approval.answer", "offered_models"})
RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
CLIENT_ACTION = re.compile(r"^[a-z][a-z0-9_.-]{0,39}$")
PAUSED = "paused by your supervisor"
MAX_DOWNLOAD = 25 * 1024 * 1024
APPROVAL_TIMEOUT = 15 * 60


class GatewayProvider:
    """The engine's LLM provider on the server: every call goes through the
    gateway, as the student, against their budget."""

    def __init__(self, ws: Workspace, model: str):
        self.ws, self.model = ws, model

    def ensure_ready(self) -> list[str]:
        allowed = self.ws.models()
        if not allowed:
            raise LLMError("the server offers no model for you in this lab — ask your supervisor")
        if self.model not in allowed:
            raise LLMError(f"model {self.model} is not offered to you in this lab (offered: {', '.join(allowed)})")
        return []

    def complete(self, messages, tools=None, **extra) -> LLMResponse:
        from .llm import BudgetExceeded, GatewayError
        ws, ctx = self.ws, self.ws.ctx
        if ws.paused:
            raise LLMError(PAUSED, kind="Paused")
        d = ws.decide(model=self.model)
        if not d.allowed:
            raise LLMError(f"refused by the lab policy: {d.reason}")
        perms = d.permissions
        tags = dict(actor=self.model, actor_type="model", lab_id=ws.lab_id, session_id=ws.session_id, ip=ws.ip,
                    user=ws.username)
        try:
            out = ctx.llm.chat(user_id=ws.user_id, lab_id=ws.lab_id, session_id=ws.session_id or "",
                               token_budget=perms.token_budget if perms else 0, model=self.model,
                               messages=[m.to_dict() for m in messages],
                               tools=[{"name": t.name, "description": t.description, "parameters": t.parameters}
                                      for t in tools or []],
                               max_tokens=int(extra.get("max_tokens") or 4096))
        except BudgetExceeded as e:
            ctx.audit.record("llm.chat", **tags, result="budget", reason=str(e))
            ctx.alerts.raise_("llm.budget", f"{ws.username}: {e}", lab_id=ws.lab_id, username=ws.username)
            raise LLMError(str(e), kind="BudgetExceeded") from e
        except GatewayError as e:
            ctx.audit.record("llm.chat", **tags, result="error", reason=str(e))
            raise LLMError(str(e), kind="GatewayError") from e
        ctx.audit.record("llm.chat", **tags, tools=[c["name"] for c in out["tool_calls"]], **out["usage"])
        u = out["usage"]
        return LLMResponse(out["content"], [ToolCall(c["id"], c["name"], c.get("arguments") or {})
                                            for c in out["tool_calls"]],
                           out.get("finish_reason"),
                           Usage(u["prompt_tokens"], u["completion_tokens"], u["prompt_tokens"] + u["completion_tokens"],
                                 u.get("cost_usd")), model=out.get("model") or self.model)


class Workspace:
    def __init__(self, ctx, lab_id: str, user_id: str, username: str):
        from ..db.store import owner_scope
        from ..service import EngineService
        self.ctx, self.lab_id, self.user_id, self.username = ctx, lab_id, user_id, username
        self.dir = workspace_dir(ctx, lab_id, user_id)
        self.scope_key = owner_scope(lab_id, user_id)
        self.session_id: str | None = None
        self.ip = ""
        self.clients = 0
        self.last_seen = time.time()
        self.service = EngineService(self._factory)
        self.service.subscribe(self._on_event)
        self._lock = threading.Lock()
        self.paused: dict | None = None             # {"by", "at"} while the supervisor holds it

    # ── who and what ───────────────────────────────────────────────────
    def principal(self) -> Principal | None:
        user = self.ctx.accounts.get(self.user_id)       # fresh: a disabled account stops at the next call
        return None if user is None else Principal(user, self.session_id or "", self.lab_id, self.ip, "")

    def decide(self, *, technique: str | None = None, targets: list[str] | None = None, model: str | None = None):
        from .policy import Decision
        p = self.principal()
        if p is None:
            return Decision(False, "identity", "account removed")
        return self.ctx.policy.check(p, lab_id=self.lab_id, technique=technique, targets=targets, model=model)

    def models(self) -> list[str]:
        d = self.decide()
        allowed = d.permissions.models if d.permissions else []
        return [m for m in self.ctx.llm.offered() if not allowed or m in allowed]

    @property
    def runs(self) -> Path:
        return self.dir / "runs"

    @property
    def workdir(self) -> Path:
        """Where this student's scanners run (cwd; TMPDIR is its tmp/)."""
        return self.dir / "work"

    def run_path(self, run_id: Any) -> str:
        """A saved session of this student, by run id; anything else (a path,
        another student's run, `..`) is refused."""
        from ..core.context import contained_run
        if not isinstance(run_id, str) or not RUN_ID.match(run_id) or run_id in (".", ".."):
            raise PermissionError("resume takes the id of one of your saved sessions")
        try:
            return str(contained_run(self.runs, run_id))
        except ValueError as e:
            raise PermissionError(f"no saved session {run_id!r} in this lab") from e

    # ── the engine session ─────────────────────────────────────────────
    def _factory(self, resume: str | None = None):
        from cryptography.fernet import Fernet

        from ..core.config import Config
        from ..core.settings import CredentialStore, Settings
        from ..govern.rate import env_timeouts
        from ..session.engine import EngineSession
        from .permissions import student_scope
        lab = self.ctx.labs.require(self.lab_id)
        member = self.ctx.labs.member(self.lab_id, self.user_id)
        scope = student_scope(lab, member.data if member else {})
        self.dir.mkdir(parents=True, exist_ok=True)
        cfg = Config()
        settings = Settings.load(self.dir / "settings.json")
        # the student's own preferences are the defaults; what they chose in this lab wins
        try:
            chosen = json.loads((self.dir / "settings.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            chosen = {}
        user = self.ctx.accounts.get(self.user_id)
        prefs = (user.preferences if user else {}) or {}
        if not chosen.get("model") and prefs.get("model"):
            settings.model = prefs["model"]
        if "mode" not in chosen and prefs.get("mode") in ("autonomous", "hitl"):
            settings.mode = prefs["mode"]
        models = self.models()
        if settings.model not in models:
            settings.model = models[0] if models else (settings.model or "none/none")
        settings.operator, settings.setup_done, settings.terms_accepted = self.username, True, True
        settings.mcp_servers = []
        s = EngineSession.create(config=cfg, settings=settings,
                                 credentials=CredentialStore(self.dir / "keys", key=Fernet.generate_key()),
                                 memory_path=self.dir / "memory.db", goal=f"lab {lab.name}",
                                 targets=list(scope.in_scope), resume=resume,
                                 provider_factory=lambda llm: GatewayProvider(self, llm.model),
                                 run_root=self.runs, database=self.dir / "autopwn.db",
                                 evidence_root=self.dir / "evidence", scope_key=self.scope_key,
                                 workdir=self.workdir)
        s.set_scope(targets=list(scope.in_scope), out_of_scope=list(scope.out_of_scope), authorized=True)
        s.set_rate_profile(lab.roe.rate)
        s.governor.set_timeouts(env_timeouts(lab.roe))          # AUTOPWN_TIMEOUTS reaches the agent's tools too
        s.registry.policy = self._tool_policy
        s.validation_gate = self._validation_gate
        s.scan_backend = ServerScans(self, s)          # start_scan → the server's scan workers, as this student
        return s

    def _tool_policy(self, tool, args: dict) -> str | None:
        from ..govern.scope import targets_in
        if self.paused:
            return PAUSED
        technique = technique_for_tool(tool.name, getattr(tool, "category", ""))
        targets = targets_in(args) if getattr(tool, "scoped", False) else None
        d = self.decide(technique=technique, targets=targets)
        if technique is not None or not d.allowed:
            self.ctx.audit.record("tool.call", actor=self.username, actor_type="model", lab_id=self.lab_id,
                                  session_id=self.session_id, ip=self.ip, tool=tool.name, technique=technique,
                                  result="allowed" if d.allowed else "refused",
                                  **({} if d.allowed else {"reason": d.reason, "step": d.step}))
        if not d.allowed:
            return d.reason + (f" ({'; '.join(d.rejected[:3])})" if d.rejected else "")
        return None

    def _validation_gate(self, finding, recipe: dict):
        d = self.decide(technique="validation")
        if not d.allowed:
            return False
        if not d.needs_approval:
            return True
        what = f"{recipe.get('validator', 'check')} on {finding.target.host}" \
               f"{':' + str(finding.port) if finding.port else ''}"
        a = self.ctx.approvals.request(lab_id=self.lab_id, requested_by=self.username, kind="validation",
                                       what=what, why=finding.title, details={"finding": finding.id,
                                                                              "workspace": True},
                                       requested_by_id=self.user_id, session_id=self.session_id or "")
        self.service._emit({"kind": "notice", "level": "system",
                            "text": f"waiting for your supervisor to approve: {what}"})
        if self.ctx.approvals.wait(a["id"], timeout=APPROVAL_TIMEOUT) != "approved":
            self.service._emit({"kind": "notice", "level": "warning", "text": f"not approved: {what}"})
            return False
        return (self.ctx.approvals.get(a["id"]) or {}).get("decided_by") or True

    # ── findings → the lab's findings table (T8.3) ─────────────────────
    def _on_event(self, ev: dict) -> None:
        if ev.get("kind") in ("agent.finish", "agent.error"):
            self.sync_findings()

    def sync_findings(self) -> int:
        """Copy the agent's findings (and their evidence hashes) into the lab
        table, as this student's. Returns how many findings it saw."""
        from ..models.serde import to_dict
        s = self.service.session
        if s is None:
            return 0
        n = 0
        try:
            repo = getattr(s, "repo", None)
            # a server scan's findings are already in the lab table (its sink wrote them, retests and
            # supervisors update them there): only send them again once the agent itself changed one
            from_scans = getattr(getattr(s, "scan_backend", None), "adopted", {})
            for f in s.findings():
                if from_scans.get(f.id) == f.status.value:
                    continue
                ev = [to_dict(e) for e in repo.evidence(finding_id=f.id)] if repo is not None else []
                self.ctx.findings.upsert(self.lab_id, self.username, f, source="agent", evidence=ev,
                                         owner_id=self.user_id)
                n += 1
        except Exception as e:                    # never break the student's session over bookkeeping
            self.ctx.audit.record("findings.sync", actor="server", actor_type="system", lab_id=self.lab_id,
                                  result="error", owner=self.username, error=f"{type(e).__name__}: {e}"[:200])
        return n

    # ── commands from the student's client ─────────────────────────────
    def attach(self, p: Principal) -> None:
        with self._lock:
            self.session_id, self.ip = p.session_id, p.ip
            self.clients += 1
            self.last_seen = time.time()

    def detach(self) -> None:
        with self._lock:
            self.clients = max(0, self.clients - 1)
            self.last_seen = time.time()

    # ── supervision (T8.2) ─────────────────────────────────────────────
    def summary(self) -> dict:
        s = self.service.session
        out = {"username": self.username, "user_id": self.user_id, "online": self.clients > 0,
               "last_seen": self.last_seen, "paused": self.paused, "session_id": self.session_id, "ip": self.ip,
               "started": s is not None and not getattr(s, "_closed", False)}
        if out["started"]:
            st = self.service.handle("state", {})
            out |= {k: st[k] for k in ("model", "mode", "turns", "busy", "title")}
            out["findings"] = len(s.findings())
        return out

    def transcript(self, limit: int = 400) -> list[dict]:
        s = self.service.session
        if s is None:
            return []
        msgs = [m for m in self.service.handle("conversation", {}) if m.get("role") != "system"]
        return msgs[-limit:]

    def pause(self, by: str) -> None:
        self.paused = {"by": by, "at": time.time()}
        s = self.service.session
        if s is not None and not getattr(s, "_closed", False) and s.busy:
            s.cancel()
        self.service._emit({"kind": "notice", "level": "warning",
                            "text": f"your supervisor ({by}) paused this workspace: you can read, not act"})

    def resume(self, by: str) -> None:
        self.paused = None
        self.service._emit({"kind": "notice", "level": "success", "text": f"{by} resumed this workspace"})

    def handle(self, cmd: str, args: dict) -> Any:
        if cmd not in STUDENT_COMMANDS:
            raise PermissionError(f"{cmd} is not available in a lab workspace")
        if self.paused and cmd not in READ_ONLY and cmd != "session.start":
            raise PermissionError(PAUSED)
        svc = self.service
        if cmd == "offered_models":
            return {"models": self.models()}
        if cmd == "audit":
            return self._client_note(args)
        if cmd in ("session.start", "session.new"):
            args = dict(args)
            if args.get("resume"):
                args["resume"] = self.run_path(args["resume"])
            else:
                args.pop("resume", None)
        if cmd == "session.start":
            with self._lock:
                if svc.session is not None and not getattr(svc.session, "_closed", False) and not args.get("resume"):
                    return svc.handle("state", {})                 # reattach: the session is already running
                return svc.handle(cmd, args)
        if svc.session is None:
            raise RuntimeError("no session yet: send session.start")
        if cmd == "sessions":
            return [{**row, "path": Path(row["path"]).name, "id": Path(row["path"]).name}
                    for row in svc.handle(cmd, args)]
        if cmd == "context_stats":
            out = svc.handle(cmd, args)
            out["run_dir"] = Path(str(out.get("run_dir", ""))).name
            return out
        if cmd == "set_model":
            if args.get("api_base"):
                raise PermissionError("the server decides where models are reached")
            if args.get("model_id") not in self.models():
                raise PermissionError(f"model {args.get('model_id')} is not offered to you in this lab")
        if cmd in ("export_chat", "generate_report"):
            d = self.decide(technique="report_export")
            if not d.allowed:
                raise PermissionError(d.reason)
            out = svc.handle(cmd, args)
            self.ctx.audit.record("workspace.export", actor=self.username, lab_id=self.lab_id,
                                  session_id=self.session_id, ip=self.ip, what=cmd,
                                  formats=args.get("formats") or [args.get("fmt", "txt")])
            return _with_files(cmd, out)
        if cmd == "session.close":
            out = svc.handle(cmd, args)
            svc.session._closed = True
            return out
        return svc.handle(cmd, args)

    def _client_note(self, args: dict) -> None:
        """The client's `audit` command: a note in the central trail, as the
        student, under client.* — never an entry in the run's own audit log
        (which records what the agent did and must not be forgeable)."""
        action = str(args.get("action") or "")
        if not CLIENT_ACTION.match(action):
            raise PermissionError("an audit note needs a short lowercase action name")
        fields = {str(k)[:40]: str(v)[:200] for k, v in list(args.items())[:20] if k != "action"}
        self.ctx.audit.record(f"client.{action}", actor=self.username, lab_id=self.lab_id,
                              session_id=self.session_id, ip=self.ip or None, **{"note": fields})
        return None

    def handle_frame(self, frame: str) -> str:
        req = json.loads(frame)
        try:
            result = self.handle(str(req.get("cmd", "")), dict(req.get("args") or {}))
            out = {"id": req.get("id"), "ok": True, "result": result}
        except Exception as e:
            out = {"id": req.get("id"), "ok": False, "error": {"type": type(e).__name__, "message": str(e),
                                                               "kinds": [c.__name__ for c in type(e).__mro__]}}
        return json.dumps(out, default=str)

    def close(self) -> None:
        s = self.service.session
        if s is not None and not getattr(s, "_closed", False):
            self.sync_findings()
            try:
                self.service.handle("session.close", {"status": "stopped"})
            except Exception:
                pass
            s._closed = True


class ServerScans:
    """The workspace session's ScanBackend (autopwn.pipeline.backend): the
    agent's start_scan becomes the student's own server scan — the same path
    as POST /api/labs/{lab}/scans (jobs.request: lab policy for the deepest
    stage, the student's scope, audited refusals; owner, lab and scope key
    set), dispatched to the scan workers, which re-check the lab, apply its
    rules of engagement and validation approvals, and send the scan's events
    to the student. Nothing runs in the API process. scan_status,
    list_assets and the findings read the server store, the student's own
    scans and scope only."""
    remote = True

    def __init__(self, ws: Workspace, session):
        self.ws, self.session = ws, session
        self.adopted: dict[str, str] = {}          # finding id → its status when taken from a server scan

    def start(self, targets: list[str], options: dict[str, Any]):
        from ..pipeline.backend import ScanRefused
        from . import jobs
        ws = self.ws
        if ws.paused:
            raise ScanRefused(PAUSED, blocked=True)
        p = ws.principal()
        if p is None:
            raise ScanRefused("refused by the lab policy: account removed", blocked=True)
        opts = jobs.JobOptions.from_dict(options)
        try:
            scan, d = jobs.request(ws.ctx, p, lab_id=ws.lab_id, targets=list(targets), options=opts)
        except jobs.Refused as e:
            d = e.decision
            raise ScanRefused(f"refused by the lab policy: {d.reason}", blocked=True, step=d.step,
                              rejected=d.rejected[:20]) from e
        ws.ctx.audit.record("workspace.scan", actor=ws.username, lab_id=ws.lab_id, session_id=ws.session_id,
                            ip=ws.ip or None, scan=scan.id, targets=list(targets)[:20], stop_after=opts.stop_after,
                            rate=d.rate)
        return scan

    def get(self, scan_id: str):
        from . import jobs
        ctx = self.ws.ctx
        scan = ctx.store.get_scan(str(scan_id)) if scan_id else None
        if scan is None or scan.lab_id != self.ws.lab_id or jobs.owner_of(ctx, scan.id) != self.ws.user_id:
            return None                              # another student's scan does not exist here
        return scan

    def findings(self, scan_id: str) -> list:
        return self.ws.ctx.store.findings_of_scan(scan_id) if self.get(scan_id) is not None else []

    def adopt(self, findings: list) -> None:
        self.session.pipeline.adopt(findings)
        self.adopted.update({f.id: f.status.value for f in findings})

    def inventory(self) -> tuple[list, list]:
        from ..db.store import Store
        store = Store(self.ws.ctx.db, scope_key=self.ws.scope_key)
        return store.assets(), store.services()


def _file(path: str) -> dict:
    p = Path(path)
    if not p.is_file() or p.stat().st_size > MAX_DOWNLOAD:
        return {"name": p.name, "error": "file too large to send"}
    return {"name": p.name, "content_b64": base64.b64encode(p.read_bytes()).decode()}


def _with_files(cmd: str, out: Any) -> Any:
    """Reports and exports are made on the server; the client gets the files
    (it saves them locally), never a server path."""
    if cmd == "export_chat":
        return _file(str(out))
    if isinstance(out, dict):
        for r in out.values():
            if isinstance(r, dict) and r.get("ok") and r.get("path"):
                r.update(_file(r.pop("path")))
    return out


def workspace_dir(ctx, lab_id: str, user_id: str = "") -> Path:
    base = ctx.settings.data_dir / "workspaces" / lab_id
    return base / user_id if user_id else base


class Workspaces:
    def __init__(self, ctx):
        self.ctx = ctx
        self._all: dict[tuple[str, str], Workspace] = {}
        self._lock = threading.Lock()

    def get(self, p: Principal) -> Workspace:
        key = (p.lab_id or "", p.user.id)
        with self._lock:
            ws = self._all.get(key)
            if ws is None:
                ws = self._all[key] = Workspace(self.ctx, p.lab_id or "", p.user.id, p.user.username)
            return ws

    def find(self, lab_id: str, user_id: str) -> Workspace | None:
        return self._all.get((lab_id, user_id))

    def list(self, lab_id: str | None = None) -> list[Workspace]:
        return [w for w in self._all.values() if lab_id is None or w.lab_id == lab_id]

    def close(self, lab_id: str | None = None, user_id: str | None = None) -> int:
        with self._lock:
            keys = [k for k in self._all if (lab_id is None or k[0] == lab_id) and (user_id is None or k[1] == user_id)]
            gone = [self._all.pop(k) for k in keys]
        for ws in gone:
            ws.close()
        return len(gone)

    def archive(self, lab_id: str, user_id: str = "") -> str | None:
        """Move a closed workspace folder (one student's, or a whole lab's) out
        of the live tree into <server dir>/archive/, for an admin to keep or
        delete. Returns where it went (relative to the server dir), or None."""
        src = workspace_dir(self.ctx, lab_id, user_id)
        if not src.is_dir():
            return None
        name = f"{lab_id}{'-' + user_id if user_id else ''}-{time.strftime('%Y%m%d-%H%M%S')}"
        dst = self.ctx.settings.data_dir / "archive" / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        return str(dst.relative_to(self.ctx.settings.data_dir))
