"""Policy at dispatch (T6.8): one server-side check before every job or tool call.

    identity → lab open → permission → time window → scope → rate profile

The first failing step refuses the request and names itself. Scope is the
lab's scope ∩ the student's slice, checked by the same ScopeGuard the agent
uses. Repeated scope violations by one student raise a supervisor alert.
"""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field

from ..models import Lab
from ..models.scope import ScopeSpec
from .permissions import Permissions, effective, student_scope
from .sessions import Principal

# agent tool category (agent/toolsets.py) → the permission it needs; None = always allowed (passive / bookkeeping)
CATEGORY_TECHNIQUE = {"core": None, "intel": None, "recon": "discovery", "scanners": "web", "browser": "browser",
                      "workflow": "web", "detection": "vuln_scan", "verify": "validation", "report": "report_export",
                      "pipeline": "vuln_scan", "retest": "validation", "mcp": "mcp"}
TOOL_TECHNIQUE = {"network_scan": "port_scan", "dns_lookup": "discovery", "dns_records": "discovery",
                  "subdomain_discovery": "discovery", "known_urls": "discovery", "tls_inspect": "discovery",
                  "plan_validation": None, "write_executive_summary": None,      # read-only / writes text only
                  "validate_findings": "validation",
                  # start_scan's permission depends on how deep the scan goes: jobs.request checks it per stage
                  # (exactly like POST /api/scans); the tool gate still checks identity, window and scope
                  "start_scan": None, "scan_status": None, "list_assets": None}
TECHNIQUES = ("discovery", "port_scan", "vuln_scan", "web", "browser", "validation", "report_export", "mcp")
VIOLATIONS_ALERT = 3                    # scope violations …
VIOLATIONS_WINDOW = 600                 # … within 10 minutes → alert


@dataclass
class Decision:
    allowed: bool
    step: str = ""                      # the step that refused: identity | lab | permission | window | scope
    reason: str = ""
    rate: str = "balanced"
    scope: ScopeSpec | None = None
    permissions: Permissions | None = None
    needs_approval: bool = False        # validation with permission "approval"
    rejected: list[str] = field(default_factory=list)

    def public(self) -> dict:
        out = {"allowed": self.allowed, "rate": self.rate, "needs_approval": self.needs_approval}
        if not self.allowed:
            out |= {"step": self.step, "reason": self.reason}
        if self.rejected:
            out["rejected"] = self.rejected
        return out


def technique_for_tool(name: str, category: str = "") -> str | None:
    if name in TOOL_TECHNIQUE:
        return TOOL_TECHNIQUE[name]
    if name.startswith("mcp__") or category == "mcp":
        return "mcp"
    return CATEGORY_TECHNIQUE.get(category, "vuln_scan")      # unknown: the strictest active class


class Policy:
    def __init__(self, labs, alerts, *, clock=time.time):
        self.labs, self.alerts, self.clock = labs, alerts, clock
        self._violations: dict[tuple[str, str], deque] = {}
        self._lock = threading.Lock()

    def check(self, p: Principal, *, lab_id: str | None = None, technique: str | None = None,
              targets: list[str] | None = None, model: str | None = None) -> Decision:
        lab_id = lab_id or p.lab_id
        # identity
        if not p.user.active:
            return Decision(False, "identity", "account disabled")
        if p.role == "viewer":
            return Decision(False, "identity", "viewers cannot run anything")
        if p.role == "student" and lab_id != p.lab_id:
            return Decision(False, "identity", "a student acts only in the lab they opened")
        # lab
        lab: Lab | None = self.labs.get(lab_id or "")
        if lab is None:
            return Decision(False, "lab", "no such lab")
        if not lab.open:
            return Decision(False, "lab", "the lab is closed")
        member = self.labs.member(lab.id, p.user.id) if p.role == "student" else None
        if p.role == "student" and member is None:
            return Decision(False, "identity", "not a member of this lab")
        if p.role != "student" and self.labs.staff_role(lab.id, p.user) not in ("admin", "owner", "supervisor"):
            return Decision(False, "identity", "not a lab you supervise")
        data = member.data if member else {}
        # permission
        perms = effective(lab, data) if p.role == "student" else Permissions(validation="allowed", mcp=True)
        if technique is not None and technique not in TECHNIQUES:
            return Decision(False, "permission", f"unknown technique {technique!r}")
        if technique is not None and not perms.allows(technique):
            return Decision(False, "permission", f"{technique.replace('_', ' ')} is not allowed for you in this lab",
                            permissions=perms)
        if model and perms.models and model not in perms.models:
            return Decision(False, "permission", f"model {model} is not allowed for you in this lab",
                            permissions=perms)
        # time window
        if not lab.roe.is_open(self.clock()):
            windows = ", ".join(f"{w.start}–{w.end} {w.tz}" for w in lab.roe.windows)
            return Decision(False, "window", f"outside the lab's testing window ({windows})", permissions=perms)
        # scope
        scope = student_scope(lab, data) if p.role == "student" else lab.scope
        guard = scope.guard()
        rejected = []
        for t in (x.strip() for x in targets or []):
            if t and not (d := guard.check_host(t)).allowed:
                rejected.append(f"{t}: {d.reason}")
        if rejected:
            self._violation(p, lab.id, rejected)
            return Decision(False, "scope", "target(s) outside your scope", permissions=perms, scope=scope,
                            rejected=rejected)
        return Decision(True, rate=lab.roe.rate, scope=scope, permissions=perms,
                        needs_approval=technique == "validation" and perms.validation == "approval")

    def _violation(self, p: Principal, lab_id: str, rejected: list[str]) -> None:
        now = self.clock()
        key = (p.user.username, lab_id)
        with self._lock:
            q = self._violations.setdefault(key, deque())
            while q and now - q[0] > VIOLATIONS_WINDOW:
                q.popleft()
            q.append(now)
            fire = len(q) == VIOLATIONS_ALERT
        if fire:
            self.alerts.raise_("scope.violations", f"{p.user.username} tried {VIOLATIONS_ALERT} out-of-scope "
                               f"target(s) in {VIOLATIONS_WINDOW // 60} minutes (latest: {rejected[0]})",
                               lab_id=lab_id, username=p.user.username, ip=p.ip, latest=rejected[:5])
