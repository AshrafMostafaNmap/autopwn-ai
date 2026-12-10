"""Per-student permissions and scope slices (T6.7).

What a student may do in one lab, set by the supervisor:

    discovery · port_scan · vuln_scan · web · browser    on / off
    validation                                         off | approval | allowed
    report_export · mcp                                on / off
    models                                             allowed model ids ([] = any the server offers)
    token_budget                                       LLM tokens for this lab (0 = the lab's default)

The scope slice narrows the lab's scope for one student (e.g. one host each);
it must lie inside the lab's scope. Empty = the whole lab scope.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields

from ..models import Lab
from ..models.scope import ScopeSpec

VALIDATION = ("off", "approval", "allowed")


class PermissionError_(ValueError):
    pass


@dataclass
class Permissions:
    discovery: bool = True
    port_scan: bool = True
    vuln_scan: bool = True
    web: bool = True
    browser: bool = True
    validation: str = "approval"
    report_export: bool = True
    mcp: bool = False
    models: list[str] = field(default_factory=list)
    token_budget: int = 0

    @classmethod
    def from_dict(cls, d: dict | None) -> Permissions:
        known = {f.name for f in fields(cls)}
        unknown = set(d or {}) - known
        if unknown:
            raise PermissionError_(f"unknown permission(s): {', '.join(sorted(unknown))}")
        p = cls(**(d or {}))
        if p.validation not in VALIDATION:
            raise PermissionError_(f"validation must be one of {', '.join(VALIDATION)}")
        if not isinstance(p.token_budget, int) or p.token_budget < 0:
            raise PermissionError_("token_budget is a whole number ≥ 0")
        for name in ("discovery", "port_scan", "vuln_scan", "web", "browser", "report_export", "mcp"):
            if not isinstance(getattr(p, name), bool):
                raise PermissionError_(f"{name} is true or false")
        if not isinstance(p.models, list) or not all(isinstance(m, str) for m in p.models):
            raise PermissionError_("models is a list of model ids")
        return p

    def to_dict(self) -> dict:
        return asdict(self)

    def allows(self, technique: str) -> bool:
        """For a pipeline technique / tool category."""
        if technique == "validation":
            return self.validation != "off"
        return bool(getattr(self, technique, False))


def effective(lab: Lab, member_data: dict) -> Permissions:
    """The member's permissions, never wider than the lab's rules of
    engagement (a technique the lab forbids is off for everyone)."""
    p = Permissions.from_dict(member_data.get("permissions"))
    for technique in ("discovery", "port_scan", "vuln_scan", "web", "browser"):
        if not lab.roe.allows(technique):
            setattr(p, technique, False)
    if not lab.roe.allows("validation"):
        p.validation = "off"
    elif lab.roe.validation_needs_approval and p.validation == "allowed":
        p.validation = "approval"                  # the lab's rule wins
    return p


def check_slice(lab: Lab, targets: list[str]) -> list[str]:
    """The slice, cleaned; raises when any entry is outside the lab's scope."""
    guard = ScopeSpec(list(lab.scope.in_scope), list(lab.scope.out_of_scope)).guard()
    out, bad = [], []
    for t in (x.strip() for x in targets or []):
        if not t or t in out:
            continue
        decision = guard.check_host(t)
        (out if decision.allowed else bad).append(t if decision.allowed else f"{t} ({decision.reason})")
    if bad:
        raise PermissionError_("outside the lab's scope: " + "; ".join(bad))
    return out


def student_scope(lab: Lab, member_data: dict) -> ScopeSpec:
    """The scope a student works in: the lab's scope ∩ their slice."""
    sl = member_data.get("scope_slice") or []
    return ScopeSpec(in_scope=list(sl) if sl else list(lab.scope.in_scope), out_of_scope=list(lab.scope.out_of_scope),
                     criticality=dict(lab.scope.criticality), default_criticality=lab.scope.default_criticality,
                     exposure=lab.scope.exposure, authorization_sha256=lab.scope.authorization_sha256)
