"""Where the agent's pipeline scans run (start_scan, scan_status, list_assets).

A session holds a ScanBackend in `session.scan_backend`:

- LocalScanBackend (the default): the Orchestrator runs in this process,
  inside the agent's turn, and its results land in the session's own
  database. Used outside the team server (tests, eval, a single machine).
- on the team server a lab workspace injects its own backend
  (autopwn.server.workspace.ServerScans): the scan is created in the server
  store as the student's (lab, owner, scope), passes the same lab policy as
  the HTTP route, and is queued for the scan workers; `start` returns at
  once with a queued scan and the agent follows it with scan_status.

Every backend answers only for the session's own scans: `get` returns None
for anyone else's.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any, Protocol

from ..core.findings import Finding
from ..models import Asset, RulesOfEngagement, Scan, ScopeSpec, Service
from .base import StageContext


class ScanRefused(Exception):
    """A scan refused before it started; `details` go back to the model."""

    def __init__(self, reason: str, **details: Any):
        super().__init__(reason)
        self.details = details


class ScanBackend(Protocol):
    remote: bool            # True: start() only queues the scan; follow it with get()

    def start(self, targets: list[str], options: dict[str, Any]) -> Scan:
        """Start (or queue) a scan of `targets`; options: ports, scanners,
        stop_after. Raises ScanRefused."""

    def get(self, scan_id: str) -> Scan | None:
        """One of this session's own scans, else None."""

    def findings(self, scan_id: str) -> list[Finding]:
        """The findings of one of this session's own scans."""

    def adopt(self, findings: list[Finding]) -> None:
        """A finished scan's findings join the session's (reports, validation)."""

    def inventory(self) -> tuple[list[Asset], list[Service]]:
        """Hosts and services found by this session's scans so far."""


# ── the in-process pipeline: shared with the validation and retest tools ──

def stage_context(session, scan: Scan, approve: Callable | None) -> StageContext:
    # ask before each check in HITL mode, or when the team server gates validation
    hitl = session.mode == "hitl" or getattr(session, "validation_gate", None) is not None
    return StageContext(scan=scan, scope=ScopeSpec(list(session.targets), list(session.config.scope.out_of_scope)),
                        governor=session.governor, vault=session.vault,
                        roe=RulesOfEngagement(validation_needs_approval=hitl, rate=session.rate_profile),
                        evidence=session.evidence, intel=getattr(session, "intel", None),
                        on_event=lambda kind, **f: session.ctx.logger.info(kind, **f),
                        cancelled=lambda: session.agent.cancelled)


def matchers(session) -> list:
    """CVE matching plus threat intel; the intel check also reads what the
    session's browser loaded, when a browser is open."""
    from ..intel.classifier import default_model
    from ..intel.pipeline import ThreatIntelMatcher
    from ..vulndb import CveMatcher

    def observed() -> list[dict]:
        browser = getattr(session, "_browser", None)
        if browser is None:
            return []
        return [{"page": r.get("page", ""), "url": r["url"]} for r in browser.network_log(limit=2000)["requests"]]
    return [CveMatcher(), ThreatIntelMatcher(observed=observed, classifier=default_model())]


def approver(session) -> Callable:
    return lambda finding, recipe: session.approve_validation(finding, recipe)


NO_DATABASE = "the v2 database is not available — scans need it (see db.unavailable)"


class LocalScanBackend:
    """The 8-stage pipeline in this process, in the agent's turn (blocking)."""
    remote = False

    def __init__(self, session):
        self.session = session

    def _repo(self):
        if self.session.repo is None:
            raise ScanRefused(NO_DATABASE)
        return self.session.repo

    def start(self, targets: list[str], options: dict[str, Any]) -> Scan:
        from .orchestrator import Orchestrator, PipelineOptions
        from .stages.enumeration import EnumerationOptions
        s, repo = self.session, self._repo()
        opts = PipelineOptions(
            enumeration=EnumerationOptions(ports=[int(p) for p in options.get("ports") or []]),
            matchers=matchers(s), scanners=tuple(options.get("scanners") or ("nuclei", "nse", "openvas")),
            approve=approver(s), stop_after=options.get("stop_after") or "evidence")
        scan = Scan(targets, created_by=s.settings.operator or "operator", rate=s.rate_profile)
        return Orchestrator(stage_context(s, scan, opts.approve), store=repo, options=opts).run(targets)

    def get(self, scan_id: str) -> Scan | None:
        repo = self._repo()
        # only this session's own scans: one in another scope does not exist here
        return repo.get_scan(scan_id) if repo.scan_scope(scan_id) == repo.scope else None

    def findings(self, scan_id: str) -> list[Finding]:
        return self._repo().findings_of_scan(scan_id) if self.get(scan_id) is not None else []

    def adopt(self, findings: list[Finding]) -> None:
        self.session.pipeline.adopt(findings)

    def inventory(self) -> tuple[list[Asset], list[Service]]:
        repo = self._repo()
        return repo.assets(), repo.services()            # the session's own scope only
