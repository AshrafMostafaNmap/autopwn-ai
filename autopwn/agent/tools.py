"""Tool harness: registry, dispatch, structured results. Destructive tools are
refused at registration.
"""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ..llm.provider import ToolCall, ToolSpec
from .arguments import ArgumentChecker

if TYPE_CHECKING:                       # avoid a hard import cycle at runtime
    from ..core.context import RunContext


class ToolError(Exception):
    """A handler may raise this for an expected, user-meaningful failure.
    It is caught and turned into a structured error result, not propagated."""


@dataclass
class ToolResult:
    """What a tool hands back. `render()` is what the model actually sees."""
    ok: bool = True
    content: str = ""                    # human/model-readable summary
    data: dict[str, Any] = field(default_factory=dict)   # structured payload
    error: str = ""
    final: bool = False                  # True = this tool ends the agent loop
    artifacts: list[str] = field(default_factory=list)   # run-dir relative paths
    # one shape for every tool (T1.10): what proves it, and what to do next
    evidence: list[str] = field(default_factory=list)    # evidence ids / artifact refs
    next: list[str] = field(default_factory=list)        # suggested next steps for the model

    @classmethod
    def fail(cls, error: str, **data: Any) -> ToolResult:
        return cls(ok=False, error=error, data=data)

    @classmethod
    def done(cls, content: str, **data: Any) -> ToolResult:
        """A terminal result — the agent's final answer."""
        return cls(ok=True, content=content, data=data, final=True)

    def render(self) -> str:
        """Serialize for the `tool` message fed back to the model. Every
        result has the same shape: `error` or `summary`, the tool's data,
        then `evidence` and `next` when the tool gives them."""
        extra = {k: v for k, v in (("evidence", self.evidence), ("next", self.next)) if v}
        if not self.ok:
            return json.dumps({"error": self.error, **self.data, **extra}, ensure_ascii=False, default=str)
        if self.data and not self.content:
            return json.dumps({**self.data, **extra}, ensure_ascii=False, default=str)
        if self.data or extra:
            return json.dumps({"summary": self.content, **self.data, **extra}, ensure_ascii=False, default=str)
        return self.content or "(ok)"


# handler(args, ctx) -> ToolResult   (ctx may be None in tests)
Handler = Callable[[dict[str, Any], "RunContext | None"], ToolResult]


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any] = field(default_factory=lambda: {"type": "object", "properties": {}})
    handler: Handler | None = None
    requires_approval: bool = False      # gate even in autonomous mode
    phase: str | tuple[str, ...] | None = None   # methodology phase(s) it is offered in; None = always
    category: str = ""                   # toolset name for load_tools (agent/toolsets.py)
    parallel: bool = False               # read-only and independent: may run alongside others
    destructive: bool = False            # refused at registration: the toolset is non-destructive
    source: str = "native"               # "native" | "mcp:<server>"
    scoped: bool = False                 # its target arguments must be in scope
    active: bool = False                 # sends traffic to the target: needs authorization too

    def spec(self) -> ToolSpec:
        return ToolSpec(self.name, self.description, self.parameters)

    @property
    def phases(self) -> tuple[str, ...] | None:
        if self.phase is None:
            return None
        return (self.phase,) if isinstance(self.phase, str) else tuple(self.phase)


class ToolRegistry:
    """Holds tools and dispatches calls. One registry per run."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}
        self._checkers: dict[str, ArgumentChecker] = {}
        self.unlocked: set[str] = set()      # categories shown in every phase (load_tools)
        self.guard = None                    # ScopeGuard, set by the session
        # team server: (tool, args) -> None, or why the lab's policy refuses this call
        self.policy: Callable[[Tool, dict], str | None] | None = None

    def mark_scoped(self, *, active: tuple[str, ...] = (), passive: tuple[str, ...] = ()) -> None:
        for name in active + passive:
            if (t := self._tools.get(name)) is not None:
                t.scoped, t.active = True, name in active

    def register(self, tool: Tool) -> Tool:
        if tool.destructive:
            # non-destruction is guaranteed by never admitting a destructive tool
            raise ToolError(f"refusing to register destructive tool '{tool.name}' (the toolset is non-destructive)")
        if tool.name in self._tools:
            raise ToolError(f"duplicate tool name: {tool.name}")
        self._tools[tool.name] = tool
        return tool

    def add(self, name: str, description: str, handler: Handler, **kw) -> Tool:
        """Convenience for registering a native tool inline."""
        return self.register(Tool(name=name, description=description, handler=handler, **kw))

    def unregister_source(self, source: str) -> list[str]:
        """Remove every tool from one source (e.g. 'mcp:github' on disconnect)."""
        gone = [n for n, t in self._tools.items() if t.source == source]
        for n in gone:
            del self._tools[n]
            self._checkers.pop(n, None)
        return gone

    def tools(self) -> list[Tool]:
        return list(self._tools.values())

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def __contains__(self, name: str) -> bool:
        return name in self._tools

    def __len__(self) -> int:
        return len(self._tools)

    def visible(self, tool: Tool, phase: str | None) -> bool:
        """Offered in `phase`: untagged tools always, tagged tools in their own
        phases, and any tool whose category was unlocked with load_tools."""
        if phase is None or tool.phases is None:
            return True
        return phase in tool.phases or (bool(tool.category) and tool.category in self.unlocked)

    def specs(self, phase: str | None = None) -> list[ToolSpec]:
        """Tool specs to expose to the model in `phase` (all of them when None)."""
        return [t.spec() for t in self._tools.values() if self.visible(t, phase)]

    def categories(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for t in self._tools.values():
            if t.category:
                out.setdefault(t.category, []).append(t.name)
        return out

    def names(self) -> list[str]:
        return list(self._tools)

    def _check_arguments(self, tool: Tool, raw: Any, ctx) -> dict[str, Any] | ToolResult:
        """Arguments ready for the handler, or a failure the model can act on."""
        checker = self._checkers.get(tool.name)
        if checker is None:
            checker = self._checkers[tool.name] = ArgumentChecker(tool.parameters)
        args = raw if raw is not None else {}
        if not isinstance(args, dict) or set(args) == {"_raw"}:
            received = args.get("_raw") if isinstance(args, dict) else args
            if ctx is not None:
                ctx.logger.warning("tool.invalid_args", tool=tool.name, reason="not a JSON object")
            return ToolResult.fail("arguments were not a valid JSON object — call the tool again with "
                                   "one JSON object matching its parameters",
                                   received=str(received)[:300], expected=checker.expected(),
                                   invalid_arguments=True)
        if not checker.active:
            return args
        args = checker.coerce(args)
        problems = checker.problems(args)
        if problems:
            if ctx is not None:
                ctx.logger.warning("tool.invalid_args", tool=tool.name, problems=problems)
            return ToolResult.fail("invalid arguments: " + "; ".join(problems),
                                   expected=checker.expected(), invalid_arguments=True)
        return args

    def dispatch(self, call: ToolCall, ctx: RunContext | None = None) -> ToolResult:
        tool = self._tools.get(call.name)
        if tool is None:
            return ToolResult.fail(f"unknown tool '{call.name}'",
                                   available=list(self._tools))
        if tool.handler is None:
            return ToolResult.fail(f"tool '{call.name}' has no handler")
        checked = self._check_arguments(tool, call.arguments, ctx)
        if isinstance(checked, ToolResult):
            if ctx is not None:                     # the UI shows it as a failed call
                ctx.logger.info("tool.result", tool=call.name, ok=False, ms=0.0, final=False,
                                source=tool.source, invalid_arguments=True)
            return checked
        args = checked
        if self.policy is not None and (refused := self.policy(tool, args)):
            if ctx is not None:
                ctx.logger.warning("tool.blocked", tool=call.name, reason=refused)
            return ToolResult.fail(f"refused by the lab policy: {refused}", blocked=True)
        if tool.scoped and self.guard is not None:
            decision = self.guard.check(args, active=tool.active)
            if not decision.allowed:
                if ctx is not None:
                    ctx.logger.warning("tool.blocked", tool=call.name, reason=decision.reason)
                return ToolResult.fail(f"blocked by the scope gate: {decision.reason}", blocked=True)
        started = time.time()
        try:
            result = tool.handler(args, ctx)
        except ToolError as e:
            result = ToolResult.fail(str(e))
        except Exception as e:                      # never leak a traceback to the model
            result = ToolResult.fail(f"{type(e).__name__}: {e}")
        if ctx is not None:
            ctx.logger.info(
                "tool.result", tool=call.name, ok=result.ok,
                ms=round((time.time() - started) * 1000, 1),
                final=result.final, source=tool.source,
            )
            for art in result.artifacts:
                ctx.store.add_artifact(ctx.run_id, kind="raw", path=art, meta={"tool": call.name})
        return result
