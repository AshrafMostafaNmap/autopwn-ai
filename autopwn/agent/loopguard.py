"""Loop detector: stop the agent from repeating the same call for nothing.

The prompt asks the model not to loop, but nothing enforced it. Within one
turn, every executed call is fingerprinted by (tool, arguments, result).
The same fingerprint again means the call taught the model nothing new:

* at WARN_AT repeats, a runtime note is attached after the tool result
  (outside the untrusted frame) telling the model to change approach;
* at STOP_AT repeats, the turn ends with reason "loop" and the operator is
  told which call was stuck.

A call whose result changes (polling a scan until it finishes) is never
counted as a loop.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any

WARN_AT = 3
STOP_AT = 5


def fingerprint(tool: str, args: dict[str, Any] | None, result: str) -> str:
    h = hashlib.sha256()
    h.update(tool.encode())
    h.update(b"\0")
    h.update(json.dumps(args or {}, sort_keys=True, default=str).encode())
    h.update(b"\0")
    h.update((result or "").encode("utf-8", "replace"))
    return h.hexdigest()


class LoopGuard:
    def __init__(self, warn_at: int = WARN_AT, stop_at: int = STOP_AT):
        if not 1 < warn_at < stop_at:
            raise ValueError("need 1 < warn_at < stop_at")
        self.warn_at, self.stop_at = warn_at, stop_at
        self._seen: Counter[str] = Counter()

    def reset(self) -> None:
        """Start counting afresh (called at the start of every turn)."""
        self._seen.clear()

    def record(self, tool: str, args: dict[str, Any] | None, result: str) -> tuple[str, int]:
        """Count one executed call. Returns (verdict, times seen) where the
        verdict is "ok", "warn" or "stop"."""
        key = fingerprint(tool, args, result)
        self._seen[key] += 1
        n = self._seen[key]
        if n >= self.stop_at:
            return "stop", n
        if n >= self.warn_at:
            return "warn", n
        return "ok", n

    @staticmethod
    def note(tool: str, n: int) -> str:
        return (f"\n[runtime note] `{tool}` was called {n} times this turn with the same arguments and "
                "returned the same result. Repeating it will not help: change the arguments, use a "
                "different tool, move on, or explain the blocker to the operator.")

    @staticmethod
    def stop_message(tool: str, n: int) -> str:
        return (f"stopped: the agent called `{tool}` {n} times with the same arguments and got the same "
                "result each time. Rephrase the request or give it more direction.")
