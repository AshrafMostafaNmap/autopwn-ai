"""Model failover: when the active model is busy or broken, use the next one.

Free and shared models get rate-limited constantly, and a provider can be down
or reject a key mid-session. `FailoverProvider` wraps the primary provider and
an ordered list of fallback models:

* a failure that another model could avoid (rate limit, outage, timeout,
  rejected key, unknown model) moves on to the next model in the list;
* a failure caused by the request itself (context window, bad request,
  content policy) is raised unchanged: another model would fail the same way;
* a model that just failed cools down for COOLDOWN seconds and is skipped
  meanwhile, so every step of a turn does not pay the primary's rate limit
  again. When every model is cooling down, all are tried in order.

Each fallback is a full provider built for its own model (own key, own
endpoint), created only when it is first needed. LiteLLM still retries each
model a few times before it counts as failed.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from .provider import LLMError

SWITCHABLE = frozenset({
    "RateLimitError", "ServiceUnavailableError", "InternalServerError", "BadGatewayError",
    "Timeout", "APITimeoutError", "APIConnectionError", "APIError",
    "AuthenticationError", "PermissionDeniedError", "NotFoundError",
})
COOLDOWN = 60.0


def switchable(err: LLMError) -> bool:
    return getattr(err, "kind", "") in SWITCHABLE


class FailoverProvider:
    """Looks like one provider to the agent; tries models in order."""

    def __init__(self, primary, fallbacks: list[tuple[str, Callable[[], Any]]], *,
                 primary_model: str | None = None,
                 on_event: Callable[..., None] | None = None,
                 clock: Callable[[], float] = time.monotonic):
        self.primary = primary
        first = primary_model or primary.config.model
        self._chain: list[tuple[str, Callable[[], Any]]] = [(first, lambda: primary), *fallbacks]
        self._built: dict[str, Any] = {first: primary}
        self._cooling: dict[str, float] = {}
        self._on_event = on_event
        self._clock = clock
        self.active_model = first

    # the agent and the session talk to the primary for everything else
    @property
    def config(self):
        return self.primary.config

    def __getattr__(self, name: str):
        return getattr(self.primary, name)

    @property
    def models(self) -> list[str]:
        return [m for m, _ in self._chain]

    def ensure_ready(self):
        return self.primary.ensure_ready()

    def _order(self) -> list[tuple[str, Callable[[], Any]]]:
        now = self._clock()
        ready = [(m, f) for m, f in self._chain if self._cooling.get(m, 0.0) <= now]
        return ready or list(self._chain)

    def _get(self, model: str, factory: Callable[[], Any]):
        if model not in self._built:
            self._built[model] = factory()
        return self._built[model]

    def _emit(self, kind: str, **fields) -> None:
        if self._on_event is not None:
            self._on_event(kind, **fields)

    def complete(self, messages, tools=None, **extra):
        last: LLMError | None = None
        tried: list[str] = []
        for model, factory in self._order():
            try:
                resp = self._get(model, factory).complete(messages, tools, **extra)
            except LLMError as e:
                if not switchable(e):
                    raise
                self._cooling[model] = self._clock() + COOLDOWN
                tried.append(model)
                last = e
                self._emit("llm.model_failed", model=model, error_type=getattr(e, "kind", ""), error=str(e)[:300])
                continue
            if model != self.active_model:
                self._emit("llm.failover", model=model, previous=self.active_model, skipped=tried)
                self.active_model = model
            return resp
        assert last is not None
        raise LLMError(f"every model failed ({', '.join(tried)}); last error: {last}", kind=last.kind) from last
