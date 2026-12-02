"""Tool-argument checks before a handler runs.

Models sometimes send arguments that are not JSON at all, or that miss a
required field, use the wrong type, or pick a value outside an enum. Running
the handler anyway gives confusing errors (or a silent default). Instead the
model gets one clear message naming the problems and the expected
parameters, so it can correct the call.

Obvious scalar slips are fixed rather than refused: "5" for an integer,
"true" for a boolean, one string where an array of strings is expected, and a
number beyond the schema's minimum/maximum is clamped to the bound (the
bounds are safety caps, e.g. crawl depth ≤ 3).
A schema that cannot be used (some MCP servers ship odd ones) disables the
check for that tool instead of blocking it.
"""
from __future__ import annotations

from typing import Any

from jsonschema import exceptions as js_exc
from jsonschema import validators

MAX_ERRORS = 5


class ArgumentChecker:
    """Validates arguments against one tool's JSON schema (draft from `$schema`,
    else 2020-12)."""

    def __init__(self, schema: dict | None):
        self.schema = schema if isinstance(schema, dict) else {}
        self._validator = None
        try:
            cls = validators.validator_for(self.schema, default=validators.Draft202012Validator)
            cls.check_schema(self.schema)
            self._validator = cls(self.schema)
        except (js_exc.SchemaError, TypeError, ValueError):
            self._validator = None            # unusable schema: let the call through

    @property
    def active(self) -> bool:
        return self._validator is not None

    def coerce(self, args: dict[str, Any]) -> dict[str, Any]:
        """A copy of `args` with obvious top-level type slips fixed."""
        props = self.schema.get("properties") if isinstance(self.schema.get("properties"), dict) else {}
        out = dict(args)
        for name, value in args.items():
            spec = props.get(name)
            if isinstance(spec, dict):
                out[name] = _coerce_value(value, spec)
        return out

    def problems(self, args: dict[str, Any]) -> list[str]:
        if self._validator is None:
            return []
        errors = sorted(self._validator.iter_errors(args), key=lambda e: list(e.absolute_path))
        out = []
        for e in errors[:MAX_ERRORS]:
            where = "/".join(str(p) for p in e.absolute_path)
            out.append(f"{where}: {e.message}" if where else e.message)
        if len(errors) > MAX_ERRORS:
            out.append(f"… {len(errors) - MAX_ERRORS} more")
        return out

    def expected(self) -> dict[str, Any]:
        """A compact description of the parameters for the error message."""
        props = self.schema.get("properties") or {}
        required = set(self.schema.get("required") or [])
        params = {}
        for name, spec in props.items() if isinstance(props, dict) else []:
            spec = spec if isinstance(spec, dict) else {}
            desc = spec.get("type", "any")
            if isinstance(desc, list):
                desc = "|".join(map(str, desc))
            if "enum" in spec:
                desc += " one of " + ", ".join(map(str, spec["enum"]))
            params[name] = desc + (" (required)" if name in required else "")
        return params


def _coerce_value(value: Any, spec: dict) -> Any:
    kind = spec.get("type")
    if isinstance(value, str):
        v = value.strip()
        if kind == "integer" and _is_int(v):
            value = int(v)
        elif kind == "number":
            try:
                value = float(v) if "." in v or "e" in v.lower() else int(v)
            except ValueError:
                return value
        elif kind == "boolean" and v.lower() in ("true", "false"):
            return v.lower() == "true"
        elif kind == "array" and (spec.get("items") or {}).get("type", "string") == "string":
            return [x for x in (p.strip() for p in v.replace(",", " ").split()) if x] if v else []
    if kind == "integer" and isinstance(value, float) and value.is_integer():
        value = int(value)
    if kind in ("integer", "number") and isinstance(value, int | float) and not isinstance(value, bool):
        lo, hi = spec.get("minimum"), spec.get("maximum")
        if isinstance(lo, int | float) and value < lo:
            value = lo
        if isinstance(hi, int | float) and value > hi:
            value = hi
    return value


def _is_int(v: str) -> bool:
    return v.lstrip("+-").isdigit()
