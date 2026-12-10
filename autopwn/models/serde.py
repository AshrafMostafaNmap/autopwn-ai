"""Dict ⇄ dataclass conversion for the domain models.

One generic pair instead of a hand-written to_dict/from_dict per class:
nested dataclasses, lists/tuples/dicts of them, enums and optionals are
handled from the type hints. Unknown keys are ignored on load, so records
written by a newer version still load.
"""
from __future__ import annotations

import dataclasses
import enum
import types
import typing
from functools import cache
from typing import Any


def to_dict(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: to_dict(getattr(obj, f.name)) for f in dataclasses.fields(obj) if not f.name.startswith("_")}
    if isinstance(obj, enum.Enum):
        return obj.value
    if isinstance(obj, list | tuple | set | frozenset):
        return [to_dict(x) for x in obj]
    if isinstance(obj, dict):
        return {str(k): to_dict(v) for k, v in obj.items()}
    return obj


@cache
def _hints(cls) -> dict[str, Any]:
    return typing.get_type_hints(cls)


def _build(tp: Any, value: Any) -> Any:
    if value is None:
        return None
    origin = typing.get_origin(tp)
    if origin in (typing.Union, types.UnionType):
        args = [a for a in typing.get_args(tp) if a is not type(None)]
        return _build(args[0], value) if len(args) == 1 else value
    if origin in (list, tuple, set, frozenset):
        (item,) = typing.get_args(tp)[:1] or (Any,)
        built = [_build(item, v) for v in value]
        return origin(built) if origin is not list else built
    if origin is dict:
        _, vt = typing.get_args(tp) or (Any, Any)
        return {k: _build(vt, v) for k, v in value.items()}
    if isinstance(tp, type) and issubclass(tp, enum.Enum):
        return tp(value)
    if isinstance(tp, type) and dataclasses.is_dataclass(tp):
        return from_dict(tp, value)
    return value


def from_dict[T](cls: type[T], data: dict[str, Any]) -> T:
    hints = _hints(cls)
    kwargs = {}
    for f in dataclasses.fields(cls):
        if f.name in data and f.init:
            kwargs[f.name] = _build(hints[f.name], data[f.name])
    return cls(**kwargs)
