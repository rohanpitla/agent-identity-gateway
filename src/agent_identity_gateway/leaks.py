"""Does a tool's result contain a credential?

This catches mistakes: a debug field, an echoed header, a connection string in an
error. It looks for the literal value, so a tool that encodes a key on purpose
gets past it. Tool code is trusted; the model is not.
"""

import base64
import dataclasses
from collections.abc import Iterable, Iterator, Mapping, Set
from typing import Any

MIN_LENGTH = 8  # shorter values ("eu", "5432") would match by accident


def contains_secret(value: Any, secrets: Iterable[str]) -> bool:
    needles = [s for s in secrets if len(s) >= MIN_LENGTH]
    if not needles:
        return False
    return any(needle in text for text in _texts(value, set()) for needle in needles)


def _texts(value: Any, seen: set[int]) -> Iterator[str]:
    """Every string inside `value`, including inside models, dataclasses and byte content."""
    if value is None or isinstance(value, bool | int | float):
        yield str(value)
        return
    if isinstance(value, str):
        yield value
        # MCP carries binary content as base64 text.
        try:
            yield base64.b64decode(value, validate=True).decode("utf-8", "replace")
        except ValueError:
            pass
        return
    if isinstance(value, bytes | bytearray | memoryview):
        yield bytes(value).decode("utf-8", "replace")
        return
    if id(value) in seen:
        return
    seen.add(id(value))
    if isinstance(value, Mapping):
        for k, v in value.items():
            yield from _texts(k, seen)
            yield from _texts(v, seen)
        return
    if isinstance(value, list | tuple | Set):
        for v in value:
            yield from _texts(v, seen)
        return
    yield str(value)
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        for f in dataclasses.fields(value):
            yield from _texts(getattr(value, f.name), seen)
    elif isinstance(attributes := getattr(value, "__dict__", None), dict) and not isinstance(value, type):
        yield from _texts(attributes, seen)
