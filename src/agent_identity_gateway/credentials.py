"""What a tool can ask for (`KV`, `Dynamic`) and what it gets (`Credential`)."""

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from agent_identity_gateway.errors import InvalidArgument, Misconfigured

# Used with fullmatch: `$` would accept a trailing newline. No dots or slashes, so
# a value can only ever be one path segment, never `..` or a longer path.
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
SESSION = "session."


class Credential(Mapping[str, Any]):
    """Read-only secret fields. Printing, formatting or logging it shows no values."""

    __slots__ = ("_fields", "_public")

    def __init__(self, fields: Mapping[str, Any], public: tuple[str, ...] = ()) -> None:
        self._fields = dict(fields)
        self._public = frozenset(public)

    def __getitem__(self, key: str) -> Any:
        return self._fields[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._fields)

    def __len__(self) -> int:
        return len(self._fields)

    def __repr__(self) -> str:
        return f"Credential({', '.join(f'{k}=<redacted>' for k in self._fields)})"

    def __reduce__(self) -> Any:
        raise TypeError("a Credential cannot be pickled")

    def secret_values(self) -> set[str]:
        """The string values the leak check looks for."""
        return set(_strings({k: v for k, v in self._fields.items() if k not in self._public}))


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list | tuple):
        for v in value:
            yield from _strings(v)


@dataclass(frozen=True)
class _Source:
    path: str
    public: tuple[str, ...] = field(default=(), kw_only=True)

    def __post_init__(self) -> None:
        if isinstance(self.public, str):
            raise TypeError(f"public must be a tuple of field names: ({self.public!r},)")
        rest = PLACEHOLDER.sub("", self.path)
        if not self.path or "{" in rest or "}" in rest or ".." in rest or self.path.startswith("/"):
            raise ValueError(f"invalid Vault path template: {self.path!r}")

    def placeholders(self) -> list[str]:
        return PLACEHOLDER.findall(self.path)

    def argument_names(self) -> list[str]:
        """Placeholders that must be filled from the tool's own arguments."""
        return [p for p in self.placeholders() if not p.startswith(SESSION)]

    def resolve(self, arguments: Mapping[str, Any], identity: Mapping[str, str]) -> str:
        """Fill the template. Every value must be a single plain path segment."""

        def fill(match: re.Match[str]) -> str:
            name = match[1]
            if name.startswith(SESSION):
                value = identity.get(name.removeprefix(SESSION))
                if not isinstance(value, str) or not SEGMENT.fullmatch(value):
                    raise Misconfigured(
                        "credential unavailable", f"Vault returned no usable {name!r} metadata for this login"
                    )
                return value
            value = arguments[name]
            if not isinstance(value, str) or not SEGMENT.fullmatch(value):
                raise InvalidArgument(f"invalid {name}")
            return value

        return PLACEHOLDER.sub(fill, self.path)


@dataclass(frozen=True)
class KV(_Source):
    """A KV version 2 secret: `KV("clients/{session.client}/crm")`.

    `path` is the logical path, without the mount or `data/`. Fields named in
    `public` (a base URL, a region) are not secret and may appear in a result.
    """

    mount: str = field(default="secret", kw_only=True)


@dataclass(frozen=True)
class Dynamic(_Source):
    """A credential Vault creates on read: `Dynamic("database/creds/{session.client}")`.

    `path` is the full Vault path. The credential is destroyed when the call ends.
    """

    public: tuple[str, ...] = field(default=("username",), kw_only=True)
