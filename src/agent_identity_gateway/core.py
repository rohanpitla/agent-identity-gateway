"""Log in to Vault for one tool call, hand the tool its credentials, revoke everything."""

import functools
import inspect
import json
import logging
import os
import threading
import typing
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, Any, TypeVar

import anyio
import anyio.lowlevel
import anyio.to_thread
import hvac
import hvac.exceptions
import requests

from agent_identity_gateway.credentials import KV, Credential, Dynamic
from agent_identity_gateway.errors import (
    AccessDenied,
    CredentialLeak,
    GatewayError,
    Misconfigured,
    VaultUnavailable,
)
from agent_identity_gateway.leaks import contains_secret

log = logging.getLogger("agent_identity_gateway")
F = TypeVar("F", bound=Callable[..., Any])
Source = KV | Dynamic


class Lease:
    """One Vault login. Use it through `Gateway.lease()` or `@gateway.tool`."""

    def __init__(self, gateway: "Gateway") -> None:
        self._gateway = gateway
        self._lock = threading.Lock()
        self._client: hvac.Client | None = None
        self._closed = False
        self.identity: dict[str, str] = {}
        self.request_id = ""  # of the login; the same id is in Vault's audit log
        self.issued: list[Credential] = []

    @property
    def client(self) -> hvac.Client:
        """The logged-in hvac client, for anything `kv()` and `dynamic()` do not cover."""
        if self._client is None:
            raise RuntimeError("this lease is not open")
        return self._client

    def open(self) -> None:
        with self._lock:
            if self._closed:  # the call was cancelled before the login started
                raise RuntimeError("this lease is closed")
            gw = self._gateway
            # token="" matters: with None, hvac silently loads VAULT_TOKEN or ~/.vault-token.
            v = hvac.Client(
                url=gw.vault_addr, token="", namespace=gw.namespace, verify=gw.verify, timeout=gw.timeout
            )
            session = gw.read_session()
            with _vault_errors("login"):
                r = v.auth.jwt.jwt_login(role=gw.role, jwt=session, path=gw.auth_mount)
            self._client = v  # from here on, close() revokes it
            auth = r["auth"]
            self.identity = dict(auth.get("metadata") or {})
            self.request_id = r.get("request_id", "")
            ttl = auth["lease_duration"]
            if auth.get("token_type") != "service":
                raise Misconfigured("credential unavailable", "Vault role must issue service tokens")
            if not 0 < ttl <= gw.max_token_ttl:
                raise Misconfigured(
                    "credential unavailable",
                    f"Vault role issues tokens with a {ttl}s TTL; the limit is {gw.max_token_ttl}s",
                )

    def close(self) -> None:
        """Revoke the token and every lease under it. Never raises.

        The tool has already run by now. Raising would report a finished action
        (a sent message, say) as failed and invite the model to repeat it.
        """
        with self._lock:  # waits for a login that is still in flight
            self._closed = True
            v, self._client = self._client, None
            if v is None:
                return
            try:
                v.auth.token.revoke_self()
            except (hvac.exceptions.VaultError, requests.RequestException) as e:
                log.error(
                    json.dumps(
                        {
                            "event": "revoke_failed",
                            "vault_request_id": self.request_id,
                            "error": type(e).__name__,
                            "note": "token stays valid until its TTL ends",
                        }
                    )
                )
            finally:
                v.token = ""
                v.adapter.close()

    def kv(self, path: str, mount: str = "secret", public: tuple[str, ...] = ()) -> Credential:
        with _vault_errors(f"{mount}/data/{path}"):
            r = self.client.secrets.kv.v2.read_secret_version(
                path=path, mount_point=mount, raise_on_deleted_version=True
            )
        return self._issue(r["data"]["data"], public)

    def dynamic(self, path: str, public: tuple[str, ...] = ("username",)) -> Credential:
        with _vault_errors(path):
            r = self.client.read(path)
        if r is None:
            raise Misconfigured("credential unavailable", f"nothing at {path}")
        return self._issue(r["data"], public)

    def fetch(self, source: Source, arguments: Mapping[str, Any]) -> Credential:
        path = source.resolve(arguments, self.identity)
        if isinstance(source, KV):
            return self.kv(path, source.mount, source.public)
        return self.dynamic(path, source.public)

    def _issue(self, fields: Mapping[str, Any], public: tuple[str, ...]) -> Credential:
        credential = Credential(fields, public)
        self.issued.append(credential)
        return credential


class Gateway:
    """Issues Vault credentials to tools, one tool call at a time.

    session      The signed session JWT, or a function that returns it. A function is
                 called once per tool call, so it can return a rotated token.
    role         Role on Vault's JWT auth mount.
    tool_error   The MCP framework's `ToolError`. When set, gateway errors are raised as
                 this type, so the model reads "access denied" and not a generic failure.
    max_token_ttl  Refuse to run if the Vault role issues tokens that live longer (seconds).
    """

    def __init__(
        self,
        vault_addr: str,
        session: str | Callable[[], str],
        *,
        role: str = "agent",
        auth_mount: str = "jwt",
        namespace: str | None = None,
        verify: bool | str = True,
        timeout: float = 10,
        max_token_ttl: int = 300,
        tool_error: type[Exception] | None = None,
    ) -> None:
        self.vault_addr = vault_addr
        self.role = role
        self.auth_mount = auth_mount
        self.namespace = namespace
        self.verify = verify
        self.timeout = timeout
        self.max_token_ttl = max_token_ttl
        self.tool_error = tool_error
        self._session = session

    def __repr__(self) -> str:
        return f"Gateway(vault_addr={self.vault_addr!r}, role={self.role!r})"

    @classmethod
    def from_env(cls, **overrides: Any) -> "Gateway":
        """Configure from the environment.

        AIG_SESSION_JWT_FILE (re-read on every call) or AIG_SESSION_JWT, VAULT_ADDR,
        and optionally AIG_VAULT_ROLE, AIG_VAULT_AUTH_MOUNT, VAULT_NAMESPACE, VAULT_CACERT.
        """
        env = os.environ
        if env.get("VAULT_TOKEN"):
            raise Misconfigured("VAULT_TOKEN is set. A tool server must not hold a standing Vault token.")
        settings: dict[str, Any] = {
            "role": env.get("AIG_VAULT_ROLE", "agent"),
            "auth_mount": env.get("AIG_VAULT_AUTH_MOUNT", "jwt"),
            "namespace": env.get("VAULT_NAMESPACE") or None,
            "verify": env.get("VAULT_CACERT") or True,
        }
        if "vault_addr" not in overrides:
            if not env.get("VAULT_ADDR"):
                raise Misconfigured("VAULT_ADDR is required")
            settings["vault_addr"] = env["VAULT_ADDR"]
        if "session" not in overrides:
            if path := env.get("AIG_SESSION_JWT_FILE"):
                settings["session"] = Path(path).read_text
            elif token := env.get("AIG_SESSION_JWT"):
                settings["session"] = token
            else:
                raise Misconfigured("AIG_SESSION_JWT_FILE or AIG_SESSION_JWT is required")
        return cls(**(settings | overrides))

    def _public_error(self, e: GatewayError) -> Exception:
        return self.tool_error(str(e)) if self.tool_error else e

    def read_session(self) -> str:
        try:
            token = self._session if isinstance(self._session, str) else self._session()
        except Exception as e:
            raise Misconfigured("credential unavailable", f"session token: {type(e).__name__}") from e
        if not token or not token.strip():
            raise Misconfigured("credential unavailable", "session token is empty")
        return token.strip()

    @contextmanager
    def lease(self) -> Iterator[Lease]:
        """The lower-level API: log in, yield, revoke. Blocking.

        Nothing checks what the block returns or raises. Prefer `@gateway.tool`.
        """
        lease = Lease(self)
        try:
            lease.open()
            yield lease
        finally:
            lease.close()

    def tool(self, fn: F) -> F:
        """Fill parameters annotated with `KV(...)` or `Dynamic(...)` from Vault on every call.

            @mcp.tool()
            @gateway.tool
            def read_crm(record_id: str, crm: Annotated[Credential, KV("clients/{session.client}/crm")]): ...

        The annotated parameters are removed from the signature, so they are not in the
        tool's schema and a model cannot see or supply them.
        """
        hints = typing.get_type_hints(fn, include_extras=True)
        signature = inspect.signature(fn)
        sources = _find_sources(fn, signature, hints)
        visible = signature.replace(
            parameters=[
                p.replace(annotation=hints.get(p.name, p.annotation))
                for p in signature.parameters.values()
                if p.name not in sources
            ],
            return_annotation=hints.get("return", signature.return_annotation),
        )
        # KV values outlive the token, so without a dynamic lease the token can die before the body runs.
        revoke_early = not any(isinstance(s, Dynamic) for s in sources.values())

        def bind(args: tuple[Any, ...], kwargs: dict[str, Any]) -> inspect.BoundArguments:
            bound = visible.bind(*args, **kwargs)  # TypeError if a caller passes a credential parameter
            bound.apply_defaults()
            return bound

        def acquire(lease: Lease, arguments: Mapping[str, Any]) -> dict[str, Credential]:
            lease.open()
            return {name: lease.fetch(source, arguments) for name, source in sources.items()}

        def call_arguments(
            bound: inspect.BoundArguments, credentials: dict[str, Credential]
        ) -> dict[str, Any]:
            arguments = dict(bound.arguments)
            for p in visible.parameters.values():
                if p.kind is p.VAR_KEYWORD:
                    arguments |= arguments.pop(p.name)
            return arguments | credentials

        def settle(e: BaseException, lease: Lease) -> tuple[Exception | None, str, str]:
            """What to raise instead of `e` (None: let it through), and what to log."""
            if isinstance(e, GatewayError):
                return self._public_error(e), e.outcome, e.detail
            if not isinstance(e, Exception):
                return None, "cancelled", ""
            if _exception_leaks(e, lease.issued):
                leak = CredentialLeak("tool failed; the error was withheld because it contained a credential")
                return self._public_error(leak), leak.outcome, type(e).__name__
            return None, "tool_error", type(e).__name__

        def report(lease: Lease, outcome: str, detail: str) -> None:
            log.info(
                json.dumps(
                    {
                        "event": "tool_call",
                        "tool": fn.__name__,
                        "outcome": outcome,
                        "detail": detail,
                        "identity": lease.identity,
                        "vault_request_id": lease.request_id,
                    }
                )
            )

        def checked(result: Any, lease: Lease) -> Any:
            if contains_secret(result, _secrets(lease.issued)):
                raise CredentialLeak("result withheld because it contained a credential")
            return result

        # In both wrappers the replacement error is raised after the except block has ended.
        # Raised inside it, Python would attach the original error, credential included.

        @functools.wraps(fn)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = bind(args, kwargs)
            lease = Lease(self)
            outcome, detail = "ok", ""
            try:
                credentials = acquire(lease, bound.arguments)
                if revoke_early:
                    lease.close()
                return checked(fn(**call_arguments(bound, credentials)), lease)
            except BaseException as e:
                error, outcome, detail = settle(e, lease)
                if error is None:
                    raise
            finally:
                lease.close()
                report(lease, outcome, detail)
            raise error

        @functools.wraps(fn)
        async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
            bound = bind(args, kwargs)
            lease = Lease(self)
            outcome, detail = "ok", ""

            async def close() -> None:
                with anyio.CancelScope(shield=True):  # revoke even if the caller hung up
                    await anyio.to_thread.run_sync(lease.close)

            try:
                credentials = await anyio.to_thread.run_sync(acquire, lease, bound.arguments)
                if revoke_early:
                    await close()
                # The login is not interruptible. If the caller left meanwhile, do not start the tool.
                await anyio.lowlevel.checkpoint_if_cancelled()
                return checked(await fn(**call_arguments(bound, credentials)), lease)
            except BaseException as e:
                error, outcome, detail = settle(e, lease)
                if error is None:
                    raise
            finally:
                await close()
                report(lease, outcome, detail)
            raise error

        wrapper: Any = async_wrapper if inspect.iscoroutinefunction(fn) else sync_wrapper
        # Frameworks build the tool schema from these. Dropping __wrapped__ keeps one that
        # unwraps decorators from finding the credential parameters again.
        del wrapper.__wrapped__
        wrapper.__signature__ = visible
        wrapper.__annotations__ = {k: v for k, v in hints.items() if k not in sources}
        return wrapper


def _find_sources(
    fn: Callable[..., Any], signature: inspect.Signature, hints: Mapping[str, Any]
) -> dict[str, Source]:
    if inspect.isgeneratorfunction(fn) or inspect.isasyncgenfunction(fn):
        raise TypeError(f"{fn.__name__}: generator tools are not supported")
    sources: dict[str, Source] = {}
    for name, p in signature.parameters.items():
        if p.kind in (p.POSITIONAL_ONLY, p.VAR_POSITIONAL):
            raise TypeError(f"{fn.__name__}: positional-only and *args parameters are not supported")
        hint = hints.get(name)
        found = [m for m in getattr(hint, "__metadata__", ()) if isinstance(m, KV | Dynamic)]
        if len(found) > 1:
            raise TypeError(f"{fn.__name__}: parameter {name!r} names more than one credential")
        if found:
            sources[name] = found[0]
        elif hint is Credential or _mentions_credential(hint):
            raise TypeError(
                f"{fn.__name__}: parameter {name!r} must be Annotated[Credential, KV(...)] or "
                "Annotated[Credential, Dynamic(...)]"
            )
    if not sources:
        raise TypeError(f"{fn.__name__}: no parameter is annotated with KV(...) or Dynamic(...)")
    for name, source in sources.items():
        for argument in source.argument_names():
            if argument not in signature.parameters or argument in sources:
                raise TypeError(
                    f"{fn.__name__}: {source.path!r} (parameter {name!r}) uses {{{argument}}}, "
                    "which is not one of the tool's arguments"
                )
    return sources


def _mentions_credential(hint: Any) -> bool:
    """True for a credential marker buried where it would be ignored, such as inside a union."""
    if hint is Credential or isinstance(hint, KV | Dynamic):
        return True
    if typing.get_origin(hint) is Annotated:
        return any(_mentions_credential(a) for a in (hint.__origin__, *hint.__metadata__))
    return any(_mentions_credential(a) for a in typing.get_args(hint))


def _secrets(issued: list[Credential]) -> set[str]:
    return set().union(*(c.secret_values() for c in issued))


def _exception_leaks(e: BaseException, issued: list[Credential]) -> bool:
    secrets = _secrets(issued)
    seen: set[int] = set()
    todo: list[BaseException | None] = [e]
    while todo:
        x = todo.pop()
        if x is None or id(x) in seen:
            continue
        seen.add(id(x))
        if contains_secret([str(x), repr(x), list(x.args)], secrets):
            return True
        todo += [x.__cause__, x.__context__, *getattr(x, "exceptions", ())]
    return False


@contextmanager
def _vault_errors(what: str) -> Iterator[None]:
    """Turn hvac and network errors into ones whose text is safe to show a model."""
    denied = "access denied by Vault: this session is not authorized for that"
    try:
        yield
    except (hvac.exceptions.Forbidden, hvac.exceptions.Unauthorized) as e:
        raise AccessDenied(denied, f"{what}: {e}") from e
    except hvac.exceptions.InvalidRequest as e:  # login: bad signature, expired, unknown client
        raise AccessDenied(denied, f"{what}: {e}") from e
    except hvac.exceptions.InvalidPath as e:
        raise Misconfigured("credential unavailable", f"{what}: not found") from e
    except hvac.exceptions.VaultError as e:
        raise VaultUnavailable("Vault is unavailable, try again later", f"{what}: {type(e).__name__}") from e
    except requests.RequestException as e:
        raise VaultUnavailable("Vault is unavailable, try again later", f"{what}: {type(e).__name__}") from e
