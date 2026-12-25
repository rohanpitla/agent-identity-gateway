import asyncio
import inspect
import json
import logging
import pickle
from pathlib import Path
from typing import Annotated

import anyio
import pytest

from agent_identity_gateway import (
    KV,
    AccessDenied,
    Credential,
    CredentialLeak,
    Dynamic,
    Gateway,
    GatewayError,
    InvalidArgument,
    Misconfigured,
    VaultUnavailable,
)

from .conftest import KEY, PASSWORD

OwnCRM = Annotated[Credential, KV("clients/{session.client}/crm")]
OwnDB = Annotated[Credential, Dynamic("database/creds/{session.client}")]


@pytest.fixture
def gw(vault):
    return Gateway(vault.url, "good:acme")


def paths(vault):
    return [p for _, p, _ in vault.log]


def test_injects_and_revokes(vault, gw):
    @gw.tool
    def f(record_id: str, crm: OwnCRM) -> str:
        assert crm["api_key"] == KEY
        return f"{record_id} from {crm['base_url'][:5]}"

    assert f("C-1") == "C-1 from https"
    assert paths(vault) == ["auth/jwt/login", "secret/data/clients/acme/crm", "auth/token/revoke-self"]
    assert vault.live == set()


def test_async_tool(vault, gw):
    @gw.tool
    async def f(crm: OwnCRM, db: OwnDB) -> bool:
        assert vault.live  # a dynamic credential needs its token for the whole body
        return crm["api_key"] == KEY and db["password"] == PASSWORD

    assert asyncio.run(f()) is True
    assert vault.live == set()


def test_token_is_revoked_before_a_kv_only_body_runs(vault, gw):
    @gw.tool
    def f(crm: OwnCRM) -> int:
        return len(vault.live)

    assert f() == 0


def test_every_call_logs_in_again(vault, gw):
    @gw.tool
    def f(crm: OwnCRM) -> None: ...

    f()
    f()
    assert vault.logins == 2


def test_credential_parameters_are_hidden(gw):
    @gw.tool
    def f(record_id: str, crm: OwnCRM, limit: int = 5) -> str:
        """Doc."""

    assert list(inspect.signature(f).parameters) == ["record_id", "limit"]
    assert "crm" not in f.__annotations__
    assert not hasattr(f, "__wrapped__")
    assert (f.__name__, f.__doc__) == ("f", "Doc.")


def test_caller_cannot_supply_the_credential(vault, gw):
    @gw.tool
    def f(crm: OwnCRM) -> None: ...

    with pytest.raises(TypeError):
        f(crm={"api_key": "attacker"})
    assert vault.log == []


def test_cross_client_read_is_denied_by_vault(vault, gw):
    ran = []

    @gw.tool
    def f(client_id: str, crm: Annotated[Credential, KV("clients/{client_id}/crm")]) -> None:
        ran.append(1)

    with pytest.raises(AccessDenied, match="denied by Vault"):
        f("bright")
    assert not ran
    assert "secret/data/clients/bright/crm" in paths(vault)
    assert vault.live == set()


@pytest.mark.parametrize(
    "bad", ["../bright", "a/b", "*", "", "acme\n", ".", "a%2fb", "a b", 7, None, "x" * 129]
)
def test_path_arguments_must_be_plain_segments(vault, gw, bad):
    @gw.tool
    def f(client_id: str, crm: Annotated[Credential, KV("clients/{client_id}/crm")]) -> None: ...

    with pytest.raises(InvalidArgument):
        f(bad)
    assert vault.live == set()
    assert not [p for p in paths(vault) if p.startswith("secret/")]


def test_bad_session_is_denied(vault):
    @Gateway(vault.url, "forged").tool
    def f(crm: OwnCRM) -> None: ...

    with pytest.raises(AccessDenied) as e:
        f()
    assert "signature" not in str(e.value) and "signature" in e.value.detail


@pytest.mark.parametrize(
    "auth", [{"lease_duration": 2764800}, {"lease_duration": 0}, {"token_type": "batch"}], ids=str
)
def test_unsafe_vault_role_is_refused_and_its_token_revoked(vault, gw, auth):
    vault.auth |= auth

    @gw.tool
    def f(crm: OwnCRM) -> None: ...

    with pytest.raises(Misconfigured):
        f()
    assert vault.live == set()


@pytest.mark.parametrize(
    "status,error",
    [(404, Misconfigured), (500, VaultUnavailable), (503, VaultUnavailable), (429, VaultUnavailable)],
)
def test_vault_failures_have_safe_messages(vault, gw, status, error):
    vault.secrets["secret/data/clients/acme/crm"] = status

    @gw.tool
    def f(crm: OwnCRM) -> None: ...

    with pytest.raises(error) as e:
        f()
    assert "raw vault text" not in str(e.value) and "clients/" not in str(e.value)
    assert vault.live == set()


def test_unreachable_vault():
    @Gateway("http://127.0.0.1:1", "good:acme").tool
    def f(crm: OwnCRM) -> None: ...

    with pytest.raises(VaultUnavailable):
        f()


def test_tool_error_translation(vault):
    class ToolError(Exception):
        pass

    @Gateway(vault.url, "forged", tool_error=ToolError).tool
    def f(crm: OwnCRM) -> None: ...

    with pytest.raises(ToolError, match="access denied by Vault"):
        f()


def test_failed_revoke_does_not_fail_the_tool(vault, gw, caplog):
    vault.revoke_status = 500

    @gw.tool
    def send(crm: OwnCRM) -> str:
        return "sent"

    assert send() == "sent"
    assert "revoke_failed" in caplog.text


def test_tool_exception_passes_through_and_revokes(vault, gw):
    @gw.tool
    def f(db: OwnDB) -> None:
        raise ValueError("booking not found")

    with pytest.raises(ValueError, match="booking not found"):
        f()
    assert vault.live == set()


# --- leaks -----------------------------------------------------------------


class Model:
    def __init__(self, x):
        self.x = x


@pytest.mark.parametrize(
    "wrap",
    [
        lambda s: s,
        lambda s: f"Authorization: Bearer {s}",
        lambda s: {"debug": [{"headers": (s,)}]},
        lambda s: {s: 1},
        lambda s: s.encode(),
        lambda s: Model([s]),
        lambda s: __import__("base64").b64encode(s.encode()).decode(),
    ],
)
def test_result_with_a_credential_is_withheld(vault, gw, wrap):
    @gw.tool
    def f(crm: OwnCRM):
        return wrap(crm["api_key"])

    with pytest.raises(CredentialLeak) as e:
        f()
    assert KEY not in str(e.value)


def test_exception_with_a_credential_is_withheld(gw):
    @gw.tool
    def f(db: OwnDB) -> None:
        try:
            raise OSError(f"cannot connect to postgres://u:{db['password']}@db")
        except OSError as e:
            raise RuntimeError("query failed") from e

    with pytest.raises(CredentialLeak) as e:
        f()
    assert e.value.__cause__ is None and e.value.__context__ is None


def test_public_fields_may_be_returned(gw):
    @gw.tool
    def f(
        crm: Annotated[Credential, KV("clients/{session.client}/crm", public=("base_url",))], db: OwnDB
    ) -> str:
        return crm["base_url"] + db["username"]

    assert f() == "https://crm.example.comv-jwt-acme-123"


def test_credential_does_not_print_or_serialize():
    c = Credential({"api_key": KEY})
    assert KEY not in f"{c} {c!r} {c:}" and "api_key" in repr(c)
    with pytest.raises(TypeError):
        json.dumps(c)
    with pytest.raises(TypeError):
        pickle.dumps(c)


def test_log_line_has_identity_but_no_credential(vault, gw, caplog):
    caplog.set_level(logging.INFO, "agent_identity_gateway")

    @gw.tool
    def f(crm: OwnCRM) -> None: ...

    f()
    line = json.loads(caplog.records[-1].message)
    assert line["outcome"] == "ok" and line["identity"]["client"] == "acme"
    assert line["vault_request_id"] == "req-1"
    assert KEY not in caplog.text and "hvs." not in caplog.text and "good:acme" not in caplog.text


# --- cancellation ----------------------------------------------------------


@pytest.mark.parametrize("how", ["anyio", "asyncio"])
def test_cancelled_call_is_revoked(vault, gw, how):
    @gw.tool
    async def f(db: OwnDB) -> None:
        started.set()
        await anyio.sleep(30)

    started = None

    async def main():
        nonlocal started
        started = anyio.Event()
        if how == "anyio":
            async with anyio.create_task_group() as tg:
                tg.start_soon(f)
                await started.wait()
                tg.cancel_scope.cancel()
        else:
            task = asyncio.create_task(f())
            await started.wait()
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(main())
    assert vault.logins == 1 and vault.live == set()


@pytest.mark.parametrize("how", ["anyio", "asyncio"])
def test_cancel_during_login_still_revokes_the_token(vault, gw, how):
    """The dangerous window: Vault has issued a token but the caller is already gone."""
    import threading

    vault.login_gate = threading.Event()

    @gw.tool
    async def f(crm: OwnCRM) -> None:
        raise AssertionError("must not run")

    async def main():
        async def cancel_then_release(cancel):
            await anyio.to_thread.run_sync(vault.login_started.wait)
            cancel()
            threading.Timer(0.1, vault.login_gate.set).start()

        if how == "anyio":
            async with anyio.create_task_group() as tg:
                tg.start_soon(f)
                await cancel_then_release(tg.cancel_scope.cancel)
        else:
            task = asyncio.create_task(f())
            await cancel_then_release(task.cancel)
            with pytest.raises(asyncio.CancelledError):
                await task

    asyncio.run(main())
    assert vault.logins == 1 and vault.live == set()


# --- mistakes caught when the tool is defined ------------------------------


def no_credential(a: str): ...
def unknown_argument(crm: Annotated[Credential, KV("clients/{client}/crm")]): ...
def bare(crm: Credential, db: OwnDB): ...
def optional(crm: OwnCRM | None, db: OwnDB): ...
def generator(crm: OwnCRM):
    yield 1


def credential_in_path(crm: OwnCRM, x: Annotated[Credential, KV("clients/{crm}/x")]): ...


@pytest.mark.parametrize(
    "fn",
    [no_credential, unknown_argument, bare, optional, generator, credential_in_path],
    ids=lambda f: f.__name__,
)
def test_bad_definitions_fail_at_import_time(gw, fn):
    with pytest.raises(TypeError):
        gw.tool(fn)


@pytest.mark.parametrize("path", ["", "/abs", "a/../b", "a/{x", "a/x}"])
def test_bad_path_templates(path):
    with pytest.raises(ValueError):
        KV(path)


def test_public_must_be_a_tuple():
    with pytest.raises(TypeError):
        KV("a", public="base_url")


# --- configuration ---------------------------------------------------------


def test_from_env_refuses_a_standing_token(vault, monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "root")
    with pytest.raises(GatewayError, match="standing"):
        Gateway.from_env(vault_addr=vault.url, session="good:acme")


def test_vault_token_file_is_never_used(vault, gw):
    """hvac falls back to ~/.vault-token by itself. The gateway must not."""
    (Path.home() / ".vault-token").write_text("standing-token")

    @gw.tool
    def f(crm: OwnCRM) -> None: ...

    f()
    assert "standing-token" not in [t for _, _, t in vault.log]


def test_session_file_is_reread_on_every_call(vault, monkeypatch, tmp_path):
    file = tmp_path / "session.jwt"
    file.write_text("forged\n")
    monkeypatch.setenv("AIG_SESSION_JWT_FILE", str(file))
    monkeypatch.setenv("VAULT_ADDR", vault.url)
    gw = Gateway.from_env()

    @gw.tool
    def f(crm: OwnCRM) -> str:
        return "ok"

    with pytest.raises(AccessDenied):
        f()
    file.write_text("good:acme\n")
    assert f() == "ok"


def test_from_env_requires_settings(vault, monkeypatch):
    with pytest.raises(Misconfigured, match="VAULT_ADDR"):
        Gateway.from_env()
    monkeypatch.setenv("VAULT_ADDR", vault.url)
    with pytest.raises(Misconfigured, match="AIG_SESSION_JWT"):
        Gateway.from_env()


def test_lease_context_manager(vault, gw):
    with gw.lease() as lease:
        assert lease.identity["client"] == "acme"
        assert lease.kv("clients/acme/crm")["api_key"] == KEY
    assert vault.live == set()
    with pytest.raises(RuntimeError):
        _ = lease.client
