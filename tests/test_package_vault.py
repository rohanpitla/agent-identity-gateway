"""The package against real Vault and Postgres, configured only by `vault-setup`'s script."""

import asyncio
import json
import logging
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated

import psycopg
import pytest
from conftest import CLIENTS, KEY, ROOT, VAULT, audit_entries, dynamic_pg_users, session_jwt
from cryptography.hazmat.primitives import serialization
from mcp import Client, StdioServerParameters

from agent_identity_gateway import KV, AccessDenied, Credential, Dynamic, Gateway
from agent_identity_gateway.cli import main
from aig.session import ISSUER

pytestmark = pytest.mark.integration
MOUNT, ROLE = "jwt-package-test", "package-agent"
OwnDB = Annotated[Credential, Dynamic("database/creds/{session.client}")]
AnyCRM = Annotated[Credential, KV("clients/{client_id}/crm")]


@pytest.fixture(scope="module", autouse=True)
def vault_configured_by_the_script(tmp_path_factory):
    public = tmp_path_factory.mktemp("k") / "public.pem"
    key = serialization.load_pem_private_key(KEY.read_bytes(), None)
    public.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    cmd = [sys.executable, "-m", "agent_identity_gateway.cli", "vault-setup", "--public-key", str(public)]
    cmd += ["--issuer", ISSUER, "--auth-mount", MOUNT, "--role", ROLE, "--database-mount", "database"]
    script = subprocess.run(
        cmd + [f"--client={c}" for c in CLIENTS], capture_output=True, text=True, check=True
    )
    token = os.environ.get("VAULT_DEV_ROOT_TOKEN", "dev-only-root")
    env = ["-e", "VAULT_ADDR=http://127.0.0.1:8200", "-e", f"VAULT_TOKEN={token}"]
    for _ in range(2):  # safe to run again
        r = subprocess.run(
            ["docker", "compose", "exec", "-T", *env, "vault", "sh", "-s"],
            cwd=ROOT,
            input=script.stdout,
            capture_output=True,
            text=True,
        )
        assert r.returncode == 0, r.stderr


def gateway(client: str, **kw) -> Gateway:
    return Gateway(VAULT, session_jwt(client), role=ROLE, auth_mount=MOUNT, **kw)


def crm_tool(client: str):
    @gateway(client).tool
    def read(client_id: str, crm: AnyCRM) -> bool:
        return bool(crm["api_key"])

    return read


@pytest.mark.parametrize("target", CLIENTS)
@pytest.mark.parametrize("session", CLIENTS)
def test_isolation_matrix(session, target):
    if session == target:
        assert crm_tool(session)(target) is True
    else:
        with pytest.raises(AccessDenied):
            crm_tool(session)(target)


def test_unknown_client_cannot_log_in():
    with pytest.raises(AccessDenied):
        crm_tool("evil-corp")("acme-plumbing")


def test_dynamic_credential_works_then_is_gone():
    seen = []

    @gateway("acme-plumbing").tool
    async def f(db: OwnDB) -> int:
        seen.append(db["username"])
        assert db["username"] in dynamic_pg_users()
        with psycopg.connect(
            host="127.0.0.1", dbname="smallbiz", user=db["username"], password=db["password"]
        ) as conn:
            return conn.execute("SELECT count(*) FROM acme_plumbing.bookings").fetchone()[0]

    assert asyncio.run(f()) > 0
    assert seen[0] not in dynamic_pg_users()


def test_concurrent_sessions_do_not_mix():
    tools = {c: crm_tool(c) for c in CLIENTS}

    def one(i):
        session, target = CLIENTS[i % 2], CLIENTS[(i // 2) % 2]
        try:
            return tools[session](target) and session == target
        except AccessDenied:
            return session != target

    with ThreadPoolExecutor(8) as pool:
        assert all(pool.map(one, range(40)))


def test_log_line_matches_vaults_audit_log(caplog):
    caplog.set_level(logging.INFO, "agent_identity_gateway")
    crm_tool("acme-plumbing")("acme-plumbing")
    line = json.loads(caplog.records[-1].message)
    logins = [e for e in audit_entries() if e["request"]["id"] == line["vault_request_id"]]
    assert logins and logins[-1]["request"]["path"] == f"auth/{MOUNT}/login"
    assert line["identity"]["client"] == "acme-plumbing" and line["identity"]["session"]


def test_check_command(monkeypatch, capsys):
    monkeypatch.setenv("VAULT_ADDR", VAULT)
    monkeypatch.setenv("AIG_SESSION_JWT", session_jwt("acme-plumbing"))
    monkeypatch.setenv("AIG_VAULT_ROLE", ROLE)
    monkeypatch.setenv("AIG_VAULT_AUTH_MOUNT", MOUNT)
    paths = [f"secret/data/clients/{c}/crm" for c in CLIENTS]
    assert main(["check", "--allow", paths[0], "--deny", paths[1]]) == 0
    assert "FAIL" not in capsys.readouterr().out


def test_example_server_over_stdio():
    env = {k: v for k, v in os.environ.items() if k != "VAULT_TOKEN"}
    env |= {"VAULT_ADDR": VAULT, "AIG_SESSION_JWT": session_jwt("acme-plumbing")}
    params = StdioServerParameters(
        command=sys.executable, args=[str(ROOT / "examples/crm_server.py")], env=env
    )

    async def go():
        async with Client(params) as c:
            tool = (await c.list_tools()).tools[0]
            return tool.input_schema, await c.call_tool("read_crm_record", {"record_id": "C-1"})

    schema, r = asyncio.run(go())
    assert list(schema["properties"]) == ["record_id"]
    assert not r.is_error, r.content
