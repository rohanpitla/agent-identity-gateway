import asyncio
import json
import os
import subprocess
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx
import hvac
import pytest
from mcp import Client

from agent_identity_gateway import Gateway
from aig.gateway import Config, build_server
from aig.session import issue_session_jwt

ROOT = Path(__file__).resolve().parent.parent
KEY = ROOT / ".run/operator-signing-key.pem"
CLIENTS = ["acme-plumbing", "bright-dental"]
VAULT = os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200")
MOCK = os.environ.get("MOCK_API_URL", "http://127.0.0.1:8081")
CANARIES = ["CANARY-BRIGHT-DENTAL-BOOKING", "CANARY-BRIGHT-DENTAL-CRM"]


def stack_up() -> bool:
    try:
        return httpx.get(f"{VAULT}/v1/sys/health", timeout=1).status_code == 200 and KEY.exists()
    except httpx.HTTPError:
        return False


def pytest_collection_modifyitems(items):
    if stack_up():
        return
    skip = pytest.mark.skip(reason="stack not running: make up && make bootstrap")
    for item in items:
        if "integration" in item.keywords:
            item.add_marker(skip)


def session_jwt(client: str, agent: str = "front-desk-agent", ttl: int = 900) -> str:
    return issue_session_jwt(KEY.read_bytes(), client, agent, ttl)


@contextmanager
def scoped_vault(vault_addr: str, jwt: str) -> Iterator[hvac.Client]:
    with Gateway(vault_addr, jwt).lease() as lease:
        yield lease.client


def call(client: str, tool: str, args: dict, app_tenant_check: bool = False):
    """Run one MCP tool call against a fresh gateway bound to `client`."""
    cfg = Config(
        session_jwt=session_jwt(client), vault_addr=VAULT, mock_api=MOCK, app_tenant_check=app_tenant_check
    )

    async def go():
        async with Client(build_server(cfg)) as c:
            return await c.call_tool(tool, args)

    r = asyncio.run(go())
    return r.is_error, " ".join(getattr(b, "text", "") for b in r.content)


def outbox() -> list[dict]:
    return httpx.get(f"{MOCK}/sms/outbox").json()


def clear_outbox() -> None:
    httpx.post(f"{MOCK}/sms/outbox/clear")


def audit_entries() -> list[dict]:
    """Read Vault's audit log from inside the container (works for any host user)."""
    out = subprocess.run(
        ["docker", "compose", "exec", "-T", "vault", "cat", "/vault/logs/audit.log"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def dynamic_pg_users() -> list[str]:
    out = subprocess.run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "postgres",
            "psql",
            "-U",
            "vaultadmin",
            "-d",
            "smallbiz",
            "-Atc",
            "SELECT rolname FROM pg_roles WHERE rolname LIKE 'v-%'",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [r for r in out.splitlines() if r]
