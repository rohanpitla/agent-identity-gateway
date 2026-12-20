"""The real launch path: the MCP host starts `aig-gateway` over stdio with the
session JWT in its environment. Nothing else carries the identity."""

import asyncio
import os
import shutil

import pytest
from conftest import session_jwt
from mcp import Client, StdioServerParameters

pytestmark = pytest.mark.integration


def run(env_extra: dict) -> tuple[bool, str]:
    env = {k: v for k, v in os.environ.items() if k != "VAULT_TOKEN"} | env_extra
    params = StdioServerParameters(command=shutil.which("aig-gateway"), env=env)

    async def go():
        async with Client(params) as c:
            r = await c.call_tool("read_crm_record", {"client_id": "bright-dental", "record_id": "C-1"})
            ok = await c.call_tool("read_crm_record", {"client_id": "acme-plumbing", "record_id": "C-1"})
            return r.is_error and not ok.is_error, r.content[0].text

    return asyncio.run(go())


def test_stdio_gateway_denies_cross_client():
    ok, text = run({"AIG_SESSION_JWT": session_jwt("acme-plumbing")})
    assert ok and "by Vault" in text
