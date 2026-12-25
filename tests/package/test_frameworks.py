"""The decorator under whichever MCP frameworks are installed.

CI installs the official SDK v2, the official SDK v1 and FastMCP in separate environments.
"""

import asyncio
import importlib.util
from typing import Annotated

import pytest

from agent_identity_gateway import KV, Credential, Gateway

from .conftest import KEY


def official_v2():
    from mcp import Client
    from mcp.server.mcpserver import Context, MCPServer
    from mcp.server.mcpserver.exceptions import ToolError

    async def run(server, name, args):
        async with Client(server) as c:
            schema = [t.input_schema for t in (await c.list_tools()).tools if t.name == name][0]
            r = await c.call_tool(name, args)
            return schema, r.is_error, " ".join(b.text for b in r.content)

    return MCPServer("t"), Context, ToolError, run


def official_v1():
    from mcp.server.fastmcp import Context, FastMCP
    from mcp.server.fastmcp.exceptions import ToolError
    from mcp.shared.memory import create_connected_server_and_client_session as connect

    async def run(server, name, args):
        async with connect(server._mcp_server) as c:
            schema = [t.inputSchema for t in (await c.list_tools()).tools if t.name == name][0]
            r = await c.call_tool(name, args)
            return schema, r.isError, " ".join(b.text for b in r.content)

    return FastMCP("t"), Context, ToolError, run


def fastmcp():
    from fastmcp import Client, Context, FastMCP
    from fastmcp.exceptions import ToolError

    async def run(server, name, args):
        async with Client(server) as c:
            schema = [t.inputSchema for t in await c.list_tools() if t.name == name][0]
            r = await c.call_tool(name, args, raise_on_error=False)
            return schema, r.is_error, " ".join(b.text for b in r.content)

    return FastMCP("t"), Context, ToolError, run


def available():
    found = []
    if importlib.util.find_spec("mcp"):
        found.append(official_v2 if importlib.util.find_spec("mcp.server.mcpserver") else official_v1)
    if importlib.util.find_spec("fastmcp"):
        found.append(fastmcp)
    return found or [pytest.param(None, marks=pytest.mark.skip(reason="no MCP framework installed"))]


@pytest.mark.parametrize("is_async", [False, True], ids=["sync", "async"])
@pytest.mark.parametrize("framework", available())
def test_framework(vault, framework, is_async):
    server, Context, ToolError, run = framework()
    gw = Gateway(vault.url, "good:acme", tool_error=ToolError)
    Crm = Annotated[Credential, KV("clients/{client_id}/crm")]

    def body(client_id, mode, crm):
        if mode == "leak":
            return {"debug": crm["api_key"]}
        if mode == "raise":
            raise RuntimeError(f"bad key {crm['api_key']}")
        return {"ok": crm["api_key"] == KEY}

    if is_async:

        @server.tool()
        @gw.tool
        async def read_crm(client_id: str, ctx: Context, crm: Crm, mode: str = "") -> dict:
            assert ctx is not None
            return body(client_id, mode, crm)
    else:

        @server.tool()
        @gw.tool
        def read_crm(client_id: str, ctx: Context, crm: Crm, mode: str = "") -> dict:
            assert ctx is not None
            return body(client_id, mode, crm)

    def call(**args):
        return asyncio.run(run(server, "read_crm", args))

    schema, is_error, text = call(client_id="acme")
    assert set(schema["properties"]) == {"client_id", "mode"}
    assert not is_error and "true" in text

    _, is_error, text = call(client_id="bright")
    assert is_error and "access denied by Vault" in text

    for mode in ("leak", "raise"):
        _, is_error, text = call(client_id="acme", mode=mode)
        assert is_error and "withheld" in text and KEY not in text

    # A model that guesses the parameter name does not get to fill it.
    _, is_error, text = call(client_id="acme", crm={"api_key": "attacker"})
    assert is_error or "true" in text
    assert vault.live == set()
