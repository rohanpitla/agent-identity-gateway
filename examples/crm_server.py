"""A complete MCP server with one tool, using the package.

Start the local stack first (make up && make bootstrap), then:

    export VAULT_ADDR=http://127.0.0.1:8200 AIG_SESSION_JWT_FILE=.run/session.jwt
    python scripts/issue_session.py acme-plumbing > .run/session.jwt
    python examples/crm_server.py
"""

import os
from typing import Annotated

import httpx
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from agent_identity_gateway import KV, Credential, Gateway

CRM_URL = os.environ.get("CRM_URL", "http://127.0.0.1:8081")

mcp = MCPServer("crm")
gateway = Gateway.from_env(tool_error=ToolError)


@mcp.tool()
@gateway.tool
def read_crm_record(
    record_id: str,
    crm: Annotated[Credential, KV("clients/{session.client}/crm")],
) -> dict:
    """Read one CRM record."""
    r = httpx.get(f"{CRM_URL}/crm/records/{record_id}", headers={"Authorization": f"Bearer {crm['api_key']}"})
    if r.status_code != 200:
        raise ToolError(f"CRM returned {r.status_code}")
    return r.json()


if __name__ == "__main__":
    mcp.run("stdio")
