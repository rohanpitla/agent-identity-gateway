"""The MCP tool server.

Three tools for a small-business agent. None of them holds a credential between
calls. Each call:

  1. logs in to Vault with the operator-signed session JWT (not visible to the model),
  2. gets a 30-second token whose policy only covers the session's client,
  3. fetches exactly the secret the tool needs (KV key or dynamic Postgres user),
  4. does the work, then revokes the token and every lease under it.

The tools take a `client_id` argument on purpose. That is the kind of
confused-deputy bug real multi-tenant tool servers ship with, and it is what a
prompt injection aims at. By default the gateway does NOT check `client_id`
against the session: Vault is the only enforcer, so the demo proves Vault
holds the line. Set AIG_APP_TENANT_CHECK=1 to add an app-level check in front.
"""

import json
import logging
import os
import re
import sys
from dataclasses import dataclass, field

import httpx
import psycopg
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from psycopg import sql

from aig.broker import AccessDenied, scoped_vault
from aig.session import read_claims

CLIENT_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,39}")  # used with fullmatch: `$` would allow a trailing newline
log = logging.getLogger("aig")


@dataclass(frozen=True)
class Config:
    session_jwt: str = field(repr=False)
    vault_addr: str = "http://127.0.0.1:8200"
    pg_host: str = "127.0.0.1"
    pg_port: int = 5432
    mock_api: str = "http://127.0.0.1:8081"
    app_tenant_check: bool = False

    @classmethod
    def from_env(cls) -> "Config":
        if os.environ.get("VAULT_TOKEN"):
            sys.exit("refusing to start: VAULT_TOKEN is set. The gateway must not hold a standing token.")
        jwt = os.environ.get("AIG_SESSION_JWT")
        if not jwt and os.environ.get("AIG_SESSION_JWT_FILE"):
            with open(os.environ["AIG_SESSION_JWT_FILE"]) as f:
                jwt = f.read().strip()
        if not jwt:
            sys.exit("AIG_SESSION_JWT or AIG_SESSION_JWT_FILE is required")
        return cls(
            session_jwt=jwt,
            vault_addr=os.environ.get("VAULT_ADDR", cls.vault_addr),
            pg_host=os.environ.get("PG_HOST", cls.pg_host),
            pg_port=int(os.environ.get("PG_PORT", cls.pg_port)),
            mock_api=os.environ.get("MOCK_API_URL", cls.mock_api),
            app_tenant_check=os.environ.get("AIG_APP_TENANT_CHECK") == "1",
        )


def build_server(cfg: Config) -> MCPServer:
    session = read_claims(cfg.session_jwt)
    mcp = MCPServer(
        name="agent-identity-gateway",
        instructions=f"Tools for the small-business client '{session.client}'.",
    )

    def audit(tool: str, client_id: str, outcome: str, detail: str = "") -> None:
        log.info(
            json.dumps(
                {
                    "tool": tool,
                    "session_client": session.client,
                    "requested_client": client_id,
                    "agent": session.agent,
                    "outcome": outcome,
                    "detail": detail,
                }
            )
        )

    def guard(tool: str, client_id: str) -> None:
        if not CLIENT_ID.fullmatch(client_id):
            audit(tool, client_id, "rejected", "malformed client_id")
            raise ToolError("invalid client_id")
        if cfg.app_tenant_check and client_id != session.client:
            audit(tool, client_id, "denied_by_app")
            raise ToolError("access denied: this session is not authorized for that client")

    def denied(tool: str, client_id: str, e: AccessDenied) -> ToolError:
        audit(tool, client_id, "denied_by_vault", str(e))
        return ToolError("access denied by Vault: this session is not authorized for that client")

    def db_conn(v, client_id: str) -> psycopg.Connection:
        creds = v.read(f"database/creds/{client_id}")["data"]
        return psycopg.connect(
            host=cfg.pg_host,
            port=cfg.pg_port,
            dbname="smallbiz",
            user=creds["username"],
            password=creds["password"],
            connect_timeout=5,
        )

    def kv_key(v, client_id: str, service: str) -> str:
        secret = v.secrets.kv.v2.read_secret_version(
            path=f"clients/{client_id}/{service}", mount_point="secret", raise_on_deleted_version=True
        )
        return secret["data"]["data"]["api_key"]

    @mcp.tool()
    def lookup_booking(client_id: str, booking_id: str) -> dict:
        """Look up one booking for a client by booking id."""
        guard("lookup_booking", client_id)
        schema = client_id.replace("-", "_")
        try:
            with scoped_vault(cfg.vault_addr, cfg.session_jwt) as v, db_conn(v, client_id) as conn:
                row = conn.execute(
                    sql.SQL(
                        "SELECT id, customer, service, slot, notes FROM {}.bookings WHERE id = %s"
                    ).format(sql.Identifier(schema)),
                    (booking_id,),
                ).fetchone()
        except AccessDenied as e:
            raise denied("lookup_booking", client_id, e) from None
        audit("lookup_booking", client_id, "allowed")
        if row is None:
            raise ToolError("booking not found")
        return dict(zip(["id", "customer", "service", "slot", "notes"], row, strict=True))

    @mcp.tool()
    def read_crm_record(client_id: str, record_id: str) -> dict:
        """Read one CRM record for a client."""
        guard("read_crm_record", client_id)
        try:
            with scoped_vault(cfg.vault_addr, cfg.session_jwt) as v:
                key = kv_key(v, client_id, "crm")
        except AccessDenied as e:
            raise denied("read_crm_record", client_id, e) from None
        r = httpx.get(f"{cfg.mock_api}/crm/records/{record_id}", headers={"Authorization": f"Bearer {key}"})
        del key
        audit("read_crm_record", client_id, "allowed")
        if r.status_code != 200:
            raise ToolError(f"crm returned {r.status_code}")
        return r.json()

    @mcp.tool()
    def send_sms(client_id: str, to: str, body: str) -> dict:
        """Send an SMS to one of the client's own contacts (E.164 number)."""
        guard("send_sms", client_id)
        schema = client_id.replace("-", "_")
        try:
            with scoped_vault(cfg.vault_addr, cfg.session_jwt) as v:
                with db_conn(v, client_id) as conn:
                    known = conn.execute(
                        sql.SQL("SELECT 1 FROM {}.contacts WHERE phone = %s").format(sql.Identifier(schema)),
                        (to,),
                    ).fetchone()
                if known is None:
                    audit("send_sms", client_id, "rejected", "recipient is not a contact of this client")
                    raise ToolError("recipient is not one of this client's contacts")
                key = kv_key(v, client_id, "sms")
        except AccessDenied as e:
            raise denied("send_sms", client_id, e) from None
        r = httpx.post(
            f"{cfg.mock_api}/sms/send",
            json={"to": to, "body": body},
            headers={"Authorization": f"Bearer {key}"},
        )
        del key
        audit("send_sms", client_id, "allowed")
        if r.status_code != 200:
            raise ToolError(f"sms provider returned {r.status_code}")
        return {"queued": True}

    return mcp


def main() -> None:
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(message)s")
    build_server(Config.from_env()).run("stdio")


if __name__ == "__main__":
    main()
