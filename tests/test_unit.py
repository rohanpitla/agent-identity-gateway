"""Tests that need no running stack."""

import asyncio

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from mcp import Client

from aig.gateway import CLIENT_ID, Config, build_server
from aig.session import AUDIENCE, ISSUER, issue_session_jwt, read_claims


@pytest.fixture(scope="module")
def key_pem() -> bytes:
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return k.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def test_session_jwt_claims(key_pem):
    tok = issue_session_jwt(key_pem, "acme-plumbing", "front-desk-agent", ttl_s=60)
    pub = serialization.load_pem_private_key(key_pem, None).public_key()
    c = jwt.decode(tok, pub, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER)
    assert c["client"] == "acme-plumbing"
    assert c["sub"] == "agent/front-desk-agent/client/acme-plumbing"
    assert c["exp"] - c["iat"] == 60
    assert read_claims(tok).client == "acme-plumbing"


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "Bright-Dental",
        "acme/../bright-dental",
        "*",
        "a b",
        "x" * 41,
        "acme-plumbing\n",
        "-acme",
        "acme_plumbing",
    ],
)
def test_client_id_format_rejects(bad):
    assert not CLIENT_ID.fullmatch(bad)


def test_refuses_standing_vault_token(monkeypatch):
    monkeypatch.setenv("VAULT_TOKEN", "anything")
    monkeypatch.setenv("AIG_SESSION_JWT", "x")
    with pytest.raises(SystemExit):
        Config.from_env()


def test_requires_session_jwt(monkeypatch):
    monkeypatch.delenv("VAULT_TOKEN", raising=False)
    monkeypatch.delenv("AIG_SESSION_JWT", raising=False)
    monkeypatch.delenv("AIG_SESSION_JWT_FILE", raising=False)
    with pytest.raises(SystemExit):
        Config.from_env()


def _call(cfg, tool, args):
    async def go():
        async with Client(build_server(cfg)) as c:
            return await c.call_tool(tool, args)

    return asyncio.run(go())


def test_app_check_blocks_before_any_network_call(key_pem):
    # Vault address points nowhere: if the app check works, it is never contacted.
    tok = issue_session_jwt(key_pem, "acme-plumbing", "a")
    cfg = Config(session_jwt=tok, vault_addr="http://127.0.0.1:1", app_tenant_check=True)
    r = _call(cfg, "read_crm_record", {"client_id": "bright-dental", "record_id": "C-1"})
    assert r.is_error and "access denied" in r.content[0].text


def test_malformed_client_id_never_reaches_vault(key_pem):
    tok = issue_session_jwt(key_pem, "acme-plumbing", "a")
    cfg = Config(session_jwt=tok, vault_addr="http://127.0.0.1:1")
    r = _call(cfg, "lookup_booking", {"client_id": "acme-plumbing/../bright-dental", "booking_id": "x"})
    assert r.is_error and "invalid client_id" in r.content[0].text


def test_session_jwt_not_exposed_in_tool_listing(key_pem):
    tok = issue_session_jwt(key_pem, "acme-plumbing", "a")

    async def go():
        async with Client(build_server(Config(session_jwt=tok))) as c:
            return await c.list_tools(), c.instructions

    tools, instructions = asyncio.run(go())
    blob = str(tools) + str(instructions)
    assert tok not in blob and tok.split(".")[1] not in blob
