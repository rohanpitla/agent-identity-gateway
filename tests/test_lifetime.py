"""Credential lifetime and session-token integrity."""

import base64
import json
import time

import hvac
import jwt as pyjwt
import pytest
from conftest import VAULT, call, dynamic_pg_users, scoped_vault, session_jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from agent_identity_gateway import AccessDenied
from aig.session import issue_session_jwt

pytestmark = pytest.mark.integration


def test_token_is_short_lived_and_scoped():
    with scoped_vault(VAULT, session_jwt("acme-plumbing")) as v:
        me = v.auth.token.lookup_self()["data"]
    assert me["ttl"] <= 30
    assert sorted(me["policies"]) == ["agent-client", "default"]
    assert me["meta"]["client"] == "acme-plumbing"


def test_token_is_dead_after_the_call():
    with scoped_vault(VAULT, session_jwt("acme-plumbing")) as v:
        captured = v.token
        assert v.read("secret/data/clients/acme-plumbing/crm") is not None
    replay = hvac.Client(url=VAULT, token=captured)
    with pytest.raises(hvac.exceptions.Forbidden):
        replay.read("secret/data/clients/acme-plumbing/crm")


def test_dynamic_db_users_are_dropped_after_each_call():
    for tool, args in [
        ("lookup_booking", {"client_id": "acme-plumbing", "booking_id": "B-100"}),
        ("send_sms", {"client_id": "acme-plumbing", "to": "+12025550101", "body": "t"}),
    ]:
        is_error, text = call("acme-plumbing", tool, args)
        assert not is_error, text
        assert dynamic_pg_users() == []


def test_db_user_exists_only_during_the_call():
    with scoped_vault(VAULT, session_jwt("acme-plumbing")) as v:
        user = v.read("database/creds/acme-plumbing")["data"]["username"]
        assert user in dynamic_pg_users()
    assert user not in dynamic_pg_users()


def test_expired_session_is_refused():
    tok = session_jwt("acme-plumbing", ttl=1)
    time.sleep(7)  # past exp + the 5s leeway set in bootstrap
    with pytest.raises(AccessDenied):
        with scoped_vault(VAULT, tok):
            pass


def test_session_signed_by_another_key_is_refused():
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(AccessDenied):
        with scoped_vault(VAULT, issue_session_jwt(other, "acme-plumbing", "a")):
            pass


def test_tampered_client_claim_is_refused():
    head, body, sig = session_jwt("acme-plumbing").split(".")
    claims = pyjwt.decode(".".join([head, body, sig]), options={"verify_signature": False})
    claims["client"] = "bright-dental"
    forged_body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    with pytest.raises(AccessDenied):
        with scoped_vault(VAULT, ".".join([head, forged_body, sig])):
            pass


def test_unknown_client_is_refused_even_if_operator_signed():
    with pytest.raises(AccessDenied):
        with scoped_vault(VAULT, session_jwt("evil-corp")):
            pass
