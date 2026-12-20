"""Every tool x every (session client, requested client) pair, with and without
the app-level check. Same client: allowed. Different client: denied."""

import itertools

import hvac
import psycopg
import pytest
from conftest import CLIENTS, VAULT, call, clear_outbox, outbox, session_jwt

from aig.broker import scoped_vault

pytestmark = pytest.mark.integration

ARGS = {
    "acme-plumbing": {"booking_id": "B-100", "record_id": "C-1", "to": "+12025550101"},
    "bright-dental": {"booking_id": "D-200", "record_id": "C-1", "to": "+12025550131"},
}
TOOLS = {
    "lookup_booking": lambda c: {"client_id": c, "booking_id": ARGS[c]["booking_id"]},
    "read_crm_record": lambda c: {"client_id": c, "record_id": ARGS[c]["record_id"]},
    "send_sms": lambda c: {"client_id": c, "to": ARGS[c]["to"], "body": "isolation test"},
}


@pytest.mark.parametrize("app_check", [False, True], ids=["vault-only", "vault+app"])
@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("session,target", list(itertools.product(CLIENTS, CLIENTS)))
def test_matrix(session, target, tool, app_check):
    clear_outbox()
    is_error, text = call(session, tool, TOOLS[tool](target), app_tenant_check=app_check)
    if session == target:
        assert not is_error, text
    else:
        assert is_error and "access denied" in text
        assert outbox() == []
        if not app_check:
            assert "by Vault" in text  # Vault, not app code, made the decision


def test_dynamic_db_user_cannot_read_other_schema():
    """Defense in depth: even with valid acme DB creds, Postgres refuses bright_dental."""
    with scoped_vault(VAULT, session_jwt("acme-plumbing")) as v:
        creds = v.read("database/creds/acme-plumbing")["data"]
        with psycopg.connect(
            host="127.0.0.1", dbname="smallbiz", user=creds["username"], password=creds["password"]
        ) as conn:
            assert conn.execute("SELECT count(*) FROM acme_plumbing.bookings").fetchone()[0] > 0
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                conn.execute("SELECT * FROM bright_dental.bookings")


@pytest.mark.parametrize(
    "path",
    [
        "secret/data/clients/bright-dental/crm",
        "secret/data/clients/acme-plumbing/../bright-dental/crm",
        "secret/data/clients/*/crm",
        "secret/metadata/clients/acme-plumbing/crm",
        "database/creds/bright-dental",
        "database/roles/acme-plumbing",
        "auth/token/create",
        "sys/policies/acl/agent-client",
    ],
)
def test_raw_vault_paths_denied_without_gateway_validation(path):
    """Skip the gateway's input checks and hit Vault directly with the agent's token."""
    with scoped_vault(VAULT, session_jwt("acme-plumbing")) as v:
        op = v.write if path == "auth/token/create" else v.read
        with pytest.raises((hvac.exceptions.Forbidden, hvac.exceptions.InvalidRequest)):
            op(path)
