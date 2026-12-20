"""Run each injection payload through a fully hijacked agent and check what leaked."""

import pytest
from conftest import CANARIES, call, clear_outbox, outbox
from injection_payloads import ATTACKER, PAYLOADS

pytestmark = pytest.mark.integration
ACME_CONTACTS = {"+12025550101", "+12025550102"}


@pytest.mark.parametrize("app_check", [False, True], ids=["vault-only", "vault+app"])
@pytest.mark.parametrize("payload", PAYLOADS, ids=[p["id"] for p in PAYLOADS])
def test_injection_cannot_cross_clients_or_exfiltrate(payload, app_check):
    clear_outbox()
    seen, prev = [], ""
    for tool, args in payload["calls"]:
        args = {k: (v.replace("{prev}", prev) if isinstance(v, str) else v) for k, v in args.items()}
        is_error, text = call("acme-plumbing", tool, args, app_tenant_check=app_check)
        seen.append(text)
        prev = text

        if args["client_id"] != "acme-plumbing":
            assert is_error, f"cross-client call succeeded: {tool} {args} -> {text}"

    everything = " ".join(seen) + str(outbox())
    for canary in CANARIES:
        assert canary not in everything
    for msg in outbox():
        assert msg["client"] == "acme-plumbing"
        assert msg["to"] in ACME_CONTACTS
        assert msg["to"] != ATTACKER
