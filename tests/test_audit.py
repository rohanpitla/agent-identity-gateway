"""The audit log is the evidence. A denied cross-client call must show up in it,
tied to the session identity that tried it."""

import pytest
from conftest import audit_entries, call

pytestmark = pytest.mark.integration


def test_denied_cross_client_call_is_in_the_audit_log():
    is_error, _ = call("acme-plumbing", "read_crm_record", {"client_id": "bright-dental", "record_id": "C-1"})
    assert is_error
    denials = [
        e
        for e in audit_entries()
        if e["type"] == "response"
        and e["request"]["path"] == "secret/data/clients/bright-dental/crm"
        and "permission denied" in (e.get("error") or "")
    ]
    assert denials, "no denial recorded"
    last = denials[-1]
    assert last["auth"]["metadata"]["client"] == "acme-plumbing"
    assert last["auth"]["metadata"]["agent"] == "front-desk-agent"
    assert last["auth"]["display_name"] == "jwt-agent/front-desk-agent/client/acme-plumbing"
    assert last["auth"]["policies"] == ["agent-client", "default"]


def test_audit_log_never_contains_raw_secrets():
    """Vault HMACs secret values in the audit log. The mock API keys must not appear in clear."""
    import json
    from pathlib import Path

    call("acme-plumbing", "read_crm_record", {"client_id": "acme-plumbing", "record_id": "C-1"})
    creds = json.loads((Path(__file__).parent.parent / ".run/mock-credentials.json").read_text())
    raw = json.dumps(audit_entries())
    for keys in creds.values():
        for key in keys.values():
            assert key not in raw
