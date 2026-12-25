"""Generate the Vault side: a script an admin reads, then runs with the Vault CLI.

The gateway never configures Vault itself, because that takes a privileged token.
"""

import json
import re
import shlex

from agent_identity_gateway.credentials import SEGMENT

MOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_/-]*")


def vault_setup_script(
    *,
    clients: list[str],
    public_key_pem: str,
    issuer: str,
    audience: str,
    role: str = "agent",
    auth_mount: str = "jwt",
    kv_mount: str = "secret",
    database_mount: str | None = None,
    token_ttl_s: int = 30,
) -> str:
    if not clients:
        raise ValueError("at least one client is required")
    for value in [*clients, role]:
        if not SEGMENT.fullmatch(value):
            raise ValueError(f"not a plain identifier: {value!r}")
    for value in [auth_mount, kv_mount, *([database_mount] if database_mount else [])]:
        if not MOUNT.fullmatch(value):
            raise ValueError(f"not a valid mount path: {value!r}")
    if "PUBLIC KEY" not in public_key_pem or "PRIVATE" in public_key_pem:
        raise ValueError("expected a PEM public key")
    if token_ttl_s < 1:
        raise ValueError("token TTL must be at least 1 second")

    policy_name = f"{role}-client"
    client = "{{identity.entity.aliases.$ACCESSOR.metadata.client}}"
    policy = f'path "{kv_mount}/data/clients/{client}/*" {{ capabilities = ["read"] }}\n'
    if database_mount:
        policy += f'path "{database_mount}/creds/{client}" {{ capabilities = ["read"] }}\n'
    config = json.dumps(
        {"jwt_validation_pubkeys": [public_key_pem.strip()], "bound_issuer": issuer}, indent=2
    )
    role_config = json.dumps(
        {
            "role_type": "jwt",
            "bound_audiences": [audience],
            "user_claim": "sub",
            "bound_claims": {"client": clients},
            "claim_mappings": {"client": "client", "agent": "agent", "jti": "session"},
            # By default Vault accepts a JWT up to 150s after it expires, plus 60s of skew.
            "expiration_leeway": 5,
            "not_before_leeway": 5,
            "clock_skew_leeway": 5,
            "token_policies": [policy_name],
            "token_type": "service",
            "token_ttl": f"{token_ttl_s}s",
            "token_max_ttl": f"{token_ttl_s * 2}s",
            "token_explicit_max_ttl": f"{token_ttl_s * 2}s",
        },
        indent=2,
    )
    q = shlex.quote
    return f"""#!/bin/sh
# Vault setup for agent-identity-gateway. Read it, then run it with an admin token.
# It replaces the config of the JWT auth mount "{auth_mount}/" and the role "{role}" on it.
set -eu

vault read "sys/auth/{auth_mount}" >/dev/null 2>&1 || vault auth enable -path={q(auth_mount)} jwt

vault write {q(f"auth/{auth_mount}/config")} - <<'JSON'
{config}
JSON

vault write {q(f"auth/{auth_mount}/role/{role}")} - <<'JSON'
{role_config}
JSON

# One policy for every client. Vault fills in the client from the identity it verified.
ACCESSOR=$(vault read -field=accessor {q(f"sys/auth/{auth_mount}")})
vault policy write {q(policy_name)} - <<HCL
{policy}HCL
"""
