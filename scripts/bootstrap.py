"""Configure a fresh dev Vault for the gateway. Run once after `docker compose up`.

Uses the dev root token. That token is for setup only and is never given to the
gateway. Writes generated, gitignored state into .run/.
"""

import json
import os
import secrets
import sys
from pathlib import Path

import hvac
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parent.parent
RUN = ROOT / ".run"
CLIENTS = ["acme-plumbing", "bright-dental"]
AUDIENCE = "agent-identity-gateway"
ISSUER = "https://operator.example.internal"  # the party that starts agent sessions

VAULT_ADDR = os.environ.get("VAULT_ADDR", "http://127.0.0.1:8200")
ROOT_TOKEN = os.environ.get("VAULT_DEV_ROOT_TOKEN", "dev-only-root")
PG_ADMIN_PASSWORD = os.environ.get("PG_ADMIN_PASSWORD", "dev-only-pg")


def operator_keypair() -> str:
    """Create the operator signing key once. Returns the public key PEM."""
    key_path = RUN / "operator-signing-key.pem"
    if not key_path.exists():
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_path.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        key_path.chmod(0o600)
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    return (
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )


def main() -> None:
    RUN.mkdir(exist_ok=True)
    v = hvac.Client(url=VAULT_ADDR, token=ROOT_TOKEN)
    if not v.is_authenticated():
        sys.exit(f"cannot authenticate to Vault at {VAULT_ADDR}")

    # 1. Audit everything to a file (mounted at .run/audit/audit.log).
    if "file/" not in v.sys.list_enabled_audit_devices():
        v.sys.enable_audit_device("file", options={"file_path": "/vault/logs/audit.log", "mode": "0644"})

    # 2. JWT auth: Vault trusts session tokens signed by the operator key.
    if "jwt/" not in v.sys.list_auth_methods():
        v.sys.enable_auth_method("jwt")
    v.write(
        "auth/jwt/config",
        jwt_validation_pubkeys=[operator_keypair()],
        bound_issuer=ISSUER,
    )
    v.write(
        "auth/jwt/role/agent",
        role_type="jwt",
        bound_audiences=[AUDIENCE],
        user_claim="sub",
        bound_claims={"client": CLIENTS},  # only known clients can log in
        claim_mappings={"client": "client", "agent": "agent", "jti": "session"},
        # Vault's defaults accept a JWT up to 150s past `exp` (plus 60s skew).
        # Tighten both so an expired session really is expired.
        expiration_leeway=5,
        clock_skew_leeway=5,
        not_before_leeway=5,
        token_policies=["agent-client"],
        token_ttl="30s",
        token_max_ttl="60s",
        token_explicit_max_ttl="60s",
        token_no_default_policy=False,  # keeps revoke-self and lookup-self
        token_type="service",
    )
    accessor = v.sys.list_auth_methods()["jwt/"]["accessor"]

    # 3. The single templated policy.
    policy = (ROOT / "vault/policies/agent-client.hcl").read_text()
    v.sys.create_or_update_policy("agent-client", policy.replace("__JWT_ACCESSOR__", accessor))

    # 4. Per-client API keys for the mocks, random each bootstrap.
    if "secret/" not in v.sys.list_mounted_secrets_engines():
        v.sys.enable_secrets_engine("kv", path="secret", options={"version": "2"})
    mock_creds = {}
    for client in CLIENTS:
        mock_creds[client] = {"sms": secrets.token_urlsafe(24), "crm": secrets.token_urlsafe(24)}
        for service, key in mock_creds[client].items():
            v.secrets.kv.v2.create_or_update_secret(
                path=f"clients/{client}/{service}", secret={"api_key": key}, mount_point="secret"
            )
    creds_file = RUN / "mock-credentials.json"
    creds_file.write_text(json.dumps(mock_creds))
    creds_file.chmod(0o644)  # the mock container reads it

    # 5. Dynamic Postgres users: one role per client, one schema each.
    if "database/" not in v.sys.list_mounted_secrets_engines():
        v.sys.enable_secrets_engine("database")
    v.write(
        "database/config/smallbiz",
        plugin_name="postgresql-database-plugin",
        connection_url="postgresql://{{username}}:{{password}}@postgres:5432/smallbiz?sslmode=disable",
        username="vaultadmin",
        password=PG_ADMIN_PASSWORD,
        allowed_roles=CLIENTS,
    )
    for client in CLIENTS:
        schema = client.replace("-", "_")
        v.write(
            f"database/roles/{client}",
            db_name="smallbiz",
            creation_statements=[
                "CREATE ROLE \"{{name}}\" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}';",
                f'GRANT USAGE ON SCHEMA {schema} TO "{{{{name}}}}";',
                f'GRANT SELECT ON ALL TABLES IN SCHEMA {schema} TO "{{{{name}}}}";',
            ],
            revocation_statements=[
                f'REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM "{{{{name}}}}";',
                f'REVOKE USAGE ON SCHEMA {schema} FROM "{{{{name}}}}";',
                'DROP ROLE IF EXISTS "{{name}}";',
            ],
            default_ttl="60s",
            max_ttl="120s",
        )

    print(f"bootstrapped Vault at {VAULT_ADDR}: jwt accessor {accessor}, clients {CLIENTS}")


if __name__ == "__main__":
    main()
