"""agent-identity-gateway vault-setup | issue-session | check"""

import argparse
import sys
from pathlib import Path

import hvac.exceptions

from agent_identity_gateway.core import Gateway
from agent_identity_gateway.errors import GatewayError
from agent_identity_gateway.operator import DEFAULT_AUDIENCE, issue_session_jwt
from agent_identity_gateway.setup_script import vault_setup_script


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agent-identity-gateway")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("vault-setup", help="print a script that configures Vault; changes nothing itself")
    s.add_argument("--client", action="append", required=True, help="client allowed to log in; repeatable")
    s.add_argument("--public-key", type=Path, required=True, help="PEM public key of the session signer")
    s.add_argument("--issuer", required=True)
    s.add_argument("--audience", default=DEFAULT_AUDIENCE)
    s.add_argument("--role", default="agent")
    s.add_argument("--auth-mount", default="jwt")
    s.add_argument("--kv-mount", default="secret")
    s.add_argument("--database-mount", help="also allow <mount>/creds/<client>")
    s.add_argument("--token-ttl", type=int, default=30, help="seconds")

    i = sub.add_parser("issue-session", help="print a signed session JWT for one client")
    i.add_argument("client")
    i.add_argument("--key", type=Path, required=True, help="PEM private key of the session signer")
    i.add_argument("--issuer", required=True)
    i.add_argument("--audience", default=DEFAULT_AUDIENCE)
    i.add_argument("--agent", default="agent")
    i.add_argument("--ttl", type=int, default=900, help="seconds")

    c = sub.add_parser("check", help="log in with the session from the environment and test Vault paths")
    c.add_argument("--allow", action="append", default=[], metavar="PATH", help="must be readable")
    c.add_argument("--deny", action="append", default=[], metavar="PATH", help="must be refused")

    a = p.parse_args(argv)
    try:
        if a.command == "vault-setup":
            script = vault_setup_script(
                clients=a.client,
                public_key_pem=a.public_key.read_text(),
                issuer=a.issuer,
                audience=a.audience,
                role=a.role,
                auth_mount=a.auth_mount,
                kv_mount=a.kv_mount,
                database_mount=a.database_mount,
                token_ttl_s=a.token_ttl,
            )
            print(script, end="")
            return 0
        if a.command == "issue-session":
            key = a.key.read_bytes()
            print(
                issue_session_jwt(
                    key, client=a.client, agent=a.agent, issuer=a.issuer, audience=a.audience, ttl_s=a.ttl
                )
            )
            return 0
        return _check(a.allow, a.deny)
    except GatewayError as e:
        print(f"error: {e.detail}", file=sys.stderr)
    except (OSError, ValueError, ImportError) as e:
        print(f"error: {e}", file=sys.stderr)
    return 2


def _check(allow: list[str], deny: list[str]) -> int:
    """Raw Vault paths, e.g. secret/data/clients/acme/crm. Prints no secret values."""
    failed = False
    with Gateway.from_env().lease() as lease:
        print(f"login ok: {lease.identity}")
        for path, want in [(p, "readable") for p in allow] + [(p, "denied") for p in deny]:
            try:
                got = "missing" if lease.client.read(path) is None else "readable"
            except hvac.exceptions.Forbidden:
                got = "denied"
            ok = got == want
            failed |= not ok
            print(f"{'ok  ' if ok else 'FAIL'} {path}: {got}" + ("" if ok else f", expected {want}"))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
