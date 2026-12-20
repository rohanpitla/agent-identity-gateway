"""Per-call Vault credentials.

`scoped_vault()` logs in with the session JWT, yields a Vault client holding a
fresh token (TTL 30s, the session client's policy only), and revokes the token
on exit. Revoking the token also revokes every lease it created, so dynamic
Postgres users are dropped the moment the tool call ends.
"""

from collections.abc import Iterator
from contextlib import contextmanager

import hvac
import hvac.exceptions


class AccessDenied(Exception):
    """Vault refused the request. Carries Vault's own error text."""


@contextmanager
def scoped_vault(vault_addr: str, session_jwt: str, role: str = "agent") -> Iterator[hvac.Client]:
    v = hvac.Client(url=vault_addr)
    try:
        v.auth.jwt.jwt_login(role=role, jwt=session_jwt)
    except hvac.exceptions.InvalidRequest as e:  # bad signature, expired, unknown client
        raise AccessDenied(f"vault login refused: {e}") from e
    try:
        yield v
    except hvac.exceptions.Forbidden as e:
        raise AccessDenied(f"vault: {e}") from e
    finally:
        try:
            v.auth.token.revoke_self()
        finally:
            v.token = None
