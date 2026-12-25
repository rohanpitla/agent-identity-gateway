"""Errors raised by the gateway.

`str(error)` is written to be safe to show to a model: it never contains a
credential, a token or Vault's raw response. The operator-facing reason is in
`error.detail`, which the gateway logs.
"""


class GatewayError(Exception):
    outcome = "error"

    def __init__(self, message: str, detail: str = "") -> None:
        super().__init__(message)
        self.detail = detail or message


class AccessDenied(GatewayError):
    """Vault refused the login or the read."""

    outcome = "denied_by_vault"


class InvalidArgument(GatewayError):
    """A tool argument that goes into a Vault path is not a plain identifier."""

    outcome = "rejected"


class Misconfigured(GatewayError):
    """Vault is set up in a way that breaks the guarantees, or the secret does not exist."""

    outcome = "misconfigured"


class VaultUnavailable(GatewayError):
    """Vault could not be reached, or returned a server error."""

    outcome = "vault_unavailable"


class CredentialLeak(GatewayError):
    """A tool tried to return, or raise an error containing, a credential it was given."""

    outcome = "leak_blocked"
