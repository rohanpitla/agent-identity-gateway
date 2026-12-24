"""Per-call Vault credentials for MCP tools. The model never sees a key."""

from agent_identity_gateway.core import Gateway, Lease
from agent_identity_gateway.credentials import KV, Credential, Dynamic
from agent_identity_gateway.errors import (
    AccessDenied,
    CredentialLeak,
    GatewayError,
    InvalidArgument,
    Misconfigured,
    VaultUnavailable,
)

__all__ = [
    "KV",
    "AccessDenied",
    "Credential",
    "CredentialLeak",
    "Dynamic",
    "Gateway",
    "GatewayError",
    "InvalidArgument",
    "Lease",
    "Misconfigured",
    "VaultUnavailable",
]
