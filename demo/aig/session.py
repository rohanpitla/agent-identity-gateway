"""Operator side: mint the session token that binds one agent session to one client.

The operator (the platform that starts an agent for a customer) signs this.
The gateway receives it at launch, outside the model's context. The model
never sees it and cannot change it.
"""

from dataclasses import dataclass

import jwt

from agent_identity_gateway import operator

AUDIENCE = operator.DEFAULT_AUDIENCE
ISSUER = "https://operator.example.internal"


@dataclass(frozen=True)
class SessionClaims:
    client: str
    agent: str
    session: str


def issue_session_jwt(private_key_pem: bytes, client: str, agent: str, ttl_s: int = 900) -> str:
    return operator.issue_session_jwt(private_key_pem, client=client, agent=agent, issuer=ISSUER, ttl_s=ttl_s)


def read_claims(session_jwt: str) -> SessionClaims:
    """Read claims without verifying. Vault does the verification on every call.

    Used for logging and the optional app-level tenant check only.
    """
    c = jwt.decode(session_jwt, options={"verify_signature": False})
    return SessionClaims(client=c["client"], agent=c["agent"], session=c["jti"])
