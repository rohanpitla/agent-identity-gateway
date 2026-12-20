"""Operator side: mint the session token that binds one agent session to one client.

The operator (the platform that starts an agent for a customer) signs this.
The gateway receives it at launch, outside the model's context. The model
never sees it and cannot change it.
"""

import time
import uuid
from dataclasses import dataclass

import jwt

AUDIENCE = "agent-identity-gateway"
ISSUER = "https://operator.example.internal"


@dataclass(frozen=True)
class SessionClaims:
    client: str
    agent: str
    session: str


def issue_session_jwt(private_key_pem: bytes, client: str, agent: str, ttl_s: int = 900) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": f"agent/{agent}/client/{client}",
        "client": client,
        "agent": agent,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_s,
    }
    return jwt.encode(claims, private_key_pem, algorithm="RS256")


def read_claims(session_jwt: str) -> SessionClaims:
    """Read claims without verifying. Vault does the verification on every call.

    Used for logging and the optional app-level tenant check only.
    """
    c = jwt.decode(session_jwt, options={"verify_signature": False})
    return SessionClaims(client=c["client"], agent=c["agent"], session=c["jti"])
