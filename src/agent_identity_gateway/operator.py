"""Operator side: sign the token that ties one agent session to one client.

Runs where agent sessions are started, never in the tool server. Needs the
`operator` extra. If you already have an OIDC issuer, use its tokens instead.
"""

import time
import uuid

DEFAULT_AUDIENCE = "agent-identity-gateway"


def issue_session_jwt(
    private_key_pem: bytes,
    *,
    client: str,
    agent: str,
    issuer: str,
    audience: str = DEFAULT_AUDIENCE,
    ttl_s: int = 900,
) -> str:
    try:
        import jwt
    except ImportError as e:
        raise ImportError('needs the operator extra: pip install "agent-identity-gateway[operator]"') from e
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": f"agent/{agent}/client/{client}",
        "client": client,
        "agent": agent,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "nbf": now,
        "exp": now + ttl_s,
    }
    return jwt.encode(claims, private_key_pem, algorithm="RS256")
