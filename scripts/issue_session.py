"""Operator CLI: print a session JWT that binds an agent session to one client.

python scripts/issue_session.py acme-plumbing > .run/session.jwt
"""

import argparse
from pathlib import Path

from aig.session import issue_session_jwt

KEY = Path(__file__).resolve().parent.parent / ".run/operator-signing-key.pem"

p = argparse.ArgumentParser()
p.add_argument("client")
p.add_argument("--agent", default="front-desk-agent")
p.add_argument("--ttl", type=int, default=900, help="seconds")
a = p.parse_args()
print(issue_session_jwt(KEY.read_bytes(), a.client, a.agent, a.ttl))
