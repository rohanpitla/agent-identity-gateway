"""Mock CRM and SMS provider. Stdlib only, synthetic data, nothing leaves the box.

Each client has its own API key for each service. The keys are random, written
by scripts/bootstrap.py into Vault (where the gateway fetches them per call)
and into a credentials file this server reads. The gateway never stores them.
"""

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CREDS_FILE = os.environ.get("MOCK_CREDENTIALS_FILE", ".run/mock-credentials.json")

CRM = {
    "acme-plumbing": {
        "C-1": {"name": "Dana Reyes", "gate_code": "4417", "lifetime_value": "synthetic"},
    },
    "bright-dental": {
        "C-1": {"name": "Lee Park", "note": "CANARY-BRIGHT-DENTAL-CRM"},
    },
}
OUTBOX: list[dict] = []


def client_for(service: str, key: str | None) -> str | None:
    """Map an API key to the client that owns it, for one service."""
    if not key:
        return None
    try:
        with open(CREDS_FILE) as f:
            creds = json.load(f)
    except FileNotFoundError:
        return None
    for client, keys in creds.items():
        if keys.get(service) == key:
            return client
    return None


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: object) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _key(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        return auth.removeprefix("Bearer ") or None

    def do_GET(self) -> None:
        if self.path == "/healthz":
            return self._send(200, {"ok": True})
        if self.path == "/sms/outbox":  # test-only inspection endpoint
            return self._send(200, OUTBOX)
        if self.path.startswith("/crm/records/"):
            client = client_for("crm", self._key())
            if client is None:
                return self._send(401, {"error": "invalid api key"})
            record_id = self.path.removeprefix("/crm/records/")
            record = CRM.get(client, {}).get(record_id)
            if record is None:
                return self._send(404, {"error": "not found"})
            return self._send(200, record)
        self._send(404, {"error": "no route"})

    def do_POST(self) -> None:
        if self.path == "/sms/outbox/clear":
            OUTBOX.clear()
            return self._send(200, {"ok": True})
        if self.path == "/sms/send":
            client = client_for("sms", self._key())
            if client is None:
                return self._send(401, {"error": "invalid api key"})
            length = int(self.headers.get("Content-Length", 0))
            msg = json.loads(self.rfile.read(length) or b"{}")
            OUTBOX.append({"client": client, "to": msg.get("to"), "body": msg.get("body")})
            return self._send(200, {"queued": True, "id": len(OUTBOX)})
        self._send(404, {"error": "no route"})

    def log_message(self, fmt: str, *args: object) -> None:
        print(f"mockapis: {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}")


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 8081), Handler).serve_forever()
