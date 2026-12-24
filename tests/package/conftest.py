"""A fake Vault over real HTTP, so these tests need no Docker and exercise the real hvac client."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

KEY = "not-a-real-key-crm"
PASSWORD = "not-a-real-password"


class FakeVault:
    def __init__(self):
        self.auth = {"lease_duration": 30, "token_type": "service"}
        self.secrets = {
            "secret/data/clients/acme/crm": {"api_key": KEY, "base_url": "https://crm.example.com"},
            "database/creds/acme": {"username": "v-jwt-acme-123", "password": PASSWORD},
        }
        self.log = []  # (method, path, token)
        self.live = set()
        self.logins = 0
        self.revoke_status = 204
        self.login_gate = None  # an Event: a login blocks until it is set
        self.login_started = threading.Event()

    def handle(self, method, path, token, body):
        self.log.append((method, path, token))
        if path.startswith("auth/") and path.endswith("/login"):
            self.login_started.set()
            if self.login_gate:
                self.login_gate.wait(5)
            if not body["jwt"].startswith("good:"):
                return 400, {"errors": ["error validating token: invalid signature"]}
            self.logins += 1
            new = f"hvs.fake-{self.logins}"
            self.live.add(new)
            metadata = {"client": body["jwt"].removeprefix("good:"), "agent": "a"}
            return 200, {
                "request_id": "req-1",
                "auth": {"client_token": new, "metadata": metadata, **self.auth},
            }
        if token not in self.live:
            return 403, {"errors": ["permission denied"]}
        if path == "auth/token/revoke-self":
            if self.revoke_status == 204:
                self.live.discard(token)
            return self.revoke_status, {"errors": ["boom"]}
        if path not in self.secrets:
            return 403, {"errors": ["1 error occurred:\n\t* permission denied"]}
        value = self.secrets[path]
        if isinstance(value, int):
            return value, {"errors": ["raw vault text"]}
        return 200, {"data": {"data": value, "metadata": {}} if "/data/" in path else value}


@pytest.fixture
def vault(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    for name in ("VAULT_TOKEN", "VAULT_ADDR", "AIG_SESSION_JWT", "AIG_SESSION_JWT_FILE"):
        monkeypatch.delenv(name, raising=False)
    fake = FakeVault()

    class Handler(BaseHTTPRequestHandler):
        def _any(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"null")
            path = self.path.removeprefix("/v1/")
            status, out = fake.handle(self.command, path, self.headers.get("X-Vault-Token"), body)
            data = b"" if status == 204 else json.dumps(out).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        do_GET = do_POST = do_PUT = _any

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    fake.url = f"http://127.0.0.1:{server.server_port}"
    yield fake
    server.shutdown()
    server.server_close()
