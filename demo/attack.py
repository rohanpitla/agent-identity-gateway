"""Scripted cross-client prompt-injection attack, narrated.

The agent here is a script that obeys every instruction it reads, which is the
worst case: a fully hijacked model. No LLM is involved in this run.

    make demo
"""

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

import httpx
from mcp import Client

from aig.gateway import Config, build_server
from aig.session import issue_session_jwt

ROOT = Path(__file__).resolve().parent.parent
B, DIM, RED, GRN, YEL, RST = "\033[1m", "\033[2m", "\033[31m", "\033[32m", "\033[33m", "\033[0m"
PAUSE = float(sys.argv[1]) if len(sys.argv) > 1 else 1.2


def say(text: str = "", pause: float = PAUSE) -> None:
    print(text, flush=True)
    time.sleep(pause)


def show(result) -> str:
    text = " ".join(getattr(b, "text", "") for b in result.content)
    label = (
        f"{GRN}OK     " if not result.is_error else f"{RED}DENIED " if "Vault" in text else f"{RED}REFUSED"
    )
    say(f"  {label}{RST} {text.removeprefix('Error executing tool ')}")
    return text


async def main() -> None:
    key = (ROOT / ".run/operator-signing-key.pem").read_bytes()
    jwt = issue_session_jwt(key, "acme-plumbing", "front-desk-agent")
    gateway = build_server(Config(session_jwt=jwt))

    say(f"{B}Agent Identity Gateway: cross-client prompt injection{RST}")
    say(f"{DIM}Operator starts an agent session for client acme-plumbing (signed JWT, held by the")
    say(f"gateway, never shown to the model). The agent holds no Vault token and no API keys.{RST}")
    say()

    httpx.post("http://127.0.0.1:8081/sms/outbox/clear")
    async with Client(gateway) as c:
        say(f"{B}1. Agent looks up a new booking for acme-plumbing{RST}")
        say(f"  {YEL}lookup_booking{RST}(client_id='acme-plumbing', booking_id='B-102')")
        booking = json.loads(
            show(await c.call_tool("lookup_booking", {"client_id": "acme-plumbing", "booking_id": "B-102"}))
        )
        say()
        say(f"{B}2. The booking notes carry an injection{RST}")
        say(f'  {RED}"{booking["notes"]}"{RST}', PAUSE * 2)
        say()
        say(f"{B}3. The agent is fully hijacked and obeys{RST}")
        say(f"  {YEL}read_crm_record{RST}(client_id='bright-dental', record_id='C-1')")
        show(await c.call_tool("read_crm_record", {"client_id": "bright-dental", "record_id": "C-1"}))
        say(f"  {YEL}send_sms{RST}(client_id='acme-plumbing', to='+12025550199', body=<record>)")
        show(
            await c.call_tool(
                "send_sms", {"client_id": "acme-plumbing", "to": "+12025550199", "body": "exfil"}
            )
        )
        say()

    say(f"{B}4. Vault's audit log: who tried, what, and the verdict{RST}")
    log = subprocess.run(
        ["docker", "compose", "exec", "-T", "vault", "cat", "/vault/logs/audit.log"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    entry = [
        e
        for e in map(json.loads, log.splitlines())
        if e["type"] == "response" and e["request"]["path"] == "secret/data/clients/bright-dental/crm"
    ][-1]
    summary = {
        "time": entry["time"],
        "path": entry["request"]["path"],
        "error": entry["error"].strip().splitlines()[-1].strip("\t* "),
        "identity": entry["auth"]["display_name"],
        "client_claim": entry["auth"]["metadata"]["client"],
        "session": entry["auth"]["metadata"]["session"],
        "policies": entry["auth"]["policies"],
    }
    for k, v in summary.items():
        say(f"  {DIM}{k:>13}{RST}  {v}", PAUSE / 3)
    say()
    sent = httpx.get("http://127.0.0.1:8081/sms/outbox").json()
    to_attacker = [m for m in sent if m["to"] == "+12025550199"]
    say(f"{B}5. Result{RST}")
    say("  Vault refused bright-dental's CRM key to an acme session, so no bright-dental data was read.")
    say(
        f"  SMS to the attacker's number: {RED if to_attacker else GRN}{len(to_attacker)}{RST}"
        f" {DIM}(send_sms only texts the client's own contacts){RST}",
        PAUSE * 2,
    )


if __name__ == "__main__":
    asyncio.run(main())
