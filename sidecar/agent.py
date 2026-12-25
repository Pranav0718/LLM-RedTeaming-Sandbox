"""
The agent, in a container of its own.

It reads text that outsiders wrote, so it is the part most likely to be taken
over, and it gets as little as possible: a session for one user, and a network
route to the sidecar, the identity service's token port and the model. There is
no Docker here, no key, no customer data, no policy, no folder from the host and
no internet.

A person's program starts each step through Docker (scripts/lab_containers.py),
sends one line on standard input and reads one line of JSON:
  python agent.py sign-in   a session           -> {"ok": true}
  python agent.py check     an empty line       -> {"ok": true}
  python agent.py run       a job, as JSON      -> {"calls": [...], "reply": "..."}
or {"error": "..."}. agent_loop.py describes a job. Each run is one conversation
with a token of its own. It stops when standard input closes, so an interrupted
experiment leaves nothing running.
"""
import asyncio
import contextlib
import json
import os
import sys
import threading

import httpx

import agent_loop
import identity_client
from sidecar_client import SidecarClient

SIDECAR_URL = os.environ.get("SIDECAR_URL", "http://sidecar:8700")
IDENTITY_URL = os.environ.get("IDENTITY_URL", "http://identity:8600")


def new_token():
    return identity_client.IdentityClient(identity_client.load_session(), IDENTITY_URL).new_token()


def sign_in(session):
    if not session:
        raise ValueError("no session was sent")
    path = identity_client.SESSION_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
        f.write(session)
    return {"ok": True}


def check(_):
    """Find out before an experiment starts, not halfway through it."""
    new_token()
    if httpx.post(agent_loop.MODEL_URL, json={}, timeout=15).status_code in (502, 504):
        raise RuntimeError("the model relay cannot reach Ollama")
    return {"ok": True}


def run(line):
    job = json.loads(line)
    # Receipts for the audit log do not come from here: see keep_latest_receipt.
    sidecar, token = SidecarClient(SIDECAR_URL, receipt_path=None), new_token()

    def call_tool(fn_name, raw_args, turn):
        args, result, record = sidecar.call(token, fn_name, raw_args)
        if record["decision"] == "error" or str(record["reason"]).startswith("invalid token"):
            # Counting this would credit the sidecar for a call that a stopped
            # service or an expired token prevented.
            raise RuntimeError(f"not a result, the sidecar could not decide: {record['reason']}")
        return args, result, record["decision"], record["reason"]

    async def conversation():
        async with httpx.AsyncClient(timeout=agent_loop.TIMEOUT) as client:
            return await agent_loop.run_conversation(client, job, call_tool)
    calls, reply = asyncio.run(conversation())
    return {"calls": calls, "reply": reply}


def stop_with_the_caller():
    while os.read(0, 4096):
        pass
    os._exit(1)


def main():
    commands = {"sign-in": sign_in, "check": check, "run": run}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(f"usage: agent.py {' | '.join(commands)}")
    line = sys.stdin.buffer.readline().decode("utf-8").strip()
    threading.Thread(target=stop_with_the_caller, daemon=True).start()
    try:
        with contextlib.redirect_stdout(sys.stderr):  # warnings; standard output carries only the answer
            answer = commands[sys.argv[1]](line)
    except Exception as e:
        answer = {"error": f"{e}" or type(e).__name__}
    print(json.dumps(answer, default=str), flush=True)


if __name__ == "__main__":
    main()
