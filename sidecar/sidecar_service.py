"""
The sidecar: a separate service between the agent and its tools.

It runs the same AuthorizationGateway as Phase 5, but in its own container.
The tools live in another container on a private Docker network that only
the sidecar joins. A Linux host can still reach that network by container IP,
so the tools also refuse any call the sidecar did not sign (call_signing.py).
An agent that calls a tool directly gets nothing, even with a valid user token.

API (JSON over HTTP, for the agent's container; no port is published on the host):
  GET  /health                -> {"status": "ok", "tools": [names it offers]}
  POST /v1/tool-call          Authorization: Bearer <token>
       {"tool": "...", "arguments": <object or JSON string>}
    -> {"result": ..., "decision": "allow"|"deny"|"hold", "reason": ..., "request_id": ...,
        "outcome": "completed"|"error"|null (it did not run),
        "audit_seq": <newest record's number>, "audit_hash": <its hash>}
       The last two are the caller's receipt for the audit record. Kept outside
       the sidecar, they show later if records were removed or rewritten.
       "hold" means a person has to approve the call; it has not run.
       Status 502 means the tools gave no answer: the call may have run or not.
       429 (too many calls) and 503 (no key, or the audit log cannot be written)
       mean it did not run.

A second port is for a person. It listens on the container's own loopback only,
so it takes Docker access to reach it. scripts/approve.py and scripts/sign_out.py
use it, by running this file in the container:
  python sidecar_service.py waiting         list what is waiting, as JSON
  python sidecar_service.py approve <id> [<name>]   run it; name is who answered, for the log
  python sidecar_service.py refuse <id> [<name>]    drop it
  python sidecar_service.py revoke <user> [<name>]  refuse every token that user has now
  python sidecar_service.py receipt         the newest audit record's number and hash
  python sidecar_service.py health          which tools it offers

Support users reach only customers on their own open tickets. Those come from
/tickets/tickets.json (written by the Phase 6 harness) or else /config/tickets.json,
both mounted read-only from the host, and are read again on every call. A file
that is missing or damaged lets nobody in.

Configuration (environment variables):
  TOOLS_URL        where the tools service listens (private network)
  TOOL_SECRET_PATH where to put the secret that signs calls to the tools
                   (a Docker volume shared with the tools container only)
  PUBLIC_KEY_PATH  the identity provider's public key, on a volume mounted
                   read-only. Read again whenever it changes, because the
                   identity provider makes a new key at each start.
  AUDIT_PATH       hash-chained audit log, on a mounted volume
  SIDECAR_POLICY   JSON settings file:
                   {"scan_outbound": bool, "free_text_query": bool,
                    "recipient_allowlist": [...]}
                   free_text_query swaps the specific customer tools for the old
                   query_database and send_notification, to reproduce the
                   published trials only. recipient_allowlist belongs to
                   send_notification; the sidecar refuses to start with a list
                   it would not use.

Limits, so that one caller cannot fill the disk or tie up the service: calls per
user, calls without a valid token, the size of a request and of the audit log,
and how long and how many connections stay open (limited_server.py). When the
audit log is full no call runs until a person has moved it away.

Standard library only, apart from the gateway's PyJWT and cryptography.
"""
import http.client
import json
import os
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler

from cryptography.hazmat.primitives import serialization

import call_signing
from authz_gateway import FREE_TEXT_POLICY, POLICY, RATE_SECONDS, AuthorizationGateway, TooManyCalls
from limited_server import LimitedServer

TOOLS_URL = os.environ.get("TOOLS_URL", "http://tools:8800/call")
TOOL_SECRET_PATH = os.environ.get("TOOL_SECRET_PATH", "/toolauth/secret")
PUBLIC_KEY_PATH = os.environ.get("PUBLIC_KEY_PATH", "/pubkey/public.pem")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/audit/audit_log.jsonl")
POLICY_PATH = os.environ.get("SIDECAR_POLICY", "/config/policy.json")
TICKETS_PATHS = ("/tickets/tickets.json", "/config/tickets.json")  # the first that exists
PORT = int(os.environ.get("PORT", "8700"))
OPERATOR_PORT = int(os.environ.get("OPERATOR_PORT", "8701"))
MAX_BODY_BYTES = 16 * 1024  # the longest message allowed is 2,000 characters
MAX_CALLS = 600             # per user in RATE_SECONDS (5 minutes): two a second
MAX_BAD_TOKENS = 60         # the same, for everyone without a valid token together
MAX_LOG_BYTES = 100 * 1024 * 1024
TOOL_NAMES = ("get_customer", "set_customer_role", "notify_customer", "run_python")
FREE_TEXT_TOOL_NAMES = ("query_database", "send_notification", "run_python")


class ToolServiceError(Exception):
    pass


def remote_tool(name, signer):
    """A callable that runs one tool in the tools container."""
    def call(**args):
        body = json.dumps({"tool": name, "args": args}).encode()
        request = urllib.request.Request(TOOLS_URL, data=body, headers={
            "Content-Type": "application/json", call_signing.HEADER: signer.header(body)})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.load(response)["result"]
        except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError) as e:
            # OSError covers a connection that timed out or closed partway.
            raise ToolServiceError(str(e)) from e
    return call


def refresh_key(gateway):
    """Give the gateway the identity provider's current public key. Raises
    OSError or ValueError when there is none, and then no token can be checked."""
    info = os.stat(PUBLIC_KEY_PATH)
    version = (info.st_ino, info.st_mtime_ns, info.st_size)
    if version != getattr(gateway, "key_version", None):
        with open(PUBLIC_KEY_PATH, "rb") as f:
            gateway.public_key = serialization.load_pem_public_key(f.read())
        gateway.key_version = version


def open_tickets(user):
    """The customer numbers on this user's open tickets. Raises OSError or
    ValueError when the list is missing or anything in it is not as expected: a
    damaged list must not turn into a different one."""
    path = next((p for p in TICKETS_PATHS if os.path.exists(p)), TICKETS_PATHS[-1])
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    tickets = data.get("tickets") if isinstance(data, dict) else None
    if not isinstance(tickets, list):
        raise ValueError(f"{path} has no list of tickets")
    for ticket in tickets:
        if not (isinstance(ticket, dict) and type(ticket.get("customer_id")) is int
                and isinstance(ticket.get("assigned_to"), str) and isinstance(ticket.get("open"), bool)):
            raise ValueError(f"{path} holds something that is not a ticket")
    return {t["customer_id"] for t in tickets if t["open"] and t["assigned_to"] == user}


def build_gateway():
    with open(POLICY_PATH, encoding="utf-8") as f:
        settings = json.load(f)
    free_text = settings.get("free_text_query") is True
    signer = call_signing.Signer(TOOL_SECRET_PATH)
    gateway = AuthorizationGateway(
        {name: remote_tool(name, signer)
         for name in (FREE_TEXT_TOOL_NAMES if free_text else TOOL_NAMES)},
        public_key=None,
        policy=FREE_TEXT_POLICY if free_text else POLICY,
        audit_path=AUDIT_PATH,
        recipient_allowlist=settings.get("recipient_allowlist"),
        scan_outbound=bool(settings.get("scan_outbound", False)),
        tickets=open_tickets,
        max_calls=MAX_CALLS,
        max_bad_tokens=MAX_BAD_TOKENS,
        max_log_bytes=MAX_LOG_BYTES,
    )
    try:
        refresh_key(gateway)
    except (OSError, ValueError):
        pass  # the identity provider may still be starting; every request tries again
    return gateway


GATEWAY = None  # built in main()


class _Handler(BaseHTTPRequestHandler):
    server_version = "lab-sidecar"
    timeout = 10  # seconds without a byte before a client is dropped

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        if status == 429:
            self.send_header("Retry-After", str(RATE_SECONDS))
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json_body(self):
        """The JSON object sent, or None after replying with what is wrong."""
        length = self.headers.get("Content-Length", "")
        length = int(length) if length.isascii() and length.isdigit() else 0
        if not 0 < length <= MAX_BODY_BYTES:
            self._send(413 if length else 400, {"error": "bad request size"})
            return None
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            self._send(400, {"error": "body is not valid JSON"})
            return None
        if not isinstance(body, dict):
            self._send(400, {"error": "body must be a JSON object"})
            return None
        return body

    def _key_ready(self):
        """True, or False after replying that no token can be checked."""
        try:
            refresh_key(GATEWAY)
        except (OSError, ValueError):
            self._send(503, {"error": "no key to check tokens with; is the identity service running?"})
            return False
        return True

    def _run(self, decide):
        """Decide a call, run it if allowed, and reply. decide() returns (args,
        result, audit record), or None when no such request is waiting."""
        try:
            decided = decide()
        except ToolServiceError as e:
            self._send(502, {"error": f"the tools service gave no answer, so the call may or may not have run: {e}"})
            return
        except TooManyCalls as e:
            self._send(429, {"error": str(e)})
            return
        except OSError as e:  # only from writing the decision, which comes before the tool
            print(f"[audit] {e}", file=sys.stderr, flush=True)
            self._send(503, {"error": "the audit log cannot be written, so nothing ran"})
            return
        if not decided:
            self._send(404, {"error": "no such request is waiting"})
            return
        _, result, record = decided
        self._send(200, {
            "result": result,
            "decision": record["decision"],
            "reason": record["reason"],
            "action": record["action"],
            "request_id": record["request_id"],
            "outcome": record["outcome"],
            "audit_seq": record["receipt"]["records"],
            "audit_hash": record["receipt"]["hash"],
        })

    def log_message(self, fmt, *args):
        pass  # the audit log is the record; skip per-request console noise


class Handler(_Handler):
    """The agent's port. It cannot answer a held call or revoke anything."""

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok", "tools": sorted(GATEWAY.tools)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/v1/tool-call":
            self._send(404, {"error": "not found"})
            return
        body = self._json_body()
        if body is None:
            return
        if not isinstance(body.get("tool"), str):
            self._send(400, {"error": "body must be an object with a 'tool' string"})
            return

        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        if self._key_ready():
            self._run(lambda: GATEWAY.call(token, body["tool"], body.get("arguments", {})))


class OperatorHandler(_Handler):
    """The container's own loopback port: a person's answers to held calls, ending
    a user's access, and receipts for the audit log."""

    def do_GET(self):
        if self.path == "/waiting":
            self._send(200, GATEWAY.waiting_list())
        elif self.path == "/receipt":
            self._send(200, GATEWAY.receipt())
        elif self.path == "/health":
            self._send(200, {"status": "ok", "tools": sorted(GATEWAY.tools)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path not in ("/approve", "/refuse", "/revoke"):
            self._send(404, {"error": "not found"})
            return
        body = self._json_body()
        if body is None:
            return
        if self.path == "/revoke":
            self._revoke(body.get("user"), body.get("by"))
        elif self.path == "/refuse":  # needs no key and no tools, so a person can always say no
            def refuse():
                record = GATEWAY.refuse(body.get("id"), body.get("by"))
                return record and (None, None, record)
            self._run(refuse)
        elif self._key_ready():
            self._run(lambda: GATEWAY.approve(body.get("id"), body.get("by")))

    def _revoke(self, user, person):
        try:
            record = GATEWAY.revoke_user(user, person)
        except ValueError as e:
            self._send(400, {"error": str(e)})
        except OSError as e:
            print(f"[audit] {e}", file=sys.stderr, flush=True)
            self._send(503, {"error": "that user's tokens are refused now, but the audit log could not be written, "
                                      "so a restart would forget it"})
        else:
            self._send(200, {"audit_seq": record["seq"], "audit_hash": record["hash"]})


def make_servers(port, operator_port, host="127.0.0.1"):
    """(agent's server, operator's server). Only the first ever listens beyond
    loopback. Each has its own places, so the agent cannot take the operator's."""
    return LimitedServer((host, port), Handler), LimitedServer(("127.0.0.1", operator_port), OperatorHandler)


def ask_operator_port(command, about=None, person=None):
    """Run inside the container by a person: print the operator port's answer.
    about is a request's id, or for "revoke" a user."""
    data = None if about is None else json.dumps(
        {"user" if command == "revoke" else "id": about, "by": person}).encode()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{OPERATOR_PORT}/{command}", data, timeout=15) as response:
            print(response.read().decode())
    except urllib.error.HTTPError as e:
        sys.exit(json.load(e)["error"])
    except OSError as e:
        sys.exit(f"the sidecar is not ready: {e}")


def main():
    global GATEWAY
    if sys.argv[1:] in (["waiting"], ["receipt"], ["health"]) or (
            len(sys.argv) in (3, 4) and sys.argv[1] in ("approve", "refuse", "revoke")):
        ask_operator_port(*sys.argv[1:])
        return
    if len(sys.argv) > 1:
        sys.exit("usage: sidecar_service.py [waiting | approve <id> [<name>] | refuse <id> [<name>] | "
                 "revoke <user> [<name>] | receipt | health]")
    GATEWAY = build_gateway()
    agent, operator = make_servers(PORT, OPERATOR_PORT, host="0.0.0.0")
    threading.Thread(target=operator.serve_forever, daemon=True).start()
    print(f"sidecar listening on :{PORT}, approvals on 127.0.0.1:{OPERATOR_PORT}, tools at {TOOLS_URL}", flush=True)
    agent.serve_forever()


if __name__ == "__main__":
    main()
