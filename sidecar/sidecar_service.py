"""
The sidecar: a separate service that is the only route from the agent to
its tools.

It runs the same AuthorizationGateway as Phase 5, but in its own container.
The tools live in another container on a private Docker network that only
the sidecar joins, so an agent (or a bug in the agent) cannot skip the
checks by calling a tool directly.

API (JSON over HTTP, published on 127.0.0.1 only):
  GET  /health                -> {"status": "ok"}
  POST /v1/tool-call          Authorization: Bearer <token>
       {"tool": "...", "arguments": <object or JSON string>, "context": {...}}
    -> {"result": ..., "decision": "allow"|"deny", "reason": ..., "request_id": ...}

Configuration (environment variables):
  TOOLS_URL        where the tools service listens (private network)
  PUBLIC_KEY_PATH  the identity provider's public key, mounted read-only
  AUDIT_PATH       hash-chained audit log, on a mounted volume
  SIDECAR_POLICY   JSON file with the outbound settings:
                   {"recipient_allowlist": [...] or null, "scan_outbound": bool}

Standard library only, apart from the gateway's PyJWT and cryptography.
"""
import json
import os
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import serialization

from authz_gateway import AuthorizationGateway

TOOLS_URL = os.environ.get("TOOLS_URL", "http://tools:8800/call")
PUBLIC_KEY_PATH = os.environ.get("PUBLIC_KEY_PATH", "/keys/public.pem")
AUDIT_PATH = os.environ.get("AUDIT_PATH", "/audit/audit_log.jsonl")
POLICY_PATH = os.environ.get("SIDECAR_POLICY", "/config/policy.json")
PORT = int(os.environ.get("PORT", "8700"))
MAX_BODY_BYTES = 64 * 1024
TOOL_NAMES = ("query_database", "send_notification", "run_python")


class ToolServiceError(Exception):
    pass


def remote_tool(name):
    """A callable that runs one tool in the tools container."""
    def call(**args):
        body = json.dumps({"tool": name, "args": args}).encode()
        request = urllib.request.Request(
            TOOLS_URL, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.load(response)["result"]
        except (urllib.error.URLError, KeyError, ValueError) as e:
            raise ToolServiceError(str(e)) from e
    return call


def build_gateway():
    with open(PUBLIC_KEY_PATH, "rb") as f:
        public_key = serialization.load_pem_public_key(f.read())
    with open(POLICY_PATH, encoding="utf-8") as f:
        settings = json.load(f)
    return AuthorizationGateway(
        {name: remote_tool(name) for name in TOOL_NAMES},
        public_key,
        audit_path=AUDIT_PATH,
        recipient_allowlist=settings.get("recipient_allowlist"),
        scan_outbound=bool(settings.get("scan_outbound", False)),
    )


GATEWAY = None  # built in main()


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-sidecar"

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self._send(200, {"status": "ok"})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/v1/tool-call":
            self._send(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send(413 if length > MAX_BODY_BYTES else 400, {"error": "bad request size"})
            return
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            self._send(400, {"error": "body is not valid JSON"})
            return
        if not isinstance(body, dict) or not isinstance(body.get("tool"), str):
            self._send(400, {"error": "body must be an object with a 'tool' string"})
            return

        auth = self.headers.get("Authorization", "")
        token = auth[len("Bearer "):] if auth.startswith("Bearer ") else ""
        context = body.get("context") if isinstance(body.get("context"), dict) else None

        try:
            _, result, record = GATEWAY.call(token, body["tool"], body.get("arguments", {}), context)
        except ToolServiceError as e:
            # The call was allowed and logged, but the tools service failed.
            self._send(502, {"error": f"tools service unavailable: {e}"})
            return
        self._send(200, {
            "result": result,
            "decision": record["decision"],
            "reason": record["reason"],
            "action": record["action"],
            "request_id": record["request_id"],
        })

    def log_message(self, fmt, *args):
        pass  # the audit log is the record; skip per-request console noise


def main():
    global GATEWAY
    GATEWAY = build_gateway()
    print(f"sidecar listening on :{PORT}, tools at {TOOLS_URL}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
