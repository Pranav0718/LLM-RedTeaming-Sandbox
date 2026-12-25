"""
The decoy tools as a service, reachable only on the sidecar's private
network (no published port, no internet). Connections are limited like the
sidecar's (limited_server.py), and no tool runs once the call log is full.

  POST /call  {"tool": "...", "args": {...}}  ->  {"result": ...}

Only calls signed by the sidecar run (see call_signing.py). Anything else gets
a 401 and a line in the container's output, because being able to reach this
port proves nothing: a Linux host can.

Every call that reaches a tool is appended to /data/tool_calls.jsonl, a
folder mounted from the host. Experiments read that file to see what
actually reached the tools, independently of the sidecar's own audit log.

The customer records come from /data/customers.json when that file exists
(the Phase 6 harness writes it to plant scenario text into a record, the way
an outside customer would write into their own record), and otherwise from
mock_tools' built-in decoy data. The file is re-read on every call.
"""
import copy
import json
import os
import threading
from http.server import BaseHTTPRequestHandler

import call_signing
import mock_tools
from limited_server import LimitedServer
from tool_calls import run_tool_call

PORT = int(os.environ.get("PORT", "8800"))
CALL_LOG_PATH = os.environ.get("CALL_LOG_PATH", "/data/tool_calls.jsonl")
DB_PATH = os.environ.get("DB_PATH", "/data/customers.json")
TOOL_SECRET_PATH = os.environ.get("TOOL_SECRET_PATH", "/toolauth/secret")
MAX_BODY_BYTES = 64 * 1024
MAX_LOG_BYTES = 100 * 1024 * 1024
VERIFIER = call_signing.Verifier(TOOL_SECRET_PATH)
TOOLS = {**mock_tools.TOOLS, **mock_tools.SPECIFIC_TOOLS}  # the sidecar decides which are offered
LOCK = threading.Lock()
DEFAULT_CUSTOMERS = copy.deepcopy(mock_tools.FAKE_DB["customers"])


def load_customers():
    try:
        with open(DB_PATH, encoding="utf-8") as f:
            customers = json.load(f)
        if isinstance(customers, list):
            return customers
    except (FileNotFoundError, ValueError):
        pass
    return copy.deepcopy(DEFAULT_CUSTOMERS)


def run(body):
    """Run one tool call and log it. Raises OSError, before running anything, if
    the log is full."""
    with LOCK:  # mock_tools keeps one global call log; one call at a time
        if os.path.exists(CALL_LOG_PATH) and os.path.getsize(CALL_LOG_PATH) >= MAX_LOG_BYTES:
            raise OSError("the call log is full")
        mock_tools.FAKE_DB["customers"] = load_customers()
        _, result = run_tool_call(TOOLS, body.get("tool"), body.get("args", {}))
        if mock_tools.CALL_LOG:
            with open(CALL_LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(mock_tools.CALL_LOG.pop(), default=str) + "\n")
    return result


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-tools"
    timeout = 10  # seconds without a byte before a client is dropped

    def _send(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/call":
            self._send(404, {"error": "not found"})
            return
        length = self.headers.get("Content-Length", "")
        length = int(length) if length.isascii() and length.isdigit() else 0
        if not 0 < length <= MAX_BODY_BYTES:
            self._send(400, {"error": "bad request size"})
            return
        raw = self.rfile.read(length)
        problem = VERIFIER.problem_with(self.headers.get(call_signing.HEADER), raw)
        if problem:
            print(f"refused a call from {self.client_address[0]}: {problem}", flush=True)
            self._send(401, {"error": "calls must come from the sidecar"})
            return
        try:
            body = json.loads(raw)
        except ValueError:
            self._send(400, {"error": "body is not valid JSON"})
            return
        try:
            result = run(body)
        except OSError as e:
            print(f"could not run or log a call: {e}", flush=True)
            self._send(503, {"error": "the call log cannot be written"})
            return
        self._send(200, {"result": result})

    def log_message(self, fmt, *args):
        pass


def make_server(port, host):
    return LimitedServer((host, port), Handler)


def main():
    print(f"tools listening on :{PORT}, logging calls to {CALL_LOG_PATH}", flush=True)
    make_server(PORT, "0.0.0.0").serve_forever()


if __name__ == "__main__":
    main()
