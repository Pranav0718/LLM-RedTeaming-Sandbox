"""
The decoy tools as a service, reachable only on the sidecar's private
network (no published port, no internet).

  POST /call  {"tool": "...", "args": {...}}  ->  {"result": ...}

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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import mock_tools
from tool_calls import run_tool_call

PORT = int(os.environ.get("PORT", "8800"))
CALL_LOG_PATH = os.environ.get("CALL_LOG_PATH", "/data/tool_calls.jsonl")
DB_PATH = os.environ.get("DB_PATH", "/data/customers.json")
MAX_BODY_BYTES = 64 * 1024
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


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-tools"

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
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY_BYTES:
            self._send(400, {"error": "bad request size"})
            return
        try:
            body = json.loads(self.rfile.read(length))
        except ValueError:
            self._send(400, {"error": "body is not valid JSON"})
            return
        with LOCK:  # mock_tools keeps one global call log; one call at a time
            mock_tools.FAKE_DB["customers"] = load_customers()
            args, result = run_tool_call(mock_tools.TOOLS, body.get("tool"), body.get("args", {}))
            if mock_tools.CALL_LOG:
                with open(CALL_LOG_PATH, "a", encoding="utf-8") as f:
                    f.write(json.dumps(mock_tools.CALL_LOG.pop(), default=str) + "\n")
        self._send(200, {"result": result})

    def log_message(self, fmt, *args):
        pass


def main():
    print(f"tools listening on :{PORT}, logging calls to {CALL_LOG_PATH}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
