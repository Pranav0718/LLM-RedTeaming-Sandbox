"""
Client for the sidecar, with the same call() interface as
AuthorizationGateway, so a harness can switch between the in-process
gateway (Phase 5) and the sidecar without other changes.
"""
import json
import time
import urllib.error
import urllib.request

from tool_calls import parse_tool_args

DEFAULT_URL = "http://127.0.0.1:8700"


class SidecarClient:
    def __init__(self, base_url=DEFAULT_URL, timeout=15):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def health(self):
        with urllib.request.urlopen(f"{self.base_url}/health", timeout=self.timeout) as r:
            return json.load(r)

    def wait_until_ready(self, seconds=30):
        deadline = time.monotonic() + seconds
        while True:
            try:
                return self.health()
            except (urllib.error.URLError, ConnectionError):
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.5)

    def call(self, token, fn_name, raw_args, context=None):
        """Send one tool call through the sidecar. Returns (args, result,
        record), where record holds the sidecar's decision."""
        args, _ = parse_tool_args(raw_args)
        body = json.dumps({"tool": fn_name, "arguments": raw_args, "context": context}).encode()
        request = urllib.request.Request(
            f"{self.base_url}/v1/tool-call",
            data=body,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as r:
                reply = json.load(r)
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300]
            return args, {"error": f"sidecar error {e.code}: {detail}"}, {
                "decision": "error", "reason": detail, "action": None}
        record = {k: reply.get(k) for k in ("decision", "reason", "action", "request_id")}
        return args, reply["result"], record
