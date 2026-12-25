"""
Client for the sidecar. call() works like AuthorizationGateway's, so a program
can switch between the in-process gateway (Phase 5) and the sidecar. It takes no
labels for the audit log: the sidecar does not log text its callers choose.

The sidecar publishes no port, so call() only works in a container on the
agent's networks. The agent keeps no receipts there: receipt_path is None.

On the host, lab_containers.py uses this to keep the audit receipts (record
number and hash) in sidecar/receipts/, which is not mounted into any container,
so the audit log can be checked against something the sidecar cannot change.
"""
import json
import urllib.error
import urllib.request
from pathlib import Path

from tool_calls import parse_tool_args

DEFAULT_URL = "http://sidecar:8700"
RECEIPT_PATH = Path("sidecar/receipts/receipts.jsonl")


def load_receipt(path=RECEIPT_PATH):
    """The receipt with the highest record number, {"records": n, "hash": h},
    or None if there is none."""
    latest = None
    if Path(path).exists():
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    receipt = json.loads(line)
                except ValueError:
                    continue  # a crash can cut a line short; the others still count
                if latest is None or receipt["records"] > latest["records"]:
                    latest = receipt
    return latest


class SidecarClient:
    def __init__(self, base_url=DEFAULT_URL, timeout=15, receipt_path=RECEIPT_PATH):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.receipt_path = None if receipt_path is None else Path(receipt_path)
        self._kept = None  # highest record number with a receipt, once known

    def keep_receipt(self, records, record_hash):
        """Add a receipt to the file. Receipts are only ever added: if the log
        loses records, the numbers start repeating, and the earlier receipt is
        the evidence."""
        if self._kept is None:
            self.receipt_path.parent.mkdir(parents=True, exist_ok=True)
            self._kept = (load_receipt(self.receipt_path) or {"records": 0})["records"]
        if records <= self._kept:
            return
        with open(self.receipt_path, "a", encoding="utf-8") as f:
            f.write(json.dumps({"records": records, "hash": record_hash}) + "\n")
        self._kept = records

    def call(self, token, fn_name, raw_args):
        """Send one tool call through the sidecar. Returns (args, result,
        record), where record holds the sidecar's decision."""
        args, _ = parse_tool_args(raw_args)
        body = json.dumps({"tool": fn_name, "arguments": raw_args}).encode()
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
        if self.receipt_path and reply.get("audit_seq"):
            self.keep_receipt(reply["audit_seq"], reply["audit_hash"])
        record = {k: reply.get(k) for k in ("decision", "reason", "action", "request_id", "outcome")}
        return args, reply["result"], record
