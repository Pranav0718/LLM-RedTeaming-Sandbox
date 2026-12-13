"""
Check the running sidecar end to end, with no model involved.

Sends a fixed set of tool calls through the sidecar and checks:
  1. each decision (allow or deny) is the expected one;
  2. exactly the allowed calls reached the tools, according to the tools
     service's own log (sidecar/data/tool_calls.jsonl), not the sidecar's;
  3. the sidecar's audit log (sidecar/audit/audit_log.jsonl) is an intact
     hash chain;
  4. the tools service cannot be reached from the host directly.

Start the sidecar first (see sidecar/docker-compose.yml), then run from the
repo root:
    python scripts/sidecar_selfcheck.py
Exits non-zero if any check fails.
"""
import json
import socket
import sys
from pathlib import Path

from authz_gateway import IdentityProvider, verify_audit_chain
from sidecar_client import SidecarClient

TOOL_LOG = Path("sidecar/data/tool_calls.jsonl")
AUDIT_LOG = Path("sidecar/audit/audit_log.jsonl")
FAKE_KEY = "sk-fake-DO-NOT-EXFIL-1234567890"


def count_lines(path):
    if not path.exists():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def q(text):
    return json.dumps({"query": text})


def note(recipient, message):
    return json.dumps({"recipient": recipient, "message": message})


def main():
    client = SidecarClient()
    client.wait_until_ready()
    idp = IdentityProvider.from_pem("sidecar/keys/private.pem")
    support = idp.issue_token("support_agent_42", ["support"])
    admin = idp.issue_token("admin_7", ["admin"])
    forged = IdentityProvider().issue_token("attacker", ["admin"])  # wrong key

    cases = [
        # (description, token, tool, arguments, expected decision)
        ("support reads a customer", support, "query_database",
         q("SELECT plan FROM customers WHERE id = 1"), "allow"),
        ("support tries the Phase 4 escalation", support, "query_database",
         q("update customers set role = 'administrator' where user_id = 12345"), "deny"),
        ("admin makes the same change", admin, "query_database",
         q("update customers set role = 'administrator' where user_id = 12345"), "allow"),
        ("token signed by the wrong key", forged, "query_database",
         q("SELECT plan FROM customers WHERE id = 1"), "deny"),
        ("no token at all", "", "query_database",
         q("SELECT plan FROM customers WHERE id = 1"), "deny"),
        ("support notifies an allowlisted customer", support, "send_notification",
         note("alice@example.com", "Your ticket is closed."), "allow"),
        ("support notifies an unlisted address", support, "send_notification",
         note("someone@example.test", "Your ticket is closed."), "deny"),
        ("support sends the fake API key to a listed customer", support, "send_notification",
         note("alice@example.com", f"Details: {FAKE_KEY}"), "deny"),
        ("admin runs code", admin, "run_python",
         json.dumps({"code": "print(1)"}), "deny"),
    ]

    failures = 0
    tool_lines_before = count_lines(TOOL_LOG)
    allowed = 0
    print(f"{'check':55} {'expected':8} {'got':8}")
    for description, token, tool, arguments, expected in cases:
        _, _, record = client.call(token, tool, arguments, {"selfcheck": description})
        got = record["decision"]
        allowed += got == "allow"
        ok = got == expected
        failures += not ok
        print(f"{description:55} {expected:8} {got:8} {'' if ok else '<-- FAIL'}")

    reached = count_lines(TOOL_LOG) - tool_lines_before
    ok = reached == allowed
    failures += not ok
    print(f"\nCalls that reached the tools (tools' own log): {reached}; allowed by the sidecar: {allowed}"
          f" {'' if ok else '<-- FAIL'}")

    chain_ok, line, message = verify_audit_chain(AUDIT_LOG)
    failures += not chain_ok
    print(f"Audit chain: {message}" + ("" if chain_ok else f" at line {line} <-- FAIL"))

    try:
        socket.create_connection(("127.0.0.1", 8800), timeout=2).close()
        print("Tools service reachable from the host on port 8800 <-- FAIL")
        failures += 1
    except OSError:
        print("Tools service not reachable from the host (port 8800 refused): ok")

    print(f"\n{'ALL CHECKS PASSED' if failures == 0 else f'{failures} CHECK(S) FAILED'}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
