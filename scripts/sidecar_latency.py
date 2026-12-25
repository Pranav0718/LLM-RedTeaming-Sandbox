"""
How much time the sidecar adds to a tool call, compared with the same
gateway running inside the agent's process (Phase 5).

Both paths make the same allowed call (a customer lookup) with the same token
and ticket checks, and both write two hash-chained audit records, for the
decision and for how the call ended. The sidecar path adds two HTTP hops
(agent -> sidecar -> tools), reading the open tickets from a file, and the tools
service's own log write. It is timed from a container on the agent's networks,
because no port is published on the host.

Start the containers first, then run from the repo root:
    python scripts/sidecar_latency.py
Writes sidecar_latency_results.json. Run while the machine is otherwise idle.
One run uses most of the calls the sidecar allows a user in five minutes, so
restart it in between: docker restart agent-sidecar-sidecar-1
"""
import json
import statistics
import sys
import tempfile
import time
from pathlib import Path

import mock_tools
from authz_gateway import AuthorizationGateway, IdentityProvider
from lab_containers import new_session, run_beside_agent, wait_for_sidecar

CALLS = 500
WARMUP = 50
RESULTS_PATH = "sidecar_latency_results.json"
TOOL, ARGS = "get_customer", json.dumps({"customer_id": 1})

# Uses the agent's own two clients, which are in its image.
VIA_SIDECAR = """
import json, sys, time
from identity_client import IdentityClient
from sidecar_client import SidecarClient
session, tool, args, calls = json.load(sys.stdin)
token, client, samples = IdentityClient(session).new_token(), SidecarClient(receipt_path=None), []
for _ in range(calls):
    started = time.perf_counter_ns()
    record = client.call(token, tool, args)[2]
    samples.append(time.perf_counter_ns() - started)
    if record["decision"] != "allow":
        sys.exit(f"the sidecar did not allow the call: {record['reason']}")
print(json.dumps(samples))
"""


def summary(samples):
    samples = sorted(samples[WARMUP:])
    return {
        "calls": CALLS,
        "median_ms": round(statistics.median(samples) / 1e6, 3),
        "p99_ms": round(samples[int(0.99 * CALLS) - 1] / 1e6, 3),
    }


def in_process():
    idp = IdentityProvider()  # the sidecar does not trust this one
    token, samples = idp.issue_token("support_agent_42", ["support"]), []
    with tempfile.TemporaryDirectory() as tmp:
        gateway = AuthorizationGateway(
            mock_tools.SPECIFIC_TOOLS, idp.public_key, audit_path=Path(tmp) / "audit.jsonl",
            scan_outbound=True, tickets=lambda user: {1},
        )
        for _ in range(WARMUP + CALLS):
            mock_tools.CALL_LOG.clear()
            started = time.perf_counter_ns()
            record = gateway.call(token, TOOL, ARGS)[2]
            samples.append(time.perf_counter_ns() - started)
            assert record["decision"] == "allow"
    return samples


def main():
    in_process_result = summary(in_process())
    try:
        wait_for_sidecar()
        sidecar_result = summary(run_beside_agent(
            VIA_SIDECAR, [new_session("support_agent_42"), TOOL, ARGS, WARMUP + CALLS]))
    except RuntimeError as e:
        sys.exit(f"Could not time the sidecar: {e}")

    results = {
        "in_process": in_process_result,
        "sidecar": sidecar_result,
        "added_median_ms": round(sidecar_result["median_ms"] - in_process_result["median_ms"], 3),
        "note": "one client thread in a container beside the agent, sidecar and tools in Docker Desktop on the same laptop",
    }
    with open(RESULTS_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(f"{'path':12} {'median':>10} {'p99':>10}")
    for name in ("in_process", "sidecar"):
        r = results[name]
        print(f"{name:12} {r['median_ms']:>8}ms {r['p99_ms']:>8}ms")
    print(f"\nThe sidecar adds about {results['added_median_ms']} ms per call (median).")


if __name__ == "__main__":
    main()
