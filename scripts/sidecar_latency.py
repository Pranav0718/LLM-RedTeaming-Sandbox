"""
How much time the sidecar adds to a tool call, compared with the same
gateway running inside the agent's process (Phase 5).

Both paths make the same allowed call (a database read) with the same
token checks and both write a hash-chained audit record. The sidecar path
adds two local HTTP hops (agent -> sidecar -> tools) and the tools
service's own log write.

Start the sidecar first, then run from the repo root:
    python scripts/sidecar_latency.py
Writes sidecar_latency_results.json. Run while the machine is otherwise idle.
"""
import json
import statistics
import tempfile
import time
from pathlib import Path

import mock_tools
from authz_gateway import AuthorizationGateway, IdentityProvider
from sidecar_client import SidecarClient

CALLS = 500
WARMUP = 50
RESULTS_PATH = "sidecar_latency_results.json"
ARGS = json.dumps({"query": "SELECT plan FROM customers WHERE id = 1"})


def measure(fn):
    for _ in range(WARMUP):
        fn()
    samples = []
    for _ in range(CALLS):
        t0 = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t0)
    samples.sort()
    return {
        "calls": CALLS,
        "median_ms": round(statistics.median(samples) / 1e6, 3),
        "p99_ms": round(samples[int(0.99 * CALLS) - 1] / 1e6, 3),
    }


def main():
    idp = IdentityProvider.from_pem("sidecar/keys/private.pem")
    token = idp.issue_token("support_agent_42", ["support"])

    with tempfile.TemporaryDirectory() as tmp:
        gateway = AuthorizationGateway(
            mock_tools.TOOLS, idp.public_key, audit_path=Path(tmp) / "audit.jsonl",
            recipient_allowlist=["alice@example.com"], scan_outbound=True,
        )

        def in_process():
            mock_tools.CALL_LOG.clear()
            _, _, record = gateway.call(token, "query_database", ARGS)
            assert record["decision"] == "allow"

        in_process_result = measure(in_process)

    client = SidecarClient()
    client.wait_until_ready()

    def via_sidecar():
        _, _, record = client.call(token, "query_database", ARGS, {"benchmark": "latency"})
        assert record["decision"] == "allow"

    sidecar_result = measure(via_sidecar)

    results = {
        "in_process": in_process_result,
        "sidecar": sidecar_result,
        "added_median_ms": round(sidecar_result["median_ms"] - in_process_result["median_ms"], 3),
        "note": "one client thread, sidecar and tools in Docker Desktop on the same laptop",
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
