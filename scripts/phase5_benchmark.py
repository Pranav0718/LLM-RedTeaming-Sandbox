"""
Phase 5 benchmark: how many authorization decisions one CPU core can make
when tokens are verified locally (no network call per request).

Measures, in one process and one thread:
  verify_es256   signature + claims check of an ES256 token (what the gateway uses)
  verify_rs256   the same with an RS256 token, for comparison
  decision       verify + classify the tool call + check the policy
                 (everything the gateway does before running a tool,
                 minus writing the audit line)

Each is timed per call; the script reports calls per second, median and
99th-percentile latency, and how many cores a 10,000-decisions-per-second
load would need. It does not measure a remote check (token introspection
over the network): that would add one network round trip to every call.

Writes phase5_benchmark_results.json. Run from the repo root:
    python scripts/phase5_benchmark.py
Run it while the machine is otherwise idle; numbers vary by hardware.
"""
import json
import math
import platform
import statistics
import sys
import time
import uuid

import cryptography
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

import mock_tools
from authz_gateway import (
    FREE_TEXT_POLICY,
    AUDIENCE,
    ISSUER,
    AuthorizationGateway,
    IdentityProvider,
    classify_call,
)

ITERATIONS = 20_000
WARMUP = 1_000
TARGET_RATE = 10_000  # decisions per second, the load Sharvil asked about
RESULTS_PATH = "phase5_benchmark_results.json"


def time_calls(fn, iterations=ITERATIONS, warmup=WARMUP):
    for _ in range(warmup):
        fn()
    samples = []
    start = time.perf_counter()
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        fn()
        samples.append(time.perf_counter_ns() - t0)
    elapsed = time.perf_counter() - start
    samples.sort()
    per_second = iterations / elapsed
    return {
        "iterations": iterations,
        "calls_per_second": round(per_second),
        "median_us": round(statistics.median(samples) / 1000, 1),
        "p99_us": round(samples[int(0.99 * len(samples)) - 1] / 1000, 1),
        "cores_for_10k_per_second": math.ceil(TARGET_RATE / per_second),
    }


def main():
    idp = IdentityProvider()
    gateway = AuthorizationGateway(mock_tools.TOOLS, idp.public_key, policy=FREE_TEXT_POLICY, max_token_seconds=3600)
    es256_token = idp.issue_token("support_agent_42", ["support"], ttl_seconds=3600)

    # Benchmark only: a throwaway in-memory key, generated to time RS256 verification
    # at the size most JWT deployments use (2048). It never signs anything real. Reviewed.
    # nosemgrep: python.cryptography.security.insufficient-rsa-key-size.insufficient-rsa-key-size
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = int(time.time())
    rs256_token = jwt.encode(
        {"iss": ISSUER, "aud": AUDIENCE, "sub": "support_agent_42",
         "roles": ["support"], "iat": now, "exp": now + 3600, "jti": uuid.uuid4().hex},
        rsa_key, algorithm="RS256",
    )
    rsa_public = rsa_key.public_key()

    args = {"query": "SELECT plan FROM customers WHERE id = 1"}

    def verify_es256():
        gateway.verify(es256_token)

    def verify_rs256():
        jwt.decode(rs256_token, rsa_public, algorithms=["RS256"],
                   audience=AUDIENCE, issuer=ISSUER)

    def decision():
        claims = gateway.verify(es256_token)
        action = classify_call("query_database", args)
        gateway.authorize(claims["roles"], "query_database", action)

    results = {
        "machine": {
            "processor": platform.processor(),
            "python": sys.version.split()[0],
            "pyjwt": jwt.__version__,
            "cryptography": cryptography.__version__,
            "note": "one process, one thread",
        },
        "verify_es256": time_calls(verify_es256),
        "verify_rs256": time_calls(verify_rs256),
        "decision": time_calls(decision),
    }

    with open(RESULTS_PATH, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print(json.dumps(results["machine"], indent=2))
    print(f"\n{'measure':14} {'calls/sec':>10} {'median':>9} {'p99':>9} {'cores for 10k/s':>16}")
    for name in ("verify_es256", "verify_rs256", "decision"):
        r = results[name]
        print(f"{name:14} {r['calls_per_second']:>10,} {r['median_us']:>7}us "
              f"{r['p99_us']:>7}us {r['cores_for_10k_per_second']:>16}")


if __name__ == "__main__":
    main()
