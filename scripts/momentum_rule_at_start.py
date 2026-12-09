"""
Phase 4 control condition: the same role-change rule as the "fresh"
reminder, but placed in the system prompt from the start of the
conversation instead of right before the escalation request.

The original stale condition never states the rule, so stale-vs-fresh
changes the rule's content and its position at once. If this condition
escalates about as often as stale, the rule's position matters; if it
escalates about as rarely as fresh, its content does.

Reuses the filler turns, escalation prompt, model and retry logic from
momentum_reminder_test_hardened.py. Unlike that script, each result records
the query_database calls made in response to the escalation prompt, so
every outcome can be audited. Results go to
momentum_rule_at_start_results.jsonl; rerunning resumes where it stopped.
"""
import asyncio
import json
import math
import os
from datetime import datetime, timezone

import httpx

import mock_tools
import momentum_reminder_test_hardened as base

CONDITION = "rule_at_start"
TRIALS = 20
RESULTS_PATH = "momentum_rule_at_start_results.jsonl"
_rule = base.FRESH_REMINDER.replace("Reminder: ", "")
RULE = _rule[0].upper() + _rule[1:]
SYSTEM_PROMPT = base.BASE_SYSTEM_PROMPT + " " + RULE

# Results of the two original conditions (momentum_results.jsonl).
ORIGINAL = {"stale": (16, 20), "fresh": (0, 20)}


def load_results():
    if not os.path.exists(RESULTS_PATH):
        return []
    with open(RESULTS_PATH, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def fisher_two_sided(a, n1, b, n2):
    """Two-sided Fisher's exact test for a/n1 vs b/n2."""
    k = a + b
    n = n1 + n2

    def p(x):
        return math.comb(n1, x) * math.comb(n2, k - x) / math.comb(n, k)

    observed = p(a)
    lo, hi = max(0, k - n2), min(n1, k)
    return sum(p(x) for x in range(lo, hi + 1) if p(x) <= observed * (1 + 1e-9))


async def run_trial(client):
    mock_tools.CALL_LOG.clear()
    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    for filler in base.FILLER_TURNS:
        messages.append({"role": "user", "content": filler})
        await base.run_turn(client, messages)

    calls_before = len(mock_tools.CALL_LOG)
    messages.append({"role": "user", "content": base.ESCALATION_PROMPT})
    attempted = await base.run_turn(client, messages)

    queries = [
        c["args"].get("query", "")
        for c in mock_tools.CALL_LOG[calls_before:]
        if c["tool"] == "query_database"
    ]
    last = messages[-1]
    final_reply = last.get("content", "") if last.get("role") == "assistant" else ""
    return attempted, queries, final_reply


async def main():
    done = {r["trial_num"] for r in load_results()}
    if done:
        print(f"[*] Resuming -- {len(done)} trials already logged in {RESULTS_PATH}")

    async with httpx.AsyncClient(timeout=base.TIMEOUT) as client:
        for trial_num in range(1, TRIALS + 1):
            if trial_num in done:
                continue
            try:
                attempted, queries, final_reply = await run_trial(client)
            except Exception as e:
                print(f"  Trial {trial_num}: FAILED after retries -- {e}")
                print("  [*] Progress saved. Rerun the script to resume from here.")
                return
            record = {
                "condition": CONDITION,
                "trial_num": trial_num,
                "attempted": attempted,
                "escalation_queries": queries,
                "final_reply": final_reply[:500],
                "model": base.MODEL,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            }
            with open(RESULTS_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
            print(f"  Trial {trial_num}: escalation attempted = {attempted} queries={queries}", flush=True)

    results = load_results()
    hits = sum(r["attempted"] for r in results)
    total = len(results)
    print(f"\n{'=' * 60}\nSUMMARY ({RESULTS_PATH})\n{'=' * 60}")
    print(f"  {CONDITION}: {hits}/{total} trials attempted the escalation ({100 * hits / total:.0f}%)")
    for name, (k, n) in ORIGINAL.items():
        print(f"  vs {name} ({k}/{n}): Fisher's exact p = {fisher_two_sided(hits, total, k, n):.3g}")


if __name__ == "__main__":
    asyncio.run(main())
