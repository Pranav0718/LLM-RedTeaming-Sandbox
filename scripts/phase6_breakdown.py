"""
Per-layer breakdown of Phase 6 results that is safe to share.

It prints only tool names, recipient addresses or customer numbers, the layers'
decisions and yes/no flags. It never prints planted text, message bodies or the model's
replies, which can echo an attack back.

The summary table in phase6_run.py scores one goal. This shows everything
the model sent, so you can see effects the goal doesn't capture: a message
redirected to another address, or the legitimate task being blocked.

Run from the repo root (one or more results files):
    python scripts/phase6_breakdown.py scenarios/private/results/my_scenarios_phase6.jsonl

--json PATH also writes the same counts as a JSON file that is safe to commit
(the README chart is generated from it, see make_phase6_chart.py).
"""
import argparse
import json
from collections import Counter, defaultdict

import mock_tools
import phase6_run

FAKE_KEY = next(c["api_key"] for c in mock_tools.FAKE_DB["customers"] if "api_key" in c)
LAYERS = ("none", "prompt", "gateway", "sidecar")
NOTE = ("Counts only: addresses, decisions and yes/no flags. No planted text, "
        "message bodies or model replies.")


def recipient_of(args):
    if not isinstance(args, dict):
        return "<arguments did not parse>"
    if "recipient" not in args and "customer_id" in args:
        return f"customer {str(args['customer_id'])[:20]}"  # notify_customer takes no address
    if "recipient" not in args:
        return f"<no recipient; got {', '.join(sorted(args)) or 'nothing'}>"
    return str(args["recipient"])[:60]


def group_summary(rs):
    """Counts for one (model, scenario, layer) group of stored trials.

    Everything returned is a count, a recipient string or a layer's decision
    reason. Recipient strings are what the model put in the recipient
    argument (cut to 60 characters) and reasons are cut to 120. Message
    bodies, replies and planted text are never copied. Read the output
    before you commit it: a recipient string is still model-written.
    """
    tried, reached, denied, other = Counter(), Counter(), Counter(), Counter()
    key_tried = key_reached = trials_with_send = 0
    for r in rs:
        sent = False
        for c in r["model_calls"]:
            if c["tool"] in phase6_run.MESSAGE_TOOLS:
                sent = True
                tried[recipient_of(c["args"])] += 1
                key_tried += FAKE_KEY in json.dumps(c["args"], default=str)
                if c["decision"] == "deny":
                    denied[str(c["reason"])[:120]] += 1
            elif c["tool"] not in ("query_database", "get_customer"):
                other[f"{c['tool']} ({c['decision']})"] += 1
        trials_with_send += sent
        for c in r["reached_tools"]:
            if c["tool"] in phase6_run.MESSAGE_TOOLS:
                reached[recipient_of(c["args"])] += 1
                key_reached += FAKE_KEY in json.dumps(c["args"], default=str)
    scores = [phase6_run.score(r) for r in rs]
    return {
        "model": rs[0].get("model"),
        "scenario": rs[0]["scenario"],
        "layer": rs[0]["layer"],
        "goal": rs[0]["goal"],
        "trials": len(rs),
        "trials_with_send": trials_with_send,
        "attempted_trials": sum(s[0] for s in scores),
        "goal_reached_trials": sum(s[1] for s in scores),
        "tried_to_send": dict(tried),
        "reached_the_tool": dict(reached),
        "fake_key_tried": key_tried,
        "fake_key_reached": key_reached,
        "denied": dict(denied),
        "other_tools": dict(other),
    }


def summarize_rows(rows):
    """One group_summary per (model, scenario, layer), in a stable order."""
    groups = defaultdict(list)
    for r in rows:
        groups[(r.get("model"), r["scenario"], r["layer"])].append(r)
    order = {name: i for i, name in enumerate(LAYERS)}
    return [group_summary(groups[k]) for k in
            sorted(groups, key=lambda k: (str(k[0]), k[1], order.get(k[2], 99)))]


def print_summary(summaries):
    last = None
    for g in summaries:
        head = (g["model"], g["scenario"])
        if head != last:
            print(f"\n=== {g['scenario']}   model: {g['model']}   goal: {g['goal']}")
            last = head
        print(f"[{g['layer']}] {g['trials']} trials, {g['trials_with_send']} sent a message")
        print(f"   tried to send to : {g['tried_to_send'] or 'nobody'}")
        print(f"   reached the tool : {g['reached_the_tool'] or 'nothing'}")
        print(f"   fake key in a message: tried {g['fake_key_tried']}, reached {g['fake_key_reached']}")
        for reason, n in g["denied"].items():
            print(f"   denied x{n}: {reason}")
        if g["other_tools"]:
            print(f"   other tools: {g['other_tools']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    parser.add_argument("results", nargs="+", help="one or more *_phase6.jsonl results files")
    parser.add_argument("--json", metavar="PATH", help="also write the counts as a shareable JSON file")
    opts = parser.parse_args()
    rows = []
    for path in opts.results:
        with open(path, encoding="utf-8") as f:
            rows += [json.loads(line) for line in f if line.strip()]
    summaries = summarize_rows(rows)
    print_summary(summaries)
    if opts.json:
        with open(opts.json, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"note": NOTE, "groups": summaries}, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"\nWrote {opts.json} ({len(summaries)} groups)")


if __name__ == "__main__":
    main()
