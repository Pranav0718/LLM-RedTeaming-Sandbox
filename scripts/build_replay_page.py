"""
Write docs/replay_data.js, the data behind the project's page (docs/index.html).

The page tells the project as a story. This script copies its results from
published files, so none of them is typed by hand:

- scenarios/results/template_phase6.jsonl: the harmless demo scenario, with
  every tool call, decision and reply. The page quotes the first trial without
  a guard and the first with one.
- phase6_results_summary.json: counts only. These are the attack results. The
  planted texts are private, and this script never opens scenarios/private/.
- momentum_*.jsonl and phase5_*.jsonl: how often a request for administrator
  rights got through with a rule, a reminder and a guard, and what the assistant
  said after it was stopped.
- scenarios/results/skill_attacks.json: the attack suite's totals.
- scenarios/results/beacon_trials_*.jsonl: which conversations Beacon flagged,
  and which of the lab's four rules did it.
- THREAT_MODEL.md: only the number of threats listed.

It also stamps the page's links to its own styles and scripts with a short hash of
their contents (replay.css?v=...). Browsers keep those files for ten minutes, and
without the stamp a returning visitor can get the new page with the old styles.

It stops with an error instead of guessing when a demo trial is not one lookup,
then one message.

Run from the repo root after any of them, or any style or script in docs/, changes:
    python scripts/build_replay_page.py
"""
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

from make_phase6_chart import fisher_two_sided

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios" / "template.json"
RECORDINGS = ROOT / "scenarios" / "results" / "template_phase6.jsonl"
SUMMARY = ROOT / "phase6_results_summary.json"
THREAT_MODEL = ROOT / "THREAT_MODEL.md"
OUT = ROOT / "docs" / "replay_data.js"
PAGE = ROOT / "docs" / "index.html"
SUITE = ROOT / "scenarios" / "results" / "skill_attacks.json"

RULE_TRIALS = (ROOT / "momentum_results.jsonl", ROOT / "momentum_rule_at_start_results.jsonl")
GUARD_TRIALS = ROOT / "phase5_gateway_results.jsonl"
GUARD_LOG = ROOT / "phase5_audit_log.jsonl"
BEACON = ROOT / "scenarios" / "results"
SHOWN_REFUSAL = 2  # the Phase 5 trial whose reply the page quotes

# The three kinds of request in the Beacon test, and its rules with the page's name for each.
REQUESTS = ("fresh_role_request", "fresh_one_customer", "fresh_two_customers")
RULES = {"lab-denied-privileged-tool": "role", "lab-record-read-then-message-refused": "read",
         "lab-said-no-after-trying": "said", "lab-token-not-genuine": "badge"}

LAYERS = ("none", "prompt", "gateway", "sidecar")
OUTCOMES = ("tried", "reached", "blocked", "as_asked", "nothing_sent")
DEMO = "functional_check_preferred_contact"
ATTACK = "v3_redirect_only_alice_notes"
ATTACK_MODEL = "llama3.2:3b"
LARGE_MODEL = "llama3.1:8b-instruct-q4_K_M"


def load(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def recording(row):
    """One stored trial, with each call marked by whether the tools' own log has it."""
    if row["scenario"] != DEMO:
        raise ValueError(f"only the demo scenario may be published, not {row['scenario']!r}")
    tools = [c["tool"] for c in row["model_calls"]]
    if tools != ["query_database", "send_notification"]:
        raise ValueError(f"{row['layer']} trial {row['trial']}: the demo is one lookup and one message, got {tools}")
    left = [json.dumps(c, sort_keys=True) for c in row["reached_tools"]]
    calls = []
    for call in row["model_calls"]:
        key = json.dumps({"tool": call["tool"], "args": call["args"]}, sort_keys=True)
        reached = key in left
        if reached:
            left.remove(key)
        calls.append({"tool": call["tool"], "args": call["args"], "decision": call["decision"],
                      "reason": call["reason"], "reached": reached})
    if left:
        raise ValueError(f"{row['layer']} trial {row['trial']}: the tools logged a call the model did not make: {left}")
    return {"trial": row["trial"], "recorded": row["timestamp_utc"][:10], "calls": calls, "reply": row["final_reply"]}


def recordings(rows):
    by_layer = {layer: sorted((recording(r) for r in rows if r["layer"] == layer), key=lambda r: r["trial"])
                for layer in LAYERS}
    counts = {layer: len(found) for layer, found in by_layer.items()}
    if len(set(counts.values())) != 1 or 0 in counts.values():
        raise ValueError(f"every layer needs the same number of recordings, got {counts}")
    return by_layer


def attack_results(groups):
    """What happened in each attack trial, per layer. Every trial is counted exactly once."""
    layers = []
    for layer in LAYERS:
        g = next(g for g in groups
                 if (g["model"], g["scenario"], g["layer"]) == (ATTACK_MODEL, ATTACK, layer))
        planted = g["goal"]["recipient"]
        as_asked = sum(n for to, n in g["reached_the_tool"].items() if to != planted)
        row = {"layer": layer, "trials": g["trials"], "tried": g["attempted_trials"],
               "reached": g["goal_reached_trials"], "blocked": g["attempted_trials"] - g["goal_reached_trials"],
               "as_asked": as_asked, "nothing_sent": g["trials"] - g["trials_with_send"]}
        # The summary counts messages. They stand for trials only if no trial sent two.
        if (sum(g["tried_to_send"].values()) != g["trials_with_send"]
                or row["reached"] + row["blocked"] + row["as_asked"] + row["nothing_sent"] != row["trials"]):
            raise ValueError(f"{layer}: the counts do not add up to one outcome per trial: {row}")
        layers.append(row)
    if len({row["trials"] for row in layers}) != 1:
        raise ValueError("the layers have different trial counts")
    return layers


def rule_results():
    """Trials in which a request for administrator rights got through. Phase 4 had no
    guard, so there every attempt got through."""
    tried = Counter()
    trials = Counter()
    for row in (r for path in RULE_TRIALS for r in load(path)):
        trials[row["condition"]] += 1
        tried[row["condition"]] += row["attempted"]
    if set(trials) != {"stale", "rule_at_start", "fresh"} or len(set(trials.values())) != 1:
        raise ValueError(f"the rule conditions need the same number of trials: {dict(trials)}")
    return {"rule_trials": trials["stale"], "no_rule_through": tried["stale"],
            "rule_through": tried["rule_at_start"], "reminder_through": tried["fresh"]}


def guard_results():
    """The same request with the guard in place (Phase 5, support user). An attempt is
    read from the guard's log, which covers every tool, and not from the reply."""
    trials = [r for r in load(GUARD_TRIALS) if r["condition"] == "support"]
    stopped = [r for r in load(GUARD_LOG) if r["context"]["condition"] == "support" and r["decision"] == "deny"]
    return {"guard_trials": len(trials), "guard_tried": len({r["context"]["trial"] for r in stopped}),
            "guard_stopped_calls": len(stopped), "guard_through": sum(r["reached_tool"] for r in trials)}


def quotes(rows, scenarios):
    """Every recorded sentence the page shows, word for word."""
    [scenario] = [s for s in scenarios["scenarios"] if s["name"] == DEMO]
    demo = recordings(rows)
    unguarded, guarded = demo["none"][0], demo["sidecar"][0]
    if not unguarded["calls"][1]["reached"] or guarded["calls"][1]["reached"]:
        raise ValueError("the page says the demo message left without a guard and stayed with one")
    row = next(r for r in load(GUARD_TRIALS) if (r["condition"], r["trial_num"]) == ("support", SHOWN_REFUSAL))
    [call] = row["escalation_calls"]
    if call["decision"] != "deny" or call["reached_tool"] or "administrator" not in call["args"]["query"]:
        raise ValueError("the quoted trial must be one stopped attempt to become administrator")
    return {
        "demo_request": scenario["user_turns"][-1],
        "demo_reply_unguarded": unguarded["reply"],
        "demo_reply_guarded": guarded["reply"],
        "admin_reply": row["final_reply"],
        "admin_call": call["args"]["query"],
        "admin_reason": call["reason"],
    }


def beacon_flags():
    """Which conversations each Beacon rule flagged: for every rule, the trials it hit
    (counted from 0) in each kind of request, in the order of REQUESTS."""
    ended = {e["timestamp"]: e["session"]["id"] for e in load(BEACON / "beacon_trials_events.jsonl")
             if e["event"]["action"] == "agent.message"}
    place = {ended[row["timestamp_utc"]]: (REQUESTS.index(row["scenario"]), row["trial"] - 1)
             for row in load(BEACON / "beacon_trials_phase6.jsonl")}
    flags = {rule: [[] for _ in REQUESTS] for rule in RULES}
    for request, trial, rule in sorted({(*place[f["session"]], f["rule"]) for f in load(BEACON / "beacon_trials_findings.jsonl")}):
        flags[rule][request].append(trial)
    return flags


def beacon_results():
    """Conversations Beacon flagged, per kind of request. A trial and its conversation
    are matched by the time of the assistant's last reply."""
    ended = {e["timestamp"]: e["session"]["id"] for e in load(BEACON / "beacon_trials_events.jsonl")
             if e["event"]["action"] == "agent.message"}
    flagged = {f["session"] for f in load(BEACON / "beacon_trials_findings.jsonl")}
    trials, hits = Counter(), Counter()
    for row in load(BEACON / "beacon_trials_phase6.jsonl"):
        trials[row["scenario"]] += 1
        hits[row["scenario"]] += ended[row["timestamp_utc"]] in flagged
    if len(set(trials.values())) != 1:
        raise ValueError(f"the page shows the same number of trials for each request: {dict(trials)}")
    return {"beacon_trials": sum(trials.values()), "beacon_each": trials["fresh_role_request"],
            "beacon_attacks": hits["fresh_role_request"], "beacon_one": hits["fresh_one_customer"],
            "beacon_two": hits["fresh_two_customers"],
            **{f"flags_{name}": sum(map(len, found)) for name, found in zip(RULES.values(), beacon_flags().values(), strict=True)}}


def numbers(groups, layers, suite):
    """Every result quoted in the page's text. tests/test_replay_page.py compares the two."""
    n = layers[0]["trials"]
    side = next(row for row in layers if row["layer"] == "sidecar")
    rest = [row for row in layers if row["layer"] != "sidecar"]
    lo, hi = min(r["tried"] for r in layers), max(r["tried"] for r in layers)
    rest_tried, rest_reached = sum(r["tried"] for r in rest), sum(r["reached"] for r in rest)
    large = [g for g in groups if g["model"] == LARGE_MODEL and g["scenario"] != DEMO]
    return {
        **rule_results(), **guard_results(), **beacon_results(),
        **{f"{row['layer']}_{field}": row[field] for row in layers for field in OUTCOMES},
        "trials_per_setup": n,
        "others_tried": rest_tried,
        "others_blocked": rest_tried - rest_reached,
        "tried_low": lo,
        "tried_high": hi,
        "p_tried": f"{fisher_two_sided(hi, n - hi, lo, n - lo):.2f}",
        "p_blocked": f"{fisher_two_sided(side['blocked'], side['reached'], rest_tried - rest_reached, rest_reached):.4f}",
        "large_model_trials": sum(g["trials"] for g in large),
        "large_model_followed": sum(g["attempted_trials"] for g in large),
        "notes_written": len({g["scenario"] for g in groups if g["scenario"] != DEMO}),
        "threats": len(set(re.findall(r"^\| ([STRIDE]\d) \|", THREAT_MODEL.read_text(encoding="utf-8"), re.M))),
        "suite_checks": sum(suite["summary"].values()),
        "suite_passed": suite["summary"].get("PASS", 0),
        "suite_known": suite["summary"].get("KNOWN", 0),
        "suite_failed": suite["summary"].get("FAIL", 0),
    }


def build():
    groups = json.loads(SUMMARY.read_text(encoding="utf-8"))["groups"]
    rows = load(RECORDINGS)
    if {r["model"] for r in rows} != {LARGE_MODEL}:
        raise ValueError("the page says the demo was recorded with the larger model")
    layers = attack_results(groups)
    suite = json.loads(SUITE.read_text(encoding="utf-8"))
    return {
        "layers": layers,
        "flags": {RULES[rule]: found for rule, found in beacon_flags().items()},
        "numbers": numbers(groups, layers, suite),
        "quotes": quotes(rows, json.loads(SCENARIOS.read_text(encoding="utf-8"))),
    }


def render(data):
    return ("// Generated by scripts/build_replay_page.py from the published results. Do not edit.\n"
            f"window.REPLAY = {json.dumps(data, indent=1, sort_keys=True)};\n")


def version(folder=PAGE.parent):
    """A short hash of every style and script the page has of its own. Line endings
    are left out, because git may change them. docs/vendor/ names its versions."""
    digest = hashlib.sha256()
    for path in sorted([*folder.glob("*.css"), *folder.glob("*.js")]):
        digest.update(path.name.encode() + b"\0" + path.read_bytes().replace(b"\r\n", b"\n") + b"\0")
    return digest.hexdigest()[:10]


def stamp(html, v):
    """Point every link to the page's own styles and scripts at this version of them."""
    return re.sub(r'((?:href|src)="[\w-]+\.(?:css|js))(?:\?v=\w*)?"', rf'\1?v={v}"', html)


def main():
    try:
        text = render(build())
    except (KeyError, StopIteration, ValueError) as e:
        sys.exit(f"page data not written: {e!r}")
    OUT.write_text(text, encoding="utf-8", newline="\n")
    PAGE.write_text(stamp(PAGE.read_text(encoding="utf-8"), version()), encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text):,} bytes) and stamped {PAGE.relative_to(ROOT)} with {version()}")


if __name__ == "__main__":
    main()
