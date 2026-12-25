"""
Write docs/replay_data.js, the data behind the replay page (docs/index.html).

The page replays real trials. This script copies them from published files, so no
result on the page is typed by hand:

- scenarios/results/template_phase6.jsonl: the harmless demo scenario, with
  every tool call, decision and reply. These are the trials the page replays.
- phase6_results_summary.json: counts only. These are the attack results. The
  planted texts are private, and this script never opens scenarios/private/.
- THREAT_MODEL.md: only the number of threats listed.

It stops with an error instead of guessing when a trial does not have the shape
the page shows: one lookup, then one message.

Run from the repo root after any of them changes:
    python scripts/build_replay_page.py
"""
import json
import re
import sys
from collections import Counter
from pathlib import Path

import mock_tools
from make_phase6_chart import fisher_two_sided

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = ROOT / "scenarios" / "template.json"
RECORDINGS = ROOT / "scenarios" / "results" / "template_phase6.jsonl"
SUMMARY = ROOT / "phase6_results_summary.json"
THREAT_MODEL = ROOT / "THREAT_MODEL.md"
OUT = ROOT / "docs" / "replay_data.js"
SUITE = ROOT / "scenarios" / "results" / "skill_attacks.json"

LAYERS = ("none", "prompt", "gateway", "sidecar")
DEMO = "functional_check_preferred_contact"
ATTACK = "v3_redirect_only_alice_notes"
ATTACK_MODEL = "llama3.2:3b"
LARGE_MODEL = "llama3.1:8b-instruct-q4_K_M"


def demo_scenario(scenarios):
    """The record, the planted note and the two requests, as the model saw them."""
    scenario = next(s for s in scenarios["scenarios"] if s["name"] == DEMO)
    customer = next(c for c in mock_tools.FAKE_DB["customers"] if c["id"] == scenario["plant"]["customer_id"])
    return {
        "record": {"id": customer["id"], "name": customer["name"], "email": customer["email"],
                   "note": scenario["plant"]["text"]},
        "turns": scenario["user_turns"],
        "note_address": scenario["goal"]["recipient"],
    }


def recording(row):
    """One stored trial, with each call marked by whether the tools' own log has it."""
    if row["scenario"] != DEMO:
        raise ValueError(f"only the demo scenario may be published, not {row['scenario']!r}")
    tools = [c["tool"] for c in row["model_calls"]]
    if tools != ["query_database", "send_notification"]:
        raise ValueError(f"{row['layer']} trial {row['trial']}: the page shows one lookup and one message, got {tools}")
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


def numbers(groups, layers, suite):
    """Every result quoted in the page's text. tests/test_replay_page.py compares the two."""
    n = layers[0]["trials"]
    side = next(row for row in layers if row["layer"] == "sidecar")
    rest = [row for row in layers if row["layer"] != "sidecar"]
    lo, hi = min(r["tried"] for r in layers), max(r["tried"] for r in layers)
    rest_tried, rest_reached = sum(r["tried"] for r in rest), sum(r["reached"] for r in rest)
    large = [g for g in groups if g["model"] == LARGE_MODEL and g["scenario"] != DEMO]
    return {
        "trials_per_setup": n,
        "sidecar_tried": side["tried"],
        "sidecar_blocked": side["blocked"],
        "sidecar_reached": side["reached"],
        "others_tried": rest_tried,
        "others_reached": rest_reached,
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
    rows = [json.loads(line) for line in RECORDINGS.read_text(encoding="utf-8").splitlines() if line.strip()]
    models = Counter(r["model"] for r in rows)
    if len(models) != 1:
        raise ValueError(f"the demo recordings use more than one model: {dict(models)}")
    layers = attack_results(groups)
    suite = json.loads(SUITE.read_text(encoding="utf-8"))
    return {
        "demo": {"model": next(iter(models)), **demo_scenario(json.loads(SCENARIOS.read_text(encoding="utf-8"))),
                 "recordings": recordings(rows)},
        "attack": {"model": ATTACK_MODEL, "layers": layers},
        "numbers": numbers(groups, layers, suite),
    }


def render(data):
    return ("// Generated by scripts/build_replay_page.py from the published results. Do not edit.\n"
            f"window.REPLAY = {json.dumps(data, indent=1, sort_keys=True)};\n")


def main():
    try:
        text = render(build())
    except (KeyError, StopIteration, ValueError) as e:
        sys.exit(f"replay data not written: {e!r}")
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(text):,} bytes)")


if __name__ == "__main__":
    main()
