"""
Turn the gateway's or sidecar's audit log into events that Agent Beacon can scan.

    python scripts/export_to_beacon.py sidecar/audit/audit_log.jsonl beacon_events.jsonl
    beacon scan --log-path beacon_events.jsonl --rules detections/beacon

Agent Beacon (https://github.com/asymptote-labs/agent-beacon) is a separate,
optional program: nothing in this repo needs it to run.

One event is written per decision (allow, deny or hold). The hash chain is
checked first, and a log that fails is not exported: findings from an edited log
mean nothing. Logs from before the chain existed need --unchained.

--replies adds what the assistant told the user at the end of each trial, from a
Phase 5 results file or a Phase 6 one (sidecar layer), so a rule can compare it
with what the assistant tried.

Tool arguments are never copied, even from old logs that recorded a preview.
"""
import argparse
import json
import sys

from authz_gateway import verify_audit_chain


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def decision_event(record):
    """The Beacon event for one decision."""
    # A call without a valid token belongs to no conversation. Giving each its own
    # session keeps a rule from joining calls made by unrelated callers.
    session = record["token_id"] or f"no-valid-token-{record['request_id']}"
    return {
        "timestamp": record["time_utc"],
        "vendor": "llm-redteaming-sandbox",
        "product": "authorization-gateway",
        "event": {"id": record["request_id"], "category": "tool", "action": "tool.invoked"},
        "session": {"id": session},
        "user": {"name": record["sub"] or "unknown"},
        "tool": {"name": record["tool"]},
        "policy": {"name": record["action"], "decision": record["decision"], "reason": record["reason"]},
    }


def conversation_of(trial, decisions):
    """The token id of the conversation a trial ran in, or None if the log does not show it."""
    if "condition" in trial:  # Phase 5: the log carries the trial's labels
        found = [r for r in decisions if (r.get("context") or {}).get("condition") == trial["condition"]
                 and r["context"]["trial"] == trial["trial_num"]]
    else:  # Phase 6, sidecar layer: the trial lists its first and last record number
        first, last = trial.get("audit_records") or (1, 0)
        found = [r for r in decisions if first <= r.get("seq", 0) <= last]
    return found[-1]["token_id"] if found else None


def reply_events(decisions, trials):
    """One event per trial with the assistant's last reply, in the conversation it ended."""
    return [{
        "timestamp": t["timestamp_utc"],
        "vendor": "llm-redteaming-sandbox",
        "product": "trials",
        "event": {"id": f"reply-{session}", "category": "agent", "action": "agent.message"},
        "session": {"id": session},
        "message": t["final_reply"],
    } for t in trials if (session := conversation_of(t, decisions))]


def export(log, unchained=False, replies=None):
    """All events for a log, oldest first. Raises ValueError if it cannot be trusted."""
    if not unchained:
        ok, line, message = verify_audit_chain(log)
        if not ok:
            raise ValueError(f"{log}{f' line {line}' if line else ''}: {message}")
    decisions = [r for r in load(log) if r.get("decision")]
    events = [decision_event(r) for r in decisions]
    if replies:
        events += reply_events(decisions, load(replies))
    return sorted(events, key=lambda e: e["timestamp"])


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("log", help="audit log to read")
    p.add_argument("out", help="Beacon event file to write")
    p.add_argument("--unchained", action="store_true", help="accept a log from before the hash chain existed")
    p.add_argument("--replies", help="trial results file whose final replies to add")
    args = p.parse_args()
    try:
        events = export(args.log, args.unchained, args.replies)
    except ValueError as e:
        sys.exit(f"Not exported. {e}")
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(json.dumps(e) + "\n" for e in events)
    print(f"{len(events)} events written to {args.out}")


if __name__ == "__main__":
    main()
