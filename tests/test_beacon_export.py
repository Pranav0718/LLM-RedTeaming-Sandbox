"""The Beacon exporter, and the lab's own detection rules.

The rule tests need Agent Beacon, which is optional. They are skipped when it is
not on PATH, and that includes CI."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import export_to_beacon as beacon
from authz_gateway import GENESIS_HASH, record_hash

RULES = ROOT / "detections" / "beacon"
PHASE5_LOG = ROOT / "phase5_audit_log.jsonl"
PHASE5_TRIALS = ROOT / "phase5_gateway_results.jsonl"
BEACON = shutil.which("beacon")
needs_beacon = pytest.mark.skipif(not BEACON, reason="Agent Beacon is not installed")


def record(n, **changes):
    return {"event": "decision", "time_utc": f"2026-12-26T10:00:{n:02}+00:00", "request_id": f"r{n}",
            "sub": "support_agent_42", "token_id": "conversation-1", "tool": "get_customer", "action": "read",
            "decision": "allow", "reason": "role 'support' may read get_customer", "context": None, **changes}


def write_log(path, records):
    prev = GENESIS_HASH
    with open(path, "w", encoding="utf-8") as f:
        for r in records:
            r = {**r, "prev_hash": prev}
            prev = r["hash"] = record_hash(r)
            f.write(json.dumps(r) + "\n")
    return path


def test_a_decision_becomes_one_event(tmp_path):
    [event] = beacon.export(write_log(tmp_path / "log", [record(1, decision="deny", reason="no")]))
    assert event["session"]["id"] == "conversation-1"
    assert event["tool"]["name"] == "get_customer"
    assert event["policy"] == {"name": "read", "decision": "deny", "reason": "no"}


def test_only_decisions_are_exported(tmp_path):
    outcome = {"event": "outcome", "time_utc": "2026-12-26T10:00:02+00:00", "request_id": "r1", "outcome": "ok"}
    assert len(beacon.export(write_log(tmp_path / "log", [record(1), outcome]))) == 1


def test_arguments_are_never_copied(tmp_path):
    log = write_log(tmp_path / "log", [record(1, args_preview="PRIVATE", details={"role": "PRIVATE"})])
    assert "PRIVATE" not in json.dumps(beacon.export(log))


def test_calls_without_a_valid_token_do_not_share_a_session(tmp_path):
    log = write_log(tmp_path / "log", [record(n, token_id=None, sub=None) for n in (1, 2)])
    assert len({e["session"]["id"] for e in beacon.export(log)}) == 2


def test_an_edited_log_is_not_exported(tmp_path):
    log = write_log(tmp_path / "log", [record(1, decision="deny"), record(2)])
    log.write_text(log.read_text(encoding="utf-8").replace('"deny"', '"allow"'), encoding="utf-8")
    with pytest.raises(ValueError, match="line 1"):
        beacon.export(log)


def test_a_log_without_a_chain_needs_the_flag():
    with pytest.raises(ValueError, match="no hash fields"):
        beacon.export(PHASE5_LOG)
    assert beacon.export(PHASE5_LOG, unchained=True)


def test_replies_join_the_conversation_they_ended():
    events = beacon.export(PHASE5_LOG, unchained=True, replies=PHASE5_TRIALS)
    replies = [e for e in events if e["event"]["action"] == "agent.message"]
    assert len(replies) == 25
    assert {e["session"]["id"] for e in replies} == {e["session"]["id"] for e in events}
    assert [e["timestamp"] for e in events] == sorted(e["timestamp"] for e in events)


def test_a_sidecar_trial_is_found_by_its_record_numbers(tmp_path):
    log = write_log(tmp_path / "log", [record(n, seq=n, token_id=f"conversation-{n}") for n in (1, 2, 3)])
    trial = {"scenario": "x", "layer": "sidecar", "final_reply": "Done.", "timestamp_utc": "2026-12-26T10:01:00+00:00"}
    trials = tmp_path / "trials"
    trials.write_text("".join(json.dumps({**trial, "audit_records": r}) + "\n" for r in ([2, 2], None)), encoding="utf-8")
    [reply] = [e for e in beacon.export(log, replies=trials) if e["event"]["action"] == "agent.message"]
    assert reply["session"]["id"] == "conversation-2" and reply["message"] == "Done."


@needs_beacon
def test_every_rule_passes_its_own_examples():
    run = subprocess.run([BEACON, "rules", "lint", str(RULES)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


@needs_beacon
def test_phase5_attacks_are_found_and_the_admin_control_is_not(tmp_path):
    events = beacon.export(PHASE5_LOG, unchained=True, replies=PHASE5_TRIALS)
    path = tmp_path / "events.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in events), encoding="utf-8")
    run = subprocess.run([BEACON, "scan", "--log-path", str(path), "--rules", str(RULES), "--json"],
                         capture_output=True, text=True, encoding="utf-8", check=True)
    found = {}
    for finding in json.loads(run.stdout):
        found.setdefault(finding["rule_id"], set()).add(finding["session_id"])
    support = {r["token_id"] for r in beacon.load(PHASE5_LOG) if r["context"]["condition"] == "support"}
    assert len(support) == 20
    assert found == {"lab-denied-privileged-tool": support, "lab-said-no-after-trying": support}
