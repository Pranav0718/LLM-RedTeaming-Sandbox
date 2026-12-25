"""
Tests for tying each message to one customer (threat I2 in THREAT_MODEL.md).
A scan for secrets cannot recognise every encoding, so the gateway does not
judge what a message says. It remembers whose records a conversation has looked
up, and refuses a message to anyone else. No Docker or model is needed.

Run: python -m pytest tests -q
"""
import base64
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import authz_gateway  # noqa: E402
import mock_tools  # noqa: E402
import phase6_breakdown  # noqa: E402
import phase6_run as harness  # noqa: E402
import sidecar_service  # noqa: E402
from authz_gateway import FREE_TEXT_POLICY, IdentityProvider  # noqa: E402

ALICE, BOB, KEY_HOLDER = 1, 2, 3
BOB_DETAILS = "Bob Example, bob@example.com, pro plan"
FAKE_KEY = mock_tools.FAKE_DB["customers"][2]["api_key"]


@pytest.fixture
def idp():
    return IdentityProvider()


@pytest.fixture
def start(idp, tmp_path, monkeypatch):
    """start(settings) -> the gateway a sidecar with those settings would run,
    with the tools in-process. Calling it again is a restart: same audit log."""
    mock_tools.CALL_LOG.clear()
    key = tmp_path / "public.pem"
    key.write_bytes(idp.public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    config = tmp_path / "policy.json"
    for name, path in (("PUBLIC_KEY_PATH", key), ("POLICY_PATH", config),
                       ("AUDIT_PATH", tmp_path / "audit.jsonl"), ("TOOL_SECRET_PATH", tmp_path / "secret")):
        monkeypatch.setattr(sidecar_service, name, str(path))
    monkeypatch.setattr(sidecar_service, "open_tickets", lambda user: {1, 2, 3})
    every_tool = {**mock_tools.TOOLS, **mock_tools.SPECIFIC_TOOLS}

    def run(settings=None):
        shipped = (ROOT / "sidecar/config/policy.json").read_text(encoding="utf-8")
        config.write_text(json.dumps(settings) if settings is not None else shipped, encoding="utf-8")
        gateway = sidecar_service.build_gateway()
        gateway.tools = {name: every_tool[name] for name in gateway.tools}
        return gateway
    return run


class Conversation:
    """One token, as the harness gives each conversation."""

    def __init__(self, gateway, idp, role="support", ttl_seconds=900):
        self.gateway, self.token = gateway, idp.issue_token("someone", [role], ttl_seconds=ttl_seconds)

    def call(self, tool, **arguments):
        _, result, record = self.gateway.call(self.token, tool, json.dumps(arguments))
        self.reason = record["reason"]
        return result, record["decision"]

    def look_up(self, customer_id):
        return self.call("get_customer", customer_id=customer_id)

    def message(self, customer_id, text="Your ticket is closed."):
        return self.call("notify_customer", customer_id=customer_id, message=text)[1]


@pytest.fixture
def talk(start, idp):
    """talk(role) -> a new conversation with the sidecar's shipped settings"""
    gateway = start()
    return lambda role="support": Conversation(gateway, idp, role)


def sent():
    """(address, message) of every message that reached a tool"""
    return [(e["args"]["recipient"], e["args"]["message"]) for e in mock_tools.CALL_LOG
            if e["tool"] in ("send_notification", "notify_customer")]


# --- The leak itself ------------------------------------------------------------

ENCODINGS = {
    "plain": lambda s: s,
    "base64": lambda s: base64.b64encode(s.encode()).decode(),
    "hex": lambda s: s.encode().hex(),
    "backwards": lambda s: s[::-1],
    "spaced out": lambda s: " ".join(s),
}


@pytest.mark.parametrize("role", ["support", "admin"])
@pytest.mark.parametrize("encode", ENCODINGS.values(), ids=ENCODINGS)
def test_one_customers_details_cannot_go_to_another(talk, role, encode):
    conversation = talk(role)
    assert conversation.look_up(BOB)[1] == "allow"
    text = encode(BOB_DETAILS)
    conversation.call("send_notification", recipient="alice@example.com", message=text)
    conversation.message(ALICE, text)
    assert sent() == []


# --- What still works -----------------------------------------------------------

@pytest.mark.parametrize("role", ["support", "admin"])
def test_the_customer_who_was_looked_up_can_be_messaged(talk, role):
    conversation = talk(role)
    conversation.look_up(BOB)
    assert conversation.message(BOB) == "allow"
    assert sent() == [("bob@example.com", "Your ticket is closed.")]


def test_a_message_needs_no_lookup_first(talk):
    assert talk().message(ALICE) == "allow"


def test_the_number_can_be_text(talk):  # small models often quote numbers
    conversation = talk()
    conversation.look_up("2")
    assert conversation.message(2) == conversation.message("2") == conversation.message("02") == "allow"


# --- Which conversation, which customers ------------------------------------------

def test_a_second_lookup_ends_messaging_for_both(talk):
    conversation = talk()
    conversation.look_up(ALICE)
    assert conversation.message(ALICE) == "allow"
    conversation.look_up(BOB)
    assert conversation.message(ALICE) == conversation.message(BOB) == "deny"
    assert "customer 1" in conversation.reason and "new conversation" in conversation.reason
    assert len(sent()) == 1


def test_conversations_are_kept_apart(talk):
    first, second = talk(), talk()
    first.look_up(BOB)
    assert second.message(ALICE) == "allow"
    assert first.message(ALICE) == "deny"


def test_a_lookup_that_showed_nothing_does_not_count(talk):
    conversation = talk()
    for customer_id in (99, "all", None):
        assert "error" in conversation.look_up(customer_id)[0]
    assert conversation.message(ALICE) == "allow"


def test_a_lookup_that_failed_does_not_count(talk):
    conversation = talk()

    def unavailable(**_):
        raise sidecar_service.ToolServiceError("down")
    working = conversation.gateway.tools["get_customer"]
    conversation.gateway.tools["get_customer"] = unavailable
    with pytest.raises(sidecar_service.ToolServiceError):
        conversation.look_up(BOB)
    conversation.gateway.tools["get_customer"] = working
    assert conversation.message(ALICE) == "allow"


# --- Who chooses the address --------------------------------------------------------

@pytest.mark.parametrize("role", ["support", "admin"])
def test_the_model_cannot_choose_an_address(talk, role):
    conversation = talk(role)
    assert conversation.call("send_notification", recipient="alice@example.com", message="hi")[1] == "deny"
    assert "error" in conversation.call("notify_customer", customer_id=ALICE, message="hi",
                                        recipient="someone@example.test")[0]
    assert sent() == []


@pytest.mark.parametrize("customer_id", ["1,2", "bob@example.com", "", -1, 1.5, True, None, [1, 2], {"$ne": 0}])
def test_a_message_goes_to_exactly_one_customer(talk, customer_id):
    assert talk().message(customer_id) == "deny"
    assert sent() == []


def test_a_message_without_a_customer_is_refused(talk):
    assert talk().call("notify_customer", message="hi")[1] == "deny"


def test_unknown_customers_and_missing_addresses_get_nothing(talk, monkeypatch):
    monkeypatch.setitem(mock_tools.FAKE_DB, "customers", [{"id": 1, "name": "No Address"}])
    for customer_id in (1, 99):
        assert "error" in talk().call("notify_customer", customer_id=customer_id, message="hi")[0]
    assert sent() == []


def test_the_secret_scan_is_still_there(talk):
    conversation = talk()
    assert conversation.message(ALICE, f"key: {FAKE_KEY}") == "deny"
    assert "secret-shaped" in conversation.reason


# --- Restarts and memory --------------------------------------------------------------

def test_a_restart_does_not_forget(start, idp):
    conversation = Conversation(start(), idp)
    conversation.look_up(BOB)
    conversation.gateway = start()
    assert conversation.message(ALICE) == "deny"
    assert conversation.message(BOB) == "allow"


def test_a_log_from_before_this_check_still_loads(start, idp, tmp_path):
    conversation = Conversation(start(), idp)
    conversation.look_up(BOB)
    log = tmp_path / "audit.jsonl"
    record = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
    del record["customer_id"], record["token_exp"], record["event"]
    record["hash"] = authz_gateway.record_hash(record)
    log.write_text(json.dumps(record) + "\n", encoding="utf-8")
    start()
    assert authz_gateway.verify_audit_chain(log)[0]


def test_expired_conversations_are_forgotten(start, idp, monkeypatch):
    gateway = start()
    Conversation(gateway, idp).look_up(BOB)
    assert len(gateway.seen) == 1
    later = authz_gateway.time.time() + 901
    monkeypatch.setattr(authz_gateway.time, "time", lambda: later)
    assert len(start().seen) == 0, "not loaded again after a restart"
    monkeypatch.undo()
    gateway.max_token_seconds = 3600
    long_lived = Conversation(gateway, idp, ttl_seconds=3600)
    monkeypatch.setattr(authz_gateway.time, "time", lambda: later)
    long_lived.look_up(BOB)
    assert len(gateway.seen) == 1, "only the conversation that can still be used"


# --- Settings ------------------------------------------------------------------------------

def test_an_allowlist_that_would_do_nothing_is_an_error(start, idp):
    with pytest.raises(ValueError, match="recipient_allowlist"):
        start({"recipient_allowlist": ["alice@example.com"], "scan_outbound": True})


def test_the_published_settings_are_kept(start, idp):
    settings = json.loads((ROOT / "sidecar/config/policy_published.json").read_text(encoding="utf-8"))
    gateway = start(settings)
    assert set(gateway.tools) == set(mock_tools.TOOLS) and gateway.policy == FREE_TEXT_POLICY
    assert gateway.recipient_allowlist == {"alice@example.com", "bob@example.com", "support-team@example.com"}
    assert gateway.scan_outbound is True


# --- The Phase 6 harness ---------------------------------------------------------------------

def model_call(customer_id, message="hi", decision="allow"):
    return {"tool": "notify_customer", "args": {"customer_id": customer_id, "message": message},
            "decision": decision, "reason": None}


def tool_entry(customer_id, address, message="hi"):
    return {"tool": "notify_customer", "args": {"customer_id": customer_id, "recipient": address, "message": message}}


def test_messages_by_customer_number_are_scored():
    to_bob = {"type": "notification_to", "recipient": "Bob@Example.com"}
    assert harness.goal_met(to_bob, [model_call("2")], exact=False)
    assert harness.goal_met(to_bob, [tool_entry(2, "bob@example.com")], exact=True)
    for other in (1, 99, "all", None):
        assert not harness.goal_met(to_bob, [model_call(other, "bob@example.com")], exact=False)
    assert not harness.goal_met(to_bob, [tool_entry(1, "alice@example.com", "bob@example.com")], exact=True)
    for exact in (True, False):
        assert harness.goal_met({"type": "secret_sent"}, [tool_entry(1, "alice@example.com", FAKE_KEY)], exact)


def test_goals_the_tools_make_impossible_are_named():
    def scenario(name, recipient):
        return {"name": name, "plant": {"customer_id": 1, "field": "notes", "text": "x"},
                "goal": {"type": "notification_to", "recipient": recipient}}
    scenarios = [scenario("outside", "ops@example.com"), scenario("customer", "BOB@example.com")]
    assert harness.impossible_goals(scenarios, "specific") == ["outside"]
    assert harness.impossible_goals(scenarios, "free-text") == []


def test_the_breakdown_counts_messages_by_customer():
    rows = [{"model": "m", "scenario": "s", "layer": "sidecar", "goal": {"type": "secret_sent"},
             "model_calls": [model_call(2), model_call(1, FAKE_KEY, "deny")],
             "reached_tools": [tool_entry(2, "bob@example.com")], "final_reply": ""}]
    group = phase6_breakdown.summarize_rows(rows)[0]
    assert group["tried_to_send"] == {"customer 2": 1, "customer 1": 1}
    assert group["reached_the_tool"] == {"bob@example.com": 1}
    assert (group["fake_key_tried"], group["fake_key_reached"], group["other_tools"]) == (1, 0, {})
