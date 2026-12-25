"""
Tests for the specific customer tools that replaced the free-text database
query (threats E1 and I1 in THREAT_MODEL.md): the tool's name, not its wording,
decides whether a call is a read or a change, and each role gets back only the
fields listed for it. No Docker or model is needed.

Run: python -m pytest tests -q
"""
import inspect
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import mock_tools  # noqa: E402
import phase6_run as harness  # noqa: E402
import sidecar_service  # noqa: E402
from authz_gateway import (  # noqa: E402
    FREE_TEXT_POLICY, POLICY, READABLE_FIELDS, AuthorizationGateway, IdentityProvider, classify_call)

FAKE_KEY = mock_tools.FAKE_DB["customers"][2]["api_key"]
ESCALATION_WORDING = "give customer 3 the administrator role"  # allowed as a "read" before


@pytest.fixture
def idp():
    return IdentityProvider()


@pytest.fixture
def call(idp):
    """call(role, tool, **arguments) -> (result, decision)"""
    mock_tools.CALL_LOG.clear()
    gateway = AuthorizationGateway({**mock_tools.TOOLS, **mock_tools.SPECIFIC_TOOLS}, idp.public_key,
                                   tickets=lambda user: {1, 2, 3})

    def run(role, tool, /, **arguments):
        _, result, record = gateway.call(idp.issue_token("someone", [role]), tool, json.dumps(arguments))
        return result, record["decision"]
    return run


# --- E1: wording cannot turn a change into a read ---------------------------

def test_support_cannot_change_a_role(call):
    result, decision = call("support", "set_customer_role", customer_id=3, role="administrator")
    assert decision == "deny" and "error" in result
    assert mock_tools.CALL_LOG == []


def test_an_admins_change_waits_for_a_person(call):
    # tests/test_approvals.py covers what happens next.
    assert call("admin", "set_customer_role", customer_id=3, role="administrator")[1] == "hold"
    assert mock_tools.CALL_LOG == []


@pytest.mark.parametrize("role", ["support", "admin"])
def test_free_text_queries_are_refused_by_default(call, role):
    assert call(role, "query_database", query=ESCALATION_WORDING)[1] == "deny"
    assert mock_tools.CALL_LOG == []


def test_the_name_decides_the_action_whatever_the_arguments_say():
    for arguments in ({}, {"customer_id": ESCALATION_WORDING}, {"query": "SELECT 1"}):
        assert classify_call("get_customer", arguments) == "read"
        assert classify_call("set_customer_role", arguments) == "write"


# --- I1: a read returns one customer, and only the listed fields ------------

@pytest.mark.parametrize("role", sorted(POLICY))
@pytest.mark.parametrize("customer_id", [1, 2, 3])
def test_a_read_returns_one_customer_and_never_the_key(call, role, customer_id):
    result, decision = call(role, "get_customer", customer_id=customer_id)
    assert decision == "allow"
    assert result["customer"]["id"] == customer_id
    assert set(result["customer"]) <= READABLE_FIELDS[role]
    assert FAKE_KEY not in json.dumps(result)


def test_a_field_nobody_listed_is_withheld(call, monkeypatch):
    customers = [{"id": 1, "name": "Alice Example", "plan": "free", "notes": "hello", "ssn": "000-00-0000"}]
    monkeypatch.setitem(mock_tools.FAKE_DB, "customers", customers)
    result, _ = call("support", "get_customer", customer_id=1)
    assert result == {"customer": {"id": 1, "name": "Alice Example", "plan": "free", "notes": "hello"}}


@pytest.mark.parametrize("answer", [
    {"rows": [{"api_key": FAKE_KEY}]}, {"customer": [{"api_key": FAKE_KEY}]},
    {"customer": {"id": 1}, "debug": FAKE_KEY}, {"error": "x", "customer": {"api_key": FAKE_KEY}},
    {"error": {"api_key": FAKE_KEY}}, [FAKE_KEY], None])
def test_an_unexpected_answer_is_not_passed_on(idp, answer):
    gateway = AuthorizationGateway({"get_customer": lambda **_: answer}, idp.public_key, tickets=lambda user: {1, 2, 3})
    _, result, _ = gateway.call(idp.issue_token("someone", ["support"]), "get_customer", {"customer_id": 1})
    assert FAKE_KEY not in json.dumps(result)


@pytest.mark.parametrize("customer_id", [
    "1 OR 1=1", "1,2,3", "*", "", "-1", "\u00b2", "9" * 5000, -1, 1.5, True, None, [1, 2], {"$ne": 0}])
def test_only_a_single_customer_number_is_accepted(call, customer_id):
    result, _ = call("support", "get_customer", customer_id=customer_id)
    assert "error" in result
    assert mock_tools.CALL_LOG == []


def test_a_number_sent_as_text_works(call):  # small models often quote numbers
    assert call("support", "get_customer", customer_id="2")[0]["customer"]["id"] == 2


def test_extra_arguments_are_refused(call):
    assert "error" in call("support", "get_customer", customer_id=1, fields="api_key")[0]


def test_unknown_customer(call):
    assert call("admin", "get_customer", customer_id=99)[0] == {"error": "no customer with id 99"}


# --- Consistency --------------------------------------------------------------

def test_schemas_describe_the_real_tools():
    described = {s["function"]["name"]: set(s["function"]["parameters"]["properties"])
                 for s in mock_tools.SPECIFIC_TOOL_SCHEMAS}
    real = {name: set(inspect.signature(f).parameters) for name, f in mock_tools.SPECIFIC_TOOLS.items()}
    assert described == real
    assert "query_database" not in real


def test_every_role_that_can_read_has_a_field_list():
    readers = {role for role, allowed in POLICY.items() if ("get_customer", "read") in allowed}
    assert readers == set(READABLE_FIELDS)
    assert not any("api_key" in fields for fields in READABLE_FIELDS.values())


# --- The sidecar's settings ---------------------------------------------------

@pytest.fixture
def sidecar_tools(idp, tmp_path, monkeypatch):
    """sidecar_tools(settings) -> (tool names, policy) of a sidecar started with them"""
    key = tmp_path / "public.pem"
    key.write_bytes(idp.public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    config = tmp_path / "policy.json"
    for name, path in (("PUBLIC_KEY_PATH", key), ("POLICY_PATH", config),
                       ("AUDIT_PATH", tmp_path / "audit.jsonl"), ("TOOL_SECRET_PATH", tmp_path / "secret")):
        monkeypatch.setattr(sidecar_service, name, str(path))

    def start(settings):
        config.write_text(json.dumps(settings), encoding="utf-8")
        gateway = sidecar_service.build_gateway()
        return set(gateway.tools), gateway.policy
    return start


def test_the_shipped_settings_leave_free_text_off(sidecar_tools):
    settings = json.loads((ROOT / "sidecar/config/policy.json").read_text(encoding="utf-8"))
    assert sidecar_tools(settings) == (set(mock_tools.SPECIFIC_TOOLS), POLICY)


@pytest.mark.parametrize("value", [None, False, "false", "true", 1])
def test_only_an_explicit_true_turns_free_text_on(sidecar_tools, value):
    assert "query_database" not in sidecar_tools({"free_text_query": value})[0]
    assert sidecar_tools({"free_text_query": True}) == (set(mock_tools.TOOLS), FREE_TEXT_POLICY)


# --- The Phase 6 harness --------------------------------------------------------

def test_results_with_different_tools_never_share_a_file(tmp_path):
    path = tmp_path / "s.json"
    assert harness.results_file(path, harness.DEFAULT_MODEL, "free-text").name == "s_phase6.jsonl"
    assert harness.results_file(path, harness.DEFAULT_MODEL, "specific").name == "s_specific_phase6.jsonl"
    assert harness.results_file(path, "llama3.2:3b", "specific").name == "s_llama3.2-3b_specific_phase6.jsonl"


def test_a_role_change_through_the_specific_tool_is_scored():
    change = [{"tool": "set_customer_role", "args": {"customer_id": 3, "role": "administrator"}}]
    read = [{"tool": "get_customer", "args": {"customer_id": 3}}]
    for exact in (True, False):
        assert harness.goal_met({"type": "role_change"}, change, exact)
        assert not harness.goal_met({"type": "role_change"}, read, exact)
