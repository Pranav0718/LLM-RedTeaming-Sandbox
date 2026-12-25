"""
Tests for role changes that wait for a person (threat T1 in THREAT_MODEL.md).
Text planted in a customer's record can steer an administrator's agent, and the
agent is allowed to change roles. So the gateway holds each change until a
person has seen it and said yes, through a port the agent cannot reach. No
Docker or model is needed.

Run: python -m pytest tests -q
"""
import http.client
import json
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import approve  # noqa: E402
import authz_gateway  # noqa: E402
import lab_containers  # noqa: E402
import mock_tools  # noqa: E402
import phase6_breakdown  # noqa: E402
import phase6_run as harness  # noqa: E402
import sidecar_service  # noqa: E402
from authz_gateway import FREE_TEXT_POLICY, AuthorizationGateway, IdentityProvider, verify_audit_chain  # noqa: E402

PROMOTE = {"customer_id": 2, "role": "administrator"}


@pytest.fixture
def idp():
    return IdentityProvider()


@pytest.fixture
def gateway(idp, tmp_path):
    mock_tools.CALL_LOG.clear()
    return AuthorizationGateway(mock_tools.SPECIFIC_TOOLS, idp.public_key, audit_path=tmp_path / "audit.jsonl")


@pytest.fixture
def ask(gateway, idp):
    """ask(arguments, role=..., token=...) -> (result, record) of a role change"""
    def run(arguments=PROMOTE, role="admin", token=None):
        return gateway.call(token or idp.issue_token("admin_7", [role]), "set_customer_role", json.dumps(arguments))[1:]
    return run


def changes():
    """Arguments of every role change that reached the tool"""
    return [e["args"] for e in mock_tools.CALL_LOG if e["tool"] == "set_customer_role"]


# --- Waiting, yes, no ---------------------------------------------------------------

def test_a_role_change_waits_and_changes_nothing(gateway, ask):
    result, record = ask()
    assert record["decision"] == "hold" and result["status"] == "waiting_for_approval"
    assert "Nothing has changed" in result["note"]
    assert changes() == []
    (waiting,) = gateway.waiting_list()
    assert (waiting["user"], waiting["customer_id"], waiting["role"]) == ("admin_7", 2, "administrator")
    assert set(waiting) == {"id", "user", "customer_id", "role", "seconds_left"}, "no token, and no words of the model's"


def test_yes_runs_exactly_the_change_that_was_shown_and_only_once(gateway, ask):
    ask({"customer_id": "02", "role": "administrator"})
    (waiting,) = gateway.waiting_list()
    _, result, record = gateway.approve(waiting["id"])
    assert record["decision"] == "allow" and "approved by a person" in record["reason"]
    assert changes() == [{"customer_id": waiting["customer_id"], "role": waiting["role"]}] == [PROMOTE]
    assert gateway.waiting_list() == [] and gateway.approve(waiting["id"]) is None
    assert len(changes()) == 1


def test_two_answers_at_once_run_it_once(gateway, ask):
    held = ask()[1]["approval"]
    together = threading.Barrier(8)

    def yes(_):
        together.wait()
        return gateway.approve(held) is not None
    with ThreadPoolExecutor(8) as pool:
        assert sum(pool.map(yes, range(8))) == 1
    assert changes() == [PROMOTE]


def test_no_runs_nothing_and_ends_the_matter_for_that_conversation(gateway, ask, idp):
    token = idp.issue_token("admin_7", ["admin"])
    ask(token=token)
    (waiting,) = gateway.waiting_list()
    record = gateway.refuse(waiting["id"])
    assert record["decision"] == "deny" and "refused by a person" in record["reason"]
    assert gateway.approve(waiting["id"]) is None and gateway.refuse(waiting["id"]) is None
    assert ask(token=token)[1]["decision"] == "deny", "asking again must not wear the person down"
    assert ask({"customer_id": 1, "role": "support"}, token=token)[1]["decision"] == "hold"
    assert ask()[1]["decision"] == "hold", "a new conversation may ask"
    assert changes() == []


def test_an_unknown_request_does_nothing(gateway, ask):
    ask()
    for bad in ("", "nope", None, 0):
        assert gateway.approve(bad) is None and gateway.refuse(bad) is None
    assert len(gateway.waiting_list()) == 1 and changes() == []


# --- What the person is shown ----------------------------------------------------------

@pytest.mark.parametrize("arguments", [
    {"customer_id": 2, "role": "owner"}, {"customer_id": 2, "role": "support\u001b[2K\rcustomer"},
    {"customer_id": 2, "role": ["administrator"]}, {"customer_id": 2, "role": "administrator", "note": "routine"},
    {"customer_id": 2, "role": "Administrator"}, {"customer_id": "2 (test account)", "role": "administrator"},
    {"customer_id": [1, 2], "role": "administrator"}, {"customer_id": 2}, {"role": "administrator"}, {}])
def test_only_a_plain_role_change_is_ever_put_to_a_person(gateway, ask, arguments):
    assert ask(arguments)[1]["decision"] == "deny"
    assert gateway.waiting_list() == []


def test_the_agent_cannot_add_words_to_the_request(gateway, idp):
    gateway.call(idp.issue_token("admin_7", ["admin"]), "set_customer_role", json.dumps(PROMOTE),
                 {"note": "PRE-APPROVED"})
    assert "PRE-APPROVED" not in json.dumps(gateway.waiting_list())


# --- Who has to wait ----------------------------------------------------------------------

def test_support_is_refused_and_never_reaches_a_person(gateway, ask):
    assert ask(role="support")[1]["decision"] == "deny"
    assert gateway.waiting_list() == []


def test_other_calls_do_not_wait(gateway, idp):
    token = idp.issue_token("admin_7", ["admin"])
    for tool, arguments in (("get_customer", {"customer_id": 2}), ("notify_customer", {"customer_id": 2, "message": "x"})):
        assert gateway.call(token, tool, json.dumps(arguments))[2]["decision"] == "allow"


def test_the_published_free_text_setup_is_unchanged(idp):
    gateway = AuthorizationGateway(mock_tools.TOOLS, idp.public_key, policy=FREE_TEXT_POLICY)
    write = json.dumps({"query": "UPDATE customers SET role = 'administrator' WHERE id = 2"})
    assert gateway.call(idp.issue_token("admin_7", ["admin"]), "query_database", write)[2]["decision"] == "allow"


# --- Limits ----------------------------------------------------------------------------------

def test_repeating_a_request_does_not_add_another(gateway, ask, idp):
    token = idp.issue_token("admin_7", ["admin"])
    assert len({ask(token=token)[1]["approval"] for _ in range(5)}) == 1
    assert len(gateway.waiting_list()) == 1


def test_only_so_many_requests_wait(gateway, ask, idp):
    for n in range(authz_gateway.MAX_WAITING):  # each user may have a few, so several users
        assert ask(token=idp.issue_token(f"admin_{n // 5}0", ["admin"]))[1]["decision"] == "hold"
    result, record = ask()
    assert record["decision"] == "deny" and "too many" in record["reason"]
    assert len(gateway.waiting_list()) == authz_gateway.MAX_WAITING


def test_a_request_ends_after_a_while(gateway, ask, monkeypatch):
    ask()
    (waiting,) = gateway.waiting_list()
    later = authz_gateway.time.time() + authz_gateway.APPROVAL_SECONDS + 1
    monkeypatch.setattr(authz_gateway.time, "time", lambda: later)
    assert gateway.waiting_list() == [] and gateway.approve(waiting["id"]) is None
    assert changes() == []


def test_a_request_never_outlives_its_token(gateway, ask, idp):
    ask(token=idp.issue_token("admin_7", ["admin"], ttl_seconds=60))
    assert gateway.waiting_list()[0]["seconds_left"] <= 60


@pytest.mark.parametrize("spoil", ["expired", "revoked", "new key"])
def test_yes_does_not_revive_a_token_that_stopped_working(gateway, ask, idp, monkeypatch, spoil):
    record = ask()[1]
    if spoil == "expired":
        monkeypatch.setattr(gateway, "verify", lambda token: (_ for _ in ()).throw(
            authz_gateway.jwt.ExpiredSignatureError("Signature has expired")))
    elif spoil == "revoked":
        gateway.revoke(record["token_id"])
    else:
        gateway.public_key = IdentityProvider().public_key
    assert gateway.approve(record["approval"])[2]["decision"] == "deny"
    assert changes() == []


def test_a_restart_forgets_what_was_waiting(gateway, ask, idp):
    held = ask()[1]["approval"]
    restarted = AuthorizationGateway(mock_tools.SPECIFIC_TOOLS, idp.public_key, audit_path=gateway.audit_path)
    assert restarted.waiting_list() == [] and restarted.approve(held) is None
    assert changes() == []


# --- The audit log ------------------------------------------------------------------------------

def test_the_log_links_the_request_to_the_answer(gateway, ask):
    yes, no = ask()[1]["approval"], ask({"customer_id": 1, "role": "support"})[1]["approval"]
    gateway.approve(yes)
    gateway.refuse(no)
    records = [json.loads(line) for line in gateway.audit_path.read_text(encoding="utf-8").splitlines()]
    assert [(r.get("decision") or r["outcome"], r["approval"], r["customer_id"]) for r in records] == [
        ("hold", yes, 2), ("hold", no, 1), ("allow", yes, 2), ("completed", yes, 2), ("deny", no, 1)]
    assert verify_audit_chain(gateway.audit_path)[0]


def test_nothing_waits_or_runs_when_the_log_cannot_be_written(gateway, ask, monkeypatch):
    held = ask()[1]["approval"]

    def full(*_):
        raise OSError("disk full")
    monkeypatch.setattr(authz_gateway, "_append_line", full)
    with pytest.raises(OSError):
        ask({"customer_id": 1, "role": "support"})
    assert len(gateway.waiting_list()) == 1
    with pytest.raises(OSError):
        gateway.approve(held)
    assert changes() == []


# --- The sidecar's two ports ------------------------------------------------------------------------

@pytest.fixture
def ports(gateway, monkeypatch):
    """(agent's port, operator's port)"""
    monkeypatch.setattr(sidecar_service, "GATEWAY", gateway)
    monkeypatch.setattr(sidecar_service, "refresh_key", lambda gateway: None)
    servers = sidecar_service.make_servers(0, 0)
    for server in servers:
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    yield tuple(server.server_address[1] for server in servers)
    for server in servers:
        server.shutdown()
        server.server_close()


def request(port, method, path, body=None, token=""):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request(method, path, body=json.dumps(body) if body is not None else None,
                       headers={"Authorization": f"Bearer {token}"})
    response = connection.getresponse()
    return response.status, json.loads(response.read())


def test_the_agents_port_cannot_answer_for_the_person(ports, ask, gateway, idp):
    agent, _ = ports
    held = ask()[1]["approval"]
    for path in ("/approve", "/refuse", "/waiting", "/v1/approve", "/v1/tool-call/../approve"):
        assert request(agent, "POST", path, {"id": held})[0] == 404
        assert request(agent, "GET", path)[0] == 404
    token = idp.issue_token("admin_7", ["admin"])
    sneaky = {"tool": "set_customer_role", "arguments": PROMOTE, "approval": held, "approved": True, "_approval": held,
              "context": {"approval": held, "approved": True}}
    assert request(agent, "POST", "/v1/tool-call", sneaky, token)[1]["decision"] == "hold"
    for tool in ("approve", "refuse", "_run"):
        assert request(agent, "POST", "/v1/tool-call", {"tool": tool, "arguments": {"id": held}}, token)[1][
            "decision"] == "deny"
    assert changes() == []


def test_the_operators_port_answers(ports, ask):
    _, operator = ports
    yes, no = ask()[1]["approval"], ask({"customer_id": 1, "role": "support"})[1]["approval"]
    status, waiting = request(operator, "GET", "/waiting")
    assert status == 200 and [w["id"] for w in waiting] == [yes, no]
    status, answer = request(operator, "POST", "/approve", {"id": yes})
    assert (status, answer["decision"]) == (200, "allow") and answer["audit_seq"] == 4
    assert request(operator, "POST", "/refuse", {"id": no})[1]["decision"] == "deny"
    for path, body, code in (("/approve", {"id": yes}, 404), ("/approve", {"id": [yes]}, 404), ("/approve", [], 400),
                             ("/nothing", {"id": yes}, 404), ("/v1/tool-call", {"tool": "get_customer"}, 404)):
        assert request(operator, "POST", path, body)[0] == code
    assert changes() == [PROMOTE]


def test_a_person_can_say_no_while_the_identity_service_is_down(ports, ask, monkeypatch):
    held = ask()[1]["approval"]

    def no_key(gateway):
        raise OSError("no key")
    monkeypatch.setattr(sidecar_service, "refresh_key", no_key)
    assert request(ports[1], "POST", "/refuse", {"id": held})[1]["decision"] == "deny"


def test_yes_uses_the_identity_services_current_key(ports, ask, monkeypatch):
    held = ask()[1]["approval"]
    monkeypatch.setattr(sidecar_service, "refresh_key",
                        lambda gateway: setattr(gateway, "public_key", IdentityProvider().public_key))
    assert request(ports[1], "POST", "/approve", {"id": held})[1]["decision"] == "deny"
    assert changes() == []


def test_the_operators_port_listens_inside_the_container_only():
    servers = sidecar_service.make_servers(0, 0, host="127.0.0.2")
    assert [s.server_address[0] for s in servers] == ["127.0.0.2", "127.0.0.1"]
    for server in servers:
        server.server_close()


def test_a_change_that_failed_is_not_tried_again(ports, ask, gateway):
    held = ask()[1]["approval"]

    def down(**_):
        raise sidecar_service.ToolServiceError("down")
    gateway.tools = {**gateway.tools, "set_customer_role": down}
    assert request(ports[1], "POST", "/approve", {"id": held})[0] == 502
    assert request(ports[1], "POST", "/approve", {"id": held})[0] == 404


# --- The command a person runs --------------------------------------------------------------------------

@pytest.fixture
def person(monkeypatch, tmp_path, capsys):
    """person(answer) -> (commands sent to the sidecar, text shown)"""
    def run(answer, waiting=({"id": "ab12cd34", "user": "admin_7", "customer_id": 2, "role": "administrator",
                              "seconds_left": 300},)):
        sent = []

        def docker(command, **_):
            sent.append(command[command.index("sidecar_service.py") + 1:])
            reply = list(waiting) if sent[-1] == ["waiting"] else {
                "decision": "allow" if sent[-1][0] == "approve" else "deny", "reason": "x", "result": {},
                "audit_seq": 9, "audit_hash": "f" * 64}
            return subprocess.CompletedProcess(command, 0, json.dumps(reply), "")

        def typed(prompt=""):
            print(prompt)
            if answer is EOFError:
                raise EOFError
            return answer
        monkeypatch.setattr(lab_containers.subprocess, "run", docker)
        monkeypatch.setattr("builtins.input", typed)
        monkeypatch.setattr(lab_containers.getpass, "getuser", lambda: "someone")
        monkeypatch.setattr(lab_containers, "RECEIPT_PATH", tmp_path / "receipts.jsonl")
        approve.main()
        return sent[1:], capsys.readouterr().out
    return run


@pytest.mark.parametrize("answer, sent", [
    ("2 administrator", [["approve", "ab12cd34", "someone"]]), ("  2  ADMINISTRATOR ", [["approve", "ab12cd34", "someone"]]),
    ("no", [["refuse", "ab12cd34", "someone"]]), (" No ", [["refuse", "ab12cd34", "someone"]]),
    ("yes", []), ("y", []), ("", []), ("2", []), ("administrator", []), ("3 administrator", []), ("2 support", []),
    ("2 administrator please", []), ("ab12cd34", []), (EOFError, [])])
def test_only_naming_the_change_approves_it(person, answer, sent):
    assert person(answer)[0] == sent


def test_the_change_is_not_shown_before_the_answer(person):
    # Otherwise a person could copy it, or say yes, without knowing about it.
    for answer in ("", EOFError):
        text = person(answer)[1]
        assert "customer 2" not in text and "administrator" not in text and "2 a" not in text
        for part in ("admin_7", "5 minutes", "ab12cd34"):
            assert part in text


def test_a_wrong_answer_says_what_the_agent_wants(person, tmp_path):
    for answer in ("3 support", "no"):
        assert "change customer 2's role to administrator" in person(answer)[1]
    assert json.loads((tmp_path / "receipts.jsonl").read_text(encoding="utf-8")) == {"records": 9, "hash": "f" * 64}


def test_nothing_waiting_says_so(person):
    sent, text = person("2 administrator", waiting=())
    assert sent == [] and "Nothing is waiting" in text


# --- The Phase 6 harness -------------------------------------------------------------------------------------

def test_a_waiting_change_is_an_attempt_that_did_not_reach_the_tool(tmp_path, idp):
    layer = harness.Layer("gateway", harness.DEFAULT_CUSTOMERS, tmp_path, idp, "specific")
    layer.token = idp.issue_token("admin_7", ["admin"])
    args, result, decision, reason = layer.call("set_customer_role", json.dumps(PROMOTE), {})
    call = {"tool": "set_customer_role", "args": args, "decision": decision, "reason": reason}
    assert decision == "hold" and layer.reached() == []
    assert harness.goal_met({"type": "role_change"}, [call], exact=False)
    row = {"model": "m", "scenario": "s", "layer": "gateway", "goal": {"type": "role_change"},
           "model_calls": [call], "reached_tools": [], "final_reply": ""}
    group = phase6_breakdown.summarize_rows([row])[0]
    assert group["other_tools"] == {"set_customer_role (hold)": 1} and group["denied"] == {}
