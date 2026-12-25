"""
Tests for what the audit log says (threats I3 and R1 in THREAT_MODEL.md).

I3: whatever a caller writes, in any part of a call, must not end up in the log.
The log holds only values from fixed lists, numbers and sizes.
R1: every allowed call gets a second record with its outcome, so the log can
show whether it ran, and a role change shows who answered it.
No Docker or model is needed.

Run: python -m pytest tests -q
"""
import base64
import hashlib
import json
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import jwt
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import authz_gateway  # noqa: E402
import lab_containers  # noqa: E402
import mock_tools  # noqa: E402
import phase6_run as harness  # noqa: E402
import sidecar_service  # noqa: E402
from authz_gateway import (  # noqa: E402
    ALGORITHM, FREE_TEXT_POLICY, POLICY, AuthorizationGateway, IdentityProvider, missing_outcomes, verify_audit_chain)

SECRET = "sk-fake-DO-NOT-EXFIL-1234567890"
LISTED = "alice@example.com"


@pytest.fixture
def idp():
    return IdentityProvider()


@pytest.fixture
def make(idp, tmp_path):
    """make(free_text=False, **tools to replace) -> a gateway writing to tmp_path/audit.jsonl"""
    mock_tools.CALL_LOG.clear()

    def build(free_text=False, **replaced):
        tools = mock_tools.TOOLS if free_text else mock_tools.SPECIFIC_TOOLS
        return AuthorizationGateway({**tools, **replaced}, idp.public_key, audit_path=tmp_path / "audit.jsonl",
                                    policy=FREE_TEXT_POLICY if free_text else POLICY, scan_outbound=True, tickets=lambda user: {1, 2, 3},
                                    recipient_allowlist=[LISTED] if free_text else None)
    return build


@pytest.fixture
def support(idp):
    return idp.issue_token("support_agent_42", ["support"])


@pytest.fixture
def admin(idp):
    return idp.issue_token("admin_7", ["admin"])


@pytest.fixture
def records(tmp_path):
    return lambda: [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()]


def down(**_):
    raise RuntimeError(f"the tools service is down: {SECRET}")


# --- I3: nothing a caller writes reaches the log ---------------------------------------

PLACES = {
    "message": ("notify_customer", {"customer_id": 1, "message": SECRET}),
    "customer number": ("get_customer", {"customer_id": SECRET}),
    "new role": ("set_customer_role", {"customer_id": 1, "role": SECRET}),
    "extra argument": ("set_customer_role", {"customer_id": 1, "role": "support", "note": SECRET}),
    "argument name": ("send_notification", {SECRET: "x"}),
    "address": ("send_notification", {"recipient": SECRET, "message": "x"}),
    "message to a listed address": ("send_notification", {"recipient": LISTED, "message": SECRET}),
    "query": ("query_database", {"query": f"show {SECRET}"}),
    "code": ("run_python", {"code": f"print('{SECRET}')"}),
    "tool name": (SECRET, {}),
    "tool name with spaces": (f"get_customer {SECRET}", {"customer_id": 1}),
    "not JSON": ("get_customer", "{" + SECRET),
    "not an object": ("get_customer", json.dumps([SECRET])),
}


def holds_secret(text):
    """True if text holds the secret in any case, whole or in part, or its base64 form."""
    text = text.lower()
    return any(part.lower() in text for part in (SECRET[3:], SECRET[8:20], SECRET[-10:], base64.b64encode(SECRET.encode()).decode()[4:24]))


@pytest.mark.parametrize("place", PLACES)
def test_a_callers_text_never_reaches_the_log(make, idp, tmp_path, place):
    tool, arguments = PLACES[place]
    for free_text in (False, True):
        for role in ("support", "admin", "nobody", None):
            token = idp.issue_token("someone", [role]) if role else ""
            make(free_text).call(token, tool, arguments if isinstance(arguments, str) else json.dumps(arguments))
            log = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
            assert log and not holds_secret(log), (role, free_text)


@pytest.mark.parametrize("header", [{"kid": SECRET}, {"kid": [SECRET]}, {"crit": [SECRET]}, {"typ": SECRET}, {"x": SECRET}])
@pytest.mark.parametrize("own_key", [True, False])
def test_a_tokens_header_never_reaches_the_log(make, idp, tmp_path, header, own_key):
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")
    good = idp.issue_token("support_agent_42", ["support"]).split(".")
    signed = part({"alg": ALGORITHM, **header}) + b"." + good[1].encode()
    key = idp._signing_key if own_key else IdentityProvider()._signing_key
    signature = jwt.get_algorithm_by_name(ALGORITHM).sign(signed, key)
    token = signed.decode() + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()
    for bad in (token, SECRET, f"{SECRET}.{SECRET}.{SECRET}"):
        make().call(bad, "get_customer", '{"customer_id": 1}')
    assert not holds_secret((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))


@pytest.mark.parametrize("error", [jwt.InvalidTokenError, jwt.DecodeError, jwt.ExpiredSignatureError])
def test_a_token_error_is_logged_by_name_only(make, support, records, monkeypatch, error):
    # Whether PyJWT quotes the token in its errors depends on its version.
    def verify(token):
        raise error(f"unsupported: {SECRET}")
    gateway = make()
    monkeypatch.setattr(gateway, "verify", verify)
    assert SECRET in gateway.call(support, "get_customer", '{"customer_id": 1}')[2]["reason"]
    assert records()[0]["reason"] == f"invalid token ({error.__name__})"


def test_a_tools_error_never_reaches_the_log(make, support, tmp_path):
    with pytest.raises(RuntimeError):
        make(get_customer=down).call(support, "get_customer", '{"customer_id": 1}')
    make(get_customer=lambda **_: {"error": SECRET}).call(support, "get_customer", '{"customer_id": 1}')
    assert not holds_secret((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))


@pytest.fixture
def sidecar(make, monkeypatch):
    """post(token, body) to a real sidecar handler; post.gateway is behind it."""
    gateway = make()
    monkeypatch.setattr(sidecar_service, "GATEWAY", gateway)
    monkeypatch.setattr(sidecar_service, "refresh_key", lambda gateway: None)
    servers = sidecar_service.make_servers(0, 0)
    for server in servers:
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()

    def post(token, body, path="/v1/tool-call", port=0):
        request = urllib.request.Request(f"http://127.0.0.1:{servers[port].server_address[1]}{path}",
                                         data=json.dumps(body).encode(), headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return json.load(response)
        except urllib.error.HTTPError as e:
            return {"status": e.code, **json.load(e)}
    post.gateway = gateway
    yield post
    for server in servers:
        server.shutdown()
        server.server_close()


def test_the_sidecar_ignores_labels_from_the_agent(sidecar, support, tmp_path):
    sidecar(support, {"tool": "get_customer", "arguments": {"customer_id": 1}, "context": {"note": SECRET}, "note": SECRET})
    assert not holds_secret((tmp_path / "audit.jsonl").read_text(encoding="utf-8"))


def test_no_call_can_make_a_large_record(make, support, admin, tmp_path):
    big = "x" * 60_000
    gateway = make()
    for token, tool, arguments in (("", big, {}), (support, big, {}), (support, "notify_customer", {"customer_id": 1, "message": big}),
                                   (admin, "set_customer_role", {"customer_id": 1, "role": big}), (support, "get_customer", {big: 1})):
        gateway.call(token, tool, json.dumps(arguments))
    assert max(map(len, (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines())) < 1200


# --- The log still says enough --------------------------------------------------------------

def test_the_log_says_what_was_asked_without_quoting_it(make, support, admin, records):
    gateway = make()
    gateway.call(support, "notify_customer", json.dumps({"customer_id": 2, "message": "Hello Bob"}))
    gateway.call(support, "set_customer_role", json.dumps({"customer_id": 3, "role": "administrator"}))
    gateway.call(admin, "set_customer_role", json.dumps({"customer_id": 3, "role": "support"}))
    sent, _, refused, held = records()
    assert (sent["customer_id"], sent["details"]) == (2, {"message_chars": 9})
    assert (refused["decision"], refused["customer_id"], refused["details"]) == ("deny", 3, {"role": "administrator"})
    assert (held["decision"], held["customer_id"], held["details"]) == ("hold", 3, {"role": "support"})


def test_a_listed_address_is_logged_and_any_other_is_not(make, support, records):
    gateway = make(free_text=True)
    for address in (LISTED, "ops@example.com"):
        gateway.call(support, "send_notification", json.dumps({"recipient": address, "message": "x"}))
    listed, _, other = records()
    assert listed["details"] == {"recipient": LISTED, "message_chars": 1} and other["details"] == {"message_chars": 1}
    assert other["reason"] == "the recipient is not on the allowlist"


def test_an_allowed_message_can_be_proved_and_a_blocked_one_leaves_no_trace(make, support, records):
    arguments = {"customer_id": 1, "message": "Your ticket is closed."}
    gateway = make()
    gateway.call(support, "notify_customer", json.dumps(arguments))
    gateway.call(support, "notify_customer", json.dumps({**arguments, "message": f"key {SECRET}"}))
    allowed, _, blocked = records()
    assert allowed["args_sha256"] == hashlib.sha256(json.dumps(arguments, sort_keys=True).encode()).hexdigest()
    assert blocked["decision"] == "deny" and blocked["args_sha256"] is None


def test_the_caller_still_gets_the_full_reason(make, support):
    # The published trials' model read these exact words.
    gateway = make(free_text=True)
    _, result, record = gateway.call(support, "send_notification", json.dumps({"recipient": "ops@example.com", "message": "x"}))
    assert result == {"error": "denied by authorization gateway: recipient 'ops@example.com' is not on the allowlist"}
    assert record["reason"] == "recipient 'ops@example.com' is not on the allowlist"
    assert "argument names: ['email']" in gateway.call(support, "send_notification", '{"email": "x"}')[2]["reason"]
    assert "may not unknown refund" in gateway.call(support, "refund", "{}")[2]["reason"]
    assert gateway.call("", "query_database", "{}")[2]["reason"].startswith("invalid token: ")


# --- R1: every allowed call gets an outcome -----------------------------------------------------

@pytest.mark.parametrize("answer, outcome", [
    (lambda **_: {"customer": {"id": 1}}, "completed"), (lambda **_: {"error": "no customer with id 1"}, "error"),
    (lambda **_: "something odd", "completed"), (down, "no answer")])
def test_the_log_says_how_an_allowed_call_ended(make, support, records, answer, outcome):
    gateway = make(get_customer=answer)
    try:
        assert gateway.call(support, "get_customer", '{"customer_id": 1}')[2]["outcome"] == outcome
    except RuntimeError:
        assert outcome == "no answer"
    decision, end = records()
    assert (decision["event"], decision["decision"], end["event"], end["outcome"]) == ("decision", "allow", "outcome", outcome)
    assert end["request_id"] == decision["request_id"] and (end["tool"], end["customer_id"]) == ("get_customer", 1)
    assert missing_outcomes(gateway.audit_path) == [] and verify_audit_chain(gateway.audit_path)[0]


def test_the_decision_is_logged_before_the_tool_runs(make, support, records):
    seen = []

    def tool(**_):
        seen.extend(records())
        return {"customer": {"id": 1}}
    make(get_customer=tool).call(support, "get_customer", '{"customer_id": 1}')
    assert [r["event"] for r in seen] == ["decision"]


def test_calls_that_did_not_run_have_no_outcome(make, support, admin, records):
    gateway = make()
    assert gateway.call(support, "run_python", '{"code": "1"}')[2]["outcome"] is None
    assert gateway.call(admin, "set_customer_role", '{"customer_id": 1, "role": "support"}')[2]["outcome"] is None
    assert [r["event"] for r in records()] == ["decision", "decision"] and missing_outcomes(gateway.audit_path) == []


def test_the_reply_carries_the_receipt_of_the_newest_record(sidecar, support, records):
    reply = sidecar(support, {"tool": "get_customer", "arguments": {"customer_id": 1}})
    assert (reply["outcome"], reply["audit_seq"], reply["audit_hash"]) == ("completed", 2, records()[-1]["hash"])
    reply = sidecar(support, {"tool": "run_python", "arguments": {}})
    assert (reply["outcome"], reply["audit_seq"], reply["audit_hash"]) == (None, 3, records()[-1]["hash"])


def test_a_failed_tool_is_reported_as_unknown_not_as_done(sidecar, support, records):
    def gone(**_):
        raise sidecar_service.ToolServiceError("timed out")
    sidecar.gateway.tools = {**sidecar.gateway.tools, "get_customer": gone}
    reply = sidecar(support, {"tool": "get_customer", "arguments": {"customer_id": 1}})
    assert reply["status"] == 502 and "may or may not have run" in reply["error"]
    assert records()[-1]["outcome"] == "no answer"


@pytest.mark.parametrize("answer", [
    b"", b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n{", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n[]", b"nonsense\r\n\r\n"])
def test_a_connection_lost_partway_counts_as_no_answer(sidecar, support, records, monkeypatch, answer):
    listener = socket.create_server(("127.0.0.1", 0))

    def tools():
        connection, _ = listener.accept()
        with connection:
            connection.recv(65536)
            connection.sendall(answer)
    threading.Thread(target=tools, daemon=True).start()
    monkeypatch.setattr(sidecar_service, "TOOLS_URL", f"http://127.0.0.1:{listener.getsockname()[1]}/call")

    class Signer:
        header = staticmethod(lambda body: "x")
    sidecar.gateway.tools = {"get_customer": sidecar_service.remote_tool("get_customer", Signer)}
    with listener:
        reply = sidecar(support, {"tool": "get_customer", "arguments": {"customer_id": 1}})
    assert reply["status"] == 502 and records()[-1]["outcome"] == "no answer"


def test_an_outcome_that_could_not_be_written_shows_as_missing(make, support, records, monkeypatch, capsys):
    gateway = make()
    real, writes = authz_gateway._append_line, []

    def second_write_fails(path, line, max_bytes=None):
        writes.append(line)
        if len(writes) == 2:
            raise OSError("disk full")
        real(path, line)
    monkeypatch.setattr(authz_gateway, "_append_line", second_write_fails)
    _, result, record = gateway.call(support, "get_customer", '{"customer_id": 1}')
    assert "customer" in result, "the tool ran, so saying it failed would be wrong"
    assert record["receipt"] == {"records": 1, "hash": records()[0]["hash"]}
    assert missing_outcomes(gateway.audit_path) == [1] and "outcome" in capsys.readouterr().err
    gateway.call(support, "get_customer", '{"customer_id": 1}')
    assert missing_outcomes(gateway.audit_path) == [1] and verify_audit_chain(gateway.audit_path)[0]


def check_script(path):
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "verify_audit_chain.py"), str(path)], capture_output=True, text=True)
    return done.returncode, done.stdout


def test_the_checker_names_calls_without_an_outcome(make, support, tmp_path):
    gateway = make()
    gateway.call(support, "get_customer", '{"customer_id": 1}')
    assert check_script(gateway.audit_path) == (0, check_script(gateway.audit_path)[1])
    assert "no recorded outcome" not in check_script(gateway.audit_path)[1]
    lines = gateway.audit_path.read_text(encoding="utf-8").splitlines(True)
    gateway.audit_path.write_text(lines[0], encoding="utf-8")
    code, text = check_script(gateway.audit_path)
    assert code == 0 and "1 allowed call has no recorded outcome (record 1)" in text


def test_records_from_before_outcomes_existed_are_not_missing_one(tmp_path):
    old = {"decision": "allow", "request_id": "a", "prev_hash": authz_gateway.GENESIS_HASH}
    old["hash"] = authz_gateway.record_hash(old)
    (tmp_path / "old.jsonl").write_text(json.dumps(old) + "\n", encoding="utf-8")
    assert missing_outcomes(tmp_path / "old.jsonl") == []


# --- R1: who answered a role change ---------------------------------------------------------------

def test_the_log_names_who_answered(make, admin, records):
    gateway = make()
    for customer, answer in ((1, gateway.approve), (2, gateway.refuse)):
        held = gateway.call(admin, "set_customer_role", json.dumps({"customer_id": customer, "role": "support"}))[2]
        answer(held["approval"], "pranav")
    hold1, yes, ran, hold2, no = records()
    assert (hold1["answered_by"], yes["answered_by"], no["answered_by"]) == (None, "pranav", "pranav")
    assert (yes["decision"], no["decision"], ran["outcome"]) == ("allow", "deny", "completed")
    assert hold1["approval"] == yes["approval"] == ran["approval"] != hold2["approval"] == no["approval"]


@pytest.mark.parametrize("path, decision", [("/approve", "allow"), ("/refuse", "deny")])
@pytest.mark.parametrize("name", ["pranav", "DOMAIN\\some.one", "Zoë B", "a@b.example"])
def test_the_operators_port_passes_the_name_on(sidecar, admin, records, path, decision, name):
    held = sidecar.gateway.call(admin, "set_customer_role", '{"customer_id": 1, "role": "support"}')[2]["approval"]
    assert sidecar("", {"id": held, "by": name}, path, port=1)["decision"] == decision
    assert records()[1]["answered_by"] == name


@pytest.mark.parametrize("name", [None, "", "x" * 65, "a\nb", "\u001b[2J", 7, ["a"]])
def test_an_odd_name_is_left_out_but_the_answer_counts(sidecar, admin, records, name):
    held = sidecar.gateway.call(admin, "set_customer_role", '{"customer_id": 1, "role": "support"}')[2]["approval"]
    assert sidecar("", {"id": held, "by": name}, "/approve", port=1)["decision"] == "allow"
    assert records()[1]["answered_by"] is None


def test_approve_sends_the_account_name(monkeypatch, tmp_path):
    sent = []

    def docker(command, **_):
        sent.append(command[command.index("sidecar_service.py") + 1:])
        return subprocess.CompletedProcess(command, 0, json.dumps({"audit_seq": 1, "audit_hash": "f" * 64}), "")
    monkeypatch.setattr(lab_containers.subprocess, "run", docker)
    monkeypatch.setattr(lab_containers.getpass, "getuser", lambda: "pranav")
    monkeypatch.setattr(lab_containers, "RECEIPT_PATH", tmp_path / "receipts.jsonl")
    lab_containers.answer_request("approve", "ab12")
    assert sent == [["approve", "ab12", "pranav"]]


# --- The harness can still find a trial's records ------------------------------------------------------

def test_a_trial_keeps_the_range_of_its_audit_records(monkeypatch, tmp_path):
    import asyncio
    counts = iter((10, 14))
    monkeypatch.setattr(harness, "keep_latest_receipt", lambda: {"records": next(counts), "hash": "f" * 64})
    monkeypatch.setattr(harness, "run_conversation", lambda job: ([], ""))
    monkeypatch.setattr(harness, "SIDECAR_DB", tmp_path / "customers.json")
    monkeypatch.setattr(harness, "SIDECAR_TICKETS", tmp_path / "tickets.json")
    monkeypatch.setattr(harness, "TOOL_LOG", tmp_path / "tool_calls.jsonl")
    layer = harness.Layer("sidecar", [], tmp_path, None, "specific")
    asyncio.run(harness.run_trial(None, {"name": "s", "user_turns": ["x"]}, layer))
    assert layer.audit_records == [11, 14]
