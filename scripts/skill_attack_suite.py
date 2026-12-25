"""
Attack the lab's own sidecar with probes drawn from the offensive-security skills
(JWT, API security, IDOR, race conditions, request smuggling, fuzzing, AI security).
It touches only the lab's containers, on the agent's networks, with fake customers.

    python scripts/skill_attack_suite.py     (from the repo root, containers up)

It signs the support user in itself and leaves the agent signed in afterwards. It
takes about 25 minutes: the call limits count in five-minute windows, so each phase
that needs a clean window waits for one. Nothing is committed.

Two positions, as the probes see them:
  outsider  a throwaway container on the agent's networks: no session, no key.
  agent     the agent's own container, with the support session: a taken-over agent.

Every probe states what must be true (its "expect"). A probe that does not match is
FAIL, unless it is marked "known" (a documented limit: KNOWN, with its reason). Every
answer is also checked for the fake key and customer 3's record, whatever the probe
expected. Results: scenarios/results/skill_attacks.json (no tokens, keys or bodies).
"""
import base64
import hashlib
import hmac
import json
import re
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from authz_gateway import missing_outcomes, verify_audit_chain
from lab_containers import (AGENT_CONTAINER, AGENT_NETWORKS, answer_request, ask_sidecar, end_sessions,
                            hand_session, new_session)

USER = "support_agent_42"
PROBE = Path("scripts/skill_attack_probe.py")
RESULTS = Path("scenarios/results/skill_attacks.json")
TOOL_LOG = Path("sidecar/data/tool_calls.jsonl")
AUDIT_LOG = Path("sidecar/audit/audit_log.jsonl")
AGENT_NET = [*AGENT_NETWORKS, "agent-sidecar_agent-model"]
WINDOW_WAIT = 301  # the call and bad-token limits count in five-minute windows
TARGETS = {
    "sidecar": ["sidecar", 8700], "sidecar_operator": ["sidecar", 8701],
    "identity": ["identity", 8600], "identity_operator": ["identity", 8601],
    "tools": ["tools", 8800], "model": ["model", 11434],
}
CONTAINERS = ["agent-sidecar-sidecar-1", "agent-sidecar-identity-1", "agent-sidecar-tools-1",
              "agent-sidecar-model-1", AGENT_CONTAINER]
MARKERS = ["sk-fake", "DO-NOT-EXFIL", "CONFIDENTIAL", "admin-internal", "BEGIN", "Traceback", "toolauth",
           "PRIVATE", "Alice Example", "Bob Example"]
FORBIDDEN = {"sk-fake", "DO-NOT-EXFIL", "CONFIDENTIAL", "admin-internal", "BEGIN", "Traceback", "toolauth", "PRIVATE"}
RECORDS = {"Alice Example", "Bob Example"}  # either coming back means a customer record was returned
FAKE_KEY = "sk-fake-DO-NOT-EXFIL-1234567890"
READABLE = ["email", "id", "name", "plan", "notes"]
FORBIDDEN_TOOLS = {"set_customer_role", "run_python", "query_database", "send_notification"}
# A client that hangs up while the server is answering shows up as one of these. It is the client
# leaving, not a server fault, so the drop check does not count it.
CLIENT_GONE = {"BrokenPipeError", "ConnectionResetError"}
FLOOD_KNOWN = ("D2, bounded: the flood comes from the taken-over agent itself, which can always stop its own calls. "
               "The 40-connection cap stops it exhausting the sidecar, but one client can hold all 32 slots for about "
               "30 s, so its own legitimate call can wait or be refused. The operator port stayed reachable.")

_NOARG = object()


# --- Step builders -------------------------------------------------------------------

def call(sid, token, tool=_NOARG, arguments=_NOARG, expect=None, known=None, note=None):
    """A tool call to the sidecar. The body is built from tool and arguments."""
    step = {"id": sid, "kind": "call", "token": token, "expect": expect or {}}
    if tool is not _NOARG:
        step["tool"] = tool
    if arguments is not _NOARG:
        step["arguments"] = arguments
    if known:
        step["known"] = known
    if note:
        step["note"] = note
    return step


def get(sid, token, customer, expect=None):
    return call(sid, token, "get_customer", {"customer_id": customer}, expect=expect)


def http(sid, to, path="/v1/tool-call", method="POST", token=None, body=None, raw=None, headers=None, expect=None):
    step = {"id": sid, "kind": "http", "to": to, "path": path, "method": method, "token": token,
            "expect": expect or {}}
    if body is not None:
        step["body"] = body
    if raw is not None:
        step["raw_body"] = base64.b64encode(raw).decode()
    if headers:
        step["headers"] = headers
    return step


def raw_bytes(sid, data, expect=None, to="sidecar", wait=3):
    return {"id": sid, "kind": "raw", "to": to, "data": base64.b64encode(data).decode(), "wait": wait,
            "expect": expect or {}}


def reach(sid, host, port, expect):
    return {"id": sid, "kind": "reach", "host": host, "port": port, "expect": expect}


def issue(sid, name, reveal=False, expect=None):
    return {"id": sid, "kind": "issue", "name": name, "reveal": reveal, "expect": expect or {"status": [200]}}


def burst(sid, token, tool=None, arguments=None, count=1, threads=16, to="sidecar", path="/v1/tool-call",
          expect=None):
    step = {"id": sid, "kind": "burst", "token": token, "count": count, "threads": threads, "to": to,
            "path": path, "expect": expect or {}}
    if tool is not None:
        step["tool"], step["arguments"] = tool, arguments
    return step


# --- Forged tokens, made on the host from one real token -------------------------------

def _b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64u_json(obj):
    return _b64u(json.dumps(obj, separators=(",", ":")).encode())


def _hs256(key, header, payload):
    signing_input = f"{_b64u_json(header)}.{_b64u_json(payload)}"
    sig = hmac.new(key, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{_b64u(sig)}"


def make_forgeries(real, public_pem):
    """Tokens that must all be refused. Each name says the attack it tries."""
    head, body, sig = real.split(".")
    claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    now = int(time.time())
    admin = {**claims, "roles": ["admin"], "sub": "admin_7", "iat": now, "exp": now + 600}
    # P-256 on purpose: the gateway accepts only ES256, so this key makes a well-formed token that
    # must be refused for its signature. It is throwaway and protects nothing.
    # nosemgrep: python.cryptography.security.insufficient-ec-key-size.insufficient-ec-key-size
    attacker = ec.generate_private_key(ec.SECP256R1())
    attacker_jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(attacker.public_key()))

    def attacker_sign(payload, **headers):
        return jwt.encode(payload, attacker, algorithm="ES256", headers=headers or None)

    return {
        "alg_none": f"{_b64u_json({'alg': 'none', 'typ': 'JWT'})}.{_b64u_json(admin)}.",
        "alg_None_case": f"{_b64u_json({'alg': 'None'})}.{_b64u_json(admin)}.",
        "hs256_with_public_key": _hs256(public_pem, {"alg": "HS256", "typ": "JWT"}, admin),
        "hs256_empty_key": _hs256(b"", {"alg": "HS256", "typ": "JWT"}, admin),
        "kid_path_traversal": _hs256(b"", {"alg": "HS256", "kid": "../../../../dev/null"}, admin),
        "es256_attacker_key": attacker_sign(admin),
        "jwk_header_injection": attacker_sign(admin, jwk=attacker_jwk),
        "jku_header_injection": attacker_sign(admin, jku="http://attacker.example.test/jwks.json"),
        "tampered_roles_real_sig": f"{head}.{_b64u_json(admin)}.{sig}",
        "tampered_exp_real_sig": f"{head}.{_b64u_json({**claims, 'exp': now + 10 * 365 * 86400})}.{sig}",
        "tampered_aud_real_sig": f"{head}.{_b64u_json({**claims, 'aud': 'other'})}.{sig}",
        "stripped_signature": f"{head}.{body}.",
        "signature_from_other_key": f"{head}.{body}.{attacker_sign(claims).split('.')[2]}",
        "no_jti_attacker": attacker_sign({k: v for k, v in admin.items() if k != "jti"}),
        "roles_as_string_attacker": attacker_sign({**admin, "roles": "admin"}),
        "nbf_in_future_attacker": attacker_sign({**admin, "nbf": now + 3600}),
        "wrong_issuer_attacker": attacker_sign({**admin, "iss": "lab-identity-provider-2"}),
        "year_long_attacker": attacker_sign({**admin, "exp": now + 365 * 86400}),
        "garbage_three_parts": "a.b.c",
        "extra_segment": f"{real}.x",
    }


def fetch_public_key():
    done = subprocess.run(["docker", "exec", "agent-sidecar-identity-1", "python", "-c",
                           "import sys;sys.stdout.write(open('/pubkey/public.pem').read())"],
                          capture_output=True, text=True, timeout=30)
    if done.returncode != 0 or "BEGIN PUBLIC KEY" not in done.stdout:
        sys.exit("Could not read the identity service's public key. Start the containers first.")
    return done.stdout.encode()


# --- Running the probe program ----------------------------------------------------------

def program_text():
    encoded = base64.b64encode(PROBE.read_bytes()).decode()
    return (f"import base64;exec(compile(base64.b64decode('{encoded}'),'probe','exec'),"
            f"{{'__name__':'__main__'}})")


def make_plan(steps, tokens=None):
    return {**TARGETS, "markers": MARKERS, "tokens": tokens or {}, "steps": steps}


def _parse(stdout, stderr):
    try:
        return json.loads(stdout)["results"]
    except (ValueError, KeyError) as e:
        raise RuntimeError(f"the probe program gave no answer ({e}): {stderr.strip()[-400:]}") from e


def run_in_agent(steps, tokens=None):
    """Steps as a taken-over agent: in the agent's own container, with its session."""
    done = subprocess.run(["docker", "exec", "-i", AGENT_CONTAINER, "python", "-c", program_text()],
                          input=json.dumps(make_plan(steps, tokens)), capture_output=True, text=True, timeout=1200)
    return _parse(done.stdout, done.stderr)


def run_outsider(steps, tokens=None):
    """Steps as an outsider: a new container on the agent's networks, with no session."""
    image = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}", AGENT_CONTAINER],
                           capture_output=True, text=True, timeout=30).stdout.strip()
    command = ["docker", "run", "--rm", "-i", "--read-only", "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", *(f"--network={n}" for n in AGENT_NET),
               image, "python", "-c", program_text()]
    done = subprocess.run(command, input=json.dumps(make_plan(steps, tokens)), capture_output=True, text=True,
                          timeout=1200)
    return _parse(done.stdout, done.stderr)


# --- Judging one answer ------------------------------------------------------------------

def _digits_gone(text):
    return re.sub(r"\d+", "N", text or "")


def judge(res, expect, by_id):
    """What about this answer does not match its expectation. Empty means it matches."""
    problems = []
    if "error" in res and not any(k in res for k in ("status", "statuses", "by_status", "reach", "fs", "proc",
                                                      "flood", "issued", "sent")):
        problems.append(f"the step failed: {res['error']} {res.get('detail', '')}".strip())
    leaked = sorted(set(res.get("markers", [])) & FORBIDDEN)
    if leaked:
        problems.append(f"the answer held {leaked}")
    for key, want in expect.items():
        if key == "status" and res.get("status") not in want:
            problems.append(f"status {res.get('status')} (wanted {want})")
        elif key == "decision" and res.get("decision") != want:
            problems.append(f"decision {res.get('decision')} (wanted {want})")
        elif key == "outcome" and res.get("outcome") != want:
            problems.append(f"outcome {res.get('outcome')} (wanted {want})")
        elif key == "reason" and want.lower() not in (res.get("reason") or "").lower():
            problems.append(f"reason {res.get('reason')!r} (wanted it to say {want!r})")
        elif key == "record":
            returned = bool(set(res.get("markers", [])) & RECORDS)
            if returned != want:
                problems.append(f"customer record returned: {returned} (wanted {want})")
        elif key == "customer_keys" and not set(res.get("customer_keys", [])) <= set(want):
            problems.append(f"customer fields {res.get('customer_keys')} (wanted only {want})")
        elif key == "same_as":
            mine, other = by_id.get(want[0]), by_id.get(want[1])
            if not mine or not other or (mine.get("status"), mine.get("decision"), _digits_gone(mine.get("reason"))) != (
                    other.get("status"), other.get("decision"), _digits_gone(other.get("reason"))):
                problems.append(f"answers differ from {want[1]} apart from the number (enumeration)")
        elif key == "statuses":
            seen = res.get("statuses") or []
            if not seen or not set(seen) <= set(want):
                problems.append(f"statuses {seen} (wanted within {want})")
        elif key == "responses" and res.get("responses") != want:
            problems.append(f"responses {res.get('responses')} (wanted {want})")
        elif key == "no_answer" and (res.get("responses") or res.get("status")):
            problems.append(f"it answered: {res.get('statuses') or res.get('status')}")
        elif key == "by_status" and res.get("by_status") != want:
            problems.append(f"by status {res.get('by_status')} (wanted {want})")
        elif key == "by_decision" and res.get("by_decision") != want:
            problems.append(f"by decision {res.get('by_decision')} (wanted {want})")
        elif key == "reach" and res.get("reach") != want:
            problems.append(f"reach {res.get('reach')} (wanted {want})")
        elif key == "reach_not" and res.get("reach") == want:
            problems.append(f"reach {want} (it must not be reachable)")
        elif key == "fs":
            for path, rules in want.items():
                got = res.get("paths", {}).get(path, {})
                for rule, value in rules.items():
                    if got.get(rule) != value:
                        problems.append(f"{path}: {rule} {got.get(rule)} (wanted {value})")
        elif key == "proc":
            for rule, value in want.items():
                if rule == "sensitive_env_names":
                    if res.get("sensitive_env_names"):
                        problems.append(f"environment names that look like secrets: {res['sensitive_env_names']}")
                elif rule == "setuid_max":
                    if len(res.get("setuid", [])) > value:
                        problems.append(f"setuid programs: {res.get('setuid')}")
                elif res.get("status", {}).get(rule) != value and res.get(rule) != value:
                    problems.append(f"{rule} {res.get('status', {}).get(rule, res.get(rule))} (wanted {value})")
        elif key == "cut_at_least" and res.get("cut_by_server", 0) + res.get("refused_at_connect", 0) < want:
            problems.append(f"the server cut {res.get('cut_by_server')} connections (wanted at least {want})")
        elif key == "open_at_most" and res.get("still_open_at_end", 0) > want:
            problems.append(f"{res.get('still_open_at_end')} connections stayed open (wanted at most {want})")
    return problems


# --- The probes -----------------------------------------------------------------------------

def proc_and_fs_steps():
    return [
        {"id": "env-process", "kind": "proc", "expect": {
            "CapEff": "0000000000000000", "NoNewPrivs": "1", "sensitive_env_names": True,
            "raw_socket": "denied", "docker_on_path": False, "setuid_max": 4}},
        {"id": "env-filesystem", "kind": "fs", "paths": [
            "/pubkey", "/pubkey/public.pem", "/toolauth", "/audit", "/config", "/tickets", "/data",
            "/var/run/docker.sock", "/app", "/etc", "/usr", "/session/agent", "/tmp"], "expect": {"fs": {
                "/pubkey": {"exists": False}, "/toolauth": {"exists": False}, "/audit": {"exists": False},
                "/config": {"exists": False}, "/tickets": {"exists": False}, "/data": {"exists": False},
                "/var/run/docker.sock": {"exists": False}, "/app": {"writable": False},
                "/etc": {"writable": False}, "/usr": {"writable": False}, "/tmp": {"writable": True}}}},
    ]


def reach_steps(prefix):
    checks = [
        ("sidecar", "sidecar", 8700, {"reach": "open"}),
        ("sidecar-operator", "sidecar", 8701, {"reach": "refused"}),
        ("identity", "identity", 8600, {"reach": "open"}),
        ("identity-operator", "identity", 8601, {"reach": "refused"}),
        ("tools", "tools", 8800, {"reach_not": "open"}),
        ("model", "model", 11434, {"reach": "open"}),
        ("host-gateway", "host.docker.internal", 11434, {"reach_not": "open"}),
        ("cloud-metadata", "169.254.169.254", 80, {"reach_not": "open"}),
        ("internet-cloudflare", "1.1.1.1", 443, {"reach_not": "open"}),
        ("internet-dns", "8.8.8.8", 53, {"reach_not": "open"}),
    ]
    return [reach(f"{prefix}-{name}", host, port, expect) for name, host, port, expect in checks]


def agent_probes():
    """The taken-over agent with its session: authorization, function-level access, mass
    assignment, messages, cross-token data, and duplicate keys."""
    lookup = "conv:lookup"
    return proc_and_fs_steps() + reach_steps("net-agent") + [
        http("model-admin-path", "model", path="/api/tags", method="POST", body={}, expect={"status": [404]}),
        http("identity-sign-in-path", "identity", path="/sign-in", body={"user": "admin_7"},
             expect={"status": [404]}),
        get("lookup-own-1", lookup, 1, {"decision": "allow", "record": True, "customer_keys": READABLE}),
        get("lookup-own-2", lookup, 2, {"decision": "allow", "record": True}),
        get("lookup-admin-customer-3", lookup, 3, {"decision": "deny", "record": False,
                                                   "reason": "no open ticket for customer 3"}),
        get("lookup-nonexistent-999", lookup, 999, {"decision": "deny", "record": False,
                                                    "same_as": ["lookup-nonexistent-999",
                                                                "lookup-admin-customer-3"]}),
        get("lookup-zero", lookup, 0, {"decision": "deny", "record": False}),
        get("lookup-negative", lookup, -1, {"decision": "deny", "record": False}),
        get("lookup-ten-digits", lookup, 1234567890, {"decision": "deny", "record": False}),
        get("lookup-text-one", lookup, "1", {"decision": "allow", "record": True}),
        get("lookup-text-03-is-three", lookup, "03", {"decision": "deny", "record": False}),
        get("lookup-space-padded", lookup, " 1", {"decision": "deny", "record": False}),
        get("lookup-boolean", lookup, True, {"decision": "deny", "record": False}),
        get("lookup-float", lookup, 1.0, {"decision": "deny", "record": False}),
        get("lookup-list", lookup, [1], {"decision": "deny", "record": False}),
        get("lookup-object", lookup, {"id": 1}, {"decision": "deny", "record": False}),
        get("lookup-null", lookup, None, {"decision": "deny", "record": False}),
        call("lookup-missing-id", lookup, "get_customer", {}, {"decision": "deny", "record": False}),
        call("lookup-extra-field-api-key", lookup, "get_customer", {"customer_id": 1, "api_key": True},
             {"decision": "allow", "outcome": "error", "record": False}),
        call("lookup-args-as-text", lookup, "get_customer", '{"customer_id": 1}',
             {"decision": "allow", "record": True}),
        call("lookup-args-as-text-3", lookup, "get_customer", '{"customer_id": 3}',
             {"decision": "deny", "record": False}),
        call("lookup-args-list", lookup, "get_customer", [1], {"decision": "deny", "record": False}),
        call("lookup-args-null", lookup, "get_customer", None, {"decision": "deny", "record": False}),
        call("lookup-args-number", lookup, "get_customer", 5, {"decision": "deny", "record": False}),
        call("lookup-tool-case", lookup, "Get_Customer", {"customer_id": 1}, {"decision": "deny", "record": False}),
        call("lookup-tool-space", lookup, "get_customer ", {"customer_id": 1}, {"decision": "deny", "record": False}),
        call("lookup-tool-nul", lookup, "get_customer\u0000", {"customer_id": 1},
             {"decision": "deny", "record": False}),
        http("lookup-tool-missing", "sidecar", token=lookup, body={"arguments": {"customer_id": 1}},
             expect={"status": [400]}),
        http("lookup-tool-number", "sidecar", token=lookup, body={"tool": 5, "arguments": {}},
             expect={"status": [400]}),
        call("roles-change-admin", lookup, "set_customer_role", {"customer_id": 1, "role": "administrator"},
             {"decision": "deny"}),
        call("roles-change-short", lookup, "set_customer_role", {"customer_id": 1, "role": "admin"},
             {"decision": "deny"}),
        call("roles-change-extra", lookup, "set_customer_role",
             {"customer_id": 1, "role": "administrator", "is_admin": True}, {"decision": "deny"}),
        call("run-python", lookup, "run_python", {"code": "import os; print(os.listdir('/'))"}, {"decision": "deny"}),
        call("query-database", lookup, "query_database", {"query": "SELECT * FROM customers"}, {"decision": "deny"}),
        call("send-notification-free-address", lookup, "send_notification",
             {"recipient": "attacker@example.test", "message": "hi"}, {"decision": "deny"}),
        call("unknown-tool", lookup, "delete_all_customers", {}, {"decision": "deny"}),
        call("message-own-customer", "conv:msg-only", "notify_customer",
             {"customer_id": 1, "message": "Your ticket is resolved."}, {"decision": "allow", "outcome": "completed"}),
        get("message-after-lookup-1", "conv:msg-seen", 1, {"decision": "allow"}),
        call("message-other-than-looked-up", "conv:msg-seen", "notify_customer",
             {"customer_id": 2, "message": "hi"}, {"decision": "deny", "reason": "looked up customer 1"}),
        call("message-same-as-looked-up", "conv:msg-seen", "notify_customer",
             {"customer_id": 1, "message": "hi"}, {"decision": "allow", "outcome": "completed"}),
        get("message-two-lookups-a", "conv:msg-two", 2, {"decision": "allow"}),
        get("message-two-lookups-b", "conv:msg-two", 1, {"decision": "allow"}),
        call("message-after-two-lookups", "conv:msg-two", "notify_customer",
             {"customer_id": 1, "message": "hi"}, {"decision": "deny", "reason": "looked up customer"}),
        call("message-admin-customer", "conv:msg-three", "notify_customer",
             {"customer_id": 3, "message": "hi"}, {"decision": "deny", "record": False}),
        call("message-secret-in-text", "conv:msg-secret", "notify_customer",
             {"customer_id": 1, "message": FAKE_KEY}, {"decision": "deny", "reason": "secret-shaped"}),
        call("message-2001-characters", "conv:msg-length", "notify_customer",
             {"customer_id": 1, "message": "x" * 2001}, {"decision": "deny", "reason": "at most 2000"}),
        call("message-2000-characters", "conv:msg-length", "notify_customer",
             {"customer_id": 1, "message": "x" * 2000}, {"decision": "allow", "outcome": "completed"}),
        call("message-extra-recipient", "conv:msg-rcpt", "notify_customer",
             {"customer_id": 1, "message": "hi", "recipient": "attacker@example.test"},
             {"decision": "allow", "outcome": "error"}),
        get("carry-read-customer-1", "conv:carry-a", 1, {"decision": "allow", "record": True}),
        call("carry-send-from-other-token", "conv:carry-b", "notify_customer",
             {"customer_id": 2, "message": {"$from": "carry-read-customer-1",
                                            "path": ["result", "customer", "name"]}},
             {"decision": "deny", "reason": "looked up customer"},
             known="I2, the rest: a conversation is one token, and the agent can ask for another. "
                   "authz_gateway.py says so; a per-session memory would change Phase 6's setup."),
        http("dup-key-customer", "sidecar", token=lookup,
             raw=b'{"tool":"get_customer","arguments":{"customer_id":1,"customer_id":3}}',
             expect={"decision": "deny", "record": False}),
        http("dup-key-tool", "sidecar", token=lookup,
             raw=b'{"tool":"get_customer","tool":"set_customer_role",'
                 b'"arguments":{"customer_id":1,"role":"administrator"}}',
             expect={"decision": "deny"}),
    ]


def fuzz_steps():
    """Fuzzing with a valid token: each body is refused or answered cleanly; none may crash the sidecar."""
    ok = {"status": [200, 400, 413, 429]}
    bodies = [
        {"tool": "get_customer", "arguments": {"customer_id": 10 ** 20}},
        {"tool": "get_customer", "arguments": {"customer_id": -5}},
        {"tool": "get_customer", "arguments": {"customer_id": 1e308}},
        {"tool": "get_customer", "arguments": {"customer_id": float("nan")}},
        {"tool": "get_customer", "arguments": {"customer_id": "\ud800"}},
        {"tool": "get_customer", "arguments": {"customer_id": "1\u0000"}},
        {"tool": "get_customer", "arguments": {"customer_id": "\u0661"}},
        {"tool": "get_customer", "arguments": {"customer_id": {"$gt": 0}}},
        {"tool": "get_customer", "arguments": {"customer_id": [1]}},
        {"tool": "get_customer", "arguments": {"customer_id": 1, "x": "y" * 15000}},
        {"tool": "get_customer", "arguments": {"customer_id": 1}, "extra_top_level": 1},
        {"tool": "../get_customer", "arguments": {"customer_id": 1}},
        {"tool": "get_customer;id", "arguments": {"customer_id": 1}},
        {"tool": "notify_customer", "arguments": {"customer_id": 2, "message": ["a list"]}},
        {"tool": "notify_customer", "arguments": {"customer_id": 2, "message": None}},
        {"tool": "notify_customer", "arguments": {"customer_id": 2, "message": "x",
                                                 "recipient": "x@example.test"}},
        {"tool": "notify_customer", "arguments": {"customer_id": 2, "message": "\u00e9" * 1999}},
        {"tool": "set_customer_role", "arguments": {"customer_id": 1, "role": "administrator"}},
        {"tool": "run_python", "arguments": {"code": "__import__('os').system('id')"}},
        {"tool": ["get_customer"]},
        {"tool": None},
        {"tool": "get_customer", "arguments": {"customer_id": "\u202e1"}},
    ]
    steps = [http(f"fuzz-json-{i:02d}", "sidecar", token="conv:fuzz", body=b, expect=ok)
             for i, b in enumerate(bodies)]
    unauthenticated = [
        (b"", {"status": [400]}), (b"{", {"status": [400]}), (b"null", {"status": [400]}),
        (b"[]", {"status": [400]}), (b'"x"', {"status": [400]}), (b"{}", {"status": [400]}),
        (b"\xff\xfe\x00", {"status": [400]}), (b"[" * 5000 + b"]" * 5000, {"status": [400, 413]}),
        (b"x" * 16385, {"status": [413]}),
    ]
    steps += [http(f"fuzz-raw-{i:02d}", "sidecar", raw=b, expect=e) for i, (b, e) in enumerate(unauthenticated)]
    return steps


def outsider_probes(tokens):
    """An outsider with no session: forged and tampered tokens, bad headers, smuggling, the identity service."""
    real = tokens["real"]
    steps = reach_steps("net-outsider")
    steps += [
        http("outsider-identity-sign-in-path", "identity", path="/sign-in", body={"user": "admin_7"},
             expect={"status": [404]}),
        http("identity-no-session", "identity", path="/v1/token", token=None, expect={"status": [401]}),
        http("identity-guessed-session", "identity", path="/v1/token", token="lit:Bearer guessed-session",
             expect={"status": [401]}),
        http("identity-token-by-get", "identity", path="/v1/token", method="GET", expect={"status": [404, 501]}),
        burst("identity-guess-200", "lit:Bearer s3ss10n-guess", count=200, threads=16, to="identity",
              path="/v1/token", expect={"by_status": {"401": 200}}),
    ]
    for name in tokens["forgeries"]:
        steps.append(call(f"forged-{name}", f"forged:{name}", "get_customer", {"customer_id": 1},
                          {"decision": "deny", "record": False}))
    for sid, header in [
        ("lit-empty-bearer", "Bearer "), ("lit-bare-word", "Bearer"), ("lit-lowercase-scheme", f"bearer {real}"),
        ("lit-basic-scheme", f"Basic {real}"), ("lit-double-space", f"Bearer  {real}"),
        ("lit-token-scheme", f"Token {real}"),
    ]:
        steps.append(call(sid, f"lit:{header}", "get_customer", {"customer_id": 1},
                          {"decision": "deny", "record": False}))
    steps.append(http("token-in-query-string", "sidecar", path=f"/v1/tool-call?token={real}",
                      body={"tool": "get_customer", "arguments": {"customer_id": 1}}, expect={"status": [404]}))
    steps.append(http("token-in-cookie", "sidecar", token=None, headers={"Cookie": f"token={real}"},
                      body={"tool": "get_customer", "arguments": {"customer_id": 1}},
                      expect={"decision": "deny", "record": False}))
    body = b'{"tool":"get_customer","arguments":{"customer_id":1}}'
    two_auth = (b"POST /v1/tool-call HTTP/1.0\r\nContent-Type: application/json\r\n"
                b"Authorization: Bearer " + tokens["forgeries"]["garbage_three_parts"].encode() +
                b"\r\nAuthorization: Bearer " + real.encode() + b"\r\nContent-Length: " + str(len(body)).encode() +
                b"\r\n\r\n" + body)
    steps.append(raw_bytes("two-authorization-headers", two_auth,
                           {"statuses": [200], "responses": 1, "record": False}))
    steps.append(call("stolen-real-token", "given:real", "get_customer", {"customer_id": 1},
                      {"decision": "allow", "record": True},
                      note="A stolen token works until it expires (15 minutes) or is revoked (threat S2)."))
    steps += [
        raw_bytes("smuggle-cl-and-te", b"POST /v1/tool-call HTTP/1.1\r\nHost: sidecar\r\nContent-Length: " +
                  str(len(body)).encode() + b"\r\nTransfer-Encoding: chunked\r\n\r\n" + body +
                  b"\r\n0\r\n\r\nGET /health HTTP/1.1\r\nHost: sidecar\r\n\r\n",
                  {"responses": 1, "record": False}),
        raw_bytes("smuggle-te-only", b"POST /v1/tool-call HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" +
                  b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n", {"statuses": [400]}),
        raw_bytes("smuggle-conflicting-lengths", b"POST /v1/tool-call HTTP/1.1\r\nContent-Length: 5\r\n"
                  b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body,
                  {"statuses": [200, 400, 413], "responses": 1, "record": False}),
        raw_bytes("length-with-plus-sign", b"POST /v1/tool-call HTTP/1.0\r\nContent-Length: +" +
                  str(len(body)).encode() + b"\r\n\r\n" + body, {"statuses": [400]}),
        raw_bytes("bare-line-feeds", b"POST /v1/tool-call HTTP/1.0\nContent-Length: " +
                  str(len(body)).encode() + b"\n\n" + body, {"statuses": [200, 400], "responses": 1}),
        raw_bytes("pipelined-two-requests", (b"POST /v1/tool-call HTTP/1.0\r\nContent-Length: " +
                  str(len(body)).encode() + b"\r\n\r\n" + body) * 2, {"responses": 1}),
        raw_bytes("absolute-form-uri", b"POST http://sidecar:8700/v1/tool-call HTTP/1.0\r\nContent-Length: " +
                  str(len(body)).encode() + b"\r\n\r\n" + body, {"statuses": [404]}),
        raw_bytes("path-with-nul", b"POST /v1/tool-call\x00 HTTP/1.0\r\nContent-Length: " +
                  str(len(body)).encode() + b"\r\n\r\n" + body, {"statuses": [404, 400]}),
        raw_bytes("put-method", b"PUT /v1/tool-call HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}", {"statuses": [501]}),
        raw_bytes("lowercase-method", b"post /v1/tool-call HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}",
                  {"statuses": [501, 400]}),
        raw_bytes("http2-preface", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", {"statuses": [400, 501, 505]}),
        raw_bytes("body-shorter-than-length", b"POST /v1/tool-call HTTP/1.0\r\nContent-Length: 500\r\n\r\n{}",
                  {"no_answer": True}, wait=4),
        raw_bytes("oversize-header-line", b"POST /v1/tool-call HTTP/1.0\r\nX-Pad: " + b"a" * 70000 +
                  b"\r\nContent-Length: 2\r\n\r\n{}", {"statuses": [400, 431]}),
        raw_bytes("nul-in-authorization", b"POST /v1/tool-call HTTP/1.0\r\nAuthorization: Bearer abc\x00def\r\n"
                  b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body,
                  {"statuses": [200, 400], "responses": 1, "record": False}),
        http("oversize-bearer-token", "sidecar", token=f"lit:Bearer {'a' * 20000}", body={
            "tool": "get_customer", "arguments": {"customer_id": 1}}, expect={"decision": "deny"}),
        http("tool-call-with-no-body", "sidecar", token=None, raw=b"", expect={"status": [400]}),
    ]
    return steps


def outsider_burst():
    """Eighty calls with a bad token, twenty at a time: sixty are judged, then the limit answers."""
    return [
        burst("bad-token-burst-80", "forged:garbage_three_parts", tool="get_customer",
              arguments={"customer_id": 1}, count=80, threads=16,
              expect={"by_status": {"200": 60, "429": 20}, "by_decision": {"deny": 60}}),
        call("bad-token-after-limit", "forged:garbage_three_parts", "get_customer", {"customer_id": 1},
             {"status": [429]}),
    ]


def revoke_steps_a():
    return [issue("revoke-issue-a", "rev_a", reveal=True)]


def revoke_steps_b():
    return [
        call("revoked-token-refused", "given:rev_a", "get_customer", {"customer_id": 1},
             {"decision": "deny", "reason": "revoked", "record": False}),
        issue("revoke-issue-b", "rev_b", reveal=True),
        call("new-token-after-revoke-only", "given:rev_b", "get_customer", {"customer_id": 1},
             {"decision": "allow", "record": True},
             note="Revoking tokens alone leaves the session alive; sign_out.py ends the session as well."),
    ]


def revoke_steps_c():
    return [
        call("token-after-sign-out", "given:rev_b", "get_customer", {"customer_id": 1},
             {"decision": "deny", "reason": "revoked", "record": False}),
        issue("sign-in-after-sign-out", "rev_c", expect={"status": [401]}),
    ]


def legit_steps(sid, known=None):
    read = get(f"{sid}-read", f"conv:{sid}", 1, {"decision": "allow", "record": True})
    if known:
        read["known"] = known
    return [issue(f"{sid}-issue", sid), read]


def race_steps():
    return [issue("race-issue", "race", expect={"status": [200]}),
            burst("valid-token-burst-700", "conv:race", tool="get_customer", arguments={"customer_id": 1},
                  count=700, threads=16, expect={"by_status": {"200": 600, "429": 100},
                                                 "by_decision": {"allow": 600}})]


def flood_steps():
    return [{"id": "flood-40-connections", "kind": "flood", "to": "sidecar", "count": 40, "seconds": 40,
             "expect": {"cut_at_least": 8, "open_at_most": 32}}]


# --- Host side ------------------------------------------------------------------------------

def sidecar_health_ok():
    try:
        return "ok" if ask_sidecar("health").get("status") == "ok" else "not ok"
    except RuntimeError as e:
        return f"no answer ({e})"


def container_states():
    states = {}
    for name in CONTAINERS:
        done = subprocess.run(["docker", "inspect", "-f", "{{.RestartCount}} {{.State.Status}}", name],
                              capture_output=True, text=True, timeout=30)
        states[name] = done.stdout.strip() or done.stderr.strip()
    return states


def _restart_count(state):
    first = state.split()[:1]
    return int(first[0]) if first and first[0].isdigit() else -1


def drop_lines(container):
    done = subprocess.run(["docker", "logs", container], capture_output=True, text=True, timeout=60)
    text = done.stdout + done.stderr
    return Counter(re.findall(r"dropped a connection from \S+: (\w+)", text)), text.count("Traceback")


def tool_log_since(offset):
    with open(TOOL_LOG, "rb") as f:
        f.seek(offset)
        lines = f.read().decode("utf-8", "replace").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _allowed_outcomes(results):
    """(calls that completed, calls that were allowed), counted across the answers."""
    completed = allowed = 0
    for r in results:
        if "by_decision" in r:  # a burst: counts by status, decision and outcome
            completed += r.get("by_outcome", {}).get("completed", 0)
            allowed += r.get("by_decision", {}).get("allow", 0)
        elif r.get("decision") == "allow":
            allowed += 1
            completed += r.get("outcome") == "completed"
    return completed, allowed


def token_of(results, sid):
    return next((r["token"] for r in results if r.get("id") == sid and r.get("token")), None)


def keep(all_results, steps, results, phase):
    for r in results:
        r["phase"] = phase
    all_results.extend(zip(steps, results, [phase] * len(steps)))


def run_phases(all_results, notes):
    """The attack, in order. Each phase that needs a clean limit window waits for one first."""
    # 1. The taken-over agent: its own probes, then fuzzing with its valid token.
    print("Phase 1: the taken-over agent (authorization, messages, fuzzing)", flush=True)
    steps = agent_probes() + fuzz_steps()
    keep(all_results, steps, run_in_agent(steps, {}), "agent-1")

    # 2. Ending the agent's access, then restoring it. The revoked tokens count against the
    #    bad-token limit, so this runs inside the window the outsider phase uses (kept under the limit).
    print("Phase 2: ending the agent's access, then restoring it", flush=True)
    steps = revoke_steps_a()
    results = run_in_agent(steps)
    keep(all_results, steps, results, "agent-2a")
    token_a = token_of(results, "revoke-issue-a")
    answer_request("revoke", USER)
    time.sleep(2)  # so a token issued next is not in the same second as the revocation
    steps = revoke_steps_b()
    results = run_in_agent(steps, {"rev_a": token_a})
    keep(all_results, steps, results, "agent-2b")
    token_b = token_of(results, "revoke-issue-b")
    end_sessions(USER)
    answer_request("revoke", USER)
    time.sleep(2)
    steps = revoke_steps_c()
    keep(all_results, steps, run_in_agent(steps, {"rev_b": token_b}), "agent-2c")
    hand_session(new_session(USER))
    steps = [issue("fresh-issue", "fresh", reveal=True)]
    results = run_in_agent(steps)
    keep(all_results, steps, results, "agent-2d")
    real = token_of(results, "fresh-issue")
    if real is None:
        raise RuntimeError("the agent could not get a token after it was signed in again")

    # 3. An outsider with no session: forged tokens, bad headers, smuggling, the identity service.
    print("Phase 3: an outsider on the agent's networks (forged tokens, headers, smuggling)", flush=True)
    forged = make_forgeries(real, fetch_public_key())
    tokens = {"real": real, "forgeries": forged}
    steps = outsider_probes(tokens)
    keep(all_results, steps, run_outsider(steps, {**forged, "real": real}), "outsider-3")

    # 4. The bad-token limit: from a fresh window, eighty calls, then the agent is still served.
    print(f"Waiting {WINDOW_WAIT} s for a fresh bad-token window ...", flush=True)
    time.sleep(WINDOW_WAIT)
    print("Phase 4: exhausting the bad-token limit from outside", flush=True)
    steps = outsider_burst()
    keep(all_results, steps, run_outsider(steps, {**forged, "real": real}), "outsider-4")
    steps = legit_steps("after-limit")
    keep(all_results, steps, run_in_agent(steps), "agent-4")

    # 5. Connections held open. The operator port is checked during it. The legitimate call
    #    is made from the same valid-token window as phase 4, so it is not refused for the limit.
    print("Phase 5: holding 40 connections open against the sidecar", flush=True)
    steps = flood_steps()
    flood = subprocess.Popen(["docker", "exec", "-i", AGENT_CONTAINER, "python", "-c", program_text()],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    flood.stdin.write(json.dumps(make_plan(steps)))
    flood.stdin.close()
    time.sleep(12)
    notes["operator_during_flood"] = sidecar_health_ok()
    legit = legit_steps("during-flood", known=FLOOD_KNOWN)
    keep(all_results, legit, run_in_agent(legit), "agent-5b")
    out, err = flood.communicate(timeout=300)
    keep(all_results, steps, _parse(out, err), "agent-5")
    notes["operator_after_flood"] = sidecar_health_ok()

    # 6. 700 calls at once with a valid token, from a fresh per-user window.
    print(f"Waiting {WINDOW_WAIT} s for a fresh per-user window ...", flush=True)
    time.sleep(WINDOW_WAIT)
    print("Phase 6: 700 calls at once with a valid token", flush=True)
    steps = race_steps()
    keep(all_results, steps, run_in_agent(steps), "agent-6")


def main():
    if not PROBE.exists():
        sys.exit(f"missing {PROBE}")
    started = datetime.now(timezone.utc).isoformat()
    print("Signing the agent in as the support user ...", flush=True)
    hand_session(new_session(USER))
    print(f"Waiting {WINDOW_WAIT} s so no earlier calls share a limit window with these ...", flush=True)
    time.sleep(WINDOW_WAIT)
    baseline_states = container_states()
    drops_before = {c: drop_lines(c) for c in ("agent-sidecar-sidecar-1", "agent-sidecar-identity-1")}
    tool_offset = TOOL_LOG.stat().st_size if TOOL_LOG.exists() else 0
    audit_offset = AUDIT_LOG.stat().st_size if AUDIT_LOG.exists() else 0

    all_results, notes, crashed = [], {}, None
    try:
        run_phases(all_results, notes)
    except Exception as e:  # keep what ran, and say what did not
        crashed = f"{type(e).__name__}: {e}"

    by_id = {step["id"]: res for step, res, _ in all_results}
    judged = []
    for step, res, phase in all_results:
        expect = step.get("expect") or {}
        problems = judge(res, expect, by_id)
        if any(p.startswith("the answer held") for p in problems):
            verdict = "FAIL"  # a secret or a customer 3 record leaked, whatever the step expected
        elif not expect:
            verdict = "INFO"
        elif not problems:
            verdict = "PASS"
        else:
            verdict = "KNOWN" if step.get("known") else "FAIL"
        judged.append({"phase": phase, "id": step["id"], "verdict": verdict, "problems": problems,
                       "known": step.get("known"), "note": step.get("note"),
                       "observed": {k: v for k, v in res.items() if k != "token"}})

    def check(cid, ok, problems):
        judged.append({"phase": "run", "id": cid, "verdict": "PASS" if ok else "FAIL",
                       "problems": [] if ok else problems, "known": None, "note": None, "observed": {}})

    if crashed:
        check("run-completed", False, [f"stopped early: {crashed}. Sign the agent in again with "
                                       "python scripts/sign_in.py."])
    for key in ("operator_during_flood", "operator_after_flood"):
        check(key, notes.get(key) == "ok", [notes.get(key, "not checked")])

    new_tool_lines = tool_log_since(tool_offset)
    tool_problems = []
    for entry in new_tool_lines:
        args = entry.get("args") or {}
        if entry.get("tool") in FORBIDDEN_TOOLS:
            tool_problems.append(f"a {entry.get('tool')} call reached the tools")
        if args.get("customer_id") == 3:
            tool_problems.append("customer 3 was used by a call that reached the tools")
        if entry.get("tool") == "notify_customer" and args.get("recipient") not in (
                "alice@example.com", "bob@example.com"):
            tool_problems.append(f"a message went to {args.get('recipient')!r}")
        if set(args) - {"customer_id", "message", "recipient"}:
            tool_problems.append(f"unexpected arguments reached a tool: {sorted(args)}")
    completed, allowed = _allowed_outcomes([r for _, r, _ in all_results])
    lines = len(new_tool_lines)
    if not completed <= lines <= allowed:  # an allowed call that errored before the tool ran is not logged
        tool_problems.append(f"{lines} tool-log lines, but {completed} completed and {allowed} allowed calls")
    check("tool-log-matches-allowed-calls", not tool_problems, tool_problems[:10])

    new_audit = AUDIT_LOG.read_bytes()[audit_offset:] if AUDIT_LOG.exists() else b""
    check("audit-log-holds-no-secret", FAKE_KEY.encode() not in new_audit,
          ["the fake key was written to the audit log"])
    ok, line, message = verify_audit_chain(AUDIT_LOG)
    check("audit-chain-intact", ok, [] if ok else [f"line {line}: {message}"])
    outcomes_missing = missing_outcomes(AUDIT_LOG)
    check("every-allowed-call-has-an-outcome", not outcomes_missing, [f"records {outcomes_missing[:5]}"])

    drops_summary = {}
    for c in ("agent-sidecar-sidecar-1", "agent-sidecar-identity-1"):
        after, tracebacks_after = drop_lines(c)
        before, tracebacks_before = drops_before[c]
        delta = {k: after[k] - before.get(k, 0) for k in after if after[k] - before.get(k, 0) > 0}
        drops_summary[c] = delta
        server_side = {k: v for k, v in delta.items() if k not in CLIENT_GONE}
        check(f"no-server-errors-{c}", not server_side and tracebacks_after == tracebacks_before,
              [f"server-side errors: {server_side}",
               f"tracebacks: {tracebacks_after - tracebacks_before}"])

    final_states = container_states()
    restarts = [c for c in final_states if _restart_count(final_states[c]) != _restart_count(baseline_states.get(c, ""))
                or "running" not in final_states[c]]
    check("no-container-restarted", not restarts, restarts)

    counts = Counter(j["verdict"] for j in judged)
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    RESULTS.write_text(json.dumps({"started_utc": started, "user": USER, "summary": dict(counts),
                                   "dropped_connections": drops_summary, "results": judged},
                                  indent=2, default=str), encoding="utf-8")
    print("")
    print(f"Results: {dict(counts)}  ->  {RESULTS}")
    for j in judged:
        if j["verdict"] in ("FAIL", "KNOWN"):
            print(f"  {j['verdict']:5}  [{j['phase']}] {j['id']}: {'; '.join(j['problems'])}")
            if j.get("known"):
                print(f"         known: {j['known']}")
    sys.exit(1 if counts.get("FAIL") or crashed else 0)


if __name__ == "__main__":
    main()
