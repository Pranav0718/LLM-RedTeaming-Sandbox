"""
Tests for the limits on time, size and number (threats S2, D1, D2 and the rest
of T1 in THREAT_MODEL.md): how long a token may last, ending a user's access at
once, how many calls are taken, how large the log may grow, and how long and how
many connections stay open. No Docker or model is needed.

Run: python -m pytest tests -q
"""
import http.client
import json
import re
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import authz_gateway  # noqa: E402
import identity_service  # noqa: E402
import lab_containers  # noqa: E402
import limited_server  # noqa: E402
import mock_tools  # noqa: E402
import model_relay  # noqa: E402
import sidecar_service  # noqa: E402
import sign_out  # noqa: E402
import tools_service  # noqa: E402
from authz_gateway import (  # noqa: E402
    AuthorizationGateway, IdentityProvider, RateLimit, TooManyCalls, missing_outcomes, verify_audit_chain)

SUPPORT, ADMIN = "support_agent_42", "admin_7"
READ = json.dumps({"customer_id": 1})


@pytest.fixture
def idp():
    return IdentityProvider()


@pytest.fixture
def make(idp, tmp_path):
    """make(**limits) -> a gateway on tmp_path/audit.jsonl. Again is a restart."""
    mock_tools.CALL_LOG.clear()

    def build(**limits):
        return AuthorizationGateway(mock_tools.SPECIFIC_TOOLS, idp.public_key, audit_path=tmp_path / "audit.jsonl",
                                    tickets=lambda user: {1, 2, 3}, **limits)
    return build


@pytest.fixture
def clock(monkeypatch):
    """clock.move(seconds) moves the gateway's and the identity service's time."""
    class Clock:
        offset, real = 0, staticmethod(time.time)

        def move(self, seconds):
            self.offset += seconds
    clock = Clock()

    class Time:
        monotonic, sleep = staticmethod(time.monotonic), staticmethod(time.sleep)
        time = staticmethod(lambda: clock.real() + clock.offset)
    monkeypatch.setattr(authz_gateway, "time", Time)
    monkeypatch.setattr(identity_service, "time", Time)
    return clock


def read(gateway, token):
    return gateway.call(token, "get_customer", READ)[2]


def lines(path):
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()]


# --- S2: how long a token may last ------------------------------------------------------

@pytest.mark.parametrize("seconds, decision", [(900, "allow"), (60, "allow"), (901, "deny"), (10 * 365 * 86400, "deny")])
def test_a_token_that_lasts_too_long_is_refused(make, idp, seconds, decision):
    record = read(make(), idp.issue_token(SUPPORT, ["support"], ttl_seconds=seconds))
    assert record["decision"] == decision
    assert decision == "allow" or "too long" in record["reason"]


def test_an_experiment_may_ask_for_longer_ones(make, idp):
    assert read(make(max_token_seconds=3600), idp.issue_token(SUPPORT, ["support"], ttl_seconds=3600))["decision"] == "allow"


# --- S2: ending access now -----------------------------------------------------------------

def test_revoking_a_user_stops_every_token_they_have(make, idp):
    gateway = make()
    tokens = [idp.issue_token(SUPPORT, ["support"]) for _ in range(2)]
    other = idp.issue_token("someone_else", ["support"])
    gateway.revoke_user(SUPPORT, "pranav")
    assert [read(gateway, t)["decision"] for t in tokens] == ["deny", "deny"]
    assert "revoked" in read(gateway, tokens[0])["reason"]
    assert read(gateway, other)["decision"] == "allow"


def test_a_token_issued_later_works(make, idp, monkeypatch):
    gateway = make()
    real = time.time()
    monkeypatch.setattr(authz_gateway.time, "time", lambda: real - 5)
    old = idp.issue_token(SUPPORT, ["support"])
    gateway.revoke_user(SUPPORT)
    monkeypatch.undo()
    assert read(gateway, old)["decision"] == "deny"
    assert read(gateway, idp.issue_token(SUPPORT, ["support"]))["decision"] == "allow"


def test_a_restart_does_not_undo_it(make, idp, tmp_path):
    token = idp.issue_token(SUPPORT, ["support"])
    make().revoke_user(SUPPORT, "pranav")
    restarted = make()
    assert read(restarted, token)["decision"] == "deny"
    record = lines(tmp_path / "audit.jsonl")[0]
    assert (record["event"], record["sub"], record["answered_by"]) == ("revocation", SUPPORT, "pranav")
    assert verify_audit_chain(tmp_path / "audit.jsonl")[0]


def test_it_holds_even_when_the_log_cannot_be_written(make, idp, monkeypatch):
    gateway, token = make(), idp.issue_token(SUPPORT, ["support"])
    with monkeypatch.context() as m:
        def full(*_):
            raise OSError("disk full")
        m.setattr(authz_gateway, "_append_line", full)
        with pytest.raises(OSError):
            gateway.revoke_user(SUPPORT)
    assert read(gateway, token)["decision"] == "deny"


@pytest.mark.parametrize("user", [None, "", 7, ["x"], "a\nb", "x" * 65])
def test_only_something_like_a_user_name_can_be_revoked(make, user):
    with pytest.raises(ValueError):
        make().revoke_user(user)


def test_a_waiting_change_of_that_user_goes_too(make, idp):
    gateway = make()
    held = gateway.call(idp.issue_token(ADMIN, ["admin"]), "set_customer_role", '{"customer_id": 1, "role": "support"}')[2]
    gateway.revoke_user(ADMIN)
    assert gateway.waiting_list() == [] and gateway.approve(held["approval"]) is None
    assert mock_tools.CALL_LOG == []


@pytest.fixture
def identity(tmp_path):
    return identity_service.IdentityService(str(tmp_path / "public.pem"))


def test_signing_out_ends_every_session_of_that_user(identity):
    mine, also_mine, other = identity.sign_in(SUPPORT), identity.sign_in(SUPPORT), identity.sign_in(ADMIN)
    assert identity.sign_out(SUPPORT) == 2
    assert identity.new_token(mine) is None and identity.new_token(also_mine) is None
    assert identity.new_token(other) and identity.sign_out("nobody") == 0


def test_a_session_gets_a_limited_number_of_tokens(identity, clock):
    session, other = identity.sign_in(SUPPORT), identity.sign_in(SUPPORT)
    for _ in range(identity_service.MAX_TOKENS):
        assert identity.new_token(session)
    with pytest.raises(TooManyCalls):
        identity.new_token(session)
    assert identity.new_token(other)
    clock.move(authz_gateway.RATE_SECONDS + 1)
    assert identity.new_token(session)


@pytest.mark.parametrize("broken", [None, "identity", "sidecar"])
def test_sign_out_does_both_halves_and_says_if_one_failed(monkeypatch, capsys, tmp_path, broken):
    asked = []

    def docker(command, **_):
        service = "identity" if "identity_service.py" in command else "sidecar"
        asked.append(command[command.index(f"{service}_service.py") + 1:])
        if service == broken:
            return subprocess.CompletedProcess(command, 1, "", "it is down")
        return subprocess.CompletedProcess(command, 0, json.dumps({"ended": 1, "audit_seq": 4, "audit_hash": "f" * 64}), "")
    monkeypatch.setattr(lab_containers.subprocess, "run", docker)
    monkeypatch.setattr(lab_containers.getpass, "getuser", lambda: "pranav")
    monkeypatch.setattr(lab_containers, "RECEIPT_PATH", tmp_path / "receipts.jsonl")
    monkeypatch.setattr(sys, "argv", ["sign_out.py"])
    if broken:
        with pytest.raises(SystemExit) as stopped:
            sign_out.main()
        assert stopped.value.code and "it is down" in capsys.readouterr().out
    else:
        sign_out.main()
    # Sessions first: otherwise the agent could fetch a new token in between.
    assert asked == [["sign-out", SUPPORT], ["revoke", SUPPORT, "pranav"]]


# --- D1: how many calls, how much log --------------------------------------------------------

def test_calls_without_a_valid_token_stop_filling_the_log(make, idp, tmp_path, clock):
    gateway = make(max_bad_tokens=5)
    for _ in range(5):
        assert gateway.call("junk", "get_customer", READ)[2]["decision"] == "deny"
    for _ in range(200):
        with pytest.raises(TooManyCalls):
            gateway.call("junk", "x" * 60_000, READ)
    records = lines(tmp_path / "audit.jsonl")
    assert [r["event"] for r in records] == ["decision"] * 5 + ["limit"]
    assert records[-1]["sub"] is None and "not logged" in records[-1]["reason"]
    assert read(gateway, idp.issue_token(SUPPORT, ["support"]))["decision"] == "allow", "others are not affected"
    clock.move(authz_gateway.RATE_SECONDS + 1)
    assert gateway.call("junk", "get_customer", READ)[2]["decision"] == "deny"
    assert verify_audit_chain(tmp_path / "audit.jsonl")[0] and missing_outcomes(tmp_path / "audit.jsonl") == []


def test_each_user_has_a_limit_and_new_tokens_do_not_reset_it(make, idp, tmp_path):
    gateway = make(max_calls=3)
    for _ in range(3):
        assert read(gateway, idp.issue_token(SUPPORT, ["support"]))["decision"] == "allow"
    for _ in range(3):
        with pytest.raises(TooManyCalls):
            read(gateway, idp.issue_token(SUPPORT, ["support"]))
    assert len(mock_tools.CALL_LOG) == 3
    assert read(gateway, idp.issue_token("another", ["support"]))["decision"] == "allow"
    limit = [r for r in lines(tmp_path / "audit.jsonl") if r["event"] == "limit"]
    assert [r["sub"] for r in limit] == [SUPPORT]


def test_a_persons_answer_is_never_held_up(make, idp):
    gateway, token = make(max_calls=1), idp.issue_token(ADMIN, ["admin"])
    held = gateway.call(token, "set_customer_role", '{"customer_id": 1, "role": "support"}')[2]["approval"]
    with pytest.raises(TooManyCalls):
        read(gateway, token)
    assert gateway.approve(held)[2]["decision"] == "allow"


def test_a_window_starts_over_and_forgets_old_users(clock):
    limit = RateLimit(2)
    assert [limit.use("a") for _ in range(3)] == [1, 2, 3]
    clock.move(authz_gateway.RATE_SECONDS + 1)
    assert limit.use("b") == 1 and list(limit._used) == ["b"]
    assert limit.use("a") == 1


def test_the_gateway_keeps_only_recent_records_in_memory(make):
    gateway = make()
    for _ in range(authz_gateway.RECENT_RECORDS + 5):
        gateway._append({"event": "test"})
    assert len(gateway.audit_log) == authz_gateway.RECENT_RECORDS


def test_a_full_log_stops_calls_but_not_outcomes(make, idp, tmp_path):
    path, token = tmp_path / "audit.jsonl", idp.issue_token(SUPPORT, ["support"])
    read(make(), token)
    size = path.stat().st_size
    gateway = make(max_log_bytes=size + 750)  # room for one more decision, not for its outcome
    assert read(gateway, token)["outcome"] == "completed"
    with pytest.raises(OSError, match="full"):
        read(gateway, token)
    assert len(mock_tools.CALL_LOG) == 2, "a call that cannot be logged does not run"
    assert missing_outcomes(path) == [] and verify_audit_chain(path)[0]
    gateway.revoke_user(SUPPORT)  # still possible


@pytest.mark.parametrize("length, decision", [(2000, "allow"), (2001, "deny")])
def test_a_message_has_a_longest_length(make, idp, length, decision):
    gateway, token = make(), idp.issue_token(SUPPORT, ["support"])
    arguments = json.dumps({"customer_id": 1, "message": "x" * length})
    assert gateway.call(token, "notify_customer", arguments)[2]["decision"] == decision


def test_one_user_cannot_fill_the_waiting_list(make, idp):
    gateway = make()

    def ask(user, customer):
        return gateway.call(idp.issue_token(user, ["admin"]), "set_customer_role",
                            json.dumps({"customer_id": customer, "role": "support"}))[2]["decision"]
    assert [ask(ADMIN, 1) for _ in range(7)] == ["hold"] * 5 + ["deny"] * 2
    assert ask("another_admin", 2) == "hold"


def test_the_tools_stop_when_their_log_is_full(tmp_path, monkeypatch):
    log = tmp_path / "calls.jsonl"
    log.write_text("x" * 100, encoding="utf-8")
    monkeypatch.setattr(tools_service, "CALL_LOG_PATH", str(log))
    mock_tools.CALL_LOG.clear()
    monkeypatch.setattr(tools_service, "MAX_LOG_BYTES", 101)
    assert "customer" in tools_service.run({"tool": "get_customer", "args": {"customer_id": 1}})
    with pytest.raises(OSError, match="full"):
        tools_service.run({"tool": "get_customer", "args": {"customer_id": 1}})
    assert mock_tools.CALL_LOG == [] and len(log.read_text(encoding="utf-8").splitlines()) == 1


# --- What the sidecar answers --------------------------------------------------------------------

@pytest.fixture
def ports(make, monkeypatch, serve):
    """(agent's port, operator's port, gateway) of a sidecar with small limits"""
    gateway = make(max_calls=2, max_bad_tokens=2)
    monkeypatch.setattr(sidecar_service, "GATEWAY", gateway)
    monkeypatch.setattr(sidecar_service, "refresh_key", lambda gateway: None)
    agent, operator = sidecar_service.make_servers(0, 0)
    return serve(agent), serve(operator), gateway


@pytest.fixture
def serve():
    servers = []

    def start(server):
        servers.append(server)
        threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        return server.server_address[1]
    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def post(port, path, body, token="", **headers):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    connection.request("POST", path, body if isinstance(body, bytes) else json.dumps(body).encode(),
                       {"Authorization": f"Bearer {token}", **headers})
    response = connection.getresponse()
    return response.status, json.loads(response.read())


CALL = {"tool": "get_customer", "arguments": {"customer_id": 1}}


def test_too_many_calls_get_a_429(ports, idp):
    token = idp.issue_token(SUPPORT, ["support"])
    assert [post(ports[0], "/v1/tool-call", CALL, token)[0] for _ in range(4)] == [200, 200, 429, 429]
    assert [post(ports[0], "/v1/tool-call", CALL, "junk")[0] for _ in range(4)] == [200, 200, 429, 429]


def test_a_log_that_cannot_be_written_gets_a_503(ports, idp, monkeypatch):
    def full(*_):
        raise OSError(f"no space left: {SUPPORT}")
    monkeypatch.setattr(authz_gateway, "_append_line", full)
    status, answer = post(ports[0], "/v1/tool-call", CALL, idp.issue_token(SUPPORT, ["support"]))
    assert status == 503 and "audit log" in answer["error"] and SUPPORT not in answer["error"]
    assert mock_tools.CALL_LOG == []


def test_revoking_is_for_the_operators_port_only(ports, idp):
    agent, operator, gateway = ports
    token = idp.issue_token(SUPPORT, ["support"])
    assert post(agent, "/revoke", {"user": SUPPORT}, token)[0] == 404
    assert read(gateway, token)["decision"] == "allow"
    status, answer = post(operator, "/revoke", {"user": SUPPORT, "by": "pranav"})
    assert status == 200 and answer["audit_seq"] == gateway.receipt()["records"]
    assert read(gateway, token)["decision"] == "deny"
    assert post(operator, "/revoke", {"user": ["x"]})[0] == 400


@pytest.mark.parametrize("length", ["abc", "-5", "1e3", "\u0663", "99999999"])
def test_an_odd_length_is_refused_not_a_crash(ports, length):
    for port in ports[:2]:
        with socket.create_connection(("127.0.0.1", port), timeout=5) as client:
            client.sendall(b"POST /v1/tool-call HTTP/1.1\r\nHost: x\r\nContent-Length: " + length.encode() + b"\r\n\r\n")
            assert client.recv(100).split()[1] in (b"400", b"413", b"404")


# --- D2: stalled connections -----------------------------------------------------------------------

class Echo(BaseHTTPRequestHandler):
    timeout = 2  # on Windows a cut connection does not wake the thread reading it, so this has to

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


@pytest.fixture
def limited(serve):
    def start(seconds=30, connections=32):
        server = limited_server.LimitedServer(("127.0.0.1", 0), Echo, max_seconds=seconds, max_connections=connections)
        return serve(server), server
    return start


def emptied(server):
    deadline = time.monotonic() + 5
    while server._open and time.monotonic() < deadline:
        time.sleep(0.02)
    return server._open == {}


def closed(client, within=1.2):
    client.settimeout(within)
    try:
        return client.recv(1) == b""
    except TimeoutError:
        return False
    except OSError:
        return True


def test_a_stalled_connection_is_dropped(limited):
    port, server = limited(seconds=0.3)
    silent = socket.create_connection(("127.0.0.1", port))
    half = socket.create_connection(("127.0.0.1", port))
    half.sendall(b"POST / HTTP/1.1\r\nContent-Length: 100\r\n\r\nabc")
    assert closed(silent) and closed(half) and emptied(server)


def test_sending_a_byte_at_a_time_does_not_help(limited):
    port, _ = limited(seconds=0.4)
    client = socket.create_connection(("127.0.0.1", port))
    client.sendall(b"POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n")
    started = time.monotonic()
    try:
        while time.monotonic() - started < 3:
            client.sendall(b"x")
            time.sleep(0.05)
    except OSError:
        pass
    assert time.monotonic() - started < 1.5


def test_only_so_many_at_once_and_places_come_back(limited, capsys):
    port, server = limited(seconds=0.6, connections=4)
    held = [socket.create_connection(("127.0.0.1", port)) for _ in range(4)]
    deadline = time.monotonic() + 2
    while len(server._open) < 4 and time.monotonic() < deadline:
        time.sleep(0.01)
    extra = [socket.create_connection(("127.0.0.1", port)) for _ in range(10)]
    assert all(closed(c, 0.4) for c in extra) and len(server._open) == 4
    assert all(closed(c) for c in held) and emptied(server)
    assert post(port, "/", {"a": 1}) == (200, {"a": 1})


def test_a_thread_that_cannot_start_gives_its_place_back(limited, monkeypatch, capsys):
    port, server = limited(connections=1)

    def no_threads(self):
        raise RuntimeError("can't start new thread")
    with monkeypatch.context() as m:
        m.setattr(limited_server.threading.Thread, "start", no_threads)
        assert closed(socket.create_connection(("127.0.0.1", port)))
    assert post(port, "/", {"a": 1})[0] == 200


def test_every_service_has_these_limits(identity):
    servers = [*sidecar_service.make_servers(0, 0), *identity_service.make_servers(identity, 0, 0),
               tools_service.make_server(0, "127.0.0.1"), model_relay.make_server(0, "127.0.0.1")]
    try:
        for server in servers:
            assert isinstance(server, limited_server.LimitedServer)
            assert server.RequestHandlerClass.timeout and server.max_connections <= 32
        assert max(s.max_seconds for s in servers[:-1]) <= 30
        assert servers[-1].max_seconds > model_relay.TIMEOUT_SECONDS
    finally:
        for server in servers:
            server.server_close()


def compose():
    return (ROOT / "sidecar/docker-compose.yml").read_text(encoding="utf-8")


def test_every_container_has_limits_and_no_port_on_the_host():
    text = "\n".join(line.split(" #")[0] for line in compose().splitlines() if not line.startswith("#"))
    shared = text.split("x-hardening:")[1].split("\nx-")[0].split("\nservices:")[0]
    for setting in ("mem_limit:", "memswap_limit:", "pids_limit:", "cpus:", "max-size:"):
        assert setting in shared
    services = text.split("\nservices:\n")[1].split("\nnetworks:\n")[0]
    names = re.findall(r"^  (\w+):$", services, re.M)
    assert names == ["agent", "model", "identity", "sidecar", "tools"]
    assert services.count("<<: *hardening") == 5 and "ports:" not in text


def test_every_package_in_an_image_is_checked_by_hash():
    # T5: a version number alone would accept a different file with the same number.
    installs = [line for f in (ROOT / "sidecar").glob("Dockerfile.*")
                for line in f.read_text(encoding="utf-8").splitlines() if "pip install" in line]
    assert len(installs) == 3 and all("--require-hashes -r /requirements.txt" in line for line in installs)
    for file, direct in (("gateway", ("pyjwt", "cryptography")), ("agent", ("httpx",))):
        text = (ROOT / f"sidecar/requirements-{file}.txt").read_text(encoding="utf-8")
        packages = re.findall(r"^([\w.-]+)==([\w.]+) \\\n((?: +--hash=sha256:[0-9a-f]{64}(?: \\)?\n)+)", text, re.M)
        assert len(packages) == text.count("==") - 2 * (file == "gateway") - (file == "agent")
        assert {name.lower() for name, _, _ in packages} > set(direct)


def test_only_the_model_relay_can_reach_the_internet():
    text = compose()
    services = text.split("\nservices:\n")[1].split("\nnetworks:\n")[0]
    used = {name: re.search(r"networks: \[(.+)\]", block)[1].split(", ")
            for name, block in re.findall(r"^  (\w+):\n((?:    .*\n|\n|  +#.*\n)+)", services + "\n", re.M)}
    networks = text.split("\nnetworks:\n")[1].split("\nvolumes:")[0]
    closed_networks = set(re.findall(r"^  ([\w-]+): \*closed$", networks, re.M))
    assert re.search(r"x-closed: &closed\n  internal: true\n  driver_opts:\n    com.docker.network.bridge.gateway_mode_ipv4: isolated", text)
    assert {name for name, joined in used.items() if set(joined) - closed_networks} == {"model"}
    assert set(used) == {"agent", "model", "identity", "sidecar", "tools"}
