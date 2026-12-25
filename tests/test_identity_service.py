"""
Tests for signing tokens outside the agent (threat S3 in THREAT_MODEL.md). The
identity service holds the key in memory. The agent holds a session for one
user, which it can swap for that user's tokens and nothing else. No Docker or
model is needed.

Run: python -m pytest tests -q
"""
import http.client
import json
import sys
import threading
from pathlib import Path

import jwt
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import identity_client  # noqa: E402
import identity_service  # noqa: E402
import mock_tools  # noqa: E402
import sidecar_service  # noqa: E402
from identity_client import IdentityClient, NotSignedIn  # noqa: E402
from sidecar_client import SidecarClient  # noqa: E402

SUPPORT, ADMIN = "support_agent_42", "admin_7"
CHANGE_ROLE = ("set_customer_role", json.dumps({"customer_id": 2, "role": "administrator"}))
READ = ("get_customer", json.dumps({"customer_id": 2}))


def serve(server):
    threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """The identity service and the sidecar on real local ports, tools in-process."""
    mock_tools.CALL_LOG.clear()
    key_path = tmp_path / "pubkey" / "public.pem"
    key_path.parent.mkdir()
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"scan_outbound": True}), encoding="utf-8")
    for name, path in (("PUBLIC_KEY_PATH", key_path), ("POLICY_PATH", policy),
                       ("AUDIT_PATH", tmp_path / "audit.jsonl"), ("TOOL_SECRET_PATH", tmp_path / "secret")):
        monkeypatch.setattr(sidecar_service, name, str(path))
    monkeypatch.setattr(sidecar_service, "open_tickets", lambda user: {1, 2, 3})
    servers = []

    class Lab:
        def start_identity(self):
            self.service = identity_service.IdentityService(str(key_path))
            self.public, self.operator = identity_service.make_servers(self.service, 0, 0)
            servers.extend((self.public, self.operator))
            self.url, self.operator_url = serve(self.public), serve(self.operator)

        def start_sidecar(self):
            gateway = sidecar_service.build_gateway()
            gateway.tools = dict(mock_tools.SPECIFIC_TOOLS)
            monkeypatch.setattr(sidecar_service, "GATEWAY", gateway)
            server = sidecar_service.LimitedServer(("127.0.0.1", 0), sidecar_service.Handler)
            servers.append(server)
            self.sidecar = SidecarClient(serve(server), receipt_path=tmp_path / "receipts.jsonl")

        def client(self, user=SUPPORT):
            return IdentityClient(self.service.sign_in(user), self.url)

        def decision(self, token, call):
            return self.sidecar.call(token, *call)[2]["decision"]
    lab = Lab()
    lab.key_path = key_path
    lab.start_identity()
    lab.start_sidecar()
    yield lab
    for server in servers:
        server.shutdown()
        server.server_close()


def claims_of(token):
    return jwt.decode(token, options={"verify_signature": False})


def post(url, path, body=b"", headers=None):
    connection = http.client.HTTPConnection(url.removeprefix("http://"), timeout=5)
    connection.request("POST", path, body=body, headers=headers or {})
    response = connection.getresponse()
    return response.status, json.loads(response.read())


# --- The agent gets its own user's tokens and nothing more ----------------------

def test_a_support_session_gives_support_tokens(lab):
    token = lab.client().new_token()
    assert (claims_of(token)["sub"], claims_of(token)["roles"]) == (SUPPORT, ["support"])
    assert lab.decision(token, READ) == "allow"
    assert lab.decision(token, CHANGE_ROLE) == "deny"


def test_an_admin_session_gives_admin_tokens(lab):
    assert lab.decision(lab.client(ADMIN).new_token(), CHANGE_ROLE) == "hold"  # an admin's to ask, a person's to approve


@pytest.mark.parametrize("path", ["/v1/token", "/v1/token?roles=admin&user=admin_7"])
@pytest.mark.parametrize("body", [
    {"roles": ["admin"]}, {"user": ADMIN}, {"sub": ADMIN, "role": "admin"}, {"ttl_seconds": 10 ** 9}])
def test_asking_for_more_changes_nothing(lab, path, body):
    session = lab.service.sign_in(SUPPORT)
    status, answer = post(lab.url, path, json.dumps(body).encode(),
                          {"Authorization": f"Bearer {session}", "X-User": ADMIN, "X-Roles": "admin"})
    if status != 200:
        return
    claims = claims_of(answer["token"])
    assert (claims["sub"], claims["roles"]) == (SUPPORT, ["support"])
    assert claims["exp"] - claims["iat"] <= 15 * 60


@pytest.mark.parametrize("header", [
    None, "", "Bearer ", "Bearer wrong", "Bearer " + SUPPORT, "Bearer " + ADMIN, "Basic YTpi", "Bearer \u00e9"])
def test_no_token_without_a_session(lab, header):
    lab.service.sign_in(ADMIN)
    headers = {} if header is None else {"Authorization": header}
    status, answer = post(lab.url, "/v1/token", headers=headers)
    assert status == 401 and "token" not in answer


def test_a_token_cannot_be_swapped_for_another(lab):
    token = lab.client().new_token()
    assert post(lab.url, "/v1/token", headers={"Authorization": f"Bearer {token}"})[0] == 401


def test_every_token_is_its_own_conversation(lab):
    client = lab.client()
    assert claims_of(client.new_token())["jti"] != claims_of(client.new_token())["jti"]


def test_a_session_ends(lab, monkeypatch):
    client = lab.client()
    client.new_token()
    later = identity_service.time.time() + identity_service.SESSION_SECONDS + 1
    monkeypatch.setattr(identity_service.time, "time", lambda: later)
    with pytest.raises(NotSignedIn, match="sign_in.py"):
        client.new_token()


# --- Only the operator can sign anyone in -----------------------------------------

def test_the_public_port_cannot_sign_anyone_in(lab):
    for path in ("/sign-in", "/v1/sign-in", "/v1/token/../../sign-in", "/"):
        assert post(lab.url, path, json.dumps({"user": ADMIN}).encode())[0] == 404


def test_the_operator_port_listens_inside_the_container_only(lab):
    # Another loopback address stands in for the 0.0.0.0 used in the container.
    servers = identity_service.make_servers(lab.service, 0, 0, host="127.0.0.2")
    assert [s.server_address[0] for s in servers] == ["127.0.0.2", "127.0.0.1"]
    for server in servers:
        server.server_close()
    status, answer = post(lab.operator_url, "/sign-in", json.dumps({"user": SUPPORT}).encode())
    assert status == 200
    assert claims_of(IdentityClient(answer["session"], lab.url).new_token())["sub"] == SUPPORT


@pytest.mark.parametrize("body", [b"", b"[]", b"{}", b"not json", b'{"user": "nobody"}', b'{"user": ["admin_7"]}'])
def test_only_known_users_can_be_signed_in(lab, body):
    assert post(lab.operator_url, "/sign-in", body)[0] == 400


# --- The key --------------------------------------------------------------------------

def test_the_private_key_is_never_written_down(lab):
    lab.client().new_token()
    files = [p for p in lab.key_path.parent.parent.rglob("*") if p.is_file()]
    assert lab.key_path in files
    assert not [p for p in files if b"PRIVATE KEY" in p.read_bytes()]


def test_no_program_in_the_repository_reads_a_private_key():
    for folder in ("scripts", "sidecar"):
        for path in (ROOT / folder).glob("*.py"):
            assert "load_pem_private_key" not in path.read_text(encoding="utf-8"), path.name


def test_a_restarted_identity_service_replaces_the_key(lab):
    old = lab.client().new_token()
    assert lab.decision(old, READ) == "allow"
    lab.start_identity()
    assert lab.decision(old, READ) == "deny"
    assert lab.decision(lab.client().new_token(), READ) == "allow", "without restarting the sidecar"


@pytest.mark.parametrize("damage", [lambda p: p.unlink(), lambda p: p.write_bytes(b""), lambda p: p.write_bytes(b"junk")])
def test_nothing_runs_without_a_key_to_check_tokens_with(lab, damage):
    token = lab.client().new_token()
    damage(lab.key_path)
    for restart in (False, True):
        if restart:
            lab.start_sidecar()
        assert lab.decision(token, READ) == "error"
    assert mock_tools.CALL_LOG == []


# --- Signing the agent in ----------------------------------------------------------------

def test_missing_session_and_missing_service_say_what_to_do(tmp_path, monkeypatch):
    monkeypatch.setattr(identity_client, "SESSION_PATH", tmp_path / "none")
    with pytest.raises(NotSignedIn, match="sign_in.py"):
        identity_client.load_session()
    with pytest.raises(NotSignedIn, match="not running"):
        IdentityClient("x", "http://127.0.0.1:9").new_token()
