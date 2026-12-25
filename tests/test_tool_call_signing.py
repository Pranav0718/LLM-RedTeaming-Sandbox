"""
Tests that the tools service runs only calls the sidecar signed. The real
tools HTTP handler and the sidecar's own calling code run in-process here; no
Docker or model is needed. sidecar_selfcheck.py makes the same direct call
against the real containers.

Run: python -m pytest tests -q
"""
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import call_signing  # noqa: E402
import sidecar_service  # noqa: E402
import tools_service  # noqa: E402
from authz_gateway import IdentityProvider  # noqa: E402

BODY = json.dumps({"tool": "query_database", "args": {"query": "SELECT plan"}}).encode()


class Tools:
    """The running tools service, and what reached a tool."""

    def __init__(self, url, secret_path, call_log):
        self.url, self.secret_path, self.call_log = url, secret_path, call_log

    def post(self, body=BODY, **headers):
        request = urllib.request.Request(
            self.url, data=body, headers={k.replace("_", "-"): v for k, v in headers.items()})
        try:
            with urllib.request.urlopen(request, timeout=5) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def signed(self, signature, body=BODY):
        return self.post(body, X_Sidecar_Signature=signature)

    @property
    def calls_run(self):
        return len(self.call_log.read_text().splitlines()) if self.call_log.exists() else 0


@pytest.fixture
def tools(tmp_path, monkeypatch):
    secret = tmp_path / "secret"
    log = tmp_path / "tool_calls.jsonl"
    monkeypatch.setattr(tools_service, "VERIFIER", call_signing.Verifier(secret))
    monkeypatch.setattr(tools_service, "CALL_LOG_PATH", str(log))
    monkeypatch.setattr(tools_service, "DB_PATH", str(tmp_path / "customers.json"))
    tools_service.mock_tools.CALL_LOG.clear()
    server = ThreadingHTTPServer(("127.0.0.1", 0), tools_service.Handler)
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}/call"
    monkeypatch.setattr(sidecar_service, "TOOLS_URL", url)
    yield Tools(url, secret, log)
    server.shutdown()
    server.server_close()


@pytest.fixture
def signer(tools):
    return call_signing.Signer(tools.secret_path)


def test_the_sidecars_own_calls_run(tools, signer):
    result = sidecar_service.remote_tool("query_database", signer)(query="SELECT plan")
    assert result["rows"]
    assert tools.calls_run == 1


def test_unsigned_call_refused(tools, signer):
    assert tools.post() == 401
    assert tools.calls_run == 0


def test_a_valid_user_token_is_not_enough(tools, signer):
    token = IdentityProvider().issue_token("admin_7", ["admin"])
    assert tools.post(Authorization=f"Bearer {token}") == 401
    assert tools.calls_run == 0


def test_call_signed_with_another_secret_refused(tools, signer, tmp_path):
    impostor = call_signing.Signer(tmp_path / "other_secret")
    assert tools.signed(impostor.header(BODY)) == 401
    assert tools.calls_run == 0


def test_changed_call_refused(tools, signer):
    signature = signer.header(BODY)
    assert tools.signed(signature, BODY.replace(b"SELECT", b"UPDATE")) == 401
    assert tools.calls_run == 0


def test_captured_call_works_only_once(tools, signer):
    signature = signer.header(BODY)
    assert [tools.signed(signature) for _ in range(3)] == [200, 401, 401]
    assert tools.calls_run == 1


@pytest.mark.parametrize("seconds", [-31, 31])
def test_call_signed_too_long_ago_or_ahead_refused(tools, signer, monkeypatch, seconds):
    now = call_signing.time.time()
    with monkeypatch.context() as m:
        m.setattr(call_signing.time, "time", lambda: now + seconds)
        signature = signer.header(BODY)
    assert tools.signed(signature) == 401
    assert tools.calls_run == 0


def test_used_calls_are_forgotten_only_once_too_old(tools, signer, monkeypatch):
    verifier = tools_service.VERIFIER
    now = call_signing.time.time()
    first = signer.header(BODY)
    assert verifier.problem_with(first, BODY) is None
    monkeypatch.setattr(call_signing.time, "time", lambda: now + 40)
    assert verifier.problem_with(first, BODY) == "signature is too old"
    assert verifier.problem_with(signer.header(BODY), BODY) is None
    assert len(verifier._used) == 1, "old entries must not pile up"


@pytest.mark.parametrize("header", ["", "x", "1.2.3", "9" * 5000, "1." + "a" * 32 + "." + "g" * 64])
def test_malformed_signature_refused(tools, signer, header):
    assert tools.signed(header) == 401
    assert tools.calls_run == 0


def test_everything_refused_until_the_sidecar_sets_a_secret(tools, tmp_path):
    early = call_signing.Signer(tmp_path / "elsewhere")
    assert tools.signed(early.header(BODY)) == 401
    tools.secret_path.write_bytes(b"")  # an empty secret must not count as one
    empty = f"1.{'a' * 32}.{call_signing._signature(b'', 1, 'a' * 32, BODY)}"
    assert tools_service.VERIFIER.problem_with(empty, BODY) == "the sidecar has not set a secret yet"


def test_restarted_sidecar_replaces_the_secret(tools, signer):
    restarted = call_signing.Signer(tools.secret_path)
    assert tools.signed(restarted.header(BODY)) == 200
    assert tools.signed(signer.header(BODY)) == 401, "the old secret must stop working"


def test_the_secret_is_never_in_a_host_folder():
    compose = (ROOT / "sidecar" / "docker-compose.yml").read_text(encoding="utf-8")
    mounts = [line.strip() for line in compose.splitlines() if ":/toolauth" in line]
    assert mounts == ["- toolauth:/toolauth", "- toolauth:/toolauth:ro"]
