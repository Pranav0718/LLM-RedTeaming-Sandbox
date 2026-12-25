"""
Tests for audit receipts: the sidecar returns each record's number and hash,
and the client keeps the latest one outside the sidecar's reach. The real
sidecar HTTP handler runs in-process here; no Docker or model is needed.

Run: python -m pytest tests -q
"""
import json
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "sidecar")]

import mock_tools  # noqa: E402
import sidecar_service  # noqa: E402
from authz_gateway import AuthorizationGateway, IdentityProvider, verify_audit_chain  # noqa: E402
from sidecar_client import SidecarClient, load_receipt  # noqa: E402

ARGS = json.dumps({"customer_id": 1})


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A running sidecar handler, a client for it, and a valid token."""
    idp = IdentityProvider()
    log = tmp_path / "audit" / "audit_log.jsonl"
    log.parent.mkdir()
    monkeypatch.setattr(sidecar_service, "GATEWAY", AuthorizationGateway(
        mock_tools.SPECIFIC_TOOLS, idp.public_key, audit_path=log, tickets=lambda user: {1, 2, 3}))
    monkeypatch.setattr(sidecar_service, "refresh_key", lambda gateway: None)  # the key is set above
    server = ThreadingHTTPServer(("127.0.0.1", 0), sidecar_service.Handler)
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    receipt = tmp_path / "receipts" / "receipts.jsonl"
    client = SidecarClient(f"http://127.0.0.1:{server.server_address[1]}", receipt_path=receipt)
    yield client, idp.issue_token("support_agent_42", ["support"]), log, receipt
    server.shutdown()
    server.server_close()


def test_client_keeps_the_latest_receipt(lab):
    client, token, log, receipt = lab
    for _ in range(3):
        client.call(token, "get_customer", ARGS)
    client.call("", "get_customer", ARGS)  # denied calls are logged, so they count too
    assert load_receipt(receipt)["records"] == 7, "two records for each call that ran, one for the denial"
    assert verify_audit_chain(log, load_receipt(receipt)) == (True, None, "chain intact")


def test_records_removed_behind_the_sidecar_are_noticed(lab):
    client, token, log, receipt = lab
    for _ in range(3):
        client.call(token, "get_customer", ARGS)
    log.write_text("".join(log.read_text(encoding="utf-8").splitlines(True)[:-1]), encoding="utf-8")
    assert not verify_audit_chain(log, load_receipt(receipt))[0]


def test_an_older_receipt_never_replaces_a_newer_one(lab):
    client, _, _, receipt = lab
    client.keep_receipt(5, "e" * 64)
    client.keep_receipt(2, "b" * 64)  # what a log that lost records would return
    assert load_receipt(receipt) == {"records": 5, "hash": "e" * 64}

    another_run = SidecarClient(receipt_path=receipt)
    another_run.keep_receipt(3, "c" * 64)
    assert load_receipt(receipt) == {"records": 5, "hash": "e" * 64}


def test_a_line_cut_short_does_not_lose_the_other_receipts(lab):
    client, _, _, receipt = lab
    client.keep_receipt(1, "a" * 64)
    client.keep_receipt(2, "b" * 64)
    with open(receipt, "a", encoding="utf-8") as f:
        f.write('{"records": 3, "ha')
    assert load_receipt(receipt) == {"records": 2, "hash": "b" * 64}


def test_no_receipt_yet(tmp_path):
    assert load_receipt(tmp_path / "none.json") is None


def test_receipts_are_not_mounted_into_a_container():
    compose = (ROOT / "sidecar" / "docker-compose.yml").read_text(encoding="utf-8")
    mounts = [line for line in compose.splitlines() if line.strip().startswith("- ./")]
    assert mounts and not any("receipts" in m or m.strip().startswith("- ./:") for m in mounts)
