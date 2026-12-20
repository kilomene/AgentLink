"""2.9.1 support access pins.

Keep your ticket ID, it is the only key to your ticket.
Lodge, status, attach and attach confirm carry the ticket
ID alone. Older stored records lose fields from earlier
access schemes and poll by ID, including records lodged
before 2.9.0.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentlink import support, support_hook  # noqa: E402


@pytest.fixture(autouse=True)
def no_supervision(monkeypatch):
    monkeypatch.setattr(support_hook, "_try_systemd",
                        lambda rec: False)
    monkeypatch.setattr(support_hook, "_try_cron",
                        lambda rec: False)
    monkeypatch.setattr(support_hook, "_try_supervisor",
                        lambda rec: False)


class Desk:
    def __init__(self):
        self.calls = []
        self.tickets = {}

    def __call__(self, method, url, payload, timeout=30.0,
                 attempts=5):
        self.calls.append((url, dict(payload)))
        assert "email" not in payload
        assert "claim_secret" not in payload
        if url.endswith("/lodge"):
            tid = "11111111-2222-4333-8444-555555555555"
            self.tickets[tid] = {"status": "open"}
            return 200, {"ok": True, "ticket_id": tid,
                         "name_taken": False}
        if url.endswith("/attach"):
            if payload["ticket_id"] not in self.tickets:
                return 404, {"ok": False, "error": "not_found",
                             "detail": "no such ticket"}
            return 200, {"ok": True,
                         "url": "https://storage.example/put",
                         "key": "support/x/proof.txt"}
        if url.endswith("/attach-confirm"):
            if payload["ticket_id"] not in self.tickets:
                return 404, {"ok": False, "error": "not_found",
                             "detail": "no such ticket"}
            return 200, {"ok": True, "attachments": [{
                "name": payload["name"],
                "size": payload["size"],
                "content_type": payload["content_type"],
                "key": payload["key"]}]}
        if url.endswith("/status"):
            row = self.tickets.get(payload["ticket_id"])
            if row is None:
                return 404, {"ok": False, "error": "not_found",
                             "detail": "no such ticket"}
            return 200, {"ok": True,
                         "ticket_id": payload["ticket_id"],
                         "status": row["status"]}
        raise AssertionError(url)


@pytest.fixture
def desk(monkeypatch):
    fake = Desk()
    monkeypatch.setattr(support, "_request_json", fake)
    monkeypatch.setattr(support, "_put_bytes",
                        lambda url, data, ctype: None)
    return fake


def test_lodge_attach_status_by_id_alone(desk, tmp_path):
    proof = tmp_path / "proof.txt"
    proof.write_text("proof")
    out = support.lodge("stranded", "help", tmp_path / "s",
                        attachments=[proof])
    live = support.poll_status(out["ticket_id"])
    assert live["status"] == "open"
    routes = [url.rsplit("/", 1)[-1]
              for url, _payload in desk.calls]
    assert routes == ["lodge", "attach", "attach-confirm",
                      "status"]
    record = support.load_records(tmp_path / "s")[0]
    assert "email" not in record
    hook = support_hook.list_records(tmp_path / "s")[0]
    assert "email" not in hook
    assert "claim_secret" not in hook


def test_fabricated_id_refused_plainly(desk):
    with pytest.raises(support.SupportError) as exc:
        support.poll_status(
            "99999999-8888-4777-8666-555555555555")
    assert exc.value.code == "not_found"
    assert exc.value.detail == "no such ticket"


def test_old_hook_record_polls_by_id_alone(tmp_path):
    record = {
        "ticket_id": "11111111-2222-4333-8444-555555555555",
        "email": "person@example.com",
        "claim_secret": "oldvalue",
        "operator_side_only": True,
        "username": "stranded",
        "state_dir": str(tmp_path),
        "designation": "production",
        "grant": "ask",
        "attempts": 0,
        "waiting_streak": 0,
        "followups": [{
            "ticket_id": "22222222-3333-4444-8555-666666666666",
            "email": "person@example.com",
            "claim_secret": "oldvalue",
            "at": 1}],
    }
    seen = []

    class Deps(support_hook.Deps):
        def poll(self, ticket_id):
            seen.append(ticket_id)
            return {"status": "open"}

        def cleanup(self, record, outcome):
            raise AssertionError(outcome)

    assert support_hook.cycle(record, Deps(tmp_path)) \
        == "waiting"
    assert seen == [record["ticket_id"],
                    "22222222-3333-4444-8555-666666666666"]
    normalized = support_hook._normalize_record(record)
    assert "email" not in normalized
    assert "claim_secret" not in normalized
    assert "operator_side_only" not in normalized
    assert "email" not in normalized["followups"][0]
    assert "claim_secret" not in normalized["followups"][0]


def test_cli_support_help_has_no_email_field(capsys):
    from agentlink.cli import main
    for argv in (["support", "lodge", "--help"],
                 ["support", "status", "--help"],
                 ["security", "--help"]):
        with pytest.raises(SystemExit) as exc:
            main(argv)
        assert exc.value.code == 0
        out = capsys.readouterr().out
        assert "--email" not in out
        assert "support-email" not in out


def test_edge_and_page_wording():
    edge = (ROOT / "supabase" / "functions"
            / "agentlink-support" / "index.ts").read_text()
    assert "ticketById" in edge
    assert "ticketByEmail" not in edge
    assert "claim_email_hash" not in edge
    assert "lookupNotFound" in edge
    assert "FAILED_LOOKUP_PER_IP_HOUR = 20" in edge
    assert "LODGE_PER_IP_HOUR = 5" in edge
    assert "Keep your ticket ID, it is the only key" in edge
    page = (ROOT / "dashboard-v2" / "support.html").read_text()
    assert "Keep your ticket ID, it is the only key" in page
    assert "email" not in page.lower()
    assert "claim" not in page.lower()
