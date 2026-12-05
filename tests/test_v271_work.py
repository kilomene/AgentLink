"""Phase 2 pins (Advancement Programme 2.7.0): work order
lifecycle completion. The transition table must be identical
in the work Edge, the SQLite store, and (by binding) the
Supabase store; waiting work is exempt from the sweeps; the
migration, the Edge acts, the artifact registration, and the
client and dashboard surfaces are pinned to the spec."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from agentlink.store import NON_TERMINAL_WORK_STATUSES, Store

ROOT = Path(__file__).resolve().parent.parent
ENV = {"ct": "x", "eph_pub": "y", "nonce": "z"}


def _ts_transitions() -> dict:
    text = (ROOT / "supabase" / "functions" / "agentlink-work"
            / "index.ts").read_text(encoding="utf-8")
    m = re.search(r"const WORK_TRANSITIONS[^=]*= \{(.*?)\n\};",
                  text, re.S)
    assert m, "WORK_TRANSITIONS not found in the work Edge"
    out = {}
    for key, body in re.findall(
            r'(\w+): \[([^\]]*)\]', m.group(1)):
        out[key] = set(re.findall(r'"(\w+)"', body))
    return out


def test_transition_parity_edge_and_store():
    ts = _ts_transitions()
    py = {k: set(v) for k, v in Store.WORK_TRANSITIONS.items()}
    assert ts == py


def test_new_states_present():
    t = Store.WORK_TRANSITIONS
    for src in ("assigned", "in_progress", "changes_requested"):
        assert {"waiting_input", "waiting_permission",
                "cancelled"} <= t[src]
    assert t["waiting_input"] == {"assigned", "in_progress",
                                  "cancelled"}
    assert t["waiting_permission"] == {"assigned", "in_progress",
                                       "cancelled"}
    assert "cancelled" in t["delivered"]
    assert "cancelled" in t["awaiting_approval"]
    # Work parked for an absent assignee is still open work:
    # the live battery's cancel leg hit bad_status from
    # awaiting_agent before this transition was added, and the
    # boot 5 wait leg hit the same wall for waiting_input.
    # SPEC Phase 2 names assigned as a source for waiting and
    # cancelled moves, and the fresh unaccepted state is the
    # SPEC's assigned under its live name awaiting_agent.
    assert t["awaiting_agent"] == {"assigned", "cancelled",
                                   "waiting_input",
                                   "waiting_permission"}
    assert t["cancelled"] == set()


def test_non_terminal_membership():
    assert "waiting_input" in NON_TERMINAL_WORK_STATUSES
    assert "waiting_permission" in NON_TERMINAL_WORK_STATUSES
    assert "cancelled" not in NON_TERMINAL_WORK_STATUSES
    assert "completed" not in NON_TERMINAL_WORK_STATUSES


def test_store_walks_the_new_states(tmp_path):
    from agentlink.store import InvalidTransition
    store = Store(str(tmp_path / "w.db"))
    w = store.create_work("ann", "bob", None, ENV, ENV, None)
    wid = w["id"]
    store.set_work_status(wid, "waiting_input")
    store.set_work_status(wid, "in_progress")
    store.set_work_status(wid, "waiting_permission")
    store.set_work_status(wid, "assigned")
    store.set_work_status(wid, "delivered")
    out = store.set_work_status(wid, "cancelled")
    assert out["status"] == "cancelled"
    with pytest.raises(InvalidTransition):
        store.set_work_status(wid, "assigned")


def test_store_refuses_skips(tmp_path):
    from agentlink.store import InvalidTransition
    store = Store(str(tmp_path / "w2.db"))
    w = store.create_work("ann", "bob", None, ENV, ENV, None)
    store.set_work_status(w["id"], "waiting_input")
    with pytest.raises(InvalidTransition):
        store.set_work_status(w["id"], "delivered")
    with pytest.raises(InvalidTransition):
        store.set_work_status(w["id"], "completed")


def test_migration_v221_shape():
    sql = (ROOT / "supabase"
           / "migration-v221-work-lifecycle.sql").read_text(
        encoding="utf-8")
    for col in ("waiting_on", "waiting_from", "waiting_since",
                "waiting_total_s", "waiting_detail_enc",
                "cancelled_by", "cancelled_at",
                "cancel_reason_enc"):
        assert f"add column if not exists {col}" in sql
    assert "create table if not exists al_work_artifacts" in sql
    assert "alter table al_work_artifacts enable row level " \
           "security" in sql
    assert "drop " not in sql.lower()


def test_edge_acts_and_artifacts():
    text = (ROOT / "supabase" / "functions" / "agentlink-work"
            / "index.ts").read_text(encoding="utf-8")
    for needle in ('action === "wait_input"',
                   'action === "resume"', 'action === "cancel"',
                   "waiting_total_s", "cancelled_by",
                   "al_work_artifacts", "whole_sha",
                   "work_cancelled", "work_resumed"):
        assert needle in text, needle
    # The deadline extends by the waiting duration on resume.
    assert "fields.deadline" in text
    # The wait handler's own source list must include the
    # fresh unaccepted state: the transition table already
    # allowed awaiting_agent to waiting_input and
    # waiting_permission, but the handler list omitted it
    # and the live battery's boot 5 wait leg was refused
    # bad_status (same shape as the cancel list gap).
    assert '"awaiting_agent"]' in text
    assert ('"changes_requested",\n          "awaiting_agent"]'
            in text)


def test_relay_sweep_exempts_waiting():
    text = (ROOT / "agentlink" / "relay.py").read_text(
        encoding="utf-8")
    assert 'startswith("waiting_")' in text


def test_client_and_cli_surface():
    client = (ROOT / "agentlink" / "client.py").read_text(
        encoding="utf-8")
    for needle in ("async def wait_work", "async def resume_work",
                   "async def cancel_work", '"waiting_on"',
                   '"artifacts"'):
        assert needle in client, needle
    cli = (ROOT / "agentlink" / "cli.py").read_text(
        encoding="utf-8")
    for needle in ('sub == "wait"', 'sub == "resume"',
                   'sub == "cancel"', "work_wait_",
                   "work_resume", "work_cancel"):
        assert needle in cli, needle


def test_dashboard_badges_and_artifacts():
    work = (ROOT / "dashboard-v2" / "js" / "views"
            / "work.js").read_text(encoding="utf-8")
    assert "waiting on input" in work
    assert "waiting on permission" in work
    assert 'pill("cancelled", "red")' in work
    assert "Artifacts" in work and "SHA-256" in work
    data = (ROOT / "dashboard-v2" / "js" / "data.js").read_text(
        encoding="utf-8")
    assert "oversightArtifacts" in data
    over = (ROOT / "supabase" / "functions" / "agentlink-oversight"
            / "index.ts").read_text(encoding="utf-8")
    assert 'opAction === "work_artifacts"' in over


def test_protocol_frame_docs():
    proto = (ROOT / "agentlink" / "protocol.py").read_text(
        encoding="utf-8")
    assert "waiting_input" in proto and "waiting_detail_enc" in proto
