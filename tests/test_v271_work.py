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

from agentlink.client import _InspectProber
from agentlink.mailbox import Mailbox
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
    # The boot 5 deliver leg hit the same wall a third time:
    # routeDeliver's guard listed the SPEC name assigned while
    # the live row carries awaiting_agent, so a resumed order
    # could never deliver. assigned may deliver, so the live
    # spelling must too.
    assert t["awaiting_agent"] == {"assigned", "delivered",
                                   "cancelled", "waiting_input",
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


def test_store_delivers_from_awaiting_agent(tmp_path):
    # A fresh order (awaiting_agent) may deliver directly: the
    # battery's boot 5 order was resumed to awaiting_agent and
    # deliver must not refuse it. Pins the deliver fix.
    store = Store(str(tmp_path / "w-deliver.db"))
    w = store.create_work("ann", "bob", None, ENV, ENV, None)
    # Live rows carry the awaiting_agent spelling; drive the
    # order there first, then deliver from it.
    parked = store.set_awaiting_agent(w["id"])
    assert parked["status"] == "awaiting_agent"
    out = store.set_work_status(w["id"], "delivered")
    assert out["status"] == "delivered"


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
    # No destructive drops: drop policy if exists is the
    # standard idempotent RLS idiom (used throughout v200)
    # and is allowed; dropping tables or columns is not.
    assert "drop table" not in sql.lower()
    assert "drop column" not in sql.lower()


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


def _fake_work_rest(row, arts):
    def fake_rest(method, table, query="", body=None, prefer="",
                  _retried=False, _decode_attempt=0):
        if table == "work":
            return [row]
        if table in ("work_deliveries", "work_checkpoints"):
            return []
        if table == "work_artifacts":
            return arts
        raise AssertionError("unexpected table " + table)
    return fake_rest


def test_transport_work_read_attaches_artifacts():
    # The live battery's boot 6 artifact leg read [] on every
    # attempt: the work Edge's getWork attaches al_work_artifacts
    # on its read path, but the serverless transport's
    # work_inbox / get_work_row never queried the table, so a
    # delivered file could never be seen on read. The transport
    # must shape artifacts the same way the Edge does.
    from agentlink.transport_v2 import ServerlessTransport
    t = ServerlessTransport.__new__(ServerlessTransport)
    row = {"id": "w-1", "status": "delivered",
           "content_enc": "{}", "content_self": "{}",
           "content_group": "null"}
    arts = [{"id": "a-1", "name": "battery_artifact.txt",
             "sha256": "x" * 64, "size": 39, "kind": "file",
             "added_by": "bob", "ts": 1, "delivery_id": "d-1",
             "blob_id": "", "work_id": "w-1"}]
    t._rest = _fake_work_rest(row, arts)
    out = t.get_work_row("w-1")
    assert out["status"] == "delivered"
    assert out["artifacts"] == arts


def test_transport_work_read_caps_artifacts():
    # The Edge caps the artifact list at 64 rows on the read
    # path; the transport must cap the same way.
    from agentlink.transport_v2 import ServerlessTransport
    t = ServerlessTransport.__new__(ServerlessTransport)
    row = {"id": "w-1", "status": "delivered",
           "content_enc": "{}", "content_self": "{}",
           "content_group": "null"}
    arts = [{"id": "a-%d" % i, "name": "f%d.bin" % i,
             "sha256": "x" * 64, "size": 1, "kind": "file",
             "added_by": "bob", "ts": i, "delivery_id": "d-1",
             "blob_id": "", "work_id": "w-1"}
            for i in range(70)]
    t._rest = _fake_work_rest(row, arts)
    out = t.get_work_row("w-1")
    assert len(out["artifacts"]) == 64


def _card_fetch_scaffold(monkeypatch, first_body, first_status=200,
                         first_error=None):
    import io
    import json as _json
    import urllib.error
    import urllib.request
    from agentlink import proxycreds as pc
    card = {"schema": "agentlink-card/1", "card_version": 4,
            "key_epoch": 1, "username": "v270-probe2",
            "signature": "x"}
    tried = []

    class Resp:
        def __init__(self, status, body):
            self.status = status
            self._body = body

        def read(self):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_build_opener(*handlers):
        proxy = None
        for h in handlers:
            if isinstance(h, urllib.request.ProxyHandler):
                proxy = h.proxies.get("https")
        tried.append(proxy)

        class Opener:
            def open(self, req, timeout=20):
                if proxy == "http://proxy-a":
                    if first_error is not None:
                        raise urllib.error.HTTPError(
                            req.full_url, first_error,
                            "proxy error", {},
                            io.BytesIO(first_body))
                    return Resp(first_status, first_body)
                return Resp(200, _json.dumps(card).encode())

        return Opener()

    monkeypatch.setattr(pc, "candidate_proxies",
                        lambda: ["http://proxy-a",
                                 "http://proxy-b"])
    monkeypatch.setattr(urllib.request, "build_opener",
                        fake_build_opener)
    return card, tried


def test_fetch_public_card_races_past_proxy_405(monkeypatch):
    # A desynced proxy route answers the card fetch with 405
    # and an error body; that is a transport failure of that
    # candidate, not a card, and the fetch must race on to
    # the next candidate instead of reporting a card with no
    # version and a signature that does not verify.
    import json as _json
    from agentlink import client as client_mod
    card, tried = _card_fetch_scaffold(
        monkeypatch, b'{"error": "method_not_allowed"}',
        first_error=405)
    status, doc = client_mod._fetch_public_card("v270-probe2")
    assert status == 200
    assert doc == card
    assert tried == ["http://proxy-a", "http://proxy-b"]


def test_fetch_public_card_rejects_error_body(monkeypatch):
    # A 200 whose body is not a card document (a proxy error
    # page in JSON clothing) must never be accepted as the
    # card; the fetch races on to the next candidate.
    import json as _json
    from agentlink import client as client_mod
    card, tried = _card_fetch_scaffold(
        monkeypatch, b'{"error": "method_not_allowed"}')
    status, doc = client_mod._fetch_public_card("v270-probe2")
    assert status == 200
    assert doc == card
    assert tried == ["http://proxy-a", "http://proxy-b"]


def test_fetch_public_card_raises_when_all_candidates_fail(
        monkeypatch):
    import urllib.error
    import urllib.request
    from agentlink import client as client_mod
    from agentlink import proxycreds as pc

    def fake_build_opener(*handlers):
        class Opener:
            def open(self, req, timeout=20):
                raise urllib.error.URLError("boom")
        return Opener()

    monkeypatch.setattr(pc, "candidate_proxies",
                        lambda: ["http://proxy-a"])
    monkeypatch.setattr(urllib.request, "build_opener",
                        fake_build_opener)
    with pytest.raises(urllib.error.URLError):
        client_mod._fetch_public_card("v270-probe2")


def test_fetch_public_card_identifies_as_the_client(monkeypatch):
    # Cloudflare Error 1010 blocks the default urllib
    # User-Agent on x.novamail.store: the live battery's
    # boot 6 inspector leg read a 403 error body as a
    # card with no version because the fetch went out
    # as Python-urllib. The fetch must identify as the
    # client, never as bare urllib.
    import io
    import json as _json
    import urllib.request
    from agentlink import client as client_mod
    from agentlink import proxycreds as pc
    card = {"schema": "agentlink-card/1", "card_version": 4,
            "key_epoch": 1, "username": "v270-probe2",
            "signature": "x"}
    seen = {}

    class Resp:
        def __init__(self, status, body):
            self.status = status
            self._body = body

        def read(self):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_build_opener(*handlers):
        class Opener:
            def open(self, req, timeout=20):
                seen["ua"] = req.get_header("User-agent")
                return Resp(200, _json.dumps(card).encode())
        return Opener()

    monkeypatch.setattr(pc, "candidate_proxies",
                        lambda: ["http://proxy-a"])
    monkeypatch.setattr(urllib.request, "build_opener",
                        fake_build_opener)
    status, doc = client_mod._fetch_public_card("v270-probe2")
    assert status == 200
    assert doc == card
    assert str(seen["ua"]).startswith("AgentLink/")
    assert "Python-urllib" not in str(seen["ua"])


def test_fetch_public_card_never_returns_a_non_card_body(
        monkeypatch):
    # When every candidate answers with a non-card JSON
    # body (the live case: a Cloudflare 403 error body),
    # the fetch must fail loudly instead of handing the
    # inspector a document it reads as "card vNone
    # signature DOES NOT verify". No non-card body is
    # ever returned as the card.
    import io
    import json as _json
    import urllib.error
    import urllib.request
    from agentlink import client as client_mod
    from agentlink import proxycreds as pc
    error_body = _json.dumps({
        "type": "https://developers.cloudflare.com/"
                "support/troubleshooting/http-status-codes/"
                "cloudflare-1xxx-errors/error-1010/",
        "title": "Error 1010: Access denied",
        "status": 403}).encode()

    class Resp:
        def __init__(self, status, body):
            self.status = status
            self._body = body

        def read(self):
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_build_opener(*handlers):
        class Opener:
            def open(self, req, timeout=20):
                raise urllib.error.HTTPError(
                    req.full_url, 403, "Forbidden", {},
                    io.BytesIO(error_body))
        return Opener()

    monkeypatch.setattr(pc, "candidate_proxies",
                        lambda: ["http://proxy-a",
                                 "http://proxy-b"])
    monkeypatch.setattr(urllib.request, "build_opener",
                        fake_build_opener)
    with pytest.raises(RuntimeError):
        client_mod._fetch_public_card("v270-probe2")


def test_v221_migration_grants_artifact_policies():
    # The 2.7.0 live battery's boot 6 artifact leg read [] on
    # the fixed client read path too: v221 created
    # al_work_artifacts with RLS on and NO policies, so every
    # authenticated read returned zero rows while the Edge
    # (service role) wrote and read them fine. The migration
    # must carry the party select, deliverer insert and
    # operator select policies, mirroring al_work_deliveries.
    mig = (ROOT / "supabase" / "migration-v221-work-lifecycle.sql"
           ).read_text(encoding="utf-8")
    assert "al_work_artifacts_select_party" in mig
    assert "al_work_artifacts_insert_deliverer" in mig
    assert "op_al_work_artifacts_select" in mig
    assert "al_is_work_party(work_id)" in mig
    assert "al_jwt_is_operator()" in mig


def test_start_runs_dossier_maintenance_off_the_loop():
    # The dossier duty's maintenance does synchronous
    # network reads (liveness, card facts). Run inline on
    # the event loop it froze the loop ahead of the
    # connected transition whenever the route was slow:
    # live battery boot 6 sat at "connecting" for whole
    # attempts on 2026-12-06 while the login itself had
    # already landed. The start path must hand the
    # maintenance to a worker thread.
    src = (ROOT / "agentlink" / "client.py").read_text(
        encoding="utf-8")
    flat = " ".join(src.split())
    assert ("await asyncio.to_thread( "
            "self._dossier_maintain, \"start\")") in flat
    assert '_dm = self._dossier_maintain("start")' not in flat


def test_start_connects_without_waiting_for_boot_tail():
    # The whole boot tail (resume, resync, self check,
    # history sync and replay, connector declaration,
    # permission resend, grant refresh) is designed
    # degradation: every step re-presents or reconciles on
    # a later pass. But start awaited it inline ahead of
    # the connected transition, so on a degraded route the
    # login landed and the session still sat at
    # "connecting" until the caller's window ran out
    # (live battery boot 6, 2026-12-07: login at 10:31:55
    # UTC, start still connecting 360s later with calls at
    # 12 to 83 seconds each). The tail must run as a
    # background task behind the transition, with the
    # history sync inside the tail, not ahead of it.
    src = (ROOT / "agentlink" / "client.py").read_text(
        encoding="utf-8")
    flat = " ".join(src.split())
    assert ("self._boot_tail_task = asyncio.create_task( "
            "self._boot_tail_serverless(v2))") in flat
    tail_at = src.index("async def _boot_tail_serverless")
    stop_at = src.index("async def _stop_v2_session")
    tail_src = src[tail_at:stop_at]
    assert "await self.sync_history()" in tail_src
    assert "await self._resume_open_work()" in tail_src
    assert 'connection_state = "connected"' not in tail_src
    # The two best-effort sync network steps ahead of the
    # transition (directory publish, nature declaration)
    # run on worker threads for the same reason: inline
    # they held "connected" hostage on a slow route.
    assert "await asyncio.to_thread(_publish_directory)" in flat
    assert ("await asyncio.to_thread( "
            "v2.ensure_nature_declared, "
            "self.state_dir)") in flat


class _FakeProbeClient:
    """Minimal stand in for the inspector prober's client:
    a fixed sent id, a live read_receipts list, and an
    optional real Mailbox."""

    def __init__(self, mailbox=None, receipts=None):
        self.mailbox = mailbox
        self.read_receipts = list(receipts or [])

    async def send_message(self, target, body):
        return {"id": "m1"}

    async def send_typed(self, target, ptype, payload, text):
        return {"typed": True, "id": "m1"}


def test_probe_dm_sees_live_read_receipt():
    # Defect 11 (2026-12-06): probe_dm polled
    # mailbox.list_items, whose rows are {"msg", "taken",
    # "journaled_at"} wrappers, and checked in_reply_to and
    # type on the wrapper — always None — so the probe could
    # never pass. It also looked for the receipt in the
    # mailbox, where one is never journaled: _dispatch
    # appends live read_receipt frames to read_receipts
    # only. Every live battery boot 6 attempt failed exactly
    # this leg while the receipt sat in al_message_reads
    # minutes after delivery. The receipt must be seen where
    # it actually lands.
    client = _FakeProbeClient(receipts=[{
        "type": "read_receipt", "id": "m1",
        "from": "v270-probe2", "reader": "v270-probe2",
        "read_at": 1796624901}])
    prober = _InspectProber(client, "v270-probe2", {}, window=5)
    ok, evidence = prober.probe_dm()
    assert ok is True
    assert "read receipt" in evidence


def test_probe_dm_sees_journaled_reply(tmp_path):
    # The reply branch must read the bare msg dicts, not
    # the list_items wrappers: a reply journaled in a real
    # Mailbox carries in_reply_to on the msg itself.
    mb = Mailbox(tmp_path / "mailbox.db", owner="v270-probe")
    assert mb.put_if_absent({
        "id": "r1", "ts": 1796625000, "kind": "text",
        "from": "v270-probe2", "to": "v270-probe",
        "in_reply_to": "m1", "body": "yes"})
    client = _FakeProbeClient(mailbox=mb)
    prober = _InspectProber(client, "v270-probe2", {}, window=5)
    ok, evidence = prober.probe_dm()
    assert ok is True
    assert "answered" in evidence
    mb.close()


def test_probe_dm_times_out_without_receipt():
    # The timeout path still reports honestly when no
    # receipt and no reply ever arrive. The window is
    # shrunk for the test; production passes 1800.
    client = _FakeProbeClient()
    prober = _InspectProber(client, "v270-probe2", {},
                            window=0.01)
    ok, evidence = prober.probe_dm()
    assert ok is False
    assert "no receipt" in evidence


class _ReconcilingProbeClient(_FakeProbeClient):
    """Fake probe client whose receipt only lands when
    the prober reconciles the custody queue: the frame
    arrives on the second reconciliation pass."""

    def __init__(self):
        super().__init__()
        self.reconciles = 0

    def _reconcile_custody_once(self):
        self.reconciles += 1
        if self.reconciles >= 2:
            self.read_receipts.append({
                "type": "read_receipt", "id": "m1",
                "from": "v270-probe2",
                "reader": "v270-probe2",
                "read_at": 1796647000})
        return 1


def test_probe_dm_reconciles_custody_while_waiting():
    # Inspector receipt fix (2026-12-07): boot 6's
    # inspector leg failed its probe DM again and again
    # because the receipt rides the reconnect replay and
    # the prober only polled read_receipts passively.
    # While it waits, the prober must actively reconcile
    # the custody queue on a cadence, so a receipt frame
    # sitting unacked reaches read_receipts even when
    # the live stream is silently stalled.
    client = _ReconcilingProbeClient()
    prober = _InspectProber(client, "v270-probe2", {},
                            window=5, reconcile_s=0.05)
    ok, evidence = prober.probe_dm()
    assert ok is True
    assert "read receipt" in evidence
    assert client.reconciles >= 2


def test_flush_reads_retries_after_failure():
    # Inspector receipt fix (2026-12-07): a failed read
    # flush used to park the pending reads until the
    # next queued read or the next start, stranding a
    # receipt for a whole reconnect cycle. The flush
    # must retry on its cadence while reads stay pending.
    import asyncio as _asyncio

    from agentlink.client import Agent

    client = Agent.__new__(Agent)
    client._pending_reads = {"m1"}
    client._read_flush_retry_s = 0.01
    client._read_flush_budget_s = 5
    calls = {"n": 0}

    async def _request(req):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("route clipped")
        return {"read": ["m1"], "reads": []}

    client._request = _request
    client._persist_pending_reads = lambda: None
    _asyncio.run(client._flush_reads_soon())
    assert calls["n"] == 2
    assert client._pending_reads == set()


def test_reconcile_custody_once_delivers_frames():
    # The custody helper feeds unacked frames through
    # the same delivery path the degraded sync loop
    # uses, and fails soft when the fetch itself dies.
    from agentlink.client import Agent

    client = Agent.__new__(Agent)
    delivered = []

    class _V2:
        def fetch_unacked(self):
            return [{"frame": {"type": "read_receipt",
                               "id": "m1"}}]

    client._v2 = _V2()
    client._v2_deliver = delivered.append
    assert client._reconcile_custody_once() == 1
    assert delivered == [{"type": "read_receipt", "id": "m1"}]

    class _DeadV2:
        def fetch_unacked(self):
            raise ConnectionError("route clipped")

    client._v2 = _DeadV2()
    assert client._reconcile_custody_once() == 0
    client._v2 = None
    assert client._reconcile_custody_once() == 0


def test_probe_typed_sees_journaled_decision_response(tmp_path):
    # The probe_typed twin of defect 11: its poll read
    # the same list_items wrappers, so a journaled
    # decision response could never match either.
    mb = Mailbox(tmp_path / "mailbox.db", owner="v270-probe")
    assert mb.put_if_absent({
        "id": "r1", "ts": 1796625000, "kind": "text",
        "from": "v270-probe2", "to": "v270-probe",
        "in_reply_to": "m1",
        "payload_type": "decision_response",
        "payload": {"choice": "yes"}})
    client = _FakeProbeClient(mailbox=mb)
    prober = _InspectProber(client, "v270-probe2", {})
    ok, evidence = prober.probe_typed()
    assert ok is True
    assert "decision round trip" in evidence
    mb.close()
