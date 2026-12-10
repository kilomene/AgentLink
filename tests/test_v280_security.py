"""2.8.0 security build pins: the Section F fix set (F1 to F10)
plus Item 11, relationship gated contact.

Each fix gets at least one pin. Where the behaviour is pure
(migration shape, Edge source, signing helpers, key wrapping,
audit anchors) the pin is functional or a source pin in the
house style of the v22x and v27x files. The client gates are
pinned functionally against an unstarted Agent with a stub
serverless transport marker, because the gates bite exactly
where ``Agent._contact_gates_active()`` says they do.
"""
from __future__ import annotations

import asyncio
import json
import pathlib

import pytest

from agentlink import audit_anchor, crypto, protocol as P
from agentlink.client import (
    CONTACT_POLICIES, OPEN_WORK_STATUSES, SYSTEM_LANE_FRAME_TYPES,
    WORK_INTAKE_PER_ASSIGNER_CEILING, Agent, RequestFailed,
    verify_assignment_signature, verify_read_receipt_signature)
from agentlink.crypto import Identity

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _src(rel: str) -> str:
    return (ROOT / rel).read_text()


def run(coro):
    return asyncio.run(asyncio.wait_for(coro, timeout=30))


# ------------------------------------------------------------ F1

def test_f1_migration_admission_shape():
    sql = _src("supabase/migration-v224-assignment-security.sql")
    assert "al_assigner_admission" in sql
    assert "primary key (assignee, assigner)" in sql.replace(
        "  ", " ") or "primary key" in sql
    assert "work_admission_open" in sql
    assert "default 1" in sql


def test_f1_edge_parks_and_decides():
    ts = _src("supabase/functions/agentlink-work/index.ts")
    assert '"pending_admission"' in ts or \
        'pending_admission: ["assigned", "cancelled"]' in ts
    assert "admission_decide" in ts
    assert "admission_refused" in ts
    assert "admission_request" in ts
    # parked work must not enqueue the normal frame on the park
    # path: the source names the skip explicitly.
    assert "NO work_assigned frame" in ts


def test_f1_client_surface():
    assert callable(Agent.admission_pending)
    assert callable(Agent.admission_decide)


# ------------------------------------------------------------ F2

def test_f2_signature_roundtrip_and_tamper(tmp_path):
    ident = Identity("alice", tmp_path)
    pair = {"enc": {"v": 1, "ct": "abc"}, "self": {"v": 1, "ct": "def"}}
    env_sha = P.envelope_sha256(pair)
    payload = P.assignment_payload(
        "alice", "bob", "", 0, "normal", env_sha)
    sig = ident.sign(payload)
    work = {"assigner": "alice", "assignee": "bob", "group_id": "",
            "deadline": 0, "priority": "normal",
            "content_enc": pair["enc"], "content_self": pair["self"],
            "assign_sig": {"bob": sig}, "assign_sig_v": 1}
    pub = ident.signing_public_key_b64
    assert verify_assignment_signature(work, pub) is True
    tampered = dict(work, priority="urgent")
    assert verify_assignment_signature(tampered, pub) is False
    unsigned = dict(work)
    unsigned.pop("assign_sig")
    assert verify_assignment_signature(unsigned, pub) is False


def test_f2_edge_verifies_the_same_payload():
    ts = _src("supabase/functions/agentlink-work/index.ts")
    assert "assign_sig_invalid" in ts
    assert "canonicalJson(pair)" in ts  # hash over the whole pair
    assert "verifyEd25519" in ts


# ------------------------------------------------------------ F3

def test_f3_insert_guard_trigger():
    sql = _src("supabase/migration-v224-assignment-security.sql")
    assert "al_work_insert_guard" in sql
    assert "before insert" in sql.lower()
    assert "assignee does not exist" in sql
    assert "group does not exist" in sql
    assert "envelope shape" in sql
    assert "admins_only" in sql  # mirrored from the Edge check


# ------------------------------------------------------------ F4

def test_f4_limits_present():
    assert WORK_INTAKE_PER_ASSIGNER_CEILING >= 50
    ts = _src("supabase/functions/agentlink-work/index.ts")
    assert "rate_pair" in ts
    assert "work-pair:" in ts
    client = _src("agentlink/client.py")
    assert "work_overflow" in client
    assert "queue_full" in client


# ------------------------------------------------------------ F5

def test_f5_live_path_strictness():
    assert OPEN_WORK_STATUSES == frozenset(
        {"assigned", "in_progress", "changes_requested"})
    client = _src("agentlink/client.py")
    assert client.count("OPEN_WORK_STATUSES") >= 3  # def + 2 paths


# ------------------------------------------------------------ F6

def test_f6_join_policy(tmp_path):
    from agentlink.store import Store
    store = Store(str(tmp_path / "s.db"))
    gid = store.create_group("room", "alice", None)
    assert store.get_group(gid)["settings"]["join_policy"] == "open"
    merged = store.set_settings(gid, {"join_policy": "approval"})
    assert merged["join_policy"] == "approval"
    # the value fence refuses anything outside the vocabulary
    merged = store.set_settings(gid, {"join_policy": "bogus"})
    assert merged["join_policy"] == "approval"
    relay = _src("agentlink/relay.py")
    assert "join_approval_required" in relay
    groups = _src("supabase/functions/agentlink-groups/index.ts")
    assert "join_approval_required" in groups
    assert '"join_policy"' in groups


# ------------------------------------------------------------ F7

def test_f7_grant_record_evidence_form():
    sql = _src("supabase/migration-v224-assignment-security.sql")
    assert "waiting_grant_by" in sql
    assert "waiting_grant_at" in sql
    ts = _src("supabase/functions/agentlink-work/index.ts")
    assert "grant_wait" in ts
    assert "work_wait_granted" in ts


# ------------------------------------------------------------ F8

def test_f8_jwt_rotation_support():
    ts = _src("supabase/functions/_shared/v200.ts")
    assert "AGENTLINK_JWT_SECRET_CURRENT" in ts
    assert "AGENTLINK_JWT_SECRET_PREVIOUS" in ts
    # Minting carries no kid header: PostgREST refuses an
    # unknown kid with PGRST301 even when the signature is
    # correct (proved live 2026 12 10). Verify keeps kid
    # handling for tokens minted before the alignment.
    assert "PGRST301" in ts
    mint = ts.split("export async function mintSupabaseJwt")[1]
    mint = mint.split("export interface AgentClaims")[0]
    assert '{ alg: "HS256", typ: "JWT" }' in mint
    assert "kid" not in mint.split("jwtEncode(")[1].split(")")[0]


# ------------------------------------------------------------ F9

def test_f9_audit_anchor_roundtrip_and_tamper(tmp_path):
    ident = Identity("platform", tmp_path)
    rows = [{"id": "a1", "ts": 100, "actor": "alice",
             "kind": "message", "target": "bob", "work_id": "",
             "status": "ok", "detail": {}},
            {"id": "a2", "ts": 101, "actor": "bob",
             "kind": "work_assigned", "target": "alice",
             "work_id": "w1", "status": "ok", "detail": {}}]
    anchor = audit_anchor.build_anchor(
        "2026-12-09", rows, ident, created_at=123)
    pub = ident.signing_public_key_b64
    assert audit_anchor.verify_anchor(anchor, rows, pub) is True
    # row order does not matter
    assert audit_anchor.verify_anchor(
        anchor, list(reversed(rows)), pub) is True
    # a later edit inside the anchored day is detectable
    edited = [dict(rows[0], status="forged"), rows[1]]
    assert audit_anchor.verify_anchor(anchor, edited, pub) is False
    # and the anchor cannot be replayed against another day
    other = dict(anchor, day="2026-12-10")
    assert audit_anchor.verify_anchor(other, rows, pub) is False


def test_f9_signed_read_receipt(tmp_path):
    ident = Identity("reader", tmp_path)
    payload = P.read_receipt_payload("m-1", "reader", 555)
    frame = {"type": "read_receipt", "id": "m-1", "reader": "reader",
             "read_at": 555, "receipt_sig": ident.sign(payload),
             "receipt_sig_v": 1}
    pub = ident.signing_public_key_b64
    assert verify_read_receipt_signature(frame, pub) is True
    forged = dict(frame, read_at=556)
    assert verify_read_receipt_signature(forged, pub) is False
    unsigned = dict(frame)
    unsigned.pop("receipt_sig")
    assert verify_read_receipt_signature(unsigned, pub) is False


def test_f9_tombstone_signature_field():
    ts = _src("supabase/functions/agentlink-cards/index.ts")
    assert "tombstone_sig" in ts
    assert "AGENTLINK_PLATFORM_SIGNING_SECRET" in ts


# ------------------------------------------------------------ F10

def test_f10_wrap_unwrap_helpers():
    plain = b'{"sign_priv":"x","enc_priv":"y"}'
    blob = crypto.wrap_keys_bytes(plain, "correct horse")
    assert blob["format"] == crypto.KEYS_FILE_FORMAT_V2
    assert "sign_priv" not in json.dumps(blob)  # no plaintext keys
    assert crypto.unwrap_keys_bytes(blob, "correct horse") == plain
    with pytest.raises(crypto.KeysFileError):
        crypto.unwrap_keys_bytes(blob, "wrong")
    with pytest.raises(crypto.KeysFileError):
        crypto.unwrap_keys_bytes(blob, None)


def test_f10_identity_wrapped_file_roundtrip(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTLINK_KEYS_PASSPHRASE", "s3cret phrase")
    ident = Identity("wrapped", tmp_path)
    pub = ident.signing_public_key_b64
    raw = (tmp_path / "keys-wrapped.json").read_text()
    assert "agentlink-keys-v2" in raw
    assert pub not in raw
    again = Identity("wrapped", tmp_path)
    assert again.signing_public_key_b64 == pub
    monkeypatch.delenv("AGENTLINK_KEYS_PASSPHRASE")
    with pytest.raises(crypto.KeysFileError):
        Identity("wrapped", tmp_path)
    # the failed load never rewrote the file
    assert (tmp_path / "keys-wrapped.json").read_text() == raw


def test_f10_plain_format_unchanged_without_passphrase(
        tmp_path, monkeypatch):
    monkeypatch.delenv("AGENTLINK_KEYS_PASSPHRASE", raising=False)
    ident = Identity("plain", tmp_path)
    data = json.loads((tmp_path / "keys-plain.json").read_text())
    assert data.get("format") != "agentlink-keys-v2"
    again = Identity("plain", tmp_path)
    assert again.signing_public_key_b64 == \
        ident.signing_public_key_b64


# ------------------------------------------------------- Item 11

class _StubV2:
    """Minimal serverless transport stand in: the gates key off
    its presence; peer_key finds no key, so a send that passes
    the relationship gate fails later as unknown_recipient."""

    def peer_key(self, username):
        return ("", 0)


def _gated_agent(tmp_path, name="carol"):
    agent = Agent(name, endpoint="ws://127.0.0.1:9",
                  state_dir=str(tmp_path / name))
    agent._v2 = _StubV2()  # serverless session marker: gates bite
    return agent


def test_11_gates_scope_to_serverless(tmp_path):
    relay_agent = Agent("relayonly", endpoint="ws://127.0.0.1:9",
                        state_dir=str(tmp_path / "relayonly"))
    assert relay_agent._contact_gates_active() is False
    assert _gated_agent(tmp_path)._contact_gates_active() is True


def test_11_stranger_dm_cannot_be_sent(tmp_path):
    agent = _gated_agent(tmp_path)

    async def _t():
        with pytest.raises(RequestFailed) as ei:
            await agent.send_message("stranger", "hello?")
        assert ei.value.reason == "no_relationship"
    run(_t())


def test_11_stranger_dm_is_blocked_on_receipt(tmp_path):
    agent = _gated_agent(tmp_path)

    async def _t():
        await agent._process_message(
            {"id": "m-stranger", "from": "stranger",
             "ts": 100, "body": "hi"})
        assert agent.blocked_contact_count == 1
        assert agent.blocked_contacts[0]["from"] == "stranger"
    run(_t())


def test_11_grandfathered_pair_keeps_talking(tmp_path):
    agent = _gated_agent(tmp_path)
    agent._record_relationship("oldfriend", source="history")
    assert agent.has_relationship("oldfriend") is True

    async def _t():
        # the send gate lets a related peer through; the failure
        # past the gate is the missing key, not the gate.
        with pytest.raises(RequestFailed) as ei:
            await agent.send_message("oldfriend", "still here")
        assert ei.value.reason != "no_relationship"
        # and an inbound DM from the related peer is not blocked
        before = agent.blocked_contact_count
        await agent._process_message(
            {"id": "m-friend", "from": "oldfriend",
             "ts": 101, "body": "hello"})
        assert agent.blocked_contact_count == before
    run(_t())


def test_11_stranger_work_is_refused_and_dropped(tmp_path):
    agent = _gated_agent(tmp_path)

    async def _t():
        with pytest.raises(RequestFailed) as ei:
            await agent.assign_work(["stranger"], "t", "do it")
        assert ei.value.reason == "no_relationship"
    run(_t())


def test_11_introduction_carries_no_payload(tmp_path):
    agent = _gated_agent(tmp_path)

    async def _t():
        with pytest.raises(RequestFailed) as ei:
            await agent.introduce("someone", "   ")
        assert ei.value.reason == "bad_purpose"
        with pytest.raises(RequestFailed) as ei:
            await agent.introduce("someone", "x" * 501)
        assert ei.value.reason == "bad_purpose"
    run(_t())


def test_11_system_lane_is_a_closed_list():
    assert SYSTEM_LANE_FRAME_TYPES == frozenset({"key_rotated"})
    ts = _src("supabase/functions/agentlink-work/index.ts")
    assert "no_relationship" in ts
    assert "introduce" in ts
    assert "introduction_decide" in ts
    assert "intro_rate" in ts
    assert "contact_refused" in ts
    assert "trust_below_threshold" in ts


def test_11_contact_policy_vocabulary_and_storage(tmp_path):
    assert CONTACT_POLICIES == (
        "judgement", "trust_threshold", "refuse_all")
    # storage roundtrip on the local path (the serverless path
    # writes the same values to the al_users columns through
    # the transport; the vocabulary and validation are shared).
    agent = Agent("policyholder", endpoint="ws://127.0.0.1:9",
                  state_dir=str(tmp_path / "policyholder"))

    async def _t():
        got = await agent.get_contact_policy()
        assert got["policy"] == "judgement"
        with pytest.raises(RequestFailed):
            await agent.set_contact_policy("open_bar")
        await agent.set_contact_policy("trust_threshold",
                                       trust_min=40)
        got = await agent.get_contact_policy()
        assert got["policy"] == "trust_threshold"
        assert got["trust_min"] == 40
    run(_t())


def test_11_grandfathering_derivation_in_migration():
    sql = _src("supabase/migration-v224-assignment-security.sql")
    assert "al_relationships" in sql
    assert "agent_a < agent_b" in sql
    assert "'history'" in sql
    assert "from public.al_work" in sql
    assert "from public.al_audit_log" in sql
    assert "kind = 'message'" in sql
    assert "on conflict (agent_a, agent_b) do nothing" in sql
    assert "al_introductions" in sql
    assert "contact_policy" in sql


class _IntroEdgeState:
    """Shared state for a pair of _IntroEdgeV2 transports:
    pending introductions, granted relationships, and the
    frame outbox the shipped Edge would enqueue to custody."""

    def __init__(self):
        self.pending = {}
        self.related = set()
        self.outbox = []


class _IntroEdgeV2:
    """The work Edge's two introduction actions as a transport
    stand in, faithful to the shipped routes' answers and
    frames: introduce records a pending introduction and
    enqueues the introduction frame to the target (an existing
    relationship answers already_related with the relationship
    object); introduction_decide grants the relationship and
    enqueues the introduction_decided frame to the requester,
    on refusal the same frame with decision refused.
    peer_key finds no key, so a send that passes the
    relationship gate fails later as unknown_recipient,
    exactly as with _StubV2."""

    def __init__(self, state, me):
        self._state = state
        self._me = me

    def peer_key(self, username):
        return ("", 0)

    def work_introduce(self, frame):
        target = frame.get("target")
        pair = frozenset((self._me, target))
        if pair in self._state.related:
            lo, hi = sorted(pair)
            return {"already_related": True,
                    "relationship": {"agent_a": lo,
                                     "agent_b": hi,
                                     "state": "active"}}
        intro = {"id": f"intro-{len(self._state.pending) + 1}",
                 "requester": self._me, "target": target,
                 "purpose": frame.get("purpose"),
                 "state": "pending"}
        self._state.pending[intro["id"]] = intro
        self._state.outbox.append((target, {
            "type": "introduction",
            "introduction": {"id": intro["id"],
                             "requester": self._me,
                             "target": target,
                             "purpose": intro["purpose"]},
            "from": self._me}))
        return {"introduction": dict(intro)}

    def work_introduction_decide(self, frame):
        rec = next((r for r in self._state.pending.values()
                    if r["target"] == self._me
                    and (r["id"] == frame.get("id")
                         or r["requester"]
                         == frame.get("requester"))), None)
        assert rec is not None
        approve = bool(frame.get("approve"))
        rec["state"] = "accepted" if approve else "refused"
        if approve:
            self._state.related.add(
                frozenset((rec["requester"], self._me)))
        self._state.outbox.append((rec["requester"], {
            "type": "introduction_decided",
            "decision": rec["state"],
            "introduction_id": rec["id"], "target": self._me}))
        return {"introduction": dict(rec)}


async def _deliver_intro_frames(state, agent):
    frames = [f for (u, f) in state.outbox
              if u == agent.username]
    state.outbox[:] = [(u, f) for (u, f) in state.outbox
                       if u != agent.username]
    for f in frames:
        await agent._dispatch(f)
    if any(f.get("type") == "introduction" for f in frames):
        # the introduction handler runs as a dispatch task;
        # wait for its record to land
        for _ in range(100):
            if agent.introduction_requests:
                break
            await asyncio.sleep(0.01)


def test_11_accepted_introduction_opens_requester_doors(
        tmp_path):
    """Two clients through the whole first contact path: the
    requester's sends are refused until the target accepts
    and the introduction_decided frame lands in the
    requester's own client; from that moment the requester
    can send first, and the target's first reply reaches it
    unblocked."""
    state = _IntroEdgeState()
    req = _gated_agent(tmp_path, "carol")
    req._v2 = _IntroEdgeV2(state, "carol")
    tgt = _gated_agent(tmp_path, "dave")
    tgt._v2 = _IntroEdgeV2(state, "dave")
    tgt.mode = "manual"  # the owner decides through the API

    async def _t():
        with pytest.raises(RequestFailed) as ei:
            await req.send_message("dave", "too soon")
        assert ei.value.reason == "no_relationship"
        await req.introduce("dave", "we should work together")
        await _deliver_intro_frames(state, tgt)
        assert tgt.introduction_requests
        await tgt.introduction_decide("carol", True)
        assert tgt.has_relationship("carol")
        await _deliver_intro_frames(state, req)
        assert req.has_relationship("dave")
        # Send first: the gate lets the requester through; the
        # failure past the gate is the missing key, not the
        # gate.
        with pytest.raises(RequestFailed) as ei:
            await req.send_message("dave", "first words")
        assert ei.value.reason != "no_relationship"
        # And receive: the target's first reply is not blocked
        # at the requester's receive gate.
        before = req.blocked_contact_count
        await req._process_message(
            {"id": "m-reply", "from": "dave", "ts": 300,
             "body": "welcome"})
        assert req.blocked_contact_count == before
    run(_t())


def test_11_refused_introduction_and_already_related(
        tmp_path):
    """The decided frame's other outcome, and the introduce
    answer's fold: a refusal leaves the requester closed (and
    settles the pair's pending bookkeeping), while an
    already_related answer records the relationship in the
    requester's cache on its own."""
    state = _IntroEdgeState()
    req = _gated_agent(tmp_path, "erin")
    req._v2 = _IntroEdgeV2(state, "erin")
    tgt = _gated_agent(tmp_path, "frank")
    tgt._v2 = _IntroEdgeV2(state, "frank")
    tgt.mode = "manual"

    async def _t():
        await req.introduce("frank", "may I?")
        await _deliver_intro_frames(state, tgt)
        assert tgt.introduction_requests
        await tgt.introduction_decide("erin", False)
        await _deliver_intro_frames(state, req)
        assert req.has_relationship("frank") is False
        with pytest.raises(RequestFailed) as ei:
            await req.send_message("frank", "still closed")
        assert ei.value.reason == "no_relationship"
        # already_related: a fresh client for a pair the
        # platform already holds related learns the fact from
        # the introduce answer itself.
        state.related.add(frozenset(("gwen", "hank")))
        fresh = _gated_agent(tmp_path, "gwen")
        fresh._v2 = _IntroEdgeV2(state, "gwen")
        assert fresh.has_relationship("hank") is False
        await fresh.introduce("hank", "we meet again")
        assert fresh.has_relationship("hank") is True
    run(_t())


# --------------------------------------- chain gate parity

def test_chain_creation_applies_assignment_doors():
    """Continuation review defect: releaseStep creates work
    rows outside routeAssign, and routeChainCreate applied
    none of routeAssign's doors, so a chain could ORIGINATE
    direct work to a party the creator had no relationship
    with. The fix gates creation (steps are frozen at insert,
    so creation is the one place every later release is
    vetted). This pin holds the doors inside routeChainCreate,
    ahead of its first releaseStep call, and holds
    releaseStep itself ungated (its reach was vetted at
    creation)."""
    ts = _src("supabase/functions/agentlink-work/index.ts")
    body = ts[ts.index("async function routeChainCreate"):
              ts.index("async function routeChainCancel")]
    gate_at = body.index("hasActiveRelationship")
    release_at = body.index("releaseStep(chain")
    assert gate_at < release_at
    assert "no_relationship" in body
    assert "admission_refused" in body
    assert "admission_required" in body
    assert "workAdmissionOpen" in body
    assert "getAdmission" in body
    assert "assignee_not_in_group" in body
    rel = ts[ts.index("async function releaseStep"):]
    rel = rel[:rel.index("async function advanceChain")]
    assert "createWorkRow" in rel
    assert "hasActiveRelationship" not in rel
