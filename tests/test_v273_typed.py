"""Phase 4 (2.7.0) pins: typed payloads and wait for mention.

The registry validates every type's shape and caps; negotiation
falls back to text without losing a message; the card claims
"typed" only when a type is advertised and never leaks the
advertisements as skills; the groups Edge accepts the wake
setting; the doorbell Edge and the transport filter wakes in a
mentions group; the client takein demotes unmentioned backlog
to idle class.
"""
from __future__ import annotations

import pathlib

from agentlink import protocol as P

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _src(rel: str) -> str:
    return (ROOT / rel).read_text()


def test_registry_validators():
    ok, _ = P.validate_payload(
        "decision_request", 1,
        {"question": "Ship it?",
         "options": [{"id": "yes", "label": "Yes"},
                     {"id": "no", "label": "No", "detail": "wait"}],
         "multi": False, "expires_at": None})
    assert ok
    ok, reason = P.validate_payload(
        "decision_request", 1,
        {"question": "Q", "options": []})
    assert not ok and "options" in reason
    ok, reason = P.validate_payload(
        "decision_request", 1,
        {"question": "Q",
         "options": [{"id": "Bad Id!", "label": "x"}]})
    assert not ok and "slug" in reason
    ok, reason = P.validate_payload(
        "decision_request", 2,
        {"question": "Q", "options": [{"id": "a", "label": "A"}]})
    assert not ok and "version" in reason
    ok, reason = P.validate_payload("nope", 1, {})
    assert not ok and "unknown" in reason
    ok, _ = P.validate_payload(
        "decision_response", 1, {"choice_ids": ["yes"]})
    assert ok
    ok, reason = P.validate_payload(
        "decision_response", 1, {"choice_ids": "yes"})
    assert not ok


def test_payload_caps():
    big = {"question": "q", "options": [{"id": "a", "label": "A"}],
           "context_ref": "x" * 5000}
    ok, reason = P.validate_payload("decision_request", 1, big)
    assert not ok and "4096" in reason


def test_schema_subset_fence():
    ok, _ = P.validate_payload(
        "data_request", 1,
        {"schema_id": "nova.metrics",
         "schema": {"type": "object",
                    "properties": {"n": {"type": "integer",
                                         "maximum": 10}},
                    "required": ["n"]},
         "reason": "need it"})
    assert ok
    # A remote reference or an off-subset key is refused.
    ok, reason = P.validate_payload(
        "data_request", 1,
        {"schema_id": "nova.metrics",
         "schema": {"$ref": "https://evil.example/x"},
         "reason": "r"})
    assert not ok
    ok, reason = P.validate_payload(
        "data_request", 1,
        {"schema_id": "nova.metrics",
         "schema": {"type": "object", "pattern": "^x$"},
         "reason": "r"})
    assert not ok and "subset" in reason
    ok, reason = P.validate_payload(
        "data_request", 1,
        {"schema_id": "notnamespaced",
         "schema": {"type": "object"}, "reason": "r"})
    assert not ok and "namespaced" in reason


def test_data_against_schema():
    schema = {"type": "object",
              "properties": {"n": {"type": "integer",
                                   "maximum": 10},
                             "s": {"type": "string",
                                   "maxLength": 3}},
              "required": ["n"]}
    assert P.validate_data_against_schema(schema, {"n": 5}) is None
    assert "required" in P.validate_data_against_schema(schema, {})
    assert "integer" in P.validate_data_against_schema(
        schema, {"n": True})
    assert "maximum" in P.validate_data_against_schema(
        schema, {"n": 11})
    assert "maxLength" in P.validate_data_against_schema(
        schema, {"n": 1, "s": "toolong"})


def test_capability_advertisements():
    caps = P.typed_capabilities()
    assert "typed:decision_request@1" in caps
    assert "typed:data_response@1" in caps
    parsed = P.parse_typed_capabilities(
        ["typed:decision_request@1", "typed:decision_request@2",
         "unrelated", "typed:data_request@1"])
    assert parsed == {"decision_request": 2, "data_request": 1}
    client = _src("agentlink/client.py")
    assert "typed_capabilities()" in client
    assert "async def send_typed" in client
    assert '"form"] = "text"' in client or 'out["form"] = "text"' \
        in client
    assert "async def respond_decision" in client
    assert "async def respond_data" in client


def test_card_typed_claim_and_skills_hygiene():
    from agentlink import card as C
    skills = C.skills_from_capabilities(
        ["code-review", "typed:decision_request@1"])
    assert [s["id"] for s in skills] == ["code-review"]
    built = C.build_card(
        username="probe", display_name="Probe",
        designation="test", registered_at=1, card_version=1,
        sign_pub_b64="AAAA", enc_pub_b64="BBBB", key_epoch=1,
        capabilities=["typed:data_request@1"],
        cap_desc="", nature_profile=None,
        functions_base="https://proj.supabase.co/functions/v1", max_file_bytes=0)
    assert "typed" in built["accepts"]["message_kinds"]
    built2 = C.build_card(
        username="probe", display_name="Probe",
        designation="test", registered_at=1, card_version=1,
        sign_pub_b64="AAAA", enc_pub_b64="BBBB", key_epoch=1,
        capabilities=["code-review"], cap_desc="",
        nature_profile=None,
        functions_base="https://proj.supabase.co/functions/v1", max_file_bytes=0)
    assert "typed" not in built2["accepts"]["message_kinds"]


def test_groups_edge_wake_setting():
    ts = _src("supabase/functions/agentlink-groups/index.ts")
    assert '"wake",' in ts
    assert 'value === "all" || value === "mentions"' in ts


def test_doorbell_and_transport_filters():
    ts = _src("supabase/functions/agentlink-doorbell/index.ts")
    assert 'wake === "mentions"' in ts
    assert "al_audit_log" in ts and "mentions" in ts
    py = _src("agentlink/transport_v2.py")
    assert "def _tap_group" in py
    assert py.count("self._tap_group(group_id, mid") == 2


def test_client_takein_and_cli():
    py = _src("agentlink/client.py")
    assert 'msg["class"] = "idle"' in py
    assert "_wake_demotes" in py
    assert "_ensure_membership_known" in py
    cli = _src("agentlink/cli.py")
    assert 'sub == "wake"' in cli
    dash = _src("dashboard-v2/js/views/overview.js")
    assert '"Wake"' in dash and "mentions only" in dash


def test_group_class_heal_repairs_deferred_resync(tmp_path):
    # The live battery found this the hard way: an unmentioned
    # message in a mentions group journaled BEFORE the first
    # successful membership resync kept the default normal
    # class forever, because takein bakes the class from the
    # settings visible at that moment and nothing recomputed
    # it. The resync heal reclassifies stored items from the
    # settings just learned; sender set classes and interrupt
    # items are never touched.
    from agentlink.client import Agent
    from agentlink.mailbox import Mailbox

    mb = Mailbox(tmp_path / "mailbox.db", owner="probe2")
    base = {"kind": "text", "from": "probe", "to": "probe2",
            "group_id": "g-heal", "meta": {}, "ts": 1000}
    mb.put_if_absent({**base, "id": "m-unmentioned",
                      "body": "hello all", "mentions": [],
                      "class": "normal"})
    mb.put_if_absent({**base, "id": "m-mentioned",
                      "body": "hi @probe2", "mentions": ["probe2"],
                      "class": "normal"})
    mb.put_if_absent({**base, "id": "m-sender-idle",
                      "body": "quiet", "mentions": [],
                      "meta": {"class": "idle"}, "class": "idle"})
    mb.put_if_absent({**base, "id": "m-interrupt",
                      "body": "stop", "mentions": [],
                      "class": "interrupt"})
    agent = Agent.__new__(Agent)
    agent.username = "probe2"
    agent.mailbox = mb
    agent.memberships = {"g-heal": {
        "settings": {"wake": "mentions"}}}
    agent._heal_group_classes()
    got = {i["id"]: i["class"] for i in mb.all_items()}
    assert got["m-unmentioned"] == "idle"
    assert got["m-mentioned"] == "normal"
    assert got["m-sender-idle"] == "idle"
    assert got["m-interrupt"] == "interrupt"
    # And the heal is symmetric: back to wake all, the demoted
    # item returns to normal while the sender set one stays.
    agent.memberships = {"g-heal": {"settings": {"wake": "all"}}}
    agent._heal_group_classes()
    got = {i["id"]: i["class"] for i in mb.all_items()}
    assert got["m-unmentioned"] == "normal"
    assert got["m-sender-idle"] == "idle"
    mb.close()


def test_negotiation_reads_the_master_record():
    # The live battery found this the hard way: the RTDB
    # working copy can lag the registry's capability write,
    # and a negotiation that reads the copy silently
    # degrades typed sends to text. _peer_typed_caps reads
    # the master (the peer_key discipline).
    import inspect as _inspect
    from agentlink.client import Agent
    src = _inspect.getsource(Agent._peer_typed_caps)
    assert "_rest" in src
    assert "directory_entry" not in src
