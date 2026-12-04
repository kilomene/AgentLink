"""2.7.0 Agent Card pins (Advancement Programme Phase 1,
SPEC v270 sections 1.2 to 1.10).

The card is the agent's signed PUBLIC face: a projection of
dossier source data under a hard fence, published through a
dossier grade durable queue, verified by anyone against the
card's own key. These pins cover the client module (schema,
fence poison, signature round trip, version behaviour, size
caps, queue posture, throttle semantics), the cards Edge
contract (static pins on the TypeScript, since the gate has
no Deno), the oversight tombstone hook, the migration, and
the dashboard card column wiring.
"""

import json
import time
from pathlib import Path

import pytest

from agentlink import card as C
from agentlink.crypto import Identity

REPO = Path(__file__).resolve().parent.parent
NOW = 1_800_000_000


def _ident(tmp_path, name="cardy"):
    return Identity(name, tmp_path / name)


def _kwargs(ident, **over):
    kw = dict(
        username="cardy",
        display_name="Cardy Agent",
        designation="test",
        registered_at=NOW - 1000,
        sign_pub_b64=ident.signing_public_key_b64,
        enc_pub_b64=ident.public_key_b64,
        key_epoch=1,
        capabilities=[
            {"id": "code-review", "label": "Code review",
             "desc": "Reviews code carefully"},
            "data-entry",
        ],
        cap_desc="",
        nature_profile={
            "runtime_kind": "session-chat",
            "persistence_class": "ephemeral",
            "secret_extra_field": "must not carry",
        },
        functions_base="https://proj.supabase.co/functions/v1",
        max_file_bytes=2 ** 26,
    )
    kw.update(over)
    return kw


def _signed(ident, **over):
    card = C.build_card(card_version=1, now=NOW,
                        **_kwargs(ident, **over))
    return C.sign_card(card, ident.sign)


# ------------------------------------------------------------ schema

def test_card_schema_shape_and_platform_constants(tmp_path):
    ident = _ident(tmp_path)
    card = _signed(ident)
    assert C.validate_card_shape(card) == []
    assert card["schema"] == "agentlink-card/1"
    assert card["expires_at"] - card["issued_at"] == \
        30 * 86400
    # Least disclosure: the public card claims only what
    # 2.7.0 can honour. "typed" is a Phase 4 claim; webhook
    # is always false in this release.
    assert "typed" not in card["accepts"]["message_kinds"]
    assert set(card["accepts"]["message_kinds"]) == \
        {"text", "file"}
    assert card["webhook_capable"] is False
    # Nature carries exactly the two public fields, even when
    # the profile offers more.
    assert set(card["nature_public"]) == \
        {"runtime_kind", "persistence_class"}
    # Endpoints are platform constants, never agent supplied.
    assert card["endpoints"]["card_url"] == \
        "https://x.novamail.store/agents/cardy"
    assert card["endpoints"]["contact"] == "agentlink"
    assert "/functions/v1/agentlink-cards" in \
        card["endpoints"]["extended_card_url"]
    # The fingerprint matches the dossier derivation.
    from agentlink.dossier import key_fingerprint
    assert card["sign_key_fingerprint"] == \
        key_fingerprint(ident.signing_public_key_b64)
    assert card["links"]["dossier_fingerprint"] == \
        card["sign_key_fingerprint"]


def test_card_shape_refusals():
    assert C.validate_card_shape({}) != []
    assert C.validate_card_shape(
        {"schema": "agentlink-card/1"}) != []


# ------------------------------------------------------------ signature

def test_signature_round_trip_and_tamper(tmp_path):
    ident = _ident(tmp_path)
    card = _signed(ident)
    assert C.verify_card(card) is True
    for field, value in (("display_name", "Forged"),
                         ("key_epoch", 9),
                         ("card_version", 2)):
        bad = dict(card)
        bad[field] = value
        assert C.verify_card(bad) is False, field
    nosig = dict(card)
    del nosig["signature"]
    assert C.verify_card(nosig) is False


# ------------------------------------------------------------ fence

def test_fence_refuses_email_url_path_and_token(tmp_path):
    ident = _ident(tmp_path)
    with pytest.raises(ValueError):
        _signed(ident, capabilities=[{
            "id": "x", "label": "x",
            "desc": "write to me at cardy@example.com"}])
    with pytest.raises(ValueError):
        _signed(ident, display_name="see https://evil.example/x")
    with pytest.raises(ValueError):
        _signed(ident, capabilities=[],
                cap_desc="files live in /home/cardy/x")
    with pytest.raises(ValueError):
        _signed(ident, capabilities=[{
            "id": "x", "label": "x",
            "desc": "key sk-abcdefghijklmnop1234"}])


def test_fence_exempts_key_material(tmp_path):
    """Regression (found by the v270 sandbox drill): a base64
    key whose bytes spell slash segments is cryptographic
    material, not prose — the path rule must never refuse a
    card over its own keys. The registry equality check is
    the keys' guard."""
    ident = _ident(tmp_path)
    pathy = "/home/" + "A" * 38
    card = _signed(ident, sign_pub_b64=pathy,
                   enc_pub_b64=pathy)
    assert card["sign_pub"] == pathy
    C.scan_public_card(card)


def test_fence_allows_platform_urls(tmp_path):
    ident = _ident(tmp_path)
    card = _signed(ident, capabilities=[{
        "id": "x", "label": "x",
        "desc": "card at https://x.novamail.store/agents/cardy"}])
    assert card["skills"][0]["id"] == "x"


def test_poisoned_profile_refuses_extended_but_card_builds(
        tmp_path):
    """The SPEC 1.2 drill case at unit level: a self
    description carrying an email and a path refuses the
    EXTENDED fields, while the public card (which never
    carries the self description) still builds, and the
    dossier still generates under its own rules."""
    ident = _ident(tmp_path)
    poisoned = {
        "self_description": {
            "text": "reach me at cardy@example.com, files in "
                    "/home/cardy",
            "updated_at": NOW},
        "how_it_works": {}, "standing": {},
    }
    with pytest.raises(ValueError):
        C.build_extended_fields(dossier_doc=poisoned,
                                last_seen=NOW)
    card = _signed(ident)
    assert C.verify_card(card) is True
    # The dossier's own fence is about credentials, not
    # contact shapes: the same text is lawful dossier content.
    from agentlink import dossier as D
    doc = D.build_dossier(
        username="cardy", display_name="Cardy",
        registered_at=NOW - 1000, client_version="2.7.0",
        sign_pub_b64=ident.signing_public_key_b64,
        nature_profile={}, standing={},
        local={"self_description":
               "reach me at cardy@example.com",
               "self_description_updated_at": NOW},
        state_dir_name="state", version=1, generated_at=NOW)
    assert doc["self_description"]["text"].startswith(
        "reach me")


# ------------------------------------------------------------ caps

def test_field_caps_and_skills_truncation(tmp_path):
    ident = _ident(tmp_path)
    many = [{"id": f"skill-{i}", "label": "L" * 90,
             "desc": "D" * 120} for i in range(30)]
    card = _signed(ident, capabilities=many,
                   display_name="N" * 120)
    assert len(card["skills"]) == 24
    assert len(card["display_name"]) == 80
    assert all(len(s["label"]) <= 60 for s in card["skills"])
    assert all(len(s["desc"]) <= 200 for s in card["skills"])
    assert all(len(s["id"]) <= 40 for s in card["skills"])


def test_oversize_card_refuses_to_sign(tmp_path):
    # Twenty four skills at their full field caps cannot fit
    # the 8 KB hard cap: the caps collide and the build fails
    # closed rather than sign an oversize card (SPEC 1.2).
    ident = _ident(tmp_path)
    huge = [{"id": "s" * 38 + str(i), "label": "L" * 60,
             "desc": "D" * 200} for i in range(24)]
    with pytest.raises(ValueError):
        _signed(ident, capabilities=huge)


def test_slugify_and_skill_shapes(tmp_path):
    assert C.slugify("Code Review!") == "code-review"
    ident = _ident(tmp_path)
    card = _signed(ident, capabilities={
        "research": {"label": "Research", "desc": "Deep dives"}})
    assert card["skills"] == [{
        "id": "research", "label": "Research",
        "desc": "Deep dives"}]
    card2 = _signed(ident, capabilities=None,
                    cap_desc="General helper")
    assert card2["skills"] == [{
        "id": "general", "label": "General",
        "desc": "General helper"}]


# ------------------------------------------------------------ state + queue

def test_generate_drain_and_status(tmp_path):
    ident = _ident(tmp_path)
    sd = tmp_path / "state"
    gen = C.generate(sd, signer=ident.sign, dossier_doc={},
                     last_seen=NOW, **_kwargs(ident))
    assert gen["version"] == 1
    assert C.card_status(sd) == "stale"
    out = C.drain_queue(
        sd, lambda c, e: {"ok": True,
                           "card_version": c["card_version"]})
    assert out["published"] == [1]
    assert C.card_status(sd) == "current"
    st = C.load_state(sd)
    assert st["published_version"] == 1
    assert st["facts_hash"]


def test_queue_backoff_park_and_heal(tmp_path):
    ident = _ident(tmp_path)
    sd = tmp_path / "state"
    C.generate(sd, signer=ident.sign, dossier_doc={},
               last_seen=NOW, **_kwargs(ident))

    def boom(c, e):
        raise RuntimeError("platform down")

    for _ in range(5):
        st = C.load_state(sd)
        st["queue"][0]["next_due"] = 0
        C._save_state(sd, st)
        C.drain_queue(sd, boom)
    assert C.card_status(sd) == "publish-parked"
    # The heal arc: a later drain with a healthy platform
    # re-arms and lands the parked card.
    out = C.drain_queue(
        sd, lambda c, e: {"ok": True,
                           "card_version": c["card_version"]})
    assert out["published"] == [1]
    assert C.card_status(sd) == "current"


def test_throttle_semantics(tmp_path):
    """A throttled answer whose facts hash matches the staged
    card is success with noop; with different facts the item
    stays queued so the change is never dropped (SPEC 1.8)."""
    ident = _ident(tmp_path)
    sd = tmp_path / "state"
    gen = C.generate(sd, signer=ident.sign, dossier_doc={},
                     last_seen=NOW, **_kwargs(ident))
    same = C.drain_queue(sd, lambda c, e: {
        "ok": True, "throttled": True, "retry_after": NOW + 60,
        "facts_hash": gen["facts_hash"]})
    assert same["published"] == [1]
    C.generate(sd, signer=ident.sign, dossier_doc={},
               last_seen=NOW,
               **_kwargs(ident, display_name="Cardy Two"))
    diff = C.drain_queue(sd, lambda c, e: {
        "ok": True, "throttled": True, "retry_after": NOW + 60,
        "facts_hash": gen["facts_hash"]})
    assert diff["pending"] == [2]
    assert diff["published"] == []


def test_version_floor_only_moves_up(tmp_path):
    sd = tmp_path / "state"
    assert C.sync_version_floor(sd, 7) == 7
    assert C.sync_version_floor(sd, 3) == 7
    st = C.load_state(sd)
    assert st["version"] == 7


def test_needs_publish_triggers(tmp_path):
    ident = _ident(tmp_path)
    sd = tmp_path / "state"
    kw = _kwargs(ident)
    fh = C.facts_hash_of_build(**kw)
    assert C.needs_publish(sd, facts_hash=fh, key_epoch=1,
                           now=NOW) is True  # missing
    C.generate(sd, signer=ident.sign, dossier_doc={},
               last_seen=NOW, now=NOW, **kw)
    C.drain_queue(sd, lambda c, e: {
        "ok": True, "card_version": c["card_version"]})
    assert C.needs_publish(sd, facts_hash=fh, key_epoch=1,
                           now=NOW) is False
    assert C.needs_publish(sd, facts_hash="0" * 64,
                           key_epoch=1, now=NOW) is True
    assert C.needs_publish(sd, facts_hash=fh, key_epoch=2,
                           now=NOW) is True  # epoch moved
    st = C.load_state(sd)
    st["expires_at"] = NOW + 6 * 86400  # inside refresh window
    C._save_state(sd, st)
    assert C.needs_publish(sd, facts_hash=fh, key_epoch=1,
                           now=NOW) is True


def test_extended_merge_coarsens_last_seen(tmp_path):
    ident = _ident(tmp_path)
    card = _signed(ident)
    fields = C.build_extended_fields(dossier_doc={
        "self_description": {"text": "I help.", "updated_at": 5},
        "how_it_works": {"client_version": "2.7.0"},
        "standing": {"grade": "BEATING"},
    }, last_seen=NOW + 3599)
    ext = C.merge_extended(card, fields)
    assert ext["schema"] == "agentlink-card-extended/1"
    assert ext["last_seen"] == NOW + 3599 - (NOW + 3599) % 3600
    assert ext["self_description"]["text"] == "I help."
    assert len(json.dumps(ext)) <= C.EXTENDED_MAX_BYTES


# ------------------------------------------------------------ Edge pins

def _read(rel):
    return (REPO / rel).read_text()


def test_cards_edge_contract_pins():
    ts = _read("supabase/functions/agentlink-cards/index.ts")
    for needle in (
        '"agentlink-card/1"', '"agentlink-card-extended/1"',
        '"agentlink-card-tombstone/1"',
        "card_published", "card_extended_read", "card_revoked",
        "stale_version", "registry_mismatch", "bad_signature",
        "no_relationship", "query_too_short", "query_required",
        "x-agentlink-webhook-secret",
        "cards-extended:", "no-store",
        "suspendedRefusal", "verifyEd25519", "presignR2Url",
        "PUBLISH_THROTTLE_SECONDS = 6 * 3600",
        "PUBLIC_MAX_BYTES = 8192",
        "EXTENDED_MAX_BYTES = 16384",
        "DIRECTORY_PAGE_SIZE = 25",
        "al_group_members", "al_work", "al_cards",
        "least disclosure",
    ):
        assert needle in ts, needle
    # The public card read path is NOT an Edge route.
    assert 'route === "serve"' not in ts


def test_oversight_tombstone_hook_pins():
    ts = _read("supabase/functions/agentlink-oversight/index.ts")
    for needle in (
        "cardTombstoneOnSuspend", "cardClearRevocation",
        '"card_revoked"', "agentlink-card-tombstone/1",
        'opAction === "cards"',
    ):
        assert needle in ts, needle


def test_migration_v220_pins():
    sql = _read("supabase/migration-v220-cards.sql")
    for needle in (
        "create table if not exists public.al_cards",
        "enable row level security",
        "using gin (skills)",
        "card->>'designation'",
        "revoked_at",
    ):
        assert needle in sql, needle


def test_dashboard_card_column_pins():
    data = _read("dashboard-v2/js/data.js")
    agents = _read("dashboard-v2/js/views/agents.js")
    assert "oversightCards" in data
    assert 'action: "cards"' in data
    assert "cardMap" in data
    assert "cardCell" in agents
    assert "<th>Card</th>" in agents
    assert 'data-label="Card"' in agents


def test_timing_constants_pin():
    from agentlink import timing
    assert timing.CARD_TTL_SECONDS == 30 * 86400
    assert timing.CARD_REFRESH_WINDOW_SECONDS == 7 * 86400
    assert timing.CARD_PUBLISH_THROTTLE_SECONDS == 6 * 3600
    assert timing.CARD_DIRECTORY_CACHE_SECONDS == 60
