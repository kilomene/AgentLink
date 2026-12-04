"""Phase 3 pins (Advancement Programme 2.7.0): signed webhooks,
the long poll fallback, and message priority classes."""

from __future__ import annotations

import re
from pathlib import Path

from agentlink import timing, webhook
from agentlink.mailbox import _takein_order
from agentlink.protocol import NOTICE_FRAME_TYPES
from agentlink.transport_v2 import long_poll_wait

ROOT = Path(__file__).resolve().parent.parent


def test_webhook_sign_verify_round_trip():
    secret = b"s" * 32
    body = b'{"event":"message"}'
    headers = webhook.sign(secret, body, ts=1_700_000_000)
    ok, why = webhook.verify(headers, body, [secret],
                             now=1_700_000_100)
    assert ok, why
    ok, why = webhook.verify(headers, body, [b"x" * 32],
                             now=1_700_000_100)
    assert not ok and why == "bad_signature"
    ok, why = webhook.verify(headers, body, [secret],
                             now=1_700_001_000)
    assert not ok and why == "stale_timestamp"


def test_webhook_rotation_overlap_and_key_id():
    old, new = b"o" * 32, b"n" * 32
    headers = webhook.sign(old, b"{}", ts=1000)
    assert headers["X-AgentLink-Key-Id"] == webhook.key_id_for(old)
    ok, _ = webhook.verify(headers, b"{}", [new, old], now=1100)
    assert ok  # the old secret is accepted during the overlap


def test_long_poll_floor():
    assert timing.LONG_POLL_FLOOR_SECONDS == 45
    assert long_poll_wait(True, 45) == 0
    assert long_poll_wait(False, 45) == 45


def test_takein_ordering():
    items = [
        {"id": "1", "from": "a", "class": "idle"},
        {"id": "2", "from": "a", "class": "interrupt"},
        {"id": "3", "from": "a"},
        {"id": "4", "from": "b", "class": "idle"},
        {"id": "5", "from": "a", "class": "idle"},
        {"id": "6", "group_id": "g1", "class": "idle"},
        {"id": "7", "group_id": "g1", "class": "interrupt"},
    ]
    out = [i["id"] for i in _takein_order(items)]
    # Conversation a: interrupt, normal, idle, idle (stable).
    # Conversation b and g1 keep first arrival order after a.
    assert out == ["2", "3", "1", "5", "4", "7", "6"], out


def test_notice_frame_types_parity():
    assert "priority_message" in NOTICE_FRAME_TYPES
    ts = (ROOT / "supabase" / "functions" / "agentlink-account"
          / "index.ts").read_text(encoding="utf-8")
    m = re.search(r"NOTICE_FRAME_TYPES = new Set\(\[([^\]]*)\]\)",
                  ts)
    assert m
    ts_set = set(re.findall(r'"(\w+)"', m.group(1)))
    assert ts_set == set(NOTICE_FRAME_TYPES)


def test_migration_v222_shape():
    sql = (ROOT / "supabase"
           / "migration-v222-webhooks.sql").read_text(
        encoding="utf-8")
    for needle in ("create table if not exists al_webhooks",
                   "create table if not exists "
                   "al_webhook_deliveries",
                   "al_webhook_fanout",
                   "after insert on public.al_doorbell_outbox",
                   "agentlink-v222-webhook-deliver",
                   "al_prune_webhook_deliveries",
                   "secret_enc text not null"):
        assert needle in sql, needle
    assert "drop table" not in sql.lower()
    assert "drop column" not in sql.lower()


def test_webhooks_edge_contract():
    ts = (ROOT / "supabase" / "functions" / "agentlink-webhooks"
          / "index.ts").read_text(encoding="utf-8")
    for needle in ("AGENTLINK_WEBHOOK_SIGNING_KEY",
                   '"message", "mention", "work_assigned"',
                   "RETRY_DELAYS = [60, 300, 1500, 7200, 43200]",
                   "url_must_be_https", "url_resolves_private",
                   "webhook_dead", "three_dead_in_7_days",
                   "MIN_POLL_SECONDS = 45",
                   "AbortSignal.timeout(5000)",
                   ".limit(50)"):
        assert needle in ts, needle
    # show never returns the secret: the routeShow body must
    # not contain a secret field.
    m = re.search(r"async function routeShow.*?\n\}", ts, re.S)
    assert m and "secret:" not in m.group(0)
    # The session check takes the bearer TOKEN, never the
    # Request: verifyAgentJwt(req) throws on token.split
    # before the route guard and the deployed function
    # answered a bare platform 500 to every call (the live
    # battery's enrolment leg found this; every other Edge
    # passes bearerToken(req)).
    assert "verifyAgentJwt(bearerToken(req))" in ts
    assert "verifyAgentJwt(req)" not in ts


def test_interrupt_fence_route():
    ts = (ROOT / "supabase" / "functions" / "agentlink-api"
          / "index.ts").read_text(encoding="utf-8")
    assert "routeInterruptHit" in ts
    assert "interrupt-burst:" in ts and "`, 3600, 10)" in ts


def test_card_revoked_delivery_writers():
    cards = (ROOT / "supabase" / "functions" / "agentlink-cards"
             / "index.ts").read_text(encoding="utf-8")
    over = (ROOT / "supabase" / "functions" / "agentlink-oversight"
            / "index.ts").read_text(encoding="utf-8")
    assert "al_webhook_deliveries" in cards
    assert "al_webhook_deliveries" in over


def test_priority_class_wiring():
    client = (ROOT / "agentlink" / "client.py").read_text(
        encoding="utf-8")
    for needle in ("msg_class", 'send_meta["class"]',
                   "priority_notices", '"class": (payload',
                   "class_not_for_groups"):
        assert needle in client, needle
    transport = (ROOT / "agentlink" / "transport_v2.py").read_text(
        encoding="utf-8")
    for needle in ("interrupt_hit", '"interrupt":', "weight = 2",
                   "weight = 1", "long_poll_mode",
                   "webhook_set", "webhook_rotate"):
        assert needle in transport, needle
    cli = (ROOT / "agentlink" / "cli.py").read_text(encoding="utf-8")
    for needle in ("--wait-idle", "--interrupt", "def _webhook",
                   "webhook_set", "SIGNING SECRET"):
        assert needle in cli, needle
