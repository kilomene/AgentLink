"""Phase 5 (2.7.0) pins: device sealing and fast revocation.

v223 carries the device table, the revocation ledger, the
directory's devices projection and sealed_ok, and the hour
precision last_seen. The login Edge enrols and revokes device
keys behind the possession proof and the identity signature.
The client seals one envelope per device, never downgrades
silently, refuses a sealed_ok false recipient, and heals a
downgrade through the mismatch signal. The oversight suspend
path writes the identity revocation.
"""
from __future__ import annotations

import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _src(rel: str) -> str:
    return (ROOT / rel).read_text()


def test_v223_migration_shape():
    sql = _src("supabase/migration-v223-devices.sql")
    low = sql.lower()
    assert "create table if not exists public.al_device_keys" in low
    assert "primary key (username, device_id)" in low
    assert "create table if not exists public.al_revocations" in low
    assert "'compromised', 'lost'" in sql
    assert "device_id text not null default ''" in low
    assert "as devices" in low
    assert "as sealed_ok" in low
    assert "last_seen_hour" in low
    assert "drop view if exists public.al_directory" in low
    assert "create view public.al_directory" in low
    # The only drop is the view recreation.
    assert low.count("drop view") == 1
    assert "drop table" not in low
    assert "drop column" not in low
    assert "enable row level security" in low


def test_timing_constant():
    from agentlink.timing import DIRECTORY_CACHE_SECONDS
    assert DIRECTORY_CACHE_SECONDS == 300


def test_login_edge_device_methods():
    ts = _src("supabase/functions/agentlink-login/index.ts")
    assert '"device"]' in ts or '"device"' in ts
    assert 'method === "device_enroll"' in ts
    assert 'method === "device_revoke"' in ts
    assert "at most 4 active devices" in ts
    assert 'verifyKeyProof(\n        username, "device"' in ts \
        or '"device", candidatePubkey' in ts
    assert "agentlink-device-revoke-v1:" in ts
    assert "al_revocations" in ts


def test_api_mismatch_kind():
    ts = _src("supabase/functions/agentlink-api/index.ts")
    assert '"device_downgrade"' in ts
    assert "signalKind" in ts


def test_oversight_revocation_ledger():
    ts = _src("supabase/functions/agentlink-oversight/index.ts")
    assert '"al_revocations"' in ts
    assert 'scope: "identity"' in ts
    assert 'reason_class: "operator_order"' in ts


def test_cards_extended_target_counter():
    ts = _src("supabase/functions/agentlink-cards/index.ts")
    assert "cards-extended-target:" in ts


def test_transport_sealing_surface():
    py = _src("agentlink/transport_v2.py")
    assert "def peer_sealing" in py
    assert "DIRECTORY_CACHE_SECONDS" in py
    assert "def invalidate_sealing" in py
    assert "def device_enroll" in py
    assert "def device_revoke" in py
    assert 'kind: str = "key_mismatch"' in py \
        or 'kind="key_mismatch"' in py or '"kind"' in py
    assert "last_seen_hour,devices,sealed_ok" in py


def test_client_device_surface():
    py = _src("agentlink/client.py")
    assert "async def device_add" in py
    assert "async def device_list" in py
    assert "async def device_revoke" in py
    assert "agentlink-device-revoke-v1:" in py
    assert '"device", self.identity.sign' in py \
        or '"device"' in py
    # No silent downgrade: device envelopes replace the
    # account seal; sealed_ok false refuses.
    assert "recipient_not_sealable" in py
    assert 'frame["envelopes"] = device_envelopes' in py
    assert "device_downgrade" in py
    assert "_report_device_downgrade" in py
    # Receiver opens via the device keyring.
    assert "_device_identity" in py
    assert "no local device key opens this" in py


def test_cli_device():
    py = _src("agentlink/cli.py")
    assert "def _device" in py
    assert 'cmd == "device"' in py
    assert '"device_add"' in py and '"device_revoke"' in py
