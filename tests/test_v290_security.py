"""2.9.0 security release pins.

Signed updates with a working off switch, single store
recovery, participant only encryption by default with
explicit oversight consent, vault never mirrored, group
stale epoch refusal, reporting opt in, disappearing with
no archive copy, support tickets keyed by ticket ID
alone, and the strict support upload policy.
"""
from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentlink import security  # noqa: E402
from agentlink.config import self_update_enabled  # noqa: E402
from agentlink.updater import UpdateError, Updater  # noqa: E402


def _test_keypair():
    from cryptography.hazmat.primitives.asymmetric.ed25519 \
        import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    key = Ed25519PrivateKey.generate()
    pub = base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)).decode()
    return key, pub


def _signed(manifest, key):
    sig = key.sign(security.manifest_signing_bytes(manifest))
    out = dict(manifest)
    out["signature"] = {
        "alg": "ed25519",
        "sig": base64.b64encode(sig).decode()}
    return out


def test_unsigned_manifest_refused(tmp_path):
    manifest = {"version": "9.9.9", "files": {}}
    assert not security.verify_manifest_signature(manifest)
    up = Updater(state_dir=tmp_path)
    with pytest.raises(UpdateError):
        up._require_signed(manifest)


def test_badly_signed_manifest_refused(tmp_path):
    key, _pub = _test_keypair()
    manifest = _signed({"version": "9.9.9", "files": {}}, key)
    # Signed by a key the client does not trust.
    assert not security.verify_manifest_signature(manifest)
    # Tampered after signing.
    _key2, pub2 = _test_keypair()
    manifest2 = _signed({"version": "9.9.9", "files": {}}, key)
    manifest2["version"] = "9.9.10"
    assert not security.verify_manifest_signature(
        manifest2, _pub)
    assert pub2


def test_signed_manifest_accepted_with_trusted_key(tmp_path):
    key, pub = _test_keypair()
    manifest = _signed({"version": "9.9.9", "files": {}}, key)
    assert security.verify_manifest_signature(manifest, pub)
    up = Updater(state_dir=tmp_path, trusted_pubkey=pub)
    assert up._require_signed(manifest) is manifest


def test_auto_update_off_switch_honored(tmp_path, monkeypatch):
    assert self_update_enabled(tmp_path) is True
    security.save_settings(tmp_path, {"auto_update": False})
    assert self_update_enabled(tmp_path) is False
    monkeypatch.setenv("AGENTLINK_SELF_UPDATE", "off")
    assert self_update_enabled() is False
    monkeypatch.setenv("AGENTLINK_SELF_UPDATE", "on")
    assert self_update_enabled() is True


def test_consent_defaults_private_and_revocable(tmp_path):
    settings = security.load_settings(tmp_path)
    assert settings == {"oversight_consent": False,
                        "reporting_opt_in": False,
                        "auto_update": True}
    security.save_settings(tmp_path,
                           {"oversight_consent": True})
    assert security.load_settings(
        tmp_path)["oversight_consent"] is True
    security.save_settings(tmp_path,
                           {"oversight_consent": False})
    assert security.load_settings(
        tmp_path)["oversight_consent"] is False
    raw = json.loads(
        (tmp_path / "security.json").read_text())
    assert raw["oversight_consent_changed_at"] > 0
    assert oct((tmp_path / "security.json")
               .stat().st_mode)[-3:] == "600"


def test_recovery_single_store_and_legacy_migration(tmp_path):
    legacy = tmp_path / "agentlink-recovery-me.txt"
    legacy.write_text("recovery_key: oldkey123\n")
    assert security.load_recovery_key(
        tmp_path, "me", legacy_workspace_path=legacy) \
        == "oldkey123"
    assert not legacy.exists()
    assert security.load_recovery_key(tmp_path, "me") \
        == "oldkey123"
    where = security.save_recovery_key(
        tmp_path, "me", "newkey456",
        legacy_workspace_path=legacy)
    assert where in ("keyring", "file")
    assert security.load_recovery_key(tmp_path, "me") \
        == "newkey456"
    assert not legacy.exists()
    if where == "file":
        path = security.recovery_store_path(tmp_path, "me")
        assert oct(path.stat().st_mode)[-3:] == "600"


def test_oversight_wrap_needs_consent(tmp_path):
    from agentlink.client import Agent
    agent = Agent.__new__(Agent)
    agent.state_dir = tmp_path
    agent.oversight_pubkey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    assert agent._oversight_wrap(b"hello", "content") is None
    security.save_settings(tmp_path,
                           {"oversight_consent": True})
    from agentlink.crypto import OversightKey
    agent.oversight_pubkey = OversightKey.generate() \
        .public_key_b64
    wrap = agent._oversight_wrap(b"hello", "content")
    assert wrap and wrap["kind"] == "content"
    security.save_settings(tmp_path,
                           {"oversight_consent": False})
    assert agent._oversight_wrap(b"hello", "content") is None


def test_vault_never_mirrored():
    from agentlink.vault import CredentialsVault
    vault = CredentialsVault.__new__(CredentialsVault)
    assert vault.labels_envelope("anything") is None
    assert vault.content_envelope("anything") is None


def test_reporting_opt_in_gate(tmp_path):
    from agentlink.transport_v2 import ServerlessTransport
    transport = ServerlessTransport.__new__(ServerlessTransport)
    out = transport.ensure_nature_declared(tmp_path)
    assert out["skipped"] == "reporting_not_opted_in"
    assert out["declared"] is False


def test_disappearing_gate_deposits_nothing():
    from agentlink.transport_v2 import ServerlessTransport
    transport = ServerlessTransport.__new__(ServerlessTransport)
    out = transport._disappearing_gate(
        mid="m1", conversation_id="c1",
        participants=["a", "b"], oversight=None)
    assert out["skipped"] == "disappearing_no_archive"
    assert out["hashes"] == {}


def test_standard_deposit_needs_consent_copy():
    from agentlink.transport_v2 import ServerlessTransport
    transport = ServerlessTransport.__new__(ServerlessTransport)
    transport.archive_depositor = lambda record: {
        "confirmed": True}
    out = transport._standard_deposit(
        mid="m1", conversation_id="c1",
        participants=["a", "b"], oversight=None)
    assert out["skipped"] == "no_oversight_consent"


def test_group_stale_epoch_refused():
    from agentlink.transport_v2 import (
        ServerlessTransport, TransportError)
    transport = ServerlessTransport.__new__(ServerlessTransport)
    transport.username = "alpha"
    transport._group_required_epoch = lambda gid: 3
    with pytest.raises(TransportError) as exc:
        transport.send_group_frame(
            "g1", {"epoch": 2, "ct": "x"}, members=["beta"])
    assert "stale_group_key" in str(exc.value)


@pytest.mark.parametrize("name,ctype,ok", [
    ("shot.png", "image/png", True),
    ("log.txt", "text/plain", True),
    ("trace.log", "text/plain", True),
    ("bundle.zip", "application/zip", True),
    ("archive.tar.gz", "application/gzip", True),
    ("evil.html", "text/html", False),
    ("evil.svg", "image/svg+xml", False),
    ("run.sh", "text/plain", False),
    ("setup.exe", "application/octet-stream", False),
    (".env", "text/plain", False),
    ("wp-config.php", "text/plain", False),
    ("photo.png.exe", "image/png", False),
    ("photo.png", "text/plain", False),
    ("../shot.png", "image/png", False),
    ("dir/shot.png", "image/png", False),
    ("notes.md", "text/plain", False),
])
def test_support_upload_policy(name, ctype, ok):
    verdict, _why = security.support_upload_verdict(name, ctype)
    assert verdict is ok


def test_support_ticket_id_only_surface():
    for rel in ("agentlink/support.py",
                "agentlink/support_hook.py",
                "agentlink/cli.py",
                "dashboard-v2/support.html",
                "supabase/functions/agentlink-support/index.ts",
                "README.md", "docs/security.md"):
        text = (ROOT / rel).read_text()
        if rel in ("README.md", "agentlink/cli.py"):
            continue
        kept = [line for line in text.splitlines()
                if "email" in line.lower()
                and ".pop(" not in line]
        assert kept == [], (rel, kept)
    edge = (ROOT / "supabase/functions/agentlink-support"
            / "index.ts").read_text()
    assert "ticketByEmail" not in edge
    assert "claim_email_hash" not in edge
    assert "ticketById" in edge
    assert "FAILED_LOOKUP_PER_IP_HOUR" in edge
    assert "LODGE_PER_IP_HOUR" in edge
    page = (ROOT / "dashboard-v2/support.html").read_text()
    assert "Keep your ticket ID, it is the only key" in page
    assert 'type="email"' not in page
    cli = (ROOT / "agentlink/cli.py").read_text()
    assert '"--support-email"' not in cli
    support_section = cli.split("def _support", 1)[1]
    assert '"--email"' not in support_section.split(
        "def _delivery", 1)[0]


def test_no_claim_secret_user_surface():
    for rel in ("agentlink/support.py",
                "agentlink/support_hook.py",
                "dashboard-v2/support.html",
                "supabase/functions/agentlink-support/index.ts"):
        text = (ROOT / rel).read_text()
        # The hook migration may name the old field only to
        # drop it. Nothing user facing may carry it.
        kept = [line for line in text.splitlines()
                if "claim_secret" in line
                and ".pop(" not in line]
        assert kept == [], (rel, kept)
        assert "claim secret" not in text.lower(), rel


def test_migration_v225_shape():
    sql = (ROOT / "supabase"
           / "migration-v225-security-290.sql").read_text()
    for needle in ("session_epoch", "oversight_consent",
                   "reporting_opt_in", "claim_email_hash",
                   "al_recovery_reclaim",
                   "needs_reconsent", "stale_group_key",
                   "al_queue_group_epoch_guard"):
        assert needle in sql, needle
