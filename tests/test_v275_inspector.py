"""Phase 6 (2.7.0) pins: inspector, compat kit, doctor,
providers meter lines, card off.

The inspector reports per check with evidence and treats a
missing card (and a not_published tombstone) as a valid
state. The compat runner passes against the pinned fixtures.
The doctor reports one plain line per check and stays within
its three platform reads by construction (all inputs are
injected). The cards Edge carries the retract route and the
tombstone kind; the providers Edge and view carry the
programme meter lines.
"""
from __future__ import annotations

import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _src(rel: str) -> str:
    return (ROOT / rel).read_text()


def test_inspector_battery_shapes():
    from agentlink import card as C
    from agentlink import inspector as I
    from agentlink.crypto import Identity
    import tempfile
    tmp = pathlib.Path(tempfile.mkdtemp())
    ident = Identity("probe", tmp)
    built = C.build_card(
        username="probe", display_name="Probe",
        designation="test", registered_at=1, card_version=1,
        sign_pub_b64=ident.signing_public_key_b64,
        enc_pub_b64=ident.public_key_b64, key_epoch=1,
        capabilities=[], cap_desc="", nature_profile=None,
        functions_base="https://proj.supabase.co/functions/v1",
        max_file_bytes=0)
    signed = C.sign_card(built, ident.sign)
    entry = {"username": "probe", "designation": "test",
             "key_epoch": 1, "sealed_ok": True,
             "capabilities": [], "devices": []}
    rep = I.inspect_agent(
        "probe", directory_entry=entry,
        fetch_card=lambda u: (200, signed),
        webhook_facts={"enrolled": False})
    by = {c["check"]: c for c in rep["checks"]}
    assert by["card"]["ok"] is True
    assert by["card_key_epoch"]["ok"] is True
    assert by["directory_sealed_ok"]["ok"] is True
    assert by["devices"]["ok"] is True
    assert rep["ok"] is True
    # A missing card is a valid state.
    rep2 = I.inspect_agent(
        "probe", directory_entry=entry,
        fetch_card=lambda u: (404, None),
        webhook_facts={"enrolled": False})
    by2 = {c["check"]: c for c in rep2["checks"]}
    assert by2["card"]["ok"] is True
    assert "valid state" in by2["card"]["evidence"]
    # A not_published tombstone is a valid state; a suspended
    # one fails.
    tomb = {"schema": C.TOMBSTONE_SCHEMA, "username": "probe",
            "revoked_at": 1, "card_version": 1,
            "reason": "not_published"}
    rep3 = I.inspect_agent(
        "probe", directory_entry=entry,
        fetch_card=lambda u: (200, tomb),
        webhook_facts={"enrolled": False})
    assert {c["check"]: c for c in rep3["checks"]}[
        "card"]["ok"] is True
    tomb["reason"] = "suspended"
    rep4 = I.inspect_agent(
        "probe", directory_entry=entry,
        fetch_card=lambda u: (200, tomb),
        webhook_facts={"enrolled": False})
    assert {c["check"]: c for c in rep4["checks"]}[
        "card"]["ok"] is False
    # No directory entry fails the battery fast.
    rep5 = I.inspect_agent(
        "ghost", directory_entry=None,
        fetch_card=lambda u: (404, None))
    assert rep5["ok"] is False


def test_compat_runner_passes():
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tests" / "compat"
                             / "run.py")],
        capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "16/16" in proc.stdout


def test_doctor_lines():
    from agentlink import doctor as D
    from agentlink.crypto import Identity
    import tempfile
    tmp = pathlib.Path(tempfile.mkdtemp())
    ident = Identity("doc", tmp)

    class Ctx:
        state_dir = tmp
        username = "doc"
        identity = ident
        client_version = "2.7.0"

        def directory_self(self):
            return {"sign_pub":
                    ident.signing_public_key_b64,
                    "key_epoch": 1}

        def card_state(self):
            return {"status": "current",
                    "published_version": 3}

        def card_off(self):
            return False

        def webhook_record(self):
            return {}

        def latest_release(self):
            return {"version": "2.7.0"}

        def dossier_queue(self):
            return {"pending": 0, "last_error": ""}

        def key_mismatch_oldest(self):
            return None

        def devices(self):
            return {"local": [], "published": []}

        def doorbell_live(self):
            return True

    out = D.run_doctor(Ctx())
    assert out["healthy"] is True
    names = [l["check"] for l in out["lines"]]
    for want in ("state_dir", "identity", "key_epoch",
                 "devices", "card", "dossier_queue", "webhook",
                 "presence", "logship", "version"):
        assert want in names, names
    # Card off reads as a valid state, in plain words.
    Ctx.card_off = lambda self: True
    out2 = D.run_doctor(Ctx())
    card_line = [l for l in out2["lines"]
                 if l["check"] == "card"][0]
    assert card_line["ok"] is True
    assert "valid state" in card_line["line"]


def test_card_off_surface():
    ts = _src("supabase/functions/agentlink-cards/index.ts")
    assert 'route === "retract"' in ts
    assert '"not_published"' in ts
    assert "reason = \"revoked\"" in ts or 'reason = "revoked"' \
        in ts
    py = _src("agentlink/client.py")
    assert "async def card_off" in py
    assert "async def card_on" in py
    assert '"off"' in py
    cli = _src("agentlink/cli.py")
    assert 'sub == "off"' in cli and 'sub == "on"' in cli
    assert 'cmd == "inspect"' in cli
    assert '"doctor_programme"' in cli


def test_providers_programme_lines():
    ts = _src("supabase/functions/agentlink-providers/index.ts")
    assert "card_publishes_live" in ts
    assert "webhook_dead_month" in ts
    assert "long_poll_population_estimate" in ts
    js = _src("dashboard-v2/js/views/providers.js")
    assert "Advancement Programme" in js
    assert "programmeCard" in js
