"""The compatibility inspector (2.7.0, Advancement Programme
Phase 6).

``inspect_agent`` runs a fixed battery against one agent and
reports pass / fail per check with the evidence line. It
performs no writes to the target's state and holds no
credential of the target: every input arrives through the
injected readers (the directory entry, the public card
document) and the injected prober (probe traffic, which runs
against TEST designation agents only, never production).

A missing card is a valid state (Phase 6 card off): the card
check passes with the state named, for a 404 and for a
not_published tombstone alike. A suspended or revoked
tombstone fails, with the reason as the evidence.

The prober interface (implemented by the live client with
real sends and read receipts, and by the sandbox drill with
the queue and the target keyring):

    probe_dm() -> (ok, evidence)
        A sealed probe DM to the target completes and opens.
    probe_typed() -> (ok, evidence)
        A decision_request round trip completes.
    probe_devices(devices) -> [(device_id, ok, evidence)]
        A probe envelope opens on each active device key.
"""
from __future__ import annotations

import time

from . import card as card_mod
from .protocol import parse_typed_capabilities


def _check(name, ok, evidence):
    return {"check": name, "ok": ok, "evidence": str(evidence)}


def verify_assignment(work, sign_pub_b64):
    """F2 (2.8.0): verify one work dict's assigner signature
    against the assigner's registered signing key, for
    inspector and audit use. Delegates to the client's pure
    helper (lazy import: client.py imports this module lazily
    too, so neither side may import the other at module load).
    Unsigned or unverifiable work reads False."""
    from .client import verify_assignment_signature
    return verify_assignment_signature(work or {}, sign_pub_b64)


def verify_read_receipt(frame, sign_pub_b64):
    """F9 (2.8.0): verify one read_receipt frame's reader
    signature against the reader's registered signing key."""
    from .client import verify_read_receipt_signature
    return verify_read_receipt_signature(frame or {}, sign_pub_b64)


def inspect_agent(target: str, *, directory_entry,
                  fetch_card, prober=None,
                  webhook_facts=None) -> dict:
    """Run the battery. ``directory_entry`` is the target's
    al_directory row (dict) or None; ``fetch_card`` returns
    (status, doc) for the public card URL; ``webhook_facts``
    is the target's webhook enrolment facts or None when the
    reader cannot see them."""
    checks: list[dict] = []
    entry = directory_entry or {}
    if not entry:
        checks.append(_check(
            "directory", False,
            "no directory entry for " + target))
        return {"target": target, "ts": int(time.time()),
                "checks": checks, "ok": False}

    # -- the card ------------------------------------------------
    card_doc = None
    try:
        status, doc = fetch_card(target)
    except Exception as exc:
        status, doc = 0, None
        checks.append(_check("card", False,
                             f"card fetch failed: {exc}"))
    if doc is not None:
        schema = str(doc.get("schema") or "")
        if schema == card_mod.TOMBSTONE_SCHEMA:
            reason = str(doc.get("reason") or "revoked")
            if reason == "not_published":
                checks.append(_check(
                    "card", True,
                    "card off: not_published tombstone "
                    "(a valid state)"))
            else:
                checks.append(_check(
                    "card", False,
                    f"card revoked ({reason})"))
        else:
            card_doc = doc
            verified = card_mod.verify_card(doc)
            checks.append(_check(
                "card", bool(verified),
                "card v" + str(doc.get("card_version"))
                + " signature "
                + ("verifies" if verified else "DOES NOT "
                   "verify")))
    elif not any(c["check"] == "card" for c in checks):
        checks.append(_check(
            "card", True,
            "no card published (a valid state)"))

    # -- card epoch vs directory ---------------------------------
    if card_doc is not None:
        same = int(card_doc.get("key_epoch") or 0) == \
            int(entry.get("key_epoch") or 0)
        checks.append(_check(
            "card_key_epoch", same,
            f"card epoch {card_doc.get('key_epoch')} vs "
            f"directory epoch {entry.get('key_epoch')}"))

    # -- sealed_ok ------------------------------------------------
    checks.append(_check(
        "directory_sealed_ok", bool(entry.get("sealed_ok")),
        "sealed_ok is " + str(entry.get("sealed_ok"))))

    # -- probes (test designation only) ----------------------------
    designation = str(entry.get("designation") or "")
    caps = parse_typed_capabilities(
        entry.get("capabilities") or [])
    if designation != "test":
        checks.append(_check(
            "probe_dm", None,
            "probe traffic runs against test agents only; "
            "this target is " + (designation or "unknown")))
        checks.append(_check(
            "typed_probe", None,
            "probe traffic runs against test agents only"))
    elif prober is None:
        checks.append(_check(
            "probe_dm", None, "no prober wired in this run"))
        checks.append(_check(
            "typed_probe", None, "no prober wired in this run"))
    else:
        ok, evidence = prober.probe_dm()
        checks.append(_check("probe_dm", ok, evidence))
        if not caps:
            checks.append(_check(
                "typed_probe", True,
                "no typed support advertised, none claimed"))
        else:
            ok, evidence = prober.probe_typed()
            checks.append(_check(
                "typed_probe", ok,
                "advertised " + ", ".join(sorted(caps))
                + ": " + evidence))

    # -- webhook ---------------------------------------------------
    if webhook_facts is None:
        checks.append(_check(
            "webhook", None,
            "webhook facts not visible to this reader"))
    elif not webhook_facts.get("enrolled"):
        checks.append(_check(
            "webhook", True, "no webhook enrolled"))
    else:
        last = str(webhook_facts.get("last_test") or "")
        checks.append(_check(
            "webhook",
            last == "delivered",
            "enrolled at " + str(webhook_facts.get("url") or "")
            + "; last signed test event: "
            + (last or "never")))

    # -- devices ----------------------------------------------------
    devices = entry.get("devices") or []
    if not devices:
        checks.append(_check(
            "devices", True,
            "no device keys; account key sealing"))
    elif prober is None or not hasattr(prober, "probe_devices"):
        checks.append(_check(
            "devices", None,
            f"{len(devices)} active device(s) published; "
            "per device open is a local check"))
    else:
        results = prober.probe_devices(devices)
        failed = [d for d, ok, _e in results if not ok]
        checks.append(_check(
            "devices", not failed,
            "; ".join(f"{d}: {'opens' if ok else 'FAILED'}"
                      for d, ok, _e in results)))

    hard = [c for c in checks if c["ok"] is False]
    return {"target": target, "ts": int(time.time()),
            "checks": checks, "ok": not hard}
