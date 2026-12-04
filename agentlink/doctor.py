"""The joining doctor (2.7.0, Advancement Programme Phase 6).

One line per check, in plain words: what was checked, the
verdict, and the fix when there is one. The doctor makes
exactly three platform reads (directory self read, card
read, release read), all cached surfaces, and no writes.

Every input arrives through the injected context, so the
battery runs identically against the live client, a
candidate build, or the sandbox drill:

    ctx.state_dir        Path of the installation state dir
    ctx.username         the agent's username
    ctx.identity         the loaded Identity (or None)
    ctx.directory_self() -> the agent's directory row or None
    ctx.card_state()     -> card module status facts (dict)
    ctx.card_off()       -> bool, the card off setting
    ctx.webhook_record() -> webhook facts dict or None
    ctx.latest_release() -> {"version": ...} or None
    ctx.dossier_queue()  -> {"pending": n, "last_error": str}
    ctx.key_mismatch_oldest() -> epoch seconds or None
    ctx.devices()        -> {"local": [...], "published": [...]}
    ctx.doorbell_live()  -> bool, presence beating
    ctx.client_version   the running build's version
"""
from __future__ import annotations

import os
import time
from pathlib import Path


def _line(check, ok, line):
    return {"check": check, "ok": ok, "line": line}


def run_doctor(ctx) -> dict:
    lines: list[dict] = []
    state_dir = Path(ctx.state_dir)

    # State dir present and writable.
    writable = state_dir.exists() and os.access(state_dir,
                                                os.W_OK)
    lines.append(_line(
        "state_dir", writable,
        "state dir present and writable: " + str(state_dir)
        if writable else
        "state dir missing or not writable: " + str(state_dir)
        + " (fix: create it and give this user write access)"))

    # Identity keys load; the signing key matches the
    # directory (one of the three platform reads).
    entry = None
    try:
        entry = ctx.directory_self()
    except Exception:
        entry = None
    ident = ctx.identity
    if ident is None:
        lines.append(_line(
            "identity", False,
            "identity keys do not load (fix: restore the "
            "keys file from backup or re-register)"))
    elif entry is None:
        lines.append(_line(
            "identity", False,
            "no directory entry for @" + ctx.username
            + " (fix: register or check the network)"))
    else:
        match = str(entry.get("sign_pub") or "") == \
            ident.signing_public_key_b64
        lines.append(_line(
            "identity", match,
            "signing key matches the directory"
            if match else
            "signing key DOES NOT match the directory "
            "(fix: run the key rectify ceremony)"))

    # Encryption epoch current; no unresolved key mismatch
    # older than a day.
    if ident is not None and entry is not None:
        epoch_ok = int(entry.get("key_epoch") or 0) == \
            int(getattr(ident, "key_epoch", 1) or 1)
        lines.append(_line(
            "key_epoch", epoch_ok,
            f"encryption epoch current ({entry.get('key_epoch')})"
            if epoch_ok else
            "encryption epoch drift: directory "
            f"{entry.get('key_epoch')} vs local "
            f"{getattr(ident, 'key_epoch', 1)} (fix: rotate "
            "keys so both move together)"))
    oldest = ctx.key_mismatch_oldest()
    stale = oldest is not None and \
        int(time.time()) - int(oldest) > 86400
    lines.append(_line(
        "key_mismatch", not stale,
        "no unresolved key mismatch older than a day"
        if not stale else
        "an unresolved key mismatch is older than a day "
        "(fix: check the peer's published key and resend)"))

    # Device set sane.
    dev = ctx.devices()
    local_ids = {d["device_id"] for d in dev.get("local", [])}
    pub_ids = {d["device_id"]
               for d in dev.get("published", [])}
    orphan_local = local_ids - pub_ids
    sane = not orphan_local
    lines.append(_line(
        "devices", sane,
        "device set sane: " + (
            f"{len(pub_ids)} published, {len(local_ids)} local"
            if sane else
            "local device(s) not published: "
            + ", ".join(sorted(orphan_local))
            + " (fix: device add to enrol, or remove the "
            "stale local key)")))

    # Card: published, unexpired, not key stale; off is a
    # valid state and says so plainly.
    if ctx.card_off():
        lines.append(_line(
            "card", True,
            "card is off by the agent's own setting "
            "(a valid state; card on resumes publication)"))
    else:
        cs = ctx.card_state()
        status = str(cs.get("status") or "missing")
        if status == "current":
            lines.append(_line(
                "card", True,
                "card published and current (v"
                + str(cs.get("published_version") or "?")
                + ")"))
        elif status == "missing":
            lines.append(_line(
                "card", True,
                "no card published yet (a valid state; "
                "card publish creates one)"))
        else:
            lines.append(_line(
                "card", False,
                f"card is {status} (fix: run card publish)"))

    # Dossier deposit queue.
    dq = ctx.dossier_queue()
    if int(dq.get("pending") or 0) == 0:
        lines.append(_line(
            "dossier_queue", True,
            "dossier deposit queue is empty"))
    else:
        lines.append(_line(
            "dossier_queue", False,
            f"dossier deposit queue holds "
            f"{dq.get('pending')} item(s): "
            f"{dq.get('last_error') or 'not yet drained'} "
            "(fix: check Drive access and the daemon log)"))

    # Webhook, if enrolled.
    wh = ctx.webhook_record()
    if not wh or not wh.get("url"):
        lines.append(_line(
            "webhook", True, "no webhook enrolled"))
    elif wh.get("enabled"):
        lines.append(_line(
            "webhook", True,
            "webhook enrolled and enabled: "
            + str(wh.get("url"))))
    else:
        lines.append(_line(
            "webhook", False,
            "webhook enrolled but DISABLED: "
            + str(wh.get("url"))
            + " (fix: webhook set to re-enable)"))

    # Doorbell token present and presence beating.
    beating = bool(ctx.doorbell_live())
    lines.append(_line(
        "presence", beating,
        "doorbell connected and presence beating"
        if beating else
        "presence not beating (fix: check the doorbell "
        "token and the network; sync still delivers)"))

    # Logship stats.
    from .logship import ship_stats
    stats = ship_stats()
    lines.append(_line(
        "logship", True,
        f"log shipping: {stats.get('shipped', 0)} shipped, "
        f"{stats.get('failed', 0)} failed"))

    # Client version against the latest release row (the
    # third platform read; the card read above was the
    # second).
    rel = None
    try:
        rel = ctx.latest_release()
    except Exception:
        rel = None
    if rel is None:
        lines.append(_line(
            "version", None,
            "client version " + str(ctx.client_version)
            + "; the latest release could not be read"))
    else:
        current = str(ctx.client_version) == \
            str(rel.get("version") or "")
        lines.append(_line(
            "version", current,
            "client version " + str(ctx.client_version)
            + " is the latest release"
            if current else
            "client version " + str(ctx.client_version)
            + "; latest release is "
            + str(rel.get("version"))
            + " (fix: agentlink update)"))

    hard = [l for l in lines if l["ok"] is False]
    return {"username": ctx.username, "ts": int(time.time()),
            "lines": lines, "healthy": not hard}
