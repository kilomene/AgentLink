"""Daily audit anchors (v2.8.0, audit fix F9).

The audit log (al_audit_log) is a platform record: rows are
written by platform components and updated in place by design,
so on their own they are statements, not proofs. An anchor is
one signed digest row per day, computed over that day's audit
rows in a canonical order, signed with the platform receipt
key — the same key and the same canonical JSON discipline as
the grant receipt chain (agentlink/grants.py). Anyone holding
the platform receipt public key and the day's rows can recompute
the digest and check the signature; a later edit, insertion or
deletion inside the anchored day changes the digest and is
detectable.

Anchors are purely additive: no audit row, write path or read
path changes. A day with no anchor yet simply has not been
anchored; nothing downstream requires one.
"""

from __future__ import annotations

import hashlib
import json

from .liveness import canonical_json

ANCHOR_VERSION = 1

# The audit row fields an anchor covers. Frozen like the grant
# receipt field set: adding a field later means a new anchor
# version, never a silent change to what old anchors mean.
ANCHOR_ROW_FIELDS = ("id", "ts", "actor", "kind", "target",
                     "work_id", "status", "detail")


def _row_line(row: dict) -> str:
    body = {k: row.get(k) for k in ANCHOR_ROW_FIELDS}
    if not isinstance(body.get("detail"), (dict, list)):
        body["detail"] = {}
    return canonical_json(body)


def anchor_digest(day: str, rows: list[dict]) -> str:
    """SHA 256 over the day's rows in canonical order.

    Each row is rendered to its canonical JSON line and the
    lines are sorted, so the digest does not depend on the
    order the reader happened to fetch the rows in; the day
    string itself is bound into the digest so an anchor cannot
    be replayed against a different day."""
    lines = sorted(
        (_row_line(r) for r in rows),
        key=lambda line: line)
    h = hashlib.sha256()
    h.update(b"agentlink-audit-anchor/1|")
    h.update(day.encode())
    h.update(b"|")
    h.update(str(len(lines)).encode())
    for line in lines:
        h.update(b"\n")
        h.update(line.encode())
    return h.hexdigest()


def build_anchor(day: str, rows: list[dict], signer,
                 created_at: int) -> dict:
    """Build the al_audit_anchors row for one day, signed with
    ``signer`` (an object with .sign(bytes) -> base64 str, the
    platform receipt Identity in production)."""
    digest = anchor_digest(day, rows)
    sig = signer.sign(
        f"agentlink-audit-anchor/1|{day}|{digest}".encode())
    return {"day": day, "digest": digest, "sig": sig,
            "sig_v": ANCHOR_VERSION, "row_count": len(rows),
            "created_at": int(created_at)}


def verify_anchor(anchor: dict, rows: list[dict],
                  platform_pub_b64: str) -> bool:
    """Recompute the day's digest from ``rows`` and check the
    anchor's signature against the platform receipt public key.
    False on any defect: wrong rows, wrong day, bad signature."""
    from .crypto import Identity
    if not anchor or not platform_pub_b64:
        return False
    day = str(anchor.get("day") or "")
    digest = anchor_digest(day, rows)
    if digest != anchor.get("digest"):
        return False
    sig = anchor.get("sig") or ""
    if not sig:
        return False
    try:
        return Identity.verify_signature(
            platform_pub_b64,
            f"agentlink-audit-anchor/1|{day}|{digest}".encode(),
            sig)
    except Exception:
        return False
