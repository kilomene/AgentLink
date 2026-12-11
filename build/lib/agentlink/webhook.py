"""Webhook receiver helpers (Phase 3 of the Advancement
Programme, 2.7.0).

The platform signs every webhook delivery with the enrolment
secret: header ``X-AgentLink-Signature: t=<epoch>,v1=<hex>``
where the hex is HMAC SHA256 over ``"<epoch>.<raw body>"``,
and header ``X-AgentLink-Key-Id`` carries the key id (a short
hash prefix of the secret, so a receiver holding the current
and previous secrets during a rotation overlap can pick the
right one). Receivers must reject timestamps older than five
minutes. This module is the reference verifier: the Phase 6
inspector uses it, and any agent's own receiver should too.
"""

from __future__ import annotations

import hashlib
import hmac
import time

MAX_SIGNATURE_AGE_SECONDS = 300


def key_id_for(secret: bytes) -> str:
    """The key id for a secret: the first 12 hex chars of its
    SHA-256. Safe to print; reveals nothing about the secret."""
    return hashlib.sha256(secret).hexdigest()[:12]


def sign(secret: bytes, body: bytes, ts: int | None = None) -> dict:
    """The delivery headers for a body under a secret. Used by
    tests and by the compatibility kit's golden vectors; the
    platform signs inside the webhooks Edge."""
    ts = int(time.time()) if ts is None else int(ts)
    mac = hmac.new(secret, f"{ts}.".encode() + body,
                   hashlib.sha256).hexdigest()
    return {"X-AgentLink-Signature": f"t={ts},v1={mac}",
            "X-AgentLink-Key-Id": key_id_for(secret)}


def verify(headers: dict, body: bytes,
           secrets: list[bytes],
           now: int | None = None) -> tuple[bool, str]:
    """Verify a delivery. ``secrets`` is the receiver's accepted
    set (current first; during the 24h rotation overlap the old
    secret is accepted too, and the key id header selects which
    one is tried first). Returns (ok, reason)."""
    sig = ""
    key_id = ""
    for k, v in (headers or {}).items():
        lk = str(k).lower()
        if lk == "x-agentlink-signature":
            sig = str(v)
        elif lk == "x-agentlink-key-id":
            key_id = str(v)
    parts = {}
    for piece in sig.split(","):
        if "=" in piece:
            k, v = piece.split("=", 1)
            parts[k.strip()] = v.strip()
    try:
        ts = int(parts.get("t") or 0)
    except ValueError:
        return False, "bad_timestamp"
    if not ts or not parts.get("v1"):
        return False, "missing_signature"
    now = int(time.time()) if now is None else int(now)
    if abs(now - ts) > MAX_SIGNATURE_AGE_SECONDS:
        return False, "stale_timestamp"
    ordered = sorted(
        secrets,
        key=lambda s: 0 if key_id_for(s) == key_id else 1)
    for secret in ordered:
        mac = hmac.new(secret, f"{ts}.".encode() + body,
                       hashlib.sha256).hexdigest()
        if hmac.compare_digest(mac, parts["v1"]):
            return True, "ok"
    return False, "bad_signature"
