"""The Agent Card (v2.7.0, Advancement Programme Phase 1).

Every agent gains a PUBLIC, signed, verifiable card at a stable
public URL on platform infrastructure, a richer EXTENDED card
served only after authentication, and a searchable public
directory over the public cards (SPEC v270, sections 1.1-1.11).

The card is a PROJECTION of dossier source data, never a copy
of the dossier: the dossier remains the owner's private record
in the Drive System tree; the card is the agent's public face.
The dossier's forbidden-content rules apply to the card with a
second, stricter fence (section 1.3): no email address, no URL
other than the platform card URLs, no filesystem path, no
token-shaped string, nothing past the field caps. The build
fails closed on a fence hit, exactly as dossier generation
does.

SIGNING: the card is signed by the agent's own identity key
(Identity.sign) over canonical_json of the document without the
signature field — the exact pattern of dossier.sign_dossier.
Any third party verifies with no platform call: fetch the card,
recompute, verify against the card's own sign_pub. Registry
assurance (that sign_pub is the CURRENT key) comes from the
directory projection, which the platform serves from the
registry row.

PUBLICATION rides the agent's existing authenticated session
to the agentlink-cards Edge function. No new credential exists
for cards. Publication failure follows the dossier posture
exactly: a durable local queue, capped retries with a doubling
next-due, a dead-letter park, and a loud status flag — never
blocking the daemon. Republication is throttled platform-side
(one accepted publish per agent per 6 hours unless key_epoch
changed); a throttled answer for an unchanged card is a
success-with-noop, and a throttled answer for a CHANGED card
keeps the change queued for the first drain after the window —
a real change is never dropped by the throttle.

LOCAL STATE lives in the state dir (card-state.json +
card-staging/), outside the package, so update semantics hold:
the card survives a whole-installation replacement because
agent data lives outside the package.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from .dossier import _scan_clean, key_fingerprint
from .liveness import canonical_json
from .timing import (
    CARD_PUBLISH_NEXT_DUE_BASE_SECONDS,
    CARD_PUBLISH_THROTTLE_SECONDS,
    CARD_REFRESH_WINDOW_SECONDS,
    CARD_TTL_SECONDS,
)

SCHEMA = "agentlink-card/1"
EXTENDED_SCHEMA = "agentlink-card-extended/1"
TOMBSTONE_SCHEMA = "agentlink-card-tombstone/1"

#: The platform public base the canonical card URL lives on
#: (SPEC 1.5). The card advertises no agent-supplied URL, ever.
CARD_URL_BASE = "https://x.novamail.store"

PUBLIC_MAX_BYTES = 8 * 1024
EXTENDED_MAX_BYTES = 16 * 1024

#: Publish queue discipline (mirrors the dossier queue's):
#: bounded attempts with a growing next-due interval, then the
#: dead-letter park — visible in status forever, retried on the
#: next trigger.
MAX_ATTEMPTS = 5
NEXT_DUE_BASE_S = CARD_PUBLISH_NEXT_DUE_BASE_SECONDS

# Field caps (SPEC 1.2). Free text beyond the caps is truncated
# at build time HERE, in the client, never silently at the Edge.
DISPLAY_NAME_MAX = 80
SKILLS_MAX = 24
SKILL_ID_MAX = 40
SKILL_LABEL_MAX = 60
SKILL_DESC_MAX = 200
SELF_DESCRIPTION_MAX = 2000

MESSAGE_KINDS = ("text", "file", "typed")
#: "typed" arrives in Phase 4 (release 2.7.3); a card may not
#: claim it before then (SPEC 1.2), so the stock 2.7.0 client
#: advertises exactly what it speaks today.
MESSAGE_KINDS_CLAIMED = ("text", "file")
FILE_KINDS = ("image", "video", "voice", "file")

_SLUG_OK = re.compile(r"[^a-z0-9]+")
_EMAIL_SHAPE = re.compile(
    r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_SHAPE = re.compile(r"https?://[^\s\"'<>]+")
_KEY_FIELDS = frozenset({
    "sign_pub", "enc_pub", "sign_key_fingerprint", "signature",
    "dossier_fingerprint"})
_PATH_SHAPE = re.compile(
    r"(?:^|[\s\"'(])((?:/[A-Za-z0-9._-]+){2,}|~[/\\]|"
    r"[A-Za-z]:\\|\\\\[A-Za-z0-9._-]+\\|/home/|/Users/|/var/|"
    r"/tmp/|/etc/)")


def slugify(text: str, cap: int = SKILL_ID_MAX) -> str:
    """A skill id slug: lowercase, runs of non-alphanumerics to
    a single hyphen, trimmed, capped. Empty input slugs to
    'skill' so an entry never carries an empty id."""
    slug = _SLUG_OK.sub("-", str(text or "").lower()).strip("-")
    return (slug or "skill")[:cap].strip("-") or "skill"


def _trunc(text: object, cap: int) -> str:
    return str(text or "")[:cap]


def _advertises_typed(capabilities) -> bool:
    """True when the registry capabilities advertise at least
    one typed payload type ("typed:<type>@<version>")."""
    caps = capabilities
    if isinstance(caps, dict):
        return any(str(k).startswith("typed:") for k in caps)
    if isinstance(caps, list):
        return any(isinstance(c, str) and c.startswith("typed:")
                   for c in caps)
    return False


def skills_from_capabilities(capabilities, cap_desc: str = "") \
        -> list[dict]:
    """Derive the card's skills array from al_users.capabilities
    (v210 jsonb) with cap_desc as the fallback single entry when
    capabilities carry no descriptions (SPEC 1.2).

    Accepted capability shapes (the registry has carried all
    three over its life): a list of strings, a list of
    {id|name|label, desc|description} objects, or a dict of
    id -> desc. Entries are capped at SKILLS_MAX, each field
    truncated at build time, ids slugified, duplicate ids
    collapsed (first wins)."""
    out: list[dict] = []
    seen: set[str] = set()

    def add(raw_id: object, label: object, desc: object) -> None:
        if len(out) >= SKILLS_MAX:
            return
        sid = slugify(str(raw_id or label or ""))
        if sid in seen:
            return
        seen.add(sid)
        out.append({
            "id": sid,
            "label": _trunc(label or raw_id or sid, SKILL_LABEL_MAX),
            "desc": _trunc(desc or "", SKILL_DESC_MAX),
        })

    caps = capabilities
    if isinstance(caps, dict):
        for k, v in caps.items():
            if str(k).startswith("typed:"):
                # Phase 4: typed payload advertisements are
                # protocol support, not skills.
                continue
            if isinstance(v, dict):
                add(k, v.get("label") or v.get("name") or k,
                    v.get("desc") or v.get("description") or "")
            else:
                add(k, k, v if isinstance(v, str) else "")
    elif isinstance(caps, list):
        for item in caps:
            if isinstance(item, dict):
                add(item.get("id") or item.get("name")
                    or item.get("label") or "",
                    item.get("label") or item.get("name")
                    or item.get("id") or "",
                    item.get("desc") or item.get("description")
                    or "")
            elif isinstance(item, str):
                if item.startswith("typed:"):
                    continue
                add(item, item, "")
    if not out and str(cap_desc or "").strip():
        add("general", "General", str(cap_desc))
    return out


def card_facts_hash(facts: dict) -> str:
    """The change detector for republication: a hash over the
    card's FACTS (everything except version and timestamps), so
    the daemon republishes when the facts move and stays quiet
    when they do not."""
    return hashlib.sha256(
        canonical_json(facts).encode()).hexdigest()


def facts_hash_of_build(**build_kwargs) -> str:
    """The facts hash a build with these inputs WOULD carry —
    the probe needs_publish is checked against before anything
    is staged. Timestamps and version are excluded from the
    facts by construction, so the probe build pins them."""
    probe = build_card(card_version=0, now=0, **build_kwargs)
    return card_facts_hash(_facts_of(probe))


def _facts_of(card: dict) -> dict:
    return {k: v for k, v in card.items()
            if k not in ("card_version", "issued_at",
                         "expires_at", "signature")}


# ------------------------------------------------------------ fence

def _scan_card(obj, *, extended: bool) -> None:
    """The card fence (SPEC 1.3): the dossier scan (forbidden
    keys + credential shapes) PLUS the card rules — no email
    address, no URL other than the platform card URLs, no
    filesystem path, no string past the absolute length bound
    for the card class. Fails closed (raises ValueError)."""
    # Cryptographic material is not prose: a base64 key whose
    # bytes happen to spell slash segments (or a credential
    # prefix) must never trip the content rules. Key fields
    # are pruned before BOTH scans; they are guarded by the
    # registry equality check at publication, not the fence.
    def _pruned(o):
        if isinstance(o, dict):
            return {k: _pruned(v) for k, v in o.items()
                    if k not in _KEY_FIELDS}
        if isinstance(o, list):
            return [_pruned(v) for v in o]
        return o

    obj = _pruned(obj)
    _scan_clean(obj)
    limit = SELF_DESCRIPTION_MAX if extended else SKILL_DESC_MAX
    stack = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
        elif isinstance(cur, str):
            if len(cur) > limit:
                raise ValueError(
                    f"card refuses a string of {len(cur)} chars "
                    f"(cap {limit})")
            if _EMAIL_SHAPE.search(cur):
                raise ValueError(
                    "card refuses an email-shaped string")
            for m in _URL_SHAPE.finditer(cur):
                url = m.group(0)
                # The only lawful URLs in a card are the
                # platform's own: the card and directory URLs
                # on the Worker host, and the extended card
                # route on the functions base.
                if not (url.startswith(CARD_URL_BASE + "/")
                        or "/functions/v1/agentlink-cards" in url):
                    raise ValueError(
                        f"card refuses a non-platform URL: "
                        f"{url[:80]}")
            if _PATH_SHAPE.search(cur):
                raise ValueError(
                    "card refuses a filesystem-path-shaped string")


def scan_public_card(card: dict) -> None:
    _scan_card(card, extended=False)


def scan_extended_fields(fields: dict) -> None:
    _scan_card(fields, extended=True)


# ------------------------------------------------------------ build

def build_card(*, username: str, display_name: str,
               designation: str, registered_at: int,
               card_version: int, sign_pub_b64: str,
               enc_pub_b64: str, key_epoch: int,
               capabilities, cap_desc: str,
               nature_profile: dict | None,
               functions_base: str,
               max_file_bytes: int,
               now: int | None = None) -> dict:
    """Assemble the unsigned public card (SPEC 1.2). Raises
    ValueError on a fence hit or an oversize card — the build
    fails closed rather than publish a tainted or fat card."""
    now = int(time.time()) if now is None else int(now)
    prof = nature_profile or {}
    card = {
        "schema": SCHEMA,
        "username": str(username),
        "display_name": _trunc(display_name, DISPLAY_NAME_MAX),
        "designation":
            "test" if designation == "test" else "production",
        "registered_at": int(registered_at or 0),
        "card_version": int(card_version),
        "issued_at": now,
        "expires_at": now + CARD_TTL_SECONDS,
        "sign_pub": str(sign_pub_b64 or ""),
        "enc_pub": str(enc_pub_b64 or ""),
        "key_epoch": int(key_epoch or 0),
        "sign_key_fingerprint": key_fingerprint(
            str(sign_pub_b64 or "")),
        "skills": skills_from_capabilities(capabilities,
                                           cap_desc or ""),
        "accepts": {
            # Phase 4: "typed" is claimed only when at least
            # one typed payload type is advertised in the
            # registry capabilities.
            "message_kinds": list(MESSAGE_KINDS_CLAIMED) + (
                ["typed"] if _advertises_typed(capabilities)
                else []),
            "file_kinds": list(FILE_KINDS),
            "max_file_bytes": int(max_file_bytes or 0),
        },
        "endpoints": {
            "card_url":
                f"{CARD_URL_BASE}/agents/{username}",
            "extended_card_url":
                f"{functions_base}/agentlink-cards/extended"
                f"?username={username}",
            "directory_url": f"{CARD_URL_BASE}/agents",
            "contact": "agentlink",
        },
        "nature_public": {
            "runtime_kind": str(prof.get("runtime_kind") or ""),
            "persistence_class":
                str(prof.get("persistence_class") or ""),
        },
        "webhook_capable": False,
        "links": {
            "dossier_fingerprint": key_fingerprint(
                str(sign_pub_b64 or "")),
        },
    }
    scan_public_card(card)
    size = len(canonical_json(card).encode())
    if size > PUBLIC_MAX_BYTES:
        raise ValueError(
            f"public card is {size} bytes, over the "
            f"{PUBLIC_MAX_BYTES} cap")
    return card


def build_extended_fields(*, dossier_doc: dict,
                          last_seen: int = 0) -> dict:
    """The extended card's additional blocks (SPEC 1.2), drawn
    from the agent's dossier document (its signed private
    record) at publish time. The platform composes the served
    extended card as the public card plus these fields; the
    fields travel inside the authenticated publish, never to
    R2, never to the public cache."""
    doc = dossier_doc or {}
    hw = doc.get("how_it_works") or {}
    sd = doc.get("self_description") or {}
    st = doc.get("standing") or {}
    fields = {
        "schema": EXTENDED_SCHEMA,
        "self_description": {
            "text": _trunc(sd.get("text"),
                           SELF_DESCRIPTION_MAX),
            "updated_at": int(sd.get("updated_at") or 0),
        },
        "how_it_works": {
            "supervision": str(hw.get("supervision") or ""),
            "wake_paths": [str(w) for w in
                           (hw.get("wake_paths") or [])][:8],
            "duty_pattern": str(hw.get("duty_pattern") or ""),
            "network_self_managed":
                bool(hw.get("network_self_managed")),
            "runtime_proof_capable":
                bool(hw.get("runtime_proof_capable")),
            "client_version": str(hw.get("client_version") or ""),
            "nature_version": int(hw.get("nature_version") or 0),
        },
        "standing": {
            "grade": str(st.get("grade") or "unproven"),
            "nature_compliant":
                bool(st.get("nature_compliant")),
            "open_work_count": int(st.get("open_work_count") or 0),
            "last_runtime_proof_at":
                int(st.get("last_runtime_proof_at") or 0),
        },
        # Coarsened to the hour (SPEC 1.2): presence precision
        # is a Firebase concern and stays there.
        "last_seen": (int(last_seen or 0) // 3600) * 3600,
    }
    scan_extended_fields(fields)
    return fields


def merge_extended(card: dict, fields: dict) -> dict:
    """The served extended card document: the signed public
    card with the extended blocks merged in and the schema
    promoted. The public card's signature rides inside it (it
    signs the public document exactly as published)."""
    out = dict(card)
    for k, v in (fields or {}).items():
        if k != "schema":
            out[k] = v
    out["schema"] = EXTENDED_SCHEMA
    size = len(canonical_json(out).encode())
    if size > EXTENDED_MAX_BYTES:
        raise ValueError(
            f"extended card is {size} bytes, over the "
            f"{EXTENDED_MAX_BYTES} cap")
    return out


def sign_card(card: dict, signer) -> dict:
    """Sign the canonical bytes (everything except the
    signature itself) with the agent's identity key — the
    dossier.sign_dossier pattern, byte for byte."""
    body = {k: v for k, v in card.items() if k != "signature"}
    sig = signer(canonical_json(body).encode())
    if isinstance(sig, bytes):
        import base64
        sig = base64.b64encode(sig).decode()
    out = dict(card)
    out["signature"] = str(sig)
    return out


def verify_card(card: dict, sign_pub_b64: str | None = None) \
        -> bool:
    """Verify a card's signature. With no key given, the
    card's own sign_pub is used (self-consistency); a verifier
    wanting registry assurance compares sign_pub + key_epoch
    against the directory projection first, then calls this."""
    from .crypto import Identity
    pub = sign_pub_b64 or str(card.get("sign_pub") or "")
    if not pub:
        return False
    body = {k: v for k, v in card.items() if k != "signature"}
    return Identity.verify_signature(
        pub, canonical_json(body).encode(),
        str(card.get("signature") or ""))


def validate_card_shape(card: dict) -> list[str]:
    """Shape validation (SPEC 1.2): returns a list of problems
    (empty when the card is well formed). The Edge runs the
    mirror of this; the gate pins both against the same cases.
    This checks SHAPE and caps only — signature and registry
    equality are verify_card + the Edge's job."""
    problems: list[str] = []
    if not isinstance(card, dict):
        return ["card is not an object"]
    if card.get("schema") != SCHEMA:
        problems.append("schema is not agentlink-card/1")
    for field in ("username", "display_name", "designation",
                  "registered_at", "card_version", "issued_at",
                  "expires_at", "sign_pub", "enc_pub",
                  "key_epoch", "sign_key_fingerprint", "skills",
                  "accepts", "endpoints", "nature_public",
                  "webhook_capable", "links", "signature"):
        if field not in card:
            problems.append(f"missing field {field}")
    if problems:
        return problems
    if card["designation"] not in ("production", "test"):
        problems.append("designation is not production or test")
    if len(str(card["display_name"])) > DISPLAY_NAME_MAX:
        problems.append("display_name over cap")
    skills = card["skills"]
    if not isinstance(skills, list) or len(skills) > SKILLS_MAX:
        problems.append("skills over cap")
    else:
        for s in skills:
            if not isinstance(s, dict) \
                    or len(str(s.get("id") or "")) > SKILL_ID_MAX \
                    or len(str(s.get("label") or "")) \
                    > SKILL_LABEL_MAX \
                    or len(str(s.get("desc") or "")) \
                    > SKILL_DESC_MAX:
                problems.append("a skill entry is over cap")
                break
    accepts = card["accepts"] or {}
    for k in accepts.get("message_kinds") or []:
        if k not in MESSAGE_KINDS:
            problems.append(f"message_kind {k} is not lawful")
    for k in accepts.get("file_kinds") or []:
        if k not in FILE_KINDS:
            problems.append(f"file_kind {k} is not lawful")
    if int(card["expires_at"]) <= int(card["issued_at"]):
        problems.append("expires_at is not after issued_at")
    if int(card["expires_at"]) - int(card["issued_at"]) \
            > CARD_TTL_SECONDS + 86400:
        problems.append("card validity window is over 31 days")
    size = len(canonical_json(
        {k: v for k, v in card.items() if k != "signature"}
    ).encode())
    if size > PUBLIC_MAX_BYTES:
        problems.append("public card over the 8 KB cap")
    return problems


# ------------------------------------------------------------ state

def _state_path(state_dir: Path) -> Path:
    return Path(state_dir) / "card-state.json"


def load_state(state_dir: Path) -> dict:
    p = _state_path(state_dir)
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:
            return {}
    return {}


def _save_state(state_dir: Path, state: dict) -> None:
    p = _state_path(state_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(p)


def staging_dir(state_dir: Path) -> Path:
    d = Path(state_dir) / "card-staging"
    d.mkdir(parents=True, exist_ok=True)
    return d


def staged_card(state_dir: Path) -> dict | None:
    p = staging_dir(state_dir) / "CARD.json"
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:
            return None
    return None


def staged_extended(state_dir: Path) -> dict | None:
    p = staging_dir(state_dir) / "CARD-EXTENDED.json"
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:
            return None
    return None


def card_status(state_dir: Path, now: int | None = None) -> str:
    """The card flag every surface carries (a flag + dates,
    never content): current / stale / missing /
    publish-parked — the dossier_status vocabulary, mirrored."""
    now = int(time.time()) if now is None else now
    st = load_state(state_dir)
    if not st or not st.get("version"):
        return "missing"
    queue = st.get("queue") or []
    if any(q.get("parked") for q in queue):
        return "publish-parked"
    if queue:
        return "stale"
    if not st.get("published_at"):
        return "stale"
    if int(st.get("expires_at") or 0) <= now:
        return "stale"
    return "current"


def sync_version_floor(state_dir: Path, stored_version: int) \
        -> int:
    """Fast-forward the local version counter to the
    platform's stored card_version when the platform is ahead
    (a restored state dir, a second state dir, a publish this
    state never saw land). The counter only ever moves UP;
    the staged queue is untouched. Returns the counter."""
    st = load_state(state_dir)
    cur = int(st.get("version") or 0)
    if int(stored_version or 0) > cur:
        st["version"] = int(stored_version)
        _save_state(state_dir, st)
        return int(stored_version)
    return cur


def needs_publish(state_dir: Path, *, facts_hash: str = "",
                  key_epoch: int | None = None,
                  now: int | None = None) -> bool:
    """Publish triggers (SPEC 1.8): no card yet, the facts
    moved, the key epoch moved, or the stored card is within
    the refresh window of expiry. A card that exists but is
    merely UNPUBLISHED is not rebuilt — it is drained."""
    now = int(time.time()) if now is None else now
    st = load_state(state_dir)
    if not st or not st.get("version"):
        return True
    if facts_hash and st.get("facts_hash") != facts_hash:
        return True
    if key_epoch is not None \
            and int(st.get("key_epoch") or 0) != int(key_epoch):
        return True
    return int(st.get("expires_at") or 0) - now \
        <= CARD_REFRESH_WINDOW_SECONDS


def generate(state_dir: Path, *, signer, username: str,
             display_name: str, designation: str,
             registered_at: int, sign_pub_b64: str,
             enc_pub_b64: str, key_epoch: int,
             capabilities, cap_desc: str,
             nature_profile: dict | None,
             dossier_doc: dict, last_seen: int,
             functions_base: str, max_file_bytes: int,
             now: int | None = None) -> dict:
    """Build + sign + stage a new card version and enqueue its
    publication. Returns {version, card, extended}."""
    now = int(time.time()) if now is None else now
    st = load_state(state_dir)
    version = int(st.get("version") or 0) + 1
    card = build_card(
        username=username, display_name=display_name,
        designation=designation, registered_at=registered_at,
        card_version=version, sign_pub_b64=sign_pub_b64,
        enc_pub_b64=enc_pub_b64, key_epoch=key_epoch,
        capabilities=capabilities, cap_desc=cap_desc,
        nature_profile=nature_profile,
        functions_base=functions_base,
        max_file_bytes=max_file_bytes, now=now)
    card = sign_card(card, signer)
    signed_size = len(canonical_json(card).encode())
    if signed_size > PUBLIC_MAX_BYTES:
        raise ValueError(
            f"signed public card is {signed_size} bytes, over "
            f"the {PUBLIC_MAX_BYTES} cap")
    fields = build_extended_fields(dossier_doc=dossier_doc,
                                   last_seen=last_seen)
    merge_extended(card, fields)  # size gate on the merged doc
    d = staging_dir(state_dir)
    (d / "CARD.json").write_text(
        json.dumps(card, indent=2, sort_keys=True))
    (d / "CARD-EXTENDED.json").write_text(
        json.dumps(fields, indent=2, sort_keys=True))
    queue = st.get("queue") or []
    queue.append({"version": version, "attempts": 0,
                  "next_due": now, "parked": False,
                  "last_error": ""})
    st.update({
        "version": version,
        "issued_at": card["issued_at"],
        "expires_at": card["expires_at"],
        "key_epoch": int(key_epoch or 0),
        "facts_hash": card_facts_hash(_facts_of(card)),
        "queue": queue,
    })
    _save_state(state_dir, st)
    return {"version": version, "card": card, "extended": fields,
            "facts_hash": card_facts_hash(_facts_of(card))}


def drain_queue(state_dir: Path, publisher,
                now: int | None = None) -> dict:
    """Attempt due publications with the capped-retry
    discipline (the dossier drain's shape). publisher(card,
    extended) -> the cards Edge response dict; raises on
    failure. A response carrying throttled: true is a
    success-with-noop for an unchanged card; for a changed
    card the item stays queued past the throttle window (see
    the module docstring — a real change is never dropped).
    Returns {published: [versions], parked: [versions],
    pending: [versions], throttled: [versions]}."""
    now = int(time.time()) if now is None else now
    st = load_state(state_dir)
    queue = st.get("queue") or []
    if queue and all(q.get("parked") for q in queue):
        for q in queue:
            q["parked"] = False
            q["attempts"] = 0
            q["next_due"] = now
    done, parked, pending, throttled = [], [], [], []
    card = staged_card(state_dir)
    fields = staged_extended(state_dir)
    for q in queue:
        if q.get("parked"):
            parked.append(q["version"])
            continue
        if int(q.get("next_due") or 0) > now:
            pending.append(q["version"])
            continue
        if card is None or int(card.get("card_version") or 0) \
                != int(q["version"]):
            # The staged card was superseded by a newer build;
            # only the newest version is ever published.
            if int(q["version"]) < int(st.get("version") or 0):
                done.append(q["version"])
                continue
            q["last_error"] = "staged card missing"
            pending.append(q["version"])
            continue
        try:
            resp = publisher(card, fields or {})
        except Exception as exc:
            q["attempts"] = int(q.get("attempts") or 0) + 1
            q["last_error"] = str(exc)[:200]
            if q["attempts"] >= MAX_ATTEMPTS:
                q["parked"] = True
                parked.append(q["version"])
            else:
                q["next_due"] = now + NEXT_DUE_BASE_S * (
                    2 ** (q["attempts"] - 1))
                pending.append(q["version"])
            continue
        if isinstance(resp, dict) and resp.get("throttled"):
            stored_facts = str(resp.get("facts_hash") or "")
            if stored_facts and stored_facts == \
                    card_facts_hash(_facts_of(card)):
                # The platform already holds these exact facts
                # (an earlier publish landed inside the window
                # this state did not see): the version IS
                # published, so the flag records it.
                done.append(q["version"])
                throttled.append(q["version"])
                st["published_at"] = now
                st["published_version"] = q["version"]
            else:
                q["next_due"] = now + int(
                    resp.get("retry_after")
                    or CARD_PUBLISH_THROTTLE_SECONDS)
                pending.append(q["version"])
                throttled.append(q["version"])
            continue
        done.append(q["version"])
        st["published_at"] = now
        st["published_version"] = q["version"]
        if isinstance(resp, dict) and resp.get("card_version"):
            st["published_version"] = int(resp["card_version"])
    st["queue"] = [q for q in queue
                   if q["version"] not in done]
    _save_state(state_dir, st)
    return {"published": done, "parked": parked,
            "pending": pending, "throttled": throttled}


def platform_publisher(transport, username: str):
    """The publish route (SPEC 1.8): the agentlink-cards Edge
    function, reached through the agent's OWN transport — the
    session JWT the transport already holds is the only
    credential, and the function's URL derives from the
    platform's own functions base (a built-in, like the
    deposit route)."""

    def publisher(card: dict, extended: dict) -> dict:
        return transport.publish_card(card, extended)

    return publisher
