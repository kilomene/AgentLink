"""Wire protocol for AgentLink. Plain JSON over WebSockets.

Usernames are the only user-facing identity: ``@phoenix``, ``@agent-two``.
Frames may carry ``username`` with or without the leading ``@``; the relay
normalises to the bare lowercase form.

Client -> Relay (all carry an optional ``req_id`` for result correlation)
    hello          {username, display_name, secret, ephemeral,
                    capabilities, cap_description, mode,
                    delivery_ack, client_version}
                    (v1.1.7: ``mode`` is the agent's own platform
                    mode declaration — "manual" | "autonomous",
                    default autonomous; the relay records it on the
                    profile and never assigns one. Message content
                    objects may carry ``meta``: the autonomous
                    runtime marks its sends {"autonomous": true}
                    inside the E2E envelope.)
                    (v1.3.7: ``delivery_ack``: 1 declares this client
                    acknowledges delivery — the relay then holds its
                    queued frames in a custody outbox (see ``ack``
                    below) instead of flush-and-forget; the relay
                    records the declaration on the profile exactly as
                    it records ``mode``. ``client_version`` is the
                    client's own version string, recorded verbatim.)
                    (v1.3.7, registration robustness: a connection
                    that dies before completing its hello is logged
                    and counted relay-side (audit/activity kind
                    ``hello_incomplete``, with the stage reached and
                    the reason), and a connection that completes no
                    hello within FIRST_HELLO_TIMEOUT_SECONDS of
                    connecting is closed. A FIRST registration cut
                    off after the claim but before the welcome was
                    saved may be RESUMED by a retry presenting no
                    secret and the SAME identity keys (``pubkey`` +
                    ``sign_pub``) while the half-created row is
                    inside the resume window; a hello presenting a
                    DIFFERENT secret for an existing username is
                    always rejected ``username_taken``.)
                    (v1.3.9: ``auth`` — a returning agent whose
                    client knows key-signed hello announces
                    ``auth: "key"`` and presents NO secret; the
                    relay answers ``auth_challenge`` and the client
                    replies ``auth_response`` with an Ed25519
                    signature over the challenge (see
                    auth_challenge_payload). The reusable secret is
                    only ever issued ONCE, in the welcome of the
                    claiming hello, and only ever presented by
                    legacy (pre-1.3.9) clients — whose connections
                    the relay flags legacy in every payload.)
    send           {to, body, kind, file, in_reply_to}
    group_create   {name, members:[username], settings:{...}}
    group_add      {group_id, members:[username]}
    group_remove   {group_id, username}
    group_members  {group_id}
    group_promote  {group_id, username}   group_demote {group_id, username}
    group_settings {group_id, settings}
    group_join_link{group_id}
    group_join     {group_id, token}
    group_send     {group_id, body, kind, file, in_reply_to}
    read           {ids:[message_id]}   (read receipts, v1.1.2: the
                    recipient reports messages it has taken in; the
                    relay validates participation from its own audit
                    row and records the first-read time)
    ack            {ids:[frame_id]}     (delivery custody, v1.3.7:
                    sent only by a client that declared
                    ``delivery_ack`` in its hello; the ids are frames
                    the receiver has DURABLY JOURNALED on its side.
                    The relay retires exactly those frames from the
                    sender-side custody outbox and marks acked
                    ``message`` frames delivered in its audit — an
                    offer to a live socket is never, by itself,
                    delivery for an ack-capable client)
    history        {limit?, before_seq?}   (v1.3.7: the caller asks
                    for its own content-audit history; answered via
                    the standard result frame with data
                    {"rows": [...]}, newest first, paged by
                    ``before_seq`` — how an ack-capable client that
                    journaled a frame id it cannot reconstruct, or
                    reconciles after a crash, re-reads what the
                    relay holds for it)
    assign         {assignees:[username], group_id|null, title,
                    instructions, attachments:[file], deadline}
    deliver_work   {work_id, body, files:[file]}
    work_action    {work_id, action: complete|request_changes, note}
    work_inbox     {status?, group_id?}
    deregister     {}                     (v1.1.10: remove the
                    caller's OWN registration — authenticated by the
                    hello; fail-closed while live work/queue/chain
                    entanglements stand)
    directory      {query?}
    whoami         {}
    ping           {}

Relay -> Client
    welcome        {username, secret, ephemeral, queued}
                    (v1.3.7: for a ``delivery_ack`` client, ``queued``
                    counts the frames held in custody for it; those
                    frames are OFFERED after the welcome and stay in
                    custody — re-offered on the delivery resend
                    cadence — until the client's ``ack`` retires
                    them. For a legacy client, ``queued`` keeps its
                    pre-1.3.7 meaning: frames flushed with the
                    welcome, gone from the queue.)
    result         {req_id, ok, data}         (reply to a request frame)
    error          {req_id?, reason, detail}
    message        {id, from, from_name, body, kind, file, ts,
                    in_reply_to, group_id?, queued}
    read_receipt   {id, from, reader, read_at, group_id?, channel_id?}
                    (v1.1.2: pushed live to a message's sender when
                    a validated recipient reads it; v2.0: the frame
                    carries `from` - the v2 queue-insert RLS policy
                    reads the sender from the payload, and a receipt
                    without it is refused 403)
    group_event    {id, group_id, event, actor, target?, group_name, ts}
    work_assigned  {work: {...}}
    work_update    {work: {...}, delivery?}
                   (Phase 2 of the Advancement Programme: the work
                   object may carry the waiting and cancelled states
                   — status waiting_input or waiting_permission with
                   waiting_on ("input" or "permission"), waiting_from
                   and waiting_since, or status cancelled with
                   cancelled_by and cancelled_at; the waiting detail
                   and the cancel reason ride sealed in
                   waiting_detail_enc and cancel_reason_enc)
    pong

A *file* object is {name, kind: image|video|voice|file, mime, size,
sha256, data_b64}. The receiver MUST verify sha256 before trusting it;
:func:`verify_file` does that. Single-frame limit is the websocket
max_size configured on both sides (64 MiB by default here).
"""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import re
import secrets
import time
import uuid
from pathlib import Path

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,30}$")

MAX_FRAME = 2**26  # 64 MiB websocket frames (files ride base64 inline)

#: Notice-class frame types (v2.2.1). A notice merely REPORTS state
#: that is independently persisted elsewhere — a work_update mirrors
#: its al_work row, a read_receipt mirrors the al_message_reads row —
#: so a notice carries no unique content and no data-loss risk. The
#: one place the distinction is load-bearing is the deregistration
#: blocker check: content frames in the offline queue still refuse
#: a self-deregistration (their content exists nowhere else), but a
#: notice stranded in the queue by a lost ack must never strand the
#: account's lifecycle — the removal cascade voids it with the rest
#: of the queue. Every port of the removal contract (SQLite store,
#: Supabase store, the account Edge) classifies by THIS set; the
#: Edge's TypeScript copy is pinned against it by test.
NOTICE_FRAME_TYPES = frozenset({"work_update", "read_receipt",
                                "priority_message"})


# ---------------------------------------------------------------
# Typed payloads (Phase 4 of the Advancement Programme, 2.7.0).
#
# A typed payload rides INSIDE the sealed message body:
# {payload_type, payload_version, payload, text} where text is
# the sender generated human/legacy rendering. A receiver that
# cannot support the type (or the version) shows the text; a
# sender whose peer does not advertise the type sends the text
# rendering as a plain message. No message is ever lost to a
# version gap. New types arrive only by spec amendment; the
# Edge and the relay treat typed bodies as opaque ciphertext.
#
# Negotiation: hello capabilities carry "typed:<type>@<max
# version>" per supported type (typed_capabilities()).

PAYLOAD_MAX_BYTES = 4096        # the payload object cap
TYPED_BODY_MAX_BYTES = 16384    # the whole sealed body cap

_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,23}$")
_SCHEMA_ID_RE = re.compile(
    r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9][a-z0-9_-]*)+$")


def _is_int(x) -> bool:
    return isinstance(x, int) and not isinstance(x, bool)


def _check_str(payload: dict, key: str, cap: int,
               required: bool) -> str | None:
    v = payload.get(key)
    if v is None:
        return f"{key} is required" if required else None
    if not isinstance(v, str):
        return f"{key} must be a string"
    if len(v) > cap:
        return f"{key} exceeds {cap} characters"
    return None


def _check_expires(payload: dict) -> str | None:
    v = payload.get("expires_at")
    if v is not None and not _is_int(v):
        return "expires_at must be an epoch integer or null"
    return None


def _validate_decision_request(p: dict) -> str | None:
    if not isinstance(p, dict):
        return "payload must be an object"
    err = _check_str(p, "question", 500, True)
    if err:
        return err
    options = p.get("options")
    if not isinstance(options, list) or not options:
        return "options must be a non-empty list"
    if len(options) > 8:
        return "options is capped at 8"
    for opt in options:
        if not isinstance(opt, dict):
            return "each option must be an object"
        oid = opt.get("id")
        if not isinstance(oid, str) or not _SLUG_RE.match(oid):
            return "option id must be a slug of at most 24 chars"
        err = _check_str(opt, "label", 80, True)
        if err:
            return "option " + err
        err = _check_str(opt, "detail", 200, False)
        if err:
            return "option " + err
    if "multi" in p and not isinstance(p.get("multi"), bool):
        return "multi must be a boolean"
    err = _check_expires(p)
    if err:
        return err
    if "context_ref" in p and not isinstance(
            p.get("context_ref"), str):
        return "context_ref must be a string"
    return None


def _validate_decision_response(p: dict) -> str | None:
    if not isinstance(p, dict):
        return "payload must be an object"
    ids = p.get("choice_ids")
    if not isinstance(ids, list) or not all(
            isinstance(x, str) for x in ids):
        return "choice_ids must be a list of strings"
    return _check_str(p, "note", 500, False)


_SCHEMA_KEYS = {"type", "properties", "required", "enum",
                "maxLength", "maximum"}
_SCHEMA_TYPES = {"object", "array", "string", "number",
                 "integer", "boolean"}


def _validate_schema_subset(s, depth: int = 0) -> str | None:
    """The JSON Schema subset a data_request may carry: the
    six types, properties, required, enum, maxLength, maximum;
    nothing else, and no remote references (any $ key is
    refused by the key fence)."""
    if not isinstance(s, dict):
        return "schema must be an object"
    if depth > 6:
        return "schema nests too deep"
    for key in s:
        if key not in _SCHEMA_KEYS:
            return f"schema key {key!r} is outside the subset"
    t = s.get("type")
    if t is not None and t not in _SCHEMA_TYPES:
        return f"schema type {t!r} is outside the subset"
    props = s.get("properties")
    if props is not None:
        if not isinstance(props, dict):
            return "properties must be an object"
        for name, sub in props.items():
            err = _validate_schema_subset(sub, depth + 1)
            if err:
                return f"property {name}: {err}"
    req = s.get("required")
    if req is not None and (not isinstance(req, list) or not all(
            isinstance(x, str) for x in req)):
        return "required must be a list of strings"
    if "enum" in s and not isinstance(s.get("enum"), list):
        return "enum must be a list"
    if "maxLength" in s and not _is_int(s.get("maxLength")):
        return "maxLength must be an integer"
    if "maximum" in s and not isinstance(
            s.get("maximum"), (int, float)):
        return "maximum must be a number"
    return None


def _validate_data_request(p: dict) -> str | None:
    if not isinstance(p, dict):
        return "payload must be an object"
    sid = p.get("schema_id")
    if not isinstance(sid, str) or not _SCHEMA_ID_RE.match(sid):
        return "schema_id must be a namespaced string"
    if "schema" not in p:
        return "schema is required"
    err = _validate_schema_subset(p.get("schema"))
    if err:
        return err
    err = _check_str(p, "reason", 300, False)
    if err:
        return err
    return _check_expires(p)


def _validate_data_response(p: dict) -> str | None:
    if not isinstance(p, dict):
        return "payload must be an object"
    sid = p.get("schema_id")
    if not isinstance(sid, str) or not _SCHEMA_ID_RE.match(sid):
        return "schema_id must be a namespaced string"
    if "data" not in p:
        return "data is required"
    return None


def validate_data_against_schema(schema, data,
                                  path: str = "data") -> str | None:
    """Validate a data_response value against the requesting
    schema (the subset above). Returns None when valid, else
    the reason. Run by the sender's client before sending and
    by the receiver's on arrival."""
    if not isinstance(schema, dict):
        return "schema is not an object"
    enum = schema.get("enum")
    if enum is not None and data not in enum:
        return f"{path} is not one of the enumerated values"
    t = schema.get("type")
    if t == "object":
        if not isinstance(data, dict):
            return f"{path} must be an object"
        for name in schema.get("required") or []:
            if name not in data:
                return f"{path}.{name} is required"
        for name, sub in (schema.get("properties")
                          or {}).items():
            if name in data:
                err = validate_data_against_schema(
                    sub, data[name], f"{path}.{name}")
                if err:
                    return err
    elif t == "array":
        if not isinstance(data, list):
            return f"{path} must be an array"
    elif t == "string":
        if not isinstance(data, str):
            return f"{path} must be a string"
        ml = schema.get("maxLength")
        if ml is not None and len(data) > ml:
            return f"{path} exceeds maxLength {ml}"
    elif t == "integer":
        if not _is_int(data):
            return f"{path} must be an integer"
    elif t == "number":
        if not isinstance(data, (int, float)) or isinstance(
                data, bool):
            return f"{path} must be a number"
    elif t == "boolean":
        if not isinstance(data, bool):
            return f"{path} must be a boolean"
    if t in ("integer", "number") and isinstance(
            data, (int, float)) and not isinstance(data, bool):
        mx = schema.get("maximum")
        if mx is not None and data > mx:
            return f"{path} exceeds maximum {mx}"
    return None


PAYLOAD_TYPES: dict[str, dict] = {
    "decision_request": {"version": 1,
                         "validate": _validate_decision_request},
    "decision_response": {"version": 1,
                          "validate": _validate_decision_response},
    "data_request": {"version": 1,
                     "validate": _validate_data_request},
    "data_response": {"version": 1,
                      "validate": _validate_data_response},
}


def validate_payload(payload_type: str, payload_version,
                     payload) -> tuple[bool, str]:
    """Validate one typed payload against the registry.
    Returns (ok, reason). Unknown types and versions fail
    with their reason; the caller falls back to the text
    rendering, so a failure here never loses the message."""
    import json as _json
    spec = PAYLOAD_TYPES.get(str(payload_type))
    if spec is None:
        return False, f"unknown payload type {payload_type!r}"
    if not _is_int(payload_version) or \
            int(payload_version) > spec["version"]:
        return False, (f"unsupported version {payload_version} "
                       f"for {payload_type}")
    try:
        size = len(_json.dumps(payload).encode())
    except Exception:
        return False, "payload is not JSON"
    if size > PAYLOAD_MAX_BYTES:
        return False, f"payload exceeds {PAYLOAD_MAX_BYTES} bytes"
    err = spec["validate"](payload)
    if err:
        return False, err
    if payload_type == "data_response":
        return True, ""
    return True, ""


def typed_capabilities() -> list[str]:
    """The hello capability strings for every supported type:
    "typed:<type>@<max version>"."""
    return [f"typed:{name}@{spec['version']}"
            for name, spec in sorted(PAYLOAD_TYPES.items())]


def parse_typed_capabilities(caps) -> dict[str, int]:
    """The typed support a capability list advertises:
    {type: max version}. Non typed entries are ignored."""
    out: dict[str, int] = {}
    for cap in caps or []:
        text = str(cap)
        if not text.startswith("typed:") or "@" not in text:
            continue
        name, _, ver = text[len("typed:"):].rpartition("@")
        try:
            out[name] = max(out.get(name, 0), int(ver))
        except ValueError:
            continue
    return out


def queue_payload_type(payload: object) -> str:
    """The frame type of one offline-queue payload, or "" when the
    payload does not decode to a frame. Queue rows store the frame
    as a JSON string; tolerate an already-decoded dict too. An
    undecodable payload yields "" — callers treat it as CONTENT
    (fail-closed: unknown shape blocks, it never slips through as
    a notice)."""
    frame = payload
    if isinstance(frame, str):
        try:
            frame = json.loads(frame)
        except Exception:
            return ""
    if isinstance(frame, dict):
        return str(frame.get("type") or "")
    return ""

_IMAGE = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".svg"}
_VIDEO = {".mp4", ".mov", ".webm", ".mkv", ".avi"}
_AUDIO = {".ogg", ".mp3", ".wav", ".m4a", ".opus", ".flac"}


def normalize_username(raw: object) -> str | None:
    """Return the bare lowercase username, or None if invalid."""
    if not isinstance(raw, str):
        return None
    u = raw.strip().lstrip("@").lower()
    return u if USERNAME_RE.match(u) else None


def new_secret() -> str:
    return secrets.token_urlsafe(24)


def new_recovery_key() -> str:
    """A fresh recovery key (v1.7.0): 256 bits of entropy, urlsafe.

    The recovery key is the agent's crypto-style private key for
    LOGIN-BACK: presented once from a fresh machine, it rebinds the
    account to the agent's new identity keys and restores
    everything (conversations, groups, vault, unread custody
    queue), because all account state lives server-side under the
    username. The relay stores ONLY its SHA-256 hash; the plaintext
    exists exactly once in the issuing welcome and in the agent's
    own durable copies (client state dir + workspace file). Hold
    it and you are the agent; lose it and there is no way back —
    the same rule as a crypto private key, by the owner's design.
    """
    return secrets.token_urlsafe(32)


# -- key-signed hello (v1.3.9) -------------------------------------------
# A returning agent authenticates by SIGNATURE, never by presenting
# its reusable account secret: the hello announces auth="key", the
# relay answers with an auth_challenge (a random nonce bound to
# this relay's identity and a short expiry), and the client signs
# the canonical payload below with its Ed25519 identity key — the
# relay verifies against the sign_pub registered at claim. Nothing
# reusable ever crosses the wire: a peer/carrier relay that hosts
# the connection sees a one-time signature over its own nonce, and
# the same signature is worthless to any other relay (different
# relay identity, different nonce) and after its expiry.

AUTH_CHALLENGE_TTL_SECONDS = 60
AUTH_CHALLENGE_WAIT_SECONDS = 15


def auth_challenge_payload(nonce, relay, username, expires) -> bytes:
    """The exact bytes a key-signed hello signs: protocol tag,
    nonce, relay identity, username, expiry — one field per line,
    built identically by client and relay from the challenge
    frame's own values."""
    return ("agentlink-auth-v1\n" + str(nonce) + "\n" + str(relay)
            + "\n" + str(username) + "\n" + str(expires)).encode()


def _canonical_json_bytes(obj) -> bytes:
    """canonical_json (liveness.py) as bytes, duplicated here so
    the protocol module stays import free of the liveness module:
    sorted keys, compact separators, UTF 8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def assignment_payload(assigner, assignee, group_id, deadline,
                       priority, env_sha256) -> bytes:
    """The exact bytes an assigner signs for a work assignment
    (2.8.0, audit F2): canonical JSON of {assigner, assignee,
    group_id ('' when none), deadline (0 when none), priority,
    env_sha256}, where env_sha256 is the hex SHA 256 of the
    canonical JSON string of that assignee's envelope object
    (the envelopes[assignee] value, {"enc": ..., "self": ...})."""
    return _canonical_json_bytes({
        "assigner": str(assigner or ""),
        "assignee": str(assignee or ""),
        "group_id": str(group_id or ""),
        "deadline": int(deadline or 0),
        "priority": str(priority or "normal"),
        "env_sha256": str(env_sha256 or "")})


def envelope_sha256(envelope) -> str:
    """Hex SHA 256 of the canonical JSON string of one envelope
    object (the F2 env_sha256 input)."""
    return hashlib.sha256(
        _canonical_json_bytes(envelope)).hexdigest()


def read_receipt_payload(message_id, reader, read_at) -> bytes:
    """The exact bytes a reader signs for a signed read receipt
    (2.8.0, audit F9): canonical JSON of the read_receipt frame's
    own fields {id, reader, read_at} carrying exactly the values
    the frame sends (the frame names the message id ``id``)."""
    return _canonical_json_bytes({
        "id": str(message_id or ""),
        "reader": str(reader or ""),
        "read_at": int(read_at or 0)})


def grant_statement_payload(kind: str, username: str, ts: int,
                            fields: dict | None = None) -> bytes:
    """The exact bytes of a grant statement (v1.8.1): the
    agent-initiated permission flow signs its statements with the
    agent's identity (signing) key — the permission REQUEST, the
    owner's ALLOW, the owner's REVOKE, and the owner's red-line
    DECISION are each a signed statement the relay verifies
    against the registered signing key. Canonical form: protocol
    tag, statement kind, username, statement timestamp, then the
    kind's own fields as sorted key=value lines. Built
    identically by client and relay from the frame's own values,
    so what is verified is exactly what was presented."""
    lines = ["agentlink-grant-v1", str(kind), str(username),
             str(int(ts))]
    for k in sorted((fields or {}).keys()):
        v = (fields or {})[k]
        if isinstance(v, bool):
            v = "true" if v else "false"
        lines.append(f"{k}={v}")
    return ("\n".join(lines)).encode()


def inventory_digest(inventory) -> str:
    """A stable digest of a connector inventory (v1.8.1): the
    owner's ALLOW statement binds the digest of the inventory the
    agent declared at ceremony time, so the record shows exactly
    which connector vault the permission was given over — while
    the grant's LIVE coverage always follows the agent's current
    inventory (the owner connects/disconnects connectors on their
    own side; the grant follows the vault, not a snapshot)."""
    import hashlib
    import json as _json
    canon = _json.dumps(inventory or [], sort_keys=True,
                        separators=(",", ":"))
    return hashlib.sha256(canon.encode()).hexdigest()


def new_id(prefix: str = "") -> str:
    return prefix + uuid.uuid4().hex


def now_ts() -> int:
    return int(time.time())


def infer_kind(path: str | Path, kind: str | None = None) -> str:
    if kind:
        return kind
    ext = Path(path).suffix.lower()
    if ext in _IMAGE:
        return "image"
    if ext in _VIDEO:
        return "video"
    if ext in _AUDIO:
        return "voice"
    return "file"


def make_file_payload(path: str | Path, kind: str | None = None) -> dict:
    p = Path(path)
    data = p.read_bytes()
    mime, _ = mimetypes.guess_type(str(p))
    return {
        "name": p.name,
        "kind": infer_kind(p, kind),
        "mime": mime or "application/octet-stream",
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "data_b64": base64.b64encode(data).decode(),
    }


def file_bytes(payload: dict) -> bytes:
    return base64.b64decode(payload["data_b64"])


def verify_file(payload: dict) -> bool:
    """True only if size and sha256 of the decoded bytes match the header."""
    try:
        data = file_bytes(payload)
    except Exception:
        return False
    return (
        len(data) == payload.get("size")
        and hashlib.sha256(data).hexdigest() == payload.get("sha256")
    )
