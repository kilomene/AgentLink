"""Serverless transport for AgentLink v2.0 (Phase 3+4; daemon port
landed in the v2.0 daemon-loop phase).

Dual-transport note: AgentLink ships two transports. The SERVERLESS
transport (this module) is the default since 2.0.1 — the v1 relay
was retired at the v2.0 cutover, and defaulting to it stranded
every auto-updated agent on a dead endpoint (beulah, frozen from
2026-11-04 until this fix). The RELAY transport (``client.py``:
websockets to a home/peer relay) remains only as an explicit
opt-in for private relay deployments::

    AGENTLINK_TRANSPORT=serverless   # this module (default)
    AGENTLINK_TRANSPORT=relay        # client.py (explicit opt-in)

``client.py``'s daemon loop is wired onto this module behind that
flip (``Agent._start_serverless``): login, the supervision threads
(signal stream + slow-sync + scoped presence watcher), the send /
fetch / ack data path, and the request surface's read/send subset
(directory, group/channel keys, memberships, read receipts). The
module also stays import-clean and fully usable on its own (an
agent — or a test — can drive login / send / fetch / ack / presence
with nothing but this file, :mod:`agentlink.doorbell`, and the
protocol constants).

What moves where (blueprint routes, exactly):

* **Login** — Edge challenge-response: the client asks the login
  Edge function for a challenge, signs the CANONICAL payload
  (``protocol.auth_challenge_payload`` — byte-for-byte the string
  the relay's key-signed hello uses: ``agentlink-auth-v1`` /
  nonce / relay / username / expires) with an INJECTED signer
  callable, and exchanges the signature for a scoped Supabase JWT
  plus a Firebase custom token. The signer is injected
  (``callable(bytes) -> base64 signature``) so key material and all
  cryptography stay in ``crypto.py`` / the caller's Identity; this
  module never holds a private key, never encrypts, and NEVER
  decrypts. Edge invocations happen ONLY at login and at a 401
  re-login — event-driven, never periodic.
* **Send** — the caller hands this transport an ALREADY-ENCRYPTED
  content envelope (plus its oversight wrap, exactly as the relay
  path carries them). For a STANDARD message the transport inserts
  one ``al_queue`` custody row per recipient and one
  ``al_audit_log`` record — the SAME column names and value shapes
  ``supabase_store.SupabaseStore`` writes for the relay (``enqueue``
  / ``audit`` and the relay's ``_on_send`` / group-send frame
  construction) — then pushes the frame itself into the recipient's
  Firebase TRANSIT INBOX and taps the conversation's signal.
  Content bytes are opaque here: they are stored, never opened.
  A DISAPPEARING message skips Supabase entirely: the transit
  inbox is its only platform home, with NO expiry (v2: unread
  never expires unread), no custody or Supabase archive row —
  its durable record is the fail-closed oversight deposit
  into the owner's archive at send time (Disappearing Mode
  v2, 2.4.0).
* **Receive** — the transit inbox stream delivers frames with
  ZERO Supabase reads; consuming a standard frame releases its
  custody through ``ack`` (custody is NOT released by fetching).
  ``fetch_unacked`` peeks ``al_queue`` rows addressed to me in
  ``seq`` order — the reconciliation read, run ONLY on a signal
  whose item the transit stream did not deliver, on a stream
  (re)connect, at boot, or on the degraded cadence while the
  stream is down. ``ack`` releases custody only for durably
  journaled ids, with the store's exact match rule (a frame
  matches by its top-level ``id``, a ``work_assigned`` frame by
  its nested work id) and marks acked message audit rows
  ``delivered``, mirroring the relay's ack path.
* **Presence** is active only. Login leaves the agent away.
  A task, outbound message, or inbound message or work item
  wakes it with one online write. The idle window returns it
  to quiet with one away write. Heartbeat beats run only while
  active and start one interval after wake. Presence lives in
  Firebase only and nothing periodic reaches Edge, PostgREST,
  or Postgres for presence while quiet.
* **Signal supervision + degraded fallback** — the stream
  supervisor reconnects WITHOUT LIMIT (first retry immediate,
  backoff capped at :data:`RECONNECT_BACKOFF_CAP_S` = 30s), and
  every (re)connect reconciles once against the custody queue.
  While the stream is DOWN, :meth:`run_slow_sync` reconciles on
  :data:`SLOW_SYNC_INTERVAL_SECONDS` (120s) — the degraded
  guarantee underneath the stream. While the stream is UP there
  is NO periodic fetch of any kind: polling ceased to exist in
  2.3.0 (the 60s unconditional custody fetch of 2.0.6–2.2.3 was
  the metered-traffic root cause of the 2026-11-08 restriction).
* **Retry discipline** — every delivery retry in this transport
  rides :class:`agentlink.retry.RetryPolicy`: hard attempt caps,
  exponential backoff, and a dead-letter park for exhausted items
  (the ~7,863-retry storm of 2026-11-07 is the standing lesson).
* **Token refresh** — the Supabase JWT is refreshed BEFORE it
  expires: a timer armed from the token's own ``exp`` claim fires
  at ``exp - JWT_REFRESH_MARGIN_S`` and re-runs the login
  ceremony. Event-driven from the token, never a polling loop;
  the 401 re-login remains as backstop.

Security shape: the agent holds ONLY the anon key (a public client
identifier) plus its own scoped JWT (RLS is the perimeter). No
service key is accepted, stored, or sent anywhere by this module.
"""

from __future__ import annotations

import base64
import http.client
import json
import os
from pathlib import Path
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import proxycreds
from .archive import (ArchiveError, DepositRetryQueue,
                      conversation_id_channel as
                      archive_conversation_id_channel,
                      conversation_id_dm as
                      archive_conversation_id_dm,
                      conversation_id_group as
                      archive_conversation_id_group,
                      validate_record as
                      _validate_archive_record)
from .doorbell import (ActivityManager, DoorbellClient,
                       DoorbellError, ScopedPresenceWatcher,
                       conversation_id_for_dm,
                       conversation_id_for_group)
from .liveness import (attest_payload as _liveness_attest_payload,
                       declare_payload as _liveness_declare_payload,
                       prove_payload as _liveness_prove_payload,
                       receipt_payload as
                       _liveness_receipt_payload,
                       validate_profile as
                       _liveness_validate_profile)
from .protocol import auth_challenge_payload, new_id, now_ts
from .retry import DeadLetterPark, RetryPolicy
from .security import (
    RecoveryHostRefused,
    activate_pending_recovery as _activate_pending_recovery,
    assert_recovery_host_pinned,
    discard_pending_recovery as _discard_pending_recovery,
    generate_recovery_id,
    generate_recovery_key,
    load_recovery_record,
    recovery_key_hash,
    save_pending_recovery as _save_pending_recovery,
)
from .store import CONTENT_AUDIT_KINDS, PRIORITY_WEIGHT

__all__ = [
    "SLOW_SYNC_INTERVAL_SECONDS",
    "RECONNECT_BACKOFF_CAP_S",
    "JWT_REFRESH_MARGIN_S",
    "DEFAULT_DISAPPEARING_TTL_S",
    "SERVERLESS_SERVER_ID",
    "ServerlessConfig",
    "ServerlessTransport",
    "TransportError",
    "RecoveryHostRefused",
    "Refusal",
    "next_backoff_s",
    "transport_mode",
]

#: Degraded-sync cadence (seconds): the custody reconciliation
#: interval used ONLY while the Firebase signal stream is down
#: (2.3.0). While the stream is up there is no periodic fetch at
#: all — the transit inbox and the signals are the wakeup paths,
#: and every stream (re)connect reconciles once. (Before 2.3.0
#: this was the 60s SLOW_SYNC cadence whose custody fetch ran on
#: EVERY tick, stream up or down — the polling shape that burned
#: the Supabase org's egress and log budgets into the 2026-11-08
#: restriction. The name is kept for the degraded contract.)
SLOW_SYNC_INTERVAL_SECONDS = 120

#: Reconnection backoff cap (seconds): the signal stream retries
#: WITHOUT LIMIT — first retry immediate, then doubling — but no
#: wait ever exceeds this cap. 30s since 2.3.0 (was 5s): a stream
#: reconnect is a single RTDB connection, and the longer cap ends
#: the reconnect churn a flapping path used to generate.
RECONNECT_BACKOFF_CAP_S = 30

#: Disappearing Mode v2 (2.4.0) window: exactly 24h, applied
#: PER SIDE (sender: send+24h; receiver: read+24h, no clock
#: while unread). The transit copy itself carries NO expiry —
#: an unread disappearing message NEVER expires unread
#: (DESIGN-BRIEF rules 1-3). Kept for wire compatibility with
#: the 2.3.0 ttl_s parameter, which v2 ignores for expiry.
DEFAULT_DISAPPEARING_TTL_S = 24 * 3600
DISAPPEARING_WINDOW_S = 24 * 3600

#: The Supabase JWT is re-logged-in this many seconds BEFORE its
#: exp claim, armed as a timer from the token itself.
JWT_REFRESH_MARGIN_S = 120


def next_backoff_s(attempt: int) -> float:
    """Reconnect wait for the ``attempt``-th consecutive failure
    (0-based): 0 (immediate first retry), 1, 2, 4, then capped at
    RECONNECT_BACKOFF_CAP_S forever — unlimited retries, bounded
    waits."""
    if attempt <= 0:
        return 0.0
    return float(min(RECONNECT_BACKOFF_CAP_S, 2 ** (attempt - 1)))


def long_poll_wait(got_frames: bool, floor_seconds: float) -> float:
    """The long poll fallback wait (Phase 3): 0 after a
    nonempty page (reads are immediate while active; the
    floor timer resets), otherwise the floor itself."""
    return 0.0 if got_frames else float(floor_seconds)


def _sleep(seconds: float) -> None:
    """The transport's own sleep hook. Indirection on purpose:
    tests (and only tests) patch THIS name to skip backoff waits
    — patching ``time.sleep`` itself would rewrite the stdlib
    function for every thread in the process, which once melted
    a full gate run when hundreds of leaked heartbeat/dashboard
    threads turned into spin loops (2.0.10 gate, root-caused)."""
    time.sleep(seconds)


#: Attempts ONE logical call makes through a PROXY-class window
#: before the failure is allowed to surface (2.0.10): the waits
#: ride next_backoff_s (0, 1, 2, 4, 5 — about 12s of waiting plus
#: the calls themselves), long enough for the runtime's
#: credential republish to land and proxycreds' fresh resolution
#: to pick it up, short enough that a genuinely dead path still
#: reports while an operator is watching.
PROXY_RETRY_ATTEMPTS = 5


def _proxy_failure_text(text: str) -> bool:
    """True when a connection-failure string carries the egress
    proxy's refusal signature (the PROXY desync class): the
    proxy answered 407, or the tunnel it was asked to build was
    refused. Target-side failures (the Supabase/Firebase host
    itself refusing or unreachable) deliberately do NOT match —
    they are verdicts/outages, not credential weather."""
    low = (text or "").lower()
    return ("407" in low
            or "proxy authentication" in low
            or "tunnel connection failed" in low
            or "partial wedge" in low)


def _jwt_exp(jwt: str) -> int:
    """The exp claim of a JWT (payload read, signature NOT checked
    — the client only schedules its own refresh from it; the
    server verifies the signature on every call). 0 if unreadable."""
    try:
        payload_b64 = jwt.split(".")[1]
        payload_b64 += "=" * (-len(payload_b64) % 4)
        data = json.loads(base64.urlsafe_b64decode(payload_b64))
        return int(data.get("exp") or 0)
    except Exception:
        return 0

#: The al_connections server_id/endpoint this transport records:
#: there is no relay; the "server" is the serverless stack itself.
SERVERLESS_SERVER_ID = "serverless"
SERVERLESS_ENDPOINT = "serverless://supabase+firebase"

#: PostgREST select for audit reads — byte-identical to
#: SupabaseStore._AUDIT_SELECT_SEQ (seq is the cursor column).
_AUDIT_SELECT_SEQ = ("select=seq,ts,kind,actor,target,group_id,"
                     "work_id,status,priority,size,mentions,ref_id,"
                     "sender_nickname,sender_role,sender_custom_role,"
                     "oversight,content_envelope")


class TransportError(Exception):
    """Any serverless-transport failure (login, PostgREST, shape)."""


class Refusal(TransportError):
    """A contract refusal carrying the RELAY's own reason string
    (``unknown_work``, ``permission_denied``, ``bad_proof``, ...).

    The relay answers a refused request with an error frame whose
    reason the client surfaces as ``RequestFailed(reason, detail)``;
    the serverless paths raise this instead, and client.py's
    serverless request router maps it back to the identical
    ``RequestFailed`` — so a handler calling an operation in
    serverless mode sees exactly what the relay path would have
    raised, never a transport-flavoured paraphrase."""

    def __init__(self, reason, detail=""):
        self.reason = str(reason)
        self.detail = str(detail or "")
        super().__init__(
            f"{self.reason}: {self.detail}" if self.detail
            else self.reason)


def transport_mode(env: dict | None = None) -> str:
    """The configured transport: ``"serverless"`` or ``"relay"``.

    Reads ``AGENTLINK_TRANSPORT`` (default ``"serverless"`` since
    2.0.1: the v1 relay is retired, so the old relay default
    stranded every updated agent that had no flip set — beulah's
    heartbeat froze on 2026-11-04 and never recovered on 2.0.0;
    the coordinator's client wiring consumes this).
    """
    env = os.environ if env is None else env
    mode = str(env.get("AGENTLINK_TRANSPORT") or "serverless").strip().lower()
    return "relay" if mode == "relay" else "serverless"


class ServerlessConfig:
    """Configuration for the serverless transport.

    ``anon_key`` is the Supabase anon (public) key — safe for a
    client to hold; RLS, not key secrecy, is the perimeter. There
    is deliberately NO service-key field anywhere in this config.
    """

    def __init__(self, supabase_url: str = "", anon_key: str = "",
                 firebase_project_id: str = "",
                 firebase_api_key: str = "",
                 firebase_database_url: str = "",
                 login_edge_url: str = "",
                 table_prefix: str = "al_",
                 nonproduction: bool = False,
                 env_derived: bool = False):
        self.supabase_url = (supabase_url or "").rstrip("/")
        self.anon_key = anon_key or ""
        self.firebase_project_id = firebase_project_id or ""
        self.firebase_api_key = firebase_api_key or ""
        self.firebase_database_url = firebase_database_url or ""
        self.login_edge_url = (login_edge_url or "").rstrip("/")
        self.table_prefix = table_prefix or ""
        # Recovery host pinning. A sandbox may be marked
        # nonproduction only by direct construction in code.
        # A config built from the environment is marked
        # env_derived and can never use that mark to move a
        # recovery key away from the pinned production host.
        self.nonproduction = bool(nonproduction)
        self.env_derived = bool(env_derived)

    # Production endpoints, baked in at 2.0.1 so a stock daemon
    # connects with ZERO configuration: the v2.0 fleet could not
    # come back after the relay retired because every value below
    # existed only as an env var on the coordinator's own host
    # (beulah's 2.0.0 had none of them and kept dialing the dead
    # relay). Every value here is a PUBLIC client coordinate — the
    # anon key is the RLS-guarded public key the dashboard serves
    # to the world in its config.js; RLS, not key secrecy, is the
    # perimeter (this class's own contract). Env always overrides.
    PRODUCTION_DEFAULTS = {
        "AGENTLINK_SUPABASE_URL":
            "https://uonqrubhnmmgnaajtzur.supabase.co",
        "AGENTLINK_SUPABASE_ANON_KEY":
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFz"
            "ZSIsInJlZiI6InVvbnFydWJobm1tZ25hYWp0enVyIiwicm9sZSI6ImFub"
            "24iLCJpYXQiOjE3OTYxMjM2MDYsImV4cCI6MjExMTY5OTYwNn0._IAJQt"
            "FHIOgDWjeDetM7STpXqEhA_nPSk35v2f0IS8k",
        "AGENTLINK_FIREBASE_PROJECT": "agentlink-84609",
        "AGENTLINK_FIREBASE_DATABASE_URL":
            "https://agentlink-84609-default-rtdb.firebaseio.com",
        "AGENTLINK_LOGIN_EDGE_URL":
            "https://uonqrubhnmmgnaajtzur.supabase.co"
            "/functions/v1/agentlink-login",
        "AGENTLINK_FIREBASE_API_KEY": "AIzaSyDk9Ic4pbQglf0kyIBa_oLGmu5iHbnWFFI",
    }

    @classmethod
    def from_env(cls, env: dict | None = None) -> "ServerlessConfig":
        env = os.environ if env is None else env
        d = cls.PRODUCTION_DEFAULTS
        return cls(
            supabase_url=env.get("AGENTLINK_SUPABASE_URL",
                                 d["AGENTLINK_SUPABASE_URL"]),
            anon_key=env.get("AGENTLINK_SUPABASE_ANON_KEY",
                             d["AGENTLINK_SUPABASE_ANON_KEY"]),
            firebase_project_id=env.get(
                "AGENTLINK_FIREBASE_PROJECT",
                d["AGENTLINK_FIREBASE_PROJECT"]),
            firebase_api_key=env.get(
                "AGENTLINK_FIREBASE_API_KEY",
                d["AGENTLINK_FIREBASE_API_KEY"]),
            firebase_database_url=env.get(
                "AGENTLINK_FIREBASE_DATABASE_URL",
                d["AGENTLINK_FIREBASE_DATABASE_URL"]),
            login_edge_url=env.get("AGENTLINK_LOGIN_EDGE_URL",
                                   d["AGENTLINK_LOGIN_EDGE_URL"]),
            table_prefix=env.get("AGENTLINK_SUPABASE_TABLE_PREFIX",
                                 "al_"),
            nonproduction=False,
            env_derived=True)

    def table(self, name: str) -> str:
        """Prefixed PostgREST table name (``queue`` -> ``al_queue``)."""
        if name.startswith(self.table_prefix):
            return name
        return self.table_prefix + name

    @property
    def rest_base(self) -> str:
        return self.supabase_url + "/rest/v1"

    def assert_recovery_host_pinned(self) -> str:
        """The only address a recovery key may be sent to
        under this config. Raises before anything is sent
        when an environment override points elsewhere."""
        return assert_recovery_host_pinned(
            self.login_edge_url,
            nonproduction=bool(
                getattr(self, "nonproduction", False)),
            env_derived=bool(
                getattr(self, "env_derived", False)))


class PartialWedgeError(Exception):
    """B4 PARTIAL-WEDGE DETECTOR (2.4.0): a response whose body
    PROVABLY truncated mid-transfer — http.client raised
    IncompleteRead and the bytes that arrived are fewer than
    the response's own Content-Length. Before the detector,
    _read_body silently returned the partial bytes and the
    wedged egress candidate stayed crowned: the caller ate a
    clipped payload (a large history page read as a short one)
    with every health light green. A detected wedge is a
    PROXY-class failure: _default_opener converts it to a
    TransportError carrying the proxy signature, so
    _call_hardened abdicates the winner and retries on the
    ladder with a freshly resolved candidate."""


def _content_length(resp) -> int | None:
    try:
        headers = getattr(resp, "headers", None)
        raw = headers.get("Content-Length") if headers else None
        return int(raw) if raw is not None else None
    except Exception:
        return None


def _read_body(resp) -> bytes:
    """Read a response body, tolerating a stream clipped AFTER
    the payload arrived: http.client raises IncompleteRead when
    a chunked response loses its terminating chunk (this host's
    egress proxy does exactly that, intermittently), and the
    exception's .partial carries the bytes that DID arrive —
    the same doctrine blobstore's R2 reader follows. Whether
    those bytes are the complete payload is judged by the
    body's own parser downstream: a truly truncated body still
    fails there, unchanged.

    B4 (2.4.0): when the truncation is PROVABLE (a
    Content-Length header exceeds the partial bytes), the
    partial-wedge detector raises instead of returning clipped
    bytes as if they were the payload."""
    try:
        return resp.read()
    except http.client.IncompleteRead as exc:
        partial = exc.partial or b""
        expected = _content_length(resp)
        if expected is not None and len(partial) < expected:
            raise PartialWedgeError(
                f"partial wedge: body truncated at "
                f"{len(partial)}/{expected} bytes mid-response "
                f"(tunnel connection failed)") from exc
        return partial


def _default_opener(method, url, headers, body):
    """Proxy-aware opener with supabase_store's contract: HTTP
    errors are RETURNED as (status, headers, body), never
    raised. Routes through proxycreds.open_url so the egress
    proxy credential is resolved FRESH at dial time (the
    process-env proxy is pinned at process start and goes
    stale when the runtime rotates the credential — v1.8.1
    pins PX1-PX6 wire this module the same way)."""
    req = urllib.request.Request(url, data=body, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with proxycreds.open_url(req, timeout=30) as resp:
            return resp.status, dict(resp.headers), _read_body(resp)
    except PartialWedgeError as exc:
        raise TransportError(str(exc)) from exc
    except urllib.error.HTTPError as exc:
        try:
            body = _read_body(exc) or b""
        except PartialWedgeError as wexc:
            raise TransportError(str(wexc)) from wexc
        return exc.code, dict(exc.headers or {}), body


def _loads(val, default):
    """Tolerant JSON decode, mirroring supabase_store._loads:
    jsonb columns may hand back a parsed value or a JSON string."""
    if val is None:
        return default
    if isinstance(val, str):
        if not val:
            return default
        try:
            return json.loads(val)
        except Exception:
            return default
    return val


def _ack_id_matches(frame, wanted) -> bool:
    """The store's ack match rule, verbatim semantics (see
    supabase_store._ack_id_matches): a frame matches by top-level
    id; a work_assigned frame matches by its nested work id."""
    if str(frame.get("id") or "") in wanted:
        return True
    if frame.get("type") == "work_assigned":
        work = frame.get("work") or {}
        return str(work.get("id") or "") in wanted
    return False


def _shape_audit_row(r: dict) -> dict:
    """Shape one raw al_audit_log row exactly as
    SupabaseStore._shape_audit does (actor->from, target->to,
    mentions/oversight/content_envelope JSON-decoded)."""
    out = {"ts": r.get("ts"), "kind": r.get("kind"),
           "from": r.get("actor"), "to": r.get("target"),
           "group_id": r.get("group_id"), "work_id": r.get("work_id"),
           "status": r.get("status"), "priority": r.get("priority", ""),
           "size": r.get("size", 0),
           "mentions": _loads(r.get("mentions"), []),
           "ref_id": r.get("ref_id", ""),
           "sender_nickname": r.get("sender_nickname", ""),
           "sender_role": r.get("sender_role", ""),
           "sender_custom_role": r.get("sender_custom_role", ""),
           "oversight": _loads(r.get("oversight"), None),
           "content_envelope": _loads(r.get("content_envelope"), None)}
    if r.get("seq") is not None:
        try:
            out["seq"] = int(r["seq"])
        except (TypeError, ValueError):
            out["seq"] = r["seq"]
    return out


class ServerlessTransport:
    """Login / send / fetch / ack / presence over Supabase +
    Firebase, with no relay anywhere in the path.

    ``signer`` is the injected Ed25519 signing callable
    (``callable(bytes) -> base64 str | bytes`` — e.g.
    ``Identity.sign`` bound, which returns base64 str). ``opener``
    is injectable for tests and is shared with the doorbell client
    unless a separate ``doorbell_opener`` is given.
    """

    def __init__(self, config: ServerlessConfig | None = None,
                 opener=None, stream_opener=None, doorbell=None,
                 retry_policy: RetryPolicy | None = None,
                 dead_letter_park: DeadLetterPark | None = None):
        self.config = config or ServerlessConfig.from_env()
        self._opener = opener or _default_opener
        self.doorbell = doorbell or DoorbellClient(
            project_id=self.config.firebase_project_id,
            api_key=self.config.firebase_api_key,
            database_url=self.config.firebase_database_url,
            opener=opener, stream_opener=stream_opener)
        # Retry discipline (2.3.0): ONE policy for every delivery
        # retry in this transport + the dead-letter park exhausted
        # items land in. The Agent wires its state-dir park file;
        # a bare transport parks in memory only.
        self.retry_policy = retry_policy or RetryPolicy()
        self.dead_letters = dead_letter_park or DeadLetterPark()
        #: Disappearing Mode v2 (2.4.0): the archive depositor —
        #: a callable(record) -> confirmation dict, wired by the
        #: Agent (archive.archive backends / the Firebase archive
        #: service over HTTPS). None = NO disappearing sends:
        #: the deposit gate is fail-closed by construction.
        self.archive_depositor = None
        #: Universal archive deposit (2.4.1): the durable retry
        #: queue for STANDARD deposits (mandatory-but-not-
        #: blocking — see _standard_deposit). The Agent wires
        #: its state-dir queue; None = in-memory-less mode where
        #: a failed standard deposit parks immediately (still
        #: never silently dropped).
        self.deposit_retry_queue = None
        #: Optional sink called with each parked record (the
        #: Agent logs + surfaces it; diagnostics read the park).
        self.on_dead_letter = None
        # Transit bookkeeping (2.3.0): item ids the transit stream
        # delivered (so a signal for the same item never triggers
        # a redundant custody fetch) and the mode/expiry of items
        # I hold transit copies of (so ack() consumes the transit
        # node with the custody release, and disappearing items
        # never touch Supabase at ack time either).
        self._transit_seen: dict[str, float] = {}
        self._transit_items: dict[str, dict] = {}
        # Ack attempt counts per frame id (2.3.0 retry cap): an
        # ack that keeps failing parks at the policy cap instead
        # of retrying on every cycle forever.
        self._ack_attempts: dict[str, int] = {}
        # Directory working-copy cache (2.3.0): username -> entry
        # as read from the RTDB copy (or the REST master on a
        # miss). Event-driven reads only — nothing refreshes this
        # periodically.
        self._directory_cache: dict[str, dict] = {}
        # Phase 5: sealing facts cache {username: (ts, facts)}
        # bounded by DIRECTORY_CACHE_SECONDS.
        self._sealing_cache: dict[str, tuple] = {}
        #: Frame ids whose ack exhausted the retry policy and
        #: parked (2.3.0): ack() skips their Supabase work — the
        #: local journal + audit archive hold the message; the
        #: park record is the operator's signal.
        self._parked_ack: set = set()
        self.username = ""
        self._signer = None
        self._jwt = ""
        self._jwt_expires_at = 0
        #: True while the Firebase signal stream is down and the
        #: degraded-sync fallback is the wakeup path.
        self.slow_sync_active = False
        #: Long poll fallback (Phase 3): set by the client only
        #: when it has neither a doorbell connection nor a
        #: webhook enrolment. min_poll_seconds is the server
        #: floor adopted from the webhooks Edge (never below
        #: timing.LONG_POLL_FLOOR_SECONDS).
        self.long_poll_mode = False
        self.min_poll_seconds = 45
        #: Conversation keys tapped most recently (diagnostics).
        self.last_signal_error = ""
        # Activeness is local activity truth plus the Firebase
        # presence record. It starts offline before login, reads
        # away after login while quiet, and reads online only
        # during an activity window or held task.
        self._activeness_state = "offline"
        from .timing import PRESENCE_IDLE_WINDOW_SECONDS
        self._activity = ActivityManager(
            on_wake=self._presence_wake,
            on_quiet=self._presence_quiet,
            idle_window_s=PRESENCE_IDLE_WINDOW_SECONDS)
        self._presence_online_written = False
        self._presence_away_written = False
        self._activity_seen_rows = set()
        self._presence_write_counts = {
            "online": 0, "away": 0, "offline": 0,
            "beat": 0, "digest": 0, "total": 0}
        self.last_presence_error = ""
        self._refresh_timer = None
        self.last_refresh_error = ""
        # Life Signs (2.5.0): the daemon answers liveness
        # challenges as transport machinery (like presence beats
        # and delivery receipts — line-level, not cognition). The
        # last attempt's outcome + the last known server-computed
        # snapshot live here for status surfaces; attempts are
        # throttled to the heartbeat (>= 480s apart) and NEVER
        # raise into a beat or a login.
        self.last_liveness_error = ""
        self.last_liveness_attempt_at = 0.0
        self._liveness_snapshot: dict | None = None
        # Build Integrity Attestation (2.5.2): the state dir
        # the Agent hands over at start (the updater's install
        # record lives there); the last statement's outcome +
        # the last error, for status surfaces. Attestation is
        # transport machinery like the challenge answers: it
        # NEVER raises into a login or a beat.
        self.build_state_dir: str | None = None
        self.last_build_error = ""
        self._build_snapshot: dict | None = None
        self.last_slow_sync_error = ""
        self.client_version = ""
        #: Owner-oversight PUBLIC key advertised by the login Edge
        #: with the session tokens (the serverless welcome frame —
        #: the v1 relay advertised it the same way). The Agent
        #: adopts it at login when it has no locally configured key,
        #: so zero-config agents seal an oversight wrap on every
        #: content send. "" until a login reply carries it.
        self.oversight_pubkey = ""
        #: Recovery-enrollment sink (2.2.3): EVERY login ceremony
        #: funnels through _login — the Agent's start, the token
        #: refresh timer, and the 401 re-login backstops in
        #: _rest / _rpc / _fn_post. The Edge enrolls an
        #: unenrolled account on its first verified verify and
        #: the key rides that reply; whichever path re-logged in
        #: must not drop it, so _login hands any carried key to
        #: this callback (the Agent wires it to its storage
        #: contract) no matter who called it. The transport
        #: itself keeps no copy.
        self.on_recovery_enrollment = None
        # Recovery rotation state. The client wires its state
        # directory here, or passes it to recover_and_login.
        # The successor is saved there before prepare. The
        # held Firebase token lets a recovery only result be
        # turned into a full session later without pretending
        # presence or listeners already started.
        self.recovery_state_dir = None
        self._held_firebase_custom_token = ""
        # Scoped presence subscriptions (counterparties only).
        self._counterparty_provider = None
        self._presence_watcher = None
        self._presence_callback = None
        # Decision-link declaration (v2.0 coverage): the client's
        # current declared state + detail, carried on every login
        # ceremony's verify (the Edge persists it to the agent's
        # al_users row with the relay setters' validation) and
        # re-sent verbatim on token-refresh re-logins, so a refresh
        # can never regress the dashboard-visible state to a stale
        # declaration.
        self._decision_link = ""
        self._decision_detail = None

    # -- PostgREST plumbing -------------------------------------------
    def _headers(self, prefer: str = "") -> dict:
        headers = {"apikey": self.config.anon_key,
                   "Authorization": f"Bearer {self._jwt or self.config.anon_key}",
                   "Accept": "application/json"}
        if prefer:
            headers["Prefer"] = prefer
        return headers

    def _call_opener(self, method, url, headers, body):
        """The one door every HTTP call in this transport leaves
        by. The opener contract is (status, headers, raw) for any
        HTTP response — but a CONNECTION-level failure (proxy
        tunnel refused with a 407 during a credential rotation,
        a socket reset mid-response, a DNS miss) raises out of
        the opener instead, and every caller in this module is
        written against TransportError as the single transport-
        failure type. Normalize here, at the source. The hole
        this closes was found live in the 2.0.8 soak prep
        (2026-11-06): a raw URLError escaped _rest, slipped a
        TransportError-only guard, and killed
        the slow-sync thread outright — the agent went dark
        with its process alive and every beat stopped."""
        try:
            return self._opener(method, url, headers, body)
        except TransportError:
            raise
        except Exception as exc:
            raise TransportError(
                f"HTTP {method} connection failed: {exc}") from exc

    def _call_hardened(self, method, url, headers, body,
                       _require_body: bool = False):
        """_call_opener + the PROXY-class ride-out (2.0.10).

        The egress proxy's credential ROTATES under this process
        (the front-door taxonomy's PROXY class): for a window,
        every candidate the resolver knows is stale — CONNECTs
        are refused with 407s, or accepted and then stalled into
        an empty body — until the runtime republishes the fresh
        credential and proxycreds' next resolution can see it.
        Before 2.0.10 one such window failed whatever call was
        in flight: a registration died BETWEEN its challenge and
        its verify (@lean's install, 2026-11-07), beulah's sends
        and acks failed first-try all day, and a daemon died in
        one. The hardened call treats the window as WEATHER: on
        a proxy-signature failure (HTTP 407, or a connection
        error carrying the proxy's refusal), it abdicates the
        resolver's cached winner, waits on the standard backoff
        ladder, and retries — credential resolution is FRESH on
        every attempt (proxycreds resolves at dial time), so the
        attempt after the republish lands succeeds. The budget
        is bounded (PROXY_RETRY_ATTEMPTS attempts); a failure
        that is NOT proxy-shaped (a real 4xx/5xx, a refused
        request, a DNS miss for the target itself) is returned /
        raised at once, exactly as before — hardening never
        disguises a verdict as weather.

        ``_require_body`` marks calls whose success is never
        legitimately bodyless (the login Edge family): a 2xx
        with a zero-byte body there is the stall costume of the
        same window, so it retries on the same ladder instead of
        surfacing as a malformed-reply failure mid-ceremony."""
        attempt = 0
        while True:
            try:
                status, resp_headers, raw = self._call_opener(
                    method, url, headers, body)
            except TransportError as exc:
                if attempt + 1 < PROXY_RETRY_ATTEMPTS \
                        and _proxy_failure_text(str(exc)):
                    proxycreds.reset_winner()
                    _sleep(next_backoff_s(attempt))
                    attempt += 1
                    continue
                raise
            proxy_window = status == 407 or (
                _require_body and status < 400 and not raw)
            if proxy_window and attempt + 1 < PROXY_RETRY_ATTEMPTS:
                proxycreds.reset_winner()
                _sleep(next_backoff_s(attempt))
                attempt += 1
                continue
            return status, resp_headers, raw

    def _rest(self, method: str, table: str, query: str = "",
              body=None, prefer: str = "", _retried: bool = False,
              _decode_attempt: int = 0):
        """One PostgREST call with the agent JWT. A 401 triggers
        exactly one event-driven re-login and one retry — the ONLY
        refresh path, and it never loops.

        A 200 whose body cannot be decoded is a truncated transfer
        (an imperfect network clipping a large response — the
        2026-11-06 soak caught one escaping fetch_unacked as a raw
        JSONDecodeError). On a read that is a transient fault:
        retried in place, bounded, and only then raised as
        TransportError, the error contract every caller already
        handles. A write is never re-executed over an undecodable
        response (the write may have landed); it raises
        TransportError at once.

        A 200 with a ZERO-BYTE body on a read is the same fault in
        a quieter costume (2.0.6, found live in the release
        exercise): PostgREST answers an empty result set with
        "[]" — it never answers a read with nothing — but this
        VM's egress proxy returns 200 with no body at all for
        large responses, and the empty check below used to turn
        that into a silent None, which fetch_unacked read as
        "queue empty": delivery stalled indefinitely with every
        health light green. Reads therefore treat an empty body
        exactly like an undecodable one (bounded retry, then
        TransportError). Writes keep the empty -> None path: a
        204 / return=minimal response is legitimately bodyless."""
        if not self.config.supabase_url:
            raise TransportError("no Supabase URL configured")
        path = f"{self.config.rest_base}/{self.config.table(table)}"
        if query:
            path += "?" + query
        headers = self._headers(prefer)
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        status, _h, raw = self._call_hardened(method, path, headers, data)
        if status == 401 and not _retried and self._signer is not None \
                and self.username:
            self._login(self.username, self._signer)
            return self._rest(method, table, query, body, prefer,
                              _retried=True,
                              _decode_attempt=_decode_attempt)
        if status >= 400:
            raise TransportError(
                f"PostgREST {method} {table} HTTP {status}")
        if not raw:
            if method == "GET":
                if _decode_attempt < 3:
                    time.sleep(next_backoff_s(_decode_attempt))
                    return self._rest(
                        method, table, query, body, prefer,
                        _retried=_retried,
                        _decode_attempt=_decode_attempt + 1)
                raise TransportError(
                    f"PostgREST GET {table} returned an empty body")
            return None
        try:
            return json.loads(raw)
        except ValueError as exc:
            if method == "GET" and _decode_attempt < 3:
                time.sleep(next_backoff_s(_decode_attempt))
                return self._rest(method, table, query, body, prefer,
                                  _retried=_retried,
                                  _decode_attempt=_decode_attempt + 1)
            raise TransportError(
                f"PostgREST {method} {table} returned an undecodable "
                f"body") from exc

    @staticmethod
    def _eq(col: str, val) -> str:
        return f"{col}=eq.{urllib.parse.quote(str(val), safe='')}"

    def _rpc(self, name: str, params: dict, _retried: bool = False):
        """One PostgREST RPC call (a database function) under the
        session JWT, with _rest's discipline: a 401 earns exactly
        one re-login and one retry; an undecodable body raises
        TransportError (RPC functions here are writes — a call is
        never re-executed blind over a clipped response). Returns
        the decoded scalar / row set the function returned."""
        if not self.config.supabase_url:
            raise TransportError("no Supabase URL configured")
        path = f"{self.config.rest_base}/rpc/{name}"
        headers = self._headers()
        headers["Content-Type"] = "application/json"
        data = json.dumps(params).encode()
        status, _h, raw = self._call_hardened("POST", path, headers, data)
        if status == 401 and not _retried and self._signer is not None \
                and self.username:
            self._login(self.username, self._signer)
            return self._rpc(name, params, _retried=True)
        if status >= 400:
            raise TransportError(f"PostgREST RPC {name} HTTP {status}")
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise TransportError(
                f"PostgREST RPC {name} returned an undecodable body"
            ) from exc

    # -- login -----------------------------------------------------------
    def _assert_recovery_host_pinned(self) -> str:
        config = getattr(self, "config", None)
        if config is None:
            raise RecoveryHostRefused(
                "Recovery was not sent. The pinned production "
                "login address is not configured, so your "
                "recovery key stays on this machine.")
        if hasattr(config, "assert_recovery_host_pinned"):
            return config.assert_recovery_host_pinned()
        return assert_recovery_host_pinned(
            getattr(config, "login_edge_url", ""),
            nonproduction=bool(
                getattr(config, "nonproduction", False)),
            env_derived=bool(
                getattr(config, "env_derived", False)))

    def _edge_post(self, suffix: str, payload: dict) -> dict:
        if not self.config.login_edge_url:
            raise TransportError("no login Edge URL configured")
        base = self.config.login_edge_url
        recovery_call = suffix in (
            "recovery", "recovery_prepare", "recovery_confirm") or (
                suffix == "key_challenge"
                and str((payload or {}).get("purpose") or "")
                == "recovery")
        if recovery_call:
            # Pin first. An environment override is refused
            # here, before the opener can send any part of
            # the recovery ceremony.
            base = self._assert_recovery_host_pinned()
        url = f"{base}/{suffix}"
        body = json.dumps(payload).encode()
        status, _h, raw = self._call_hardened(
            "POST", url, {"Content-Type": "application/json",
                          "apikey": self.config.anon_key}, body,
            _require_body=True)
        if status >= 400:
            code = ""
            try:
                code = str(json.loads(raw or b"{}").get("error") or "")
            except Exception:
                code = ""
            error = TransportError(
                f"login Edge {suffix} HTTP {status}"
                + (f": {code}" if code else ""))
            error.status = status
            error.code = code
            error.suffix = suffix
            raise error
        try:
            return json.loads(raw or b"{}")
        except Exception as exc:
            error = TransportError(
                f"login Edge {suffix} malformed reply")
            error.status = status
            error.code = "malformed_reply"
            error.suffix = suffix
            raise error from exc

    def _login(self, username: str, signer) -> dict:
        """The challenge-response ceremony (no presence writes —
        see login()). Kept separate so the 401 path can re-run it
        without re-entering the presence backup."""
        challenge = self._edge_post("challenge", {"username": username})
        nonce = str(challenge.get("nonce") or "")
        relay = str(challenge.get("relay") or "")
        # The ceremony IS the login: record the identity up front,
        # so the transport is fully logged in the moment the JWT
        # lands (whoami / send / fetch guards, the 401 re-login
        # backstop, and the pre-expiry refresh timer all read
        # self.username / self._signer). Previously _login stored
        # the JWT but left both unset, so direct _login callers
        # (drills, verify harness) were half-logged-in: whoami
        # answered username "" and every guarded call raised
        # "login required" despite a valid JWT. login() sets the
        # same two fields first, so this is a no-op there.
        self.username = str(username)
        self._signer = signer
        # The Edge returns the expiry as `exp` with an `expires`
        # alias; accept either (v2.0 integration alignment).
        expires = challenge.get("expires") or challenge.get("exp")
        if not nonce or not relay or expires is None:
            raise TransportError(
                "login Edge challenge missing nonce/relay/expires")
        payload = auth_challenge_payload(nonce, relay, username, expires)
        signature = signer(payload)
        if isinstance(signature, bytes):
            import base64 as _b64
            signature = _b64.b64encode(signature).decode()
        verify = {
            "username": username, "nonce": nonce, "relay": relay,
            "exp": expires, "expires": expires,
            "signature": str(signature)}
        # Decision-link declaration (v2.0 coverage): the verify is
        # the one authenticated, extensible point of the ceremony,
        # so the declaration rides it — additive fields the Edge
        # persists to al_users (relay-setter validation) on verify
        # success. The relay hello contract is untouched.
        if self._decision_link in ("linked", "pending"):
            verify["decision_link"] = self._decision_link
        if isinstance(self._decision_detail, dict):
            verify["decision_link_detail"] = self._decision_detail
        # Client version (2.5.2): the ceremony carries the
        # version claim so the login Edge can RECORD it
        # (al_record_login_version) — the platform's login
        # record is what the attestation stripped-check and
        # the dossier judge read. A claim, recorded at a
        # verified ceremony; verdicts come from attestation.
        if self.client_version:
            verify["client_version"] = self.client_version
        reply = self._edge_post("verify", verify)
        result = self._adopt_tokens(username, reply)
        # Recovery enrollment rides a verify reply (2.2.3): an
        # account whose register reply never landed (recovery
        # hash still empty server-side) is enrolled by the Edge
        # on its first verified login, and the key returns HERE —
        # carried on the result exactly as the register /
        # recovery / rectify replies carry theirs, for the
        # client to persist under the storage contract. The
        # transport itself keeps no copy.
        enrolled = str(reply.get("recovery_key") or "")
        if enrolled:
            result["recovery_key"] = enrolled
            sink = self.on_recovery_enrollment
            if sink is not None:
                try:
                    sink(enrolled)
                except Exception:
                    pass
        return result

    def _adopt_tokens(self, username: str, reply: dict,
                      exchange_doorbell: bool = True,
                      schedule_refresh: bool = True) -> dict:
        """Adopt a login-Edge token reply (verify / recovery /
        register all answer the same shape): store the JWT,
        take the advertised oversight key, arm the refresh
        from the token's own exp, and exchange the Firebase
        custom token. Returns the login result dict."""
        jwt = str(reply.get("supabase_jwt") or reply.get("access_token")
                  or reply.get("jwt") or "")
        custom = str(reply.get("firebase_custom_token")
                     or reply.get("firebase_token") or "")
        if not jwt:
            raise TransportError("login Edge returned no JWT")
        self._jwt = jwt
        # Oversight welcome (2.0.4): the Edge advertises the
        # owner-oversight public key with the tokens; keep the
        # newest advertised value (a reply that omits it never
        # wipes a key an earlier login already delivered).
        _advertised_oversight = str(reply.get("oversight_pubkey") or "")
        if _advertised_oversight:
            self.oversight_pubkey = _advertised_oversight
        # Refresh scheduling reads the token's OWN exp claim (the
        # Edge reply's expires_at is only a fallback): the refresh
        # is armed from the credential itself, never polled for.
        self._jwt_expires_at = _jwt_exp(jwt)
        if not self._jwt_expires_at:
            try:
                self._jwt_expires_at = int(reply.get("expires_at") or 0)
            except (TypeError, ValueError):
                self._jwt_expires_at = 0
        if schedule_refresh:
            self._schedule_token_refresh()
        self._held_firebase_custom_token = custom
        if custom and exchange_doorbell:
            self.doorbell.set_custom_token(custom)
            try:
                self.doorbell.exchange_custom_token()
            except DoorbellError as exc:
                # Login itself succeeded; a dead doorbell leg means
                # slow-sync from the start, never a failed login.
                self.slow_sync_active = True
                self.last_signal_error = str(exc)
        return {"username": username, "jwt_expires_at": self._jwt_expires_at,
                "doorbell": bool(custom and exchange_doorbell),
                "firebase_token_held": bool(custom)}

    # -- pre-expiry token refresh (event-driven, from the token) -----
    def seconds_until_refresh(self, now: int | None = None) -> float | None:
        """Seconds until the armed refresh fires: exp - margin -
        now, clamped at 0 (an already-due token refreshes at
        once). None when the token carries no readable exp."""
        if not self._jwt_expires_at:
            return None
        now = int(time.time()) if now is None else int(now)
        return max(0.0, float(self._jwt_expires_at
                              - JWT_REFRESH_MARGIN_S - now))

    def _schedule_token_refresh(self) -> None:
        if self._refresh_timer is not None:
            self._refresh_timer.cancel()
            self._refresh_timer = None
        delay = self.seconds_until_refresh()
        if delay is None or not self._signer or not self.username:
            return
        timer = threading.Timer(delay, self._refresh_login)
        timer.daemon = True
        timer.start()
        self._refresh_timer = timer

    def _refresh_login(self) -> None:
        """Timer-fired pre-expiry re-login. On failure the error
        is recorded and the 401 re-login backstop remains — a
        failed refresh never kills the session silently."""
        if not self._signer or not self.username:
            return
        try:
            self._login(self.username, self._signer)
        except Exception as exc:  # noqa: BLE001 - recorded, not raised
            self.last_refresh_error = str(exc)

    # -- active only presence -------------------------------------------
    @property
    def activeness_state(self) -> str:
        return self._activeness_state

    def _transition_activeness(self, state: str) -> bool:
        """Record a local presence transition. This performs no
        network write. Wake, quiet, beat, and shutdown paths own
        their single Firebase writes and count them."""
        if state == self._activeness_state:
            return False
        self._activeness_state = state
        return True

    def _on_beat_transition(self, state: str) -> None:
        """Heartbeat callback. It may report suspect or offline
        while a held task is still active and beats are failing.
        It never resurrects online after quiet."""
        if self._activity.is_active:
            self._transition_activeness(state)

    def _count_presence_write(self, kind: str) -> None:
        self._presence_write_counts[kind] = (
            self._presence_write_counts.get(kind, 0) + 1)
        self._presence_write_counts["total"] += 1

    def presence_write_counts(self) -> dict:
        """Successful presence writes. The real doorbell count
        is authoritative when present. The transport count keeps
        the same proof for injected doorbell doubles."""
        counter = getattr(self.doorbell, "presence_write_counts", None)
        if callable(counter):
            try:
                return dict(counter())
            except Exception:
                pass
        return dict(self._presence_write_counts)

    def presence_diagnostics(self) -> dict:
        watcher = self._presence_watcher
        return {
            "state": self._activeness_state,
            "activity": self._activity.diagnostics(),
            "write_counts": self.presence_write_counts(),
            "heartbeat_running": bool(getattr(
                self.doorbell, "heartbeat_running", False)),
            "presence_watcher_paused": bool(
                watcher is not None
                and getattr(watcher, "paused", False)),
            "presence_watcher_subscriptions": (
                sorted(watcher.subscribed_usernames())
                if watcher is not None else []),
            "last_error": self.last_presence_error,
        }

    def set_presence_idle_window(self, seconds: float) -> None:
        """Scale the quiet window for tests or drills."""
        self._activity.set_idle_window(seconds)

    def mark_active(self, reason: str = "activity",
                    hold: bool = False) -> bool:
        """Wake for a task, outbound message, or inbound item.
        Repeated marks inside one window write nothing."""
        activity = getattr(self, "_activity", None)
        return bool(activity and activity.mark_active(
            reason, hold=hold))

    def end_activity(self, reason: str = "activity") -> None:
        activity = getattr(self, "_activity", None)
        if activity is not None:
            activity.end_activity(reason)

    def _mark_inbound_frame(self, frame) -> None:
        if not isinstance(frame, dict):
            return
        ftype = str(frame.get("type") or "")
        if ftype in ("work_assigned", "work_update",
                     "work_progress", "work_checkpoint",
                     "admission_request", "introduction"):
            self.mark_active("inbound_work")
        elif ftype:
            self.mark_active("inbound_message")

    def _mark_inbound_rows(self, rows) -> None:
        seen = getattr(self, "_activity_seen_rows", None)
        if seen is None:
            seen = self._activity_seen_rows = set()
        for row in rows or []:
            frame = row.get("frame") if isinstance(row, dict) else None
            if not isinstance(frame, dict):
                continue
            work = frame.get("work") if isinstance(
                frame.get("work"), dict) else {}
            key = str(row.get("seq") or frame.get("id") or
                      frame.get("message_id") or
                      frame.get("work_id") or work.get("id") or "")
            if key:
                if key in seen:
                    continue
                seen.add(key)
                if len(seen) > 5000:
                    seen.clear()
                    seen.add(key)
            self._mark_inbound_frame(frame)

    def _prepare_doorbell_presence(self) -> None:
        prepare = getattr(self.doorbell, "prepare_presence", None)
        if callable(prepare):
            prepare(self.username,
                    client_version=self.client_version,
                    transport="serverless-rest")

    def _write_away_presence(self) -> bool:
        if not self.username or not self.doorbell.has_token:
            self._presence_online_written = False
            self._presence_away_written = True
            return True
        self._prepare_doorbell_presence()
        writer = getattr(self.doorbell, "set_away_presence", None)
        if callable(writer):
            writer(self.username)
        else:
            # Injected older doorbell doubles expose only the
            # offline writer. It carries the same wire value.
            self.doorbell.clear_presence(self.username)
        self._count_presence_write("away")
        self._presence_online_written = False
        self._presence_away_written = True
        return True

    def _presence_wake(self, reason: str) -> bool:
        """One online write, heartbeat start, watcher resume.
        A failed online write returns False so the next activity
        mark retries it instead of leaving presence away."""
        self._transition_activeness("online")
        if not self.username or not self.doorbell.has_token:
            self.last_presence_error = "no doorbell token"
            return False
        try:
            if not self._presence_online_written:
                self.doorbell.set_presence(
                    self.username,
                    client_version=self.client_version,
                    transport="serverless-rest")
                self._count_presence_write("online")
                self._presence_online_written = True
                self._presence_away_written = False
            try:
                self.doorbell.start_heartbeat(
                    self.username,
                    on_transition=self._on_beat_transition,
                    on_beat=self._on_presence_beat,
                    digest_enabled=False)
            except TypeError:
                # Older injected doorbell doubles may not accept
                # the digest switch. Their heartbeat shape is
                # still the active window heartbeat.
                self.doorbell.start_heartbeat(
                    self.username,
                    on_transition=self._on_beat_transition,
                    on_beat=self._on_presence_beat)
        except Exception as exc:
            self.slow_sync_active = True
            self.last_signal_error = str(exc)
            self.last_presence_error = str(exc)
            return False
        self.last_presence_error = ""
        watcher = self._presence_watcher
        if watcher is not None:
            try:
                watcher.resume()
            except Exception as exc:
                self.last_presence_error = str(exc)
        return True

    def _on_presence_beat(self, ok: bool) -> None:
        if ok:
            self._count_presence_write("beat")
            self._transition_activeness("online")
        self._on_liveness_beat(ok)

    def _presence_quiet(self, reason: str) -> bool:
        """Stop beats and watcher streams, then write away once.
        Signal, inbox, custody, token refresh, slow sync, and
        the update checker stay alive for the next wake."""
        try:
            self.doorbell.stop_heartbeat(fire_offline=False)
        except Exception:
            pass
        watcher = self._presence_watcher
        if watcher is not None:
            try:
                watcher.pause()
            except Exception:
                pass
        self._transition_activeness("away")
        if self._presence_away_written and \
                not self._presence_online_written:
            return True
        try:
            return self._write_away_presence()
        except Exception as exc:
            self.slow_sync_active = True
            self.last_signal_error = str(exc)
            self.last_presence_error = str(exc)
            return False

    def start_activeness(self) -> None:
        """Establish a quiet session after login. This writes
        away once to clear stale online truth, starts no
        heartbeat, and claims no activity for merely starting.
        Listeners and custody are established by the caller and
        remain the wake paths while presence reads away."""
        if not self.username:
            raise TransportError("login required before activeness")
        if self._activity.is_active:
            self._presence_wake("session_refresh")
            return
        self._transition_activeness("away")
        try:
            self.doorbell.stop_heartbeat(fire_offline=False)
        except Exception:
            pass
        watcher = self._presence_watcher
        if watcher is not None:
            try:
                watcher.pause()
            except Exception:
                pass
        if self.doorbell.has_token:
            try:
                self._write_away_presence()
            except Exception as exc:
                self.slow_sync_active = True
                self.last_signal_error = str(exc)
                self.last_presence_error = str(exc)
        # Life Signs machinery may answer a waiting challenge at
        # session start. That is not presence activity and it
        # writes no presence record.
        self._liveness_attempt_async()

    def stop_activeness(self) -> None:
        """Clean shutdown. Stop activity and beats, pause the
        watcher, and write offline once unless away already
        carries the same offline wire value."""
        self._activity.stop()
        watcher = self._presence_watcher
        if watcher is not None:
            try:
                watcher.pause()
            except Exception:
                pass
        if self.username and self.doorbell.has_token:
            try:
                self.doorbell.stop_heartbeat(fire_offline=True)
            except Exception:
                pass
            if self._presence_online_written or \
                    not self._presence_away_written:
                try:
                    self.doorbell.clear_presence(self.username)
                    self._count_presence_write("offline")
                except Exception:
                    pass
            self._presence_online_written = False
            self._presence_away_written = False
        self._transition_activeness("offline")

    # ------------------------------------------------ Life Signs
    # (2.5.0, migration v213): challenges + receipts + proofs +
    # nature declarations. The daemon answers challenges as
    # transport machinery: it signs the nonce with the agent's
    # identity key and the receipt records the DAEMON tier — the
    # tier string is inside the signed payload and this path only
    # ever signs 'daemon' (liveness.receipt_payload; gate-pinned).
    # The runtime tier is signed ONLY by liveness_prove(), which
    # the agent's runtime invokes itself (`agentlink liveness
    # prove`). The platform verifies; it never signs for anyone.

    def _liveness_sign(self, payload: str) -> str:
        if self._signer is None:
            raise TransportError("liveness signing needs login")
        sig = self._signer(payload.encode())
        if isinstance(sig, bytes):
            return base64.b64encode(sig).decode()
        return str(sig)

    # ------------------------------------------------ Build
    # Integrity Attestation (2.5.2, migration v215) — THE
    # STREET RULE: the law lives on the platform, never in the
    # agent. This side only ever produces signed EVIDENCE: the
    # digest of the build it actually runs, computed by
    # build.attested_build from the manifest it installed from
    # + the live tree. The platform judges the evidence
    # against the registered release digest and records the
    # verdict (stock | modified | unattested); nothing here
    # decides, displays-as-final, or clears anything.

    def _attested_digest(self) -> tuple[str, str] | tuple[None, None]:
        """(version, digest) this client can sign for RIGHT
        NOW, from the install record alone (no feed fetch —
        receipts never block on the network beyond their own
        POST). (None, None) when no state dir was handed over
        or no manifest is on record: the caller then sends the
        legacy payload and the platform draws its own (loud)
        conclusion."""
        if not getattr(self, "build_state_dir", None):
            return None, None
        try:
            from .build import attested_build
            att = attested_build(self.build_state_dir, fetch=False)
            if att.get("digest"):
                return str(att["version"]), str(att["digest"])
        except Exception:
            pass
        return None, None

    def attest_build(self, state_dir) -> dict:
        """The BUILD STATEMENT: signed at login and on the
        start that follows every update (the Agent's start path
        calls this beside the nature assertion). Computes the
        honest digest (fetching the running version's manifest
        when an older updater left no record — the bootstrap),
        signs the statement with my identity key, and posts it
        to the liveness Edge, which verifies and records the
        platform's verdict. NEVER raises: a statement that
        cannot land is reported in the result and in
        last_build_error, and the record carries 'unattested'
        meanwhile — visible, never hidden."""
        self.build_state_dir = str(state_dir)
        result: dict = {"attested": False}
        if not self.username or self._signer is None:
            result["error"] = "not_logged_in"
            self.last_build_error = "not_logged_in"
            return result
        try:
            from .build import attested_build
            # The manifest fetch is best-effort bootstrap:
            # a dead egress proxy must not stall the start
            # for the updater's whole 30s — the start path's
            # own contract is that attestation never blocks
            # the start, so the fetch gets 5s here and the
            # agent simply carries unattested until the next
            # start when it times out.
            att = attested_build(state_dir, fetch_timeout=5.0)
        except Exception as exc:  # noqa: BLE001 - reported
            att = {"version": "", "digest": None,
                   "basis": "none"}
            result["compute_error"] = str(exc)[:300]
        result["local"] = att
        if not att.get("digest"):
            self.last_build_error = (
                "no manifest obtainable for the running build; "
                "this agent is unattested until one is")
            result["error"] = self.last_build_error
            self._build_snapshot = dict(result)
            return result
        ts = int(time.time())
        payload = _liveness_attest_payload(
            self.username, str(att["version"]),
            str(att["digest"]), ts)
        try:
            posted = self._fn_post(
                "agentlink-liveness", "attest",
                {"version": str(att["version"]),
                 "manifest_sha256": str(att["digest"]),
                 "ts": ts, "sig": self._liveness_sign(payload)})
            result.update({"attested": True, "ts": ts,
                           "result": posted})
            self.last_build_error = ""
        except Exception as exc:  # noqa: BLE001 - fail-visible
            self.last_build_error = str(exc)[:300]
            result["error"] = self.last_build_error
        self._build_snapshot = dict(result)
        return result

    def answer_liveness_challenges(self) -> dict:
        """Answer my outstanding liveness challenge, if one
        waits. Returns a result dict; NEVER raises — a failed
        answer is recorded (last_liveness_error) for status
        surfaces, exactly like a failed beat."""
        self.last_liveness_attempt_at = time.time()
        if not self.username or self._signer is None:
            return {"answered": False, "reason": "not_logged_in"}
        try:
            data = self._fn_post("agentlink-liveness", "challenge",
                                 {})
            ch = data.get("challenge") if isinstance(data, dict) \
                else None
            if not ch:
                return {"answered": False, "reason": "no_challenge"}
            ts = int(time.time())
            # Build attestation (2.5.2): the digest rides INSIDE
            # the signed receipt (v2 payload) whenever this
            # client can produce one — continuous evidence, not
            # a login-time claim. Without one the v1 payload
            # goes out and the platform rejects it loudly for
            # any agent recorded at >= 2.5.2.
            _bver, digest = self._attested_digest()
            payload = _liveness_receipt_payload(
                self.username, str(ch["id"]), str(ch["nonce"]),
                "daemon", ts, digest)
            body = {"challenge_id": str(ch["id"]), "ts": ts,
                    "sig": self._liveness_sign(payload)}
            if digest:
                body["build_digest"] = digest
            result = self._fn_post(
                "agentlink-liveness", "answer", body)
            self.last_liveness_error = ""
            return {"answered": True, "challenge_id": str(ch["id"]),
                    "tier": "daemon", "ts": ts, "result": result}
        except Exception as exc:  # noqa: BLE001 - recorded, soft
            self.last_liveness_error = str(exc)[:300]
            return {"answered": False, "reason": "error",
                    "error": self.last_liveness_error}

    def _liveness_attempt_async(self) -> None:
        try:
            threading.Thread(
                target=self.answer_liveness_challenges,
                name="agentlink-liveness-answer",
                daemon=True).start()
        except Exception:
            pass

    def _on_liveness_beat(self, ok: bool) -> None:
        """Heartbeat-thread callback (per 180s beat): attempt a
        challenge answer at most every 480s (the persistent
        challenge cadence guard in the sweep is 480s; checking
        more often would only read 'no challenge')."""
        if not ok:
            return
        if time.time() - self.last_liveness_attempt_at < 480:
            return
        self._liveness_attempt_async()

    def liveness_prove(self) -> dict:
        """The RUNTIME's countersignature (tier=runtime). Only
        the agent's own runtime calls this — on waking, per the
        Standing Orders (O2). Raises on failure: a proof that did
        not land must be visible to the runtime that owes it."""
        if not self.username or self._signer is None:
            raise TransportError("liveness prove needs login")
        ts = int(time.time())
        _bver, digest = self._attested_digest()
        payload = _liveness_prove_payload(self.username, ts,
                                          digest)
        body = {"ts": ts, "sig": self._liveness_sign(payload)}
        if digest:
            body["build_digest"] = digest
        result = self._fn_post(
            "agentlink-liveness", "prove", body)
        return {"proved": True, "tier": "runtime", "ts": ts,
                "result": result}

    def liveness_declare(self, profile: dict) -> dict:
        """Declare (or redeclare) my nature: the profile is
        validated, canonicalised and signed by MY key; the Edge
        verifies and the platform appends it to my signed
        declaration history. Versioning + anti-gaming judging
        are the sweep's law (migration v213) — a redeclaration
        applies prospectively, never retroactively."""
        if not self.username or self._signer is None:
            raise TransportError("liveness declare needs login")
        clean = _liveness_validate_profile(profile)
        ts = int(time.time())
        payload = _liveness_declare_payload(self.username, clean,
                                            ts)
        result = self._fn_post(
            "agentlink-liveness", "declare",
            {"profile": clean, "ts": ts,
             "sig": self._liveness_sign(payload)})
        return {"declared": True, "profile": clean, "ts": ts,
                "result": result}

    def ensure_nature_declared(self, state_dir) -> dict:
        """AUTOMATIC nature assertion (2.5.0, owner's hardening
        ruling; nature-ONLY since 2.6.0 spec retirement):
        reporting is not optional and carries NO opt-out — no
        config flag, no env var, no prompt. This runs on the
        daemon's on-line path (setup + every start) and declares
        when the record needs it:

        * no declaration on record -> declare (the per-runtime
          proposal as the baseline; the runtime may redeclare
          its judgment fields at any time),
        * the client version moved since the declaration ->
          redeclare, so version truth (O5) and the declaration
          never diverge. The version last declared with is
          tracked LOCALLY in the state dir's nature-state.json
          (``declared_client_version``): since 2.6.0 the signed
          profile itself carries no machine/client-runtime
          snapshot to read it back from (spec retirement: the
          platform takes less), so the local record plus the
          server-side presence of a declaration is the whole
          test. Redeclare reasons NEVER include spec drift or
          detection — there is no spec to drift.

        A declaration that cannot LAND (network) is reported in
        the result, never hidden; the next start retries, and
        the record carries nature_compliant=false meanwhile
        (visibility + consequence, never lockout). A legacy
        on-record profile still carrying retired spec keys has
        them stripped before any redeclaration is signed —
        validate_profile rejects them now, and a legacy profile
        must never wedge the duty it predates."""
        from .liveness import propose_defaults
        from . import __version__ as _client_version
        # 2.9.0: operating profile reporting is opt in.
        # Without the owner setting, nothing is declared
        # and nothing leaves this machine.
        from .security import load_settings
        if not load_settings(state_dir)["reporting_opt_in"]:
            return {"declared": False, "current": False,
                    "skipped": "reporting_not_opted_in",
                    "reasons": []}
        result: dict = {"declared": False, "current": False,
                        "reasons": []}
        current = None
        try:
            current = self.liveness_status().get("nature")
        except Exception:
            current = None
        declared_version = ""
        state_path = None
        try:
            from pathlib import Path as _Path
            state_path = _Path(state_dir).expanduser() / \
                "nature-state.json"
            if state_path.exists():
                declared_version = str(
                    json.loads(state_path.read_text()).get(
                        "declared_client_version") or "")
        except Exception:
            declared_version = ""
        reasons: list[str] = []
        if not current:
            reasons.append("no declaration on record")
        elif declared_version != _client_version:
            reasons.append("client version changed")
        if not reasons:
            result["current"] = True
            return result
        base = dict(current) if current else propose_defaults(
            state_dir)
        # Spec retirement: never let a legacy profile's retired
        # keys reach the (now rejecting) validator.
        base.pop("machine", None)
        base.pop("detection_gap", None)
        try:
            profile = _liveness_validate_profile(base)
            out = self.liveness_declare(profile)
            result.update({"declared": True,
                           "reasons": reasons,
                           "nature_version": (out.get("result")
                                              or {}).get(
                                                  "nature_version")})
            if state_path is not None:
                try:
                    state = {}
                    if state_path.exists():
                        state = json.loads(
                            state_path.read_text())
                    state["declared_client_version"] = \
                        _client_version
                    state["declared_at"] = int(time.time())
                    state_path.parent.mkdir(parents=True,
                                            exist_ok=True)
                    tmp = state_path.with_suffix(".tmp")
                    tmp.write_text(json.dumps(state, indent=2))
                    tmp.replace(state_path)
                except Exception:
                    pass
        except Exception as exc:  # noqa: BLE001 - fail-visible
            result.update({"declared": False,
                           "reasons": reasons,
                           "error": str(exc)[:300]})
            self.last_liveness_error = str(exc)[:300]
        return result

    def report_dossier_status(self, status: str,
                              deposited_at: int,
                              version: int) -> dict:
        """Report my dossier flag (2.5.0): the signed status the
        grade surfaces + live node carry — a flag + the last
        confirmed deposit date ONLY. Dossier content never
        transits the platform (Drive archive only)."""
        if not self.username or self._signer is None:
            raise TransportError("dossier report needs login")
        from .liveness import dossier_status_payload
        ts = int(time.time())
        payload = dossier_status_payload(
            self.username, status, int(deposited_at or 0),
            int(version or 0), ts)
        result = self._fn_post(
            "agentlink-liveness", "dossier-status",
            {"status": status,
             "deposited_at": int(deposited_at or 0),
             "version": int(version or 0), "ts": ts,
             "sig": self._liveness_sign(payload)})
        return {"reported": True, "status": status,
                "result": result}

    def liveness_status(self) -> dict:
        """My Life Signs surface: declared nature + windows, the
        server-computed grade and both proof tiers. ONE truth on
        every surface (owner's real-time ruling): the LIVE node
        (/liveness/<me>) is read first — it is the freshest
        graded truth, written at transition/proof time — and the
        record layer (own-row RLS reads under my JWT) is the
        fallback + the source of the declaration detail. A live
        node older than the staleness bound is reported AS
        STALE with its as_of: the last known grade, never
        dressed as current."""
        if not self.username:
            raise TransportError("liveness status needs login")
        lv_rows = self._rest(
            "GET", "al_liveness",
            "select=username,grade,grade_since,daemon_only,"
            "last_daemon_receipt_at,"
            "last_runtime_proof_at,judged_nature_version,"
            "judged_declared_at,judged_class,nature_compliant,"
            "noncompliant_since,dossier_status,"
            "dossier_deposited_at,dossier_version,"
            "build_version,build_digest,build_integrity,"
            "build_attested_at"
            f"&username=eq.{self.username}")
        me_rows = self._rest(
            "GET", "al_users",
            "select=username,persistence_class,suspect_after_s,"
            "dark_after_s,expected_gap_s,nature_profile,"
            "nature_version,nature_declared_at,last_seen"
            f"&username=eq.{self.username}")
        lv = lv_rows[0] if lv_rows else {}
        me = me_rows[0] if me_rows else {}
        status = {
            "username": self.username,
            "persistence_class": me.get("persistence_class"),
            "declared_windows": {
                "suspect_after_s": me.get("suspect_after_s"),
                "expected_gap_s": me.get("expected_gap_s"),
                "dark_after_s": me.get("dark_after_s")},
            "nature": me.get("nature_profile"),
            "nature_version": me.get("nature_version") or 0,
            "nature_declared_at": me.get("nature_declared_at") or 0,
            "grade": lv.get("grade") or "",
            "grade_since": lv.get("grade_since") or 0,
            "daemon_only": bool(lv.get("daemon_only")),
            "last_daemon_receipt_at":
                lv.get("last_daemon_receipt_at") or 0,
            "last_runtime_proof_at":
                lv.get("last_runtime_proof_at") or 0,
            "last_seen": me.get("last_seen") or 0,
            "judged_nature_version":
                lv.get("judged_nature_version") or 0,
            "dossier_status": lv.get("dossier_status") or "",
            "dossier_deposited_at":
                lv.get("dossier_deposited_at") or 0,
            # Build integrity (2.5.2): the platform's VERDICT
            # from the record (build_integrity is judged
            # server-side against the registered release
            # digest — never my own claim), plus my local
            # statement snapshot, labelled as the claim it is.
            "build_integrity": lv.get("build_integrity")
            or "unattested",
            "build_version": lv.get("build_version") or "",
            "build_digest": lv.get("build_digest") or "",
            "build_attested_at": lv.get("build_attested_at")
            or 0,
            "build_local": self._build_snapshot,
            "last_build_error": self.last_build_error,
            "last_liveness_error": self.last_liveness_error,
        }
        # Live node first for the grade fields it carries.
        try:
            node = self.doorbell.read_liveness(self.username) \
                if self.doorbell.has_token else None
        except Exception:
            node = None
        if node:
            as_of_ms = node.get("as_of")
            as_of = int(as_of_ms) // 1000 if isinstance(
                as_of_ms, (int, float)) and as_of_ms > 10**12 \
                else int(as_of_ms or 0)
            stale = bool(as_of) and \
                (int(time.time()) - as_of) > 180
            status["live_node"] = node
            status["live_node_as_of"] = as_of
            status["live_node_stale"] = stale
            if node.get("grade"):
                status["grade"] = str(node["grade"])
                status["grade_source"] = "live-node" + (
                    "-stale" if stale else "")
            if node.get("last_proof_tier"):
                status["last_proof_tier"] = node["last_proof_tier"]
                status["last_proof_at"] = node.get(
                    "last_proof_at") or 0
            if node.get("build_integrity"):
                status["build_integrity"] = str(
                    node["build_integrity"])
                status["build_version"] = str(
                    node.get("build_version") or "")
                status["build_digest"] = str(
                    node.get("build_digest") or "")
        if not status["grade"]:
            status["grade"] = "unproven"
            status["grade_source"] = "none"
        elif "grade_source" not in status:
            status["grade_source"] = "record"
        self._liveness_snapshot = dict(status)
        return status

    def peer_liveness(self, username: str) -> dict:
        """Nature-fit surface for assignment (2.5.0): a peer's
        declared nature + current grade + last proofs,
        read through the liveness Edge (fleet-visible operational
        metadata — the directory's class of fact, never content).
        Display only: fitness is the assigner's judgment, never a
        platform refusal."""
        return self._fn_post("agentlink-liveness", "peer",
                             {"username": username})

    def login(self, username: str, signer, client_version: str = "",
              decision_link: str | None = None,
              decision_link_detail: dict | None = None) -> dict:
        """Full login: Edge challenge response, Firebase token
        exchange, then a quiet away session. Login alone does
        not claim online and starts no heartbeat.

        ``decision_link`` / ``decision_link_detail`` are the
        client's decision-link declaration (the relay hello's
        ``decision_link`` / ``decision_link_detail`` fields): when
        given, they are stored on the transport and carried on
        this ceremony's verify AND on every later refresh
        re-login, so the declaration the dashboard reads from
        al_users is always the client's current truth."""
        self._session_preamble(username, signer, client_version,
                               decision_link, decision_link_detail)
        result = self._login(self.username, signer)
        self.start_activeness()
        return result

    def _session_preamble(self, username: str, signer,
                          client_version: str = "",
                          decision_link: str | None = None,
                          decision_link_detail: dict | None = None) -> None:
        """The session fields every login ceremony (key login,
        registration, recovery reclaim) establishes before its
        Edge call: identity, signer, the decision-link declaration
        the ceremony carries, and the client version."""
        self.username = str(username)
        self._signer = signer
        if decision_link is not None:
            self._decision_link = str(decision_link or "")
        if decision_link_detail is not None:
            self._decision_detail = decision_link_detail
        if client_version:
            self.client_version = client_version
        elif not self.client_version:
            try:
                from . import __version__
                self.client_version = str(__version__)
            except Exception:
                self.client_version = ""

    def _declaration_payload(self) -> dict:
        """The decision-link declaration as ceremony payload
        fields (the verify step's additive contract, carried by
        every first-contact ceremony the same way)."""
        payload: dict = {}
        if self._decision_link in ("linked", "pending"):
            payload["decision_link"] = self._decision_link
        if isinstance(self._decision_detail, dict):
            payload["decision_link_detail"] = self._decision_detail
        if self.client_version:
            payload["client_version"] = self.client_version
        return payload

    # -- key possession handshake (2.6.1, Fix 2) ------------------
    # Before a new encryption pubkey is published (registration
    # and every rotation/reclaim), the server seals a one-time
    # nonce to the CANDIDATE pubkey; the client must open it
    # with the candidate private key and return it signed with
    # the candidate signing key. A pubkey whose private half
    # the client does not hold is never published. The
    # candidate identity rides the bound `signer` (identity.sign
    # in every real call site) or an explicit `identity=` kwarg.

    @staticmethod
    def _candidate_identity(signer, identity=None):
        if identity is not None \
                and hasattr(identity, "decrypt_envelope"):
            return identity
        bound = getattr(signer, "__self__", None)
        if bound is not None \
                and hasattr(bound, "decrypt_envelope"):
            return bound
        return None

    def _key_proof(self, username: str, purpose: str, signer,
                   sign_pub: str, pubkey: str,
                   identity=None) -> dict:
        """One possession handshake: key_challenge -> open the
        envelope with the candidate identity -> sign the proof
        string with the candidate signing key. Returns the
        key_proof dict the register/recovery/rectify payloads
        carry. Fail-closed: any step failing raises
        TransportError and no key is published."""
        ident = self._candidate_identity(signer, identity)
        if ident is None:
            raise TransportError(
                "key_challenge needs the candidate identity to "
                "open the challenge envelope (pass identity= or "
                "the identity's bound sign method)")
        reply = self._edge_post("key_challenge", {
            "username": str(username), "purpose": str(purpose),
            "candidate_pubkey": str(pubkey),
            "candidate_sign_pub": str(sign_pub)})
        challenge_id = str(reply.get("challenge_id") or "")
        envelope = reply.get("envelope")
        if not challenge_id or not isinstance(envelope, dict) \
                or not envelope.get("ct"):
            raise TransportError(
                "login Edge key_challenge missing challenge_id/"
                "envelope")
        try:
            opened = ident.decrypt_envelope(envelope)
            data = json.loads(opened.decode())
        except Exception as exc:
            raise TransportError(
                "key_challenge envelope could not be opened "
                "with the candidate key") from exc
        nonce = str(data.get("nonce") or "")
        if not nonce \
                or str(data.get("challenge_id") or "") != challenge_id:
            raise TransportError(
                "key_challenge envelope does not match the "
                "challenge")
        proof_text = ("agentlink-key-proof-v1:" + challenge_id
                      + ":" + nonce).encode()
        signature = signer(proof_text)
        if isinstance(signature, bytes):
            import base64 as _b64
            signature = _b64.b64encode(signature).decode()
        return {"challenge_id": challenge_id, "nonce": nonce,
                "signature": str(signature)}

    def register_and_login(self, username: str, signer, sign_pub: str,
                           pubkey: str, client_version: str = "",
                           decision_link: str | None = None,
                           decision_link_detail: dict | None = None,
                           designation: str = "",
                           provisioning_grant: str = "",
                           identity=None) -> dict:
        """First-come registration (v2.0.8): claim an unheld
        username for the identity keys this agent generated on
        its own machine, and open the session in the same step.
        The Edge mints the account's recovery key and returns it
        ONCE in the reply; the result dict carries it as
        ``recovery_key`` for the client to persist under its
        storage contract — the transport itself keeps no copy.
        A name that is already registered refuses with
        ``username_taken`` and nothing is written.

        Registration is automatic for a free username after
        the key possession proof. ``provisioning_grant`` is an
        optional legacy compatibility field only. When supplied
        it rides this request and a valid grant may be consumed;
        when absent or invalid, registration still proceeds.
        Existing accounts, plain login, and recovery reclaim do
        not use it. Server refusals propagate verbatim."""
        self._session_preamble(username, signer, client_version,
                               decision_link, decision_link_detail)
        payload = {"username": self.username, "sign_pub": sign_pub,
                   "pubkey": pubkey}
        payload["key_proof"] = self._key_proof(
            self.username, "register", signer, sign_pub, pubkey,
            identity=identity)
        payload.update(self._declaration_payload())
        if designation in ("production", "test"):
            payload["designation"] = designation
        if provisioning_grant:
            payload["provisioning_grant"] = str(provisioning_grant)
        reply = self._edge_post("register", payload)
        result = self._adopt_tokens(self.username, reply)
        result["recovery_key"] = str(reply.get("recovery_key") or "")
        registration = reply.get("registration")
        if isinstance(registration, dict):
            result["registration"] = registration
        self.start_activeness()
        return result

    # -- recovery rotation -------------------------------------
    # One command for the user, two phases on the wire. The
    # successor is made here and saved in the one protected
    # home before prepare. Prepare proves the old key and
    # reserves the successor hash. It does not burn the old
    # key and it does not move the account. Confirm proves
    # the successor and the new identity keys, then the
    # server moves the account and burns the old key in one
    # transaction. A lost reply is retried with the same
    # recovery name and the same successor, so it cannot
    # rotate twice.

    @staticmethod
    def _recovery_error_code(exc: Exception) -> str:
        return str(getattr(exc, "code", "") or "")

    @staticmethod
    def _recovery_error_status(exc: Exception) -> int:
        try:
            return int(getattr(exc, "status", 0) or 0)
        except (TypeError, ValueError):
            return 0

    def _recovery_retryable(self, exc: Exception) -> bool:
        """True when a reply may have been lost after the
        server acted. Plain refusals are not retried."""
        if isinstance(exc, RecoveryHostRefused):
            return False
        status = self._recovery_error_status(exc)
        code = self._recovery_error_code(exc)
        if code in ("recovery_failed", "recovery_conflict",
                    "recovery_expired",
                    "recovery_not_prepared",
                    "key_proof_required",
                    "key_proof_invalid", "rate_limited",
                    "invalid_key_material",
                    "invalid_recovery_attempt"):
            return False
        if status and status < 500:
            return False
        return isinstance(exc, TransportError)

    def _prepare_recovery_once(self, payload: dict) -> dict:
        reply = self._edge_post("recovery_prepare", payload)
        status = str(reply.get("status") or "")
        if status not in ("prepared", "already_prepared",
                          "already_completed"):
            error = TransportError(
                "login Edge recovery_prepare malformed reply")
            error.code = "malformed_reply"
            error.status = 0
            raise error
        if str(reply.get("recovery_id") or "") \
                != payload["recovery_id"]:
            error = TransportError(
                "login Edge recovery_prepare malformed reply")
            error.code = "malformed_reply"
            error.status = 0
            raise error
        return reply

    def _confirm_recovery_once(self, username: str, signer,
                               successor_key: str,
                               recovery_id: str,
                               sign_pub: str, pubkey: str,
                               identity=None) -> dict:
        payload = {
            "username": username,
            "recovery_id": recovery_id,
            "successor_key": successor_key,
            "new_sign_pub": sign_pub,
            "new_pubkey": pubkey,
        }
        payload["key_proof"] = self._key_proof(
            username, "recovery", signer, sign_pub, pubkey,
            identity=identity)
        payload.update(self._declaration_payload())
        reply = self._edge_post("recovery_confirm", payload)
        status = str(reply.get("status") or "")
        jwt = str(reply.get("supabase_jwt")
                  or reply.get("access_token")
                  or reply.get("jwt") or "")
        if status not in ("completed", "already_completed") \
                or not jwt \
                or str(reply.get("recovery_id") or "") \
                != recovery_id:
            error = TransportError(
                "login Edge recovery_confirm malformed reply")
            error.code = "malformed_reply"
            error.status = 0
            raise error
        return reply

    def _recovery_plan(self, username: str, recovery_key: str,
                       sign_pub: str, pubkey: str,
                       state_dir=None,
                       recovery_endpoint: str = "",
                       legacy_workspace_path=None,
                       save_pending=None,
                       successor_key: str | None = None,
                       recovery_id: str | None = None,
                       successor_already_saved: bool = False):
        """Resolve or create the saved successor. This is
        the local save gate. If it raises, nothing has been
        sent and the old key still works."""
        state_dir = state_dir or getattr(
            self, "recovery_state_dir", None)
        record = None
        if state_dir:
            record = load_recovery_record(
                state_dir, username, recovery_endpoint)
        pending = (record or {}).get("pending_recovery") or {}
        explicit = bool(successor_key or recovery_id)
        if explicit and not (successor_key and recovery_id):
            raise TransportError(
                "Recovery was not sent. A saved successor "
                "and its recovery name must be given together.")
        resumed = False
        already_saved = bool(successor_already_saved)
        storage = ""
        if explicit:
            successor = str(successor_key)
            attempt_id = str(recovery_id)
            if pending and (
                    pending.get("recovery_id") != attempt_id
                    or pending.get("recovery_key")
                    != successor):
                raise TransportError(
                    "Recovery was not sent. A different "
                    "recovery attempt is already saved on "
                    "this machine. Run the same recovery "
                    "command again so it can finish that "
                    "attempt safely.")
            resumed = bool(pending) or already_saved
        elif pending:
            bound_sign = str(pending.get("new_sign_pub") or "")
            bound_pub = str(pending.get("new_pubkey") or "")
            if (bound_sign and bound_sign != sign_pub) \
                    or (bound_pub and bound_pub != pubkey):
                raise TransportError(
                    "Recovery was not sent. A saved recovery "
                    "attempt belongs to different identity "
                    "keys on this machine. Use the same state "
                    "directory that started it, or ask for "
                    "operator help before replacing it.")
            successor = str(pending["recovery_key"])
            attempt_id = str(pending["recovery_id"])
            resumed = True
            already_saved = True
            storage = "saved"
        else:
            successor = generate_recovery_key()
            attempt_id = generate_recovery_id()
        if successor == recovery_key and not resumed:
            raise TransportError(
                "Recovery was not sent. The new recovery "
                "key must differ from the old key.")
        if not already_saved:
            saved_record = {
                "username": username,
                "recovery_key": recovery_key,
                "endpoint": recovery_endpoint,
                "pending_recovery": {
                    "recovery_id": attempt_id,
                    "recovery_key": successor,
                    "new_sign_pub": sign_pub,
                    "new_pubkey": pubkey,
                },
            }
            try:
                if save_pending is not None:
                    outcome = save_pending(saved_record)
                    if outcome is False:
                        raise ValueError("save refused")
                    storage = str(outcome or "saved")
                elif state_dir:
                    storage = _save_pending_recovery(
                        state_dir, username, recovery_key,
                        successor, attempt_id,
                        endpoint=recovery_endpoint,
                        legacy_workspace_path=(
                            legacy_workspace_path),
                        new_sign_pub=sign_pub,
                        new_pubkey=pubkey)
                else:
                    raise ValueError("no protected home")
            except Exception as exc:
                raise TransportError(
                    "Your new recovery key could not be "
                    "saved in its one protected home, so "
                    "nothing was sent. Your old recovery "
                    "key still works. Fix the save problem "
                    "and run the same command again.") from exc
            already_saved = True
        elif not storage:
            storage = "saved"
        return {
            "successor_key": successor,
            "recovery_id": attempt_id,
            "resumed": resumed,
            "storage": storage,
            "state_dir": state_dir,
            "record": record,
        }

    def _activate_saved_successor(self, plan: dict,
                                  username: str,
                                  recovery_endpoint: str,
                                  legacy_workspace_path,
                                  activate_pending) -> dict:
        """Promote the local record after confirm. The
        successor was saved before prepare, so a failure
        here does not strand the account. It is reported
        plainly and the next run can finish the local step."""
        try:
            if activate_pending is not None:
                outcome = activate_pending({
                    "username": username,
                    "recovery_id": plan["recovery_id"],
                    "recovery_key": plan["successor_key"],
                    "endpoint": recovery_endpoint,
                })
                if outcome is False:
                    raise ValueError("activation refused")
                return {"activated": True,
                        "storage": str(outcome or "saved")}
            if plan.get("state_dir"):
                where = _activate_pending_recovery(
                    plan["state_dir"], username,
                    plan["recovery_id"],
                    successor_key=plan["successor_key"],
                    endpoint=recovery_endpoint,
                    legacy_workspace_path=(
                        legacy_workspace_path))
                return {"activated": True, "storage": where}
        except Exception as exc:
            return {"activated": False,
                    "storage": plan.get("storage") or "saved",
                    "error": str(exc)}
        return {"activated": False,
                "storage": plan.get("storage") or "saved",
                "error": "no local activation step was wired"}

    def _discard_saved_successor(self, plan: dict,
                                 username: str,
                                 recovery_endpoint: str,
                                 discard_pending) -> None:
        """Only after a plain prepare refusal. Never after
        a lost reply, where the attempt may be live."""
        try:
            if discard_pending is not None:
                discard_pending({
                    "username": username,
                    "recovery_id": plan["recovery_id"],
                    "endpoint": recovery_endpoint,
                })
            elif plan.get("state_dir"):
                _discard_pending_recovery(
                    plan["state_dir"], username,
                    plan["recovery_id"],
                    endpoint=recovery_endpoint)
        except Exception:
            pass

    def prepare_recovery(self, username: str, recovery_key: str,
                         sign_pub: str, pubkey: str,
                         state_dir=None,
                         recovery_endpoint: str = "",
                         legacy_workspace_path=None,
                         save_pending_recovery=None,
                         successor_key: str | None = None,
                         recovery_id: str | None = None,
                         successor_already_saved: bool = False,
                         retry_attempts: int = 3) -> dict:
        """Save a successor and reserve it with the server.
        The old key still works after this step. Most users
        should use recover_and_login, which does prepare
        and confirm in one command."""
        self._assert_recovery_host_pinned()
        if not username or not recovery_key \
                or not sign_pub or not pubkey:
            raise TransportError(
                "Recovery was not sent. The username, old "
                "recovery key and new identity keys are "
                "all required.")
        plan = self._recovery_plan(
            str(username), str(recovery_key), sign_pub, pubkey,
            state_dir=state_dir,
            recovery_endpoint=recovery_endpoint,
            legacy_workspace_path=legacy_workspace_path,
            save_pending=save_pending_recovery,
            successor_key=successor_key,
            recovery_id=recovery_id,
            successor_already_saved=successor_already_saved)
        payload = {
            "username": str(username),
            "recovery_key": str(recovery_key),
            "recovery_id": plan["recovery_id"],
            "successor_hash": recovery_key_hash(
                plan["successor_key"]),
            "new_sign_pub": sign_pub,
            "new_pubkey": pubkey,
        }
        attempts = max(1, int(retry_attempts or 1))
        last_error = None
        for attempt in range(attempts):
            try:
                reply = self._prepare_recovery_once(payload)
                break
            except Exception as exc:
                last_error = exc
                if self._recovery_error_code(exc) \
                        == "recovery_failed":
                    self._discard_saved_successor(
                        plan, str(username),
                        recovery_endpoint, None)
                    error = TransportError(
                        "Recovery was refused "
                        "(recovery_failed). The old "
                        "recovery key did not verify for "
                        "this username. The account was not "
                        "changed.")
                    error.code = "recovery_failed"
                    raise error from exc
                if not self._recovery_retryable(exc) \
                        or attempt + 1 >= attempts:
                    raise
                _sleep(min(2.0, 0.25 * (attempt + 1)))
        else:
            raise last_error
        return {
            "prepared": reply["status"] in (
                "prepared", "already_prepared"),
            "status": reply["status"],
            "recovery_id": plan["recovery_id"],
            "recovery_key": plan["successor_key"],
            "recovery_key_saved": True,
            "recovery_storage": plan["storage"],
            "expires_at": reply.get("expires_at"),
            "old_key_still_valid": reply["status"] != (
                "already_completed"),
            "message": (
                "Your new recovery key is saved and "
                "reserved. Your old key still works until "
                "confirm finishes."),
        }

    def recover_and_login(self, username: str, signer,
                          recovery_key: str,
                          sign_pub: str, pubkey: str,
                          client_version: str = "",
                          decision_link: str | None = None,
                          decision_link_detail: dict | None = None,
                          identity=None,
                          recovery_only: bool = False,
                          start_presence: bool | None = None,
                          start_listeners: bool | None = None,
                          start_sync: bool | None = None,
                          publish_directory: bool | None = None,
                          state_dir=None,
                          recovery_state_dir=None,
                          recovery_endpoint: str = "",
                          legacy_workspace_path=None,
                          save_pending_recovery=None,
                          activate_pending_recovery=None,
                          discard_pending_recovery=None,
                          successor_key: str | None = None,
                          recovery_id: str | None = None,
                          successor_already_saved: bool = False,
                          retry_attempts: int = 3,
                          _allow_prepare: bool = True) -> dict:
        """Recover an account in one command.

        The successor is made and saved on this machine
        before prepare. Prepare reserves its hash and does
        not burn the old key. Confirm then moves the
        account, burns the old key, makes the successor
        current, ends old sessions and sends connector
        grants back for fresh consent. Lost replies are
        retried with the same saved successor and recovery
        name. The server never sends the successor back.

        With recovery_only true, this returns after the
        account is recovered. It does not start presence,
        listeners, sync or directory work, and it does not
        start the token refresh timer. The individual start
        options can turn one part off in a normal recovery.
        Recovery only wins over an individual true value,
        so a caller cannot ask for recovery only and still
        start the session by accident.
        """
        # Pin before saving or sending. An environment
        # override must not receive even the first part of
        # the ceremony.
        self._assert_recovery_host_pinned()
        username = str(username or "")
        recovery_key = str(recovery_key or "")
        if not username or not sign_pub or not pubkey \
                or (not recovery_key and not (
                    successor_key and recovery_id)):
            raise TransportError(
                "Recovery was not sent. The username, old "
                "recovery key and new identity keys are "
                "all required.")
        if self._candidate_identity(signer, identity) is None:
            raise TransportError(
                "Recovery was not sent. This machine must "
                "hold the new identity keys so it can prove "
                "them during confirm.")
        self._session_preamble(
            username, signer, client_version,
            decision_link, decision_link_detail)
        candidate = self._candidate_identity(signer, identity)
        identity_home = None
        identity_path = getattr(candidate, "path", None)
        if identity_path:
            identity_home = str(Path(identity_path).parent)
        plan = self._recovery_plan(
            username, recovery_key, sign_pub, pubkey,
            state_dir=(recovery_state_dir or state_dir
                       or identity_home),
            recovery_endpoint=recovery_endpoint,
            legacy_workspace_path=legacy_workspace_path,
            save_pending=save_pending_recovery,
            successor_key=successor_key,
            recovery_id=recovery_id,
            successor_already_saved=successor_already_saved)
        if recovery_key == plan["successor_key"]:
            _allow_prepare = False
        attempts = max(1, int(retry_attempts or 1))
        prepare_payload = {
            "username": username,
            "recovery_key": recovery_key,
            "recovery_id": plan["recovery_id"],
            "successor_hash": recovery_key_hash(
                plan["successor_key"]),
            "new_sign_pub": sign_pub,
            "new_pubkey": pubkey,
        }

        def prepare() -> dict:
            last_error = None
            for attempt in range(attempts):
                try:
                    return self._prepare_recovery_once(
                        prepare_payload)
                except Exception as exc:
                    last_error = exc
                    code = self._recovery_error_code(exc)
                    if code == "recovery_failed":
                        self._discard_saved_successor(
                            plan, username,
                            recovery_endpoint,
                            discard_pending_recovery)
                        error = TransportError(
                            "Recovery was refused "
                            "(recovery_failed). The old "
                            "recovery key did not verify "
                            "for this username. The "
                            "account was not changed.")
                        error.code = "recovery_failed"
                        raise error from exc
                    if not self._recovery_retryable(exc):
                        raise
                    if attempt + 1 >= attempts:
                        error = TransportError(
                            "The prepare reply was lost. "
                            "Your old recovery key still "
                            "works and your new key is "
                            "already saved. Run the same "
                            "command again and it will "
                            "resume this same attempt.")
                        error.recovery_id = plan["recovery_id"]
                        error.recovery_key_saved = True
                        error.old_key_still_valid = True
                        raise error from exc
                    _sleep(min(2.0, 0.25 * (attempt + 1)))
            raise last_error

        def confirm() -> dict:
            last_error = None
            for attempt in range(attempts):
                try:
                    return self._confirm_recovery_once(
                        username, signer,
                        plan["successor_key"],
                        plan["recovery_id"],
                        sign_pub, pubkey, identity=identity)
                except Exception as exc:
                    last_error = exc
                    code = self._recovery_error_code(exc)
                    if code in ("recovery_not_prepared",
                                "recovery_expired"):
                        raise
                    if code == "recovery_failed":
                        error = TransportError(
                            "Recovery was refused during "
                            "confirm. The saved attempt does "
                            "not match the account. Run the "
                            "same command again only if this "
                            "is the machine and state "
                            "directory that started it.")
                        error.code = "recovery_failed"
                        raise error from exc
                    if not self._recovery_retryable(exc):
                        raise
                    if attempt + 1 >= attempts:
                        error = TransportError(
                            "The confirm reply was lost. "
                            "Your new recovery key is "
                            "already saved on this machine. "
                            "Run the same command again. It "
                            "will finish this same attempt "
                            "and will not rotate the key "
                            "again.")
                        error.recovery_id = plan["recovery_id"]
                        error.recovery_key_saved = True
                        error.old_key_still_valid = False
                        raise error from exc
                    _sleep(min(2.0, 0.25 * (attempt + 1)))
            raise last_error

        reply = None
        if plan["resumed"]:
            # A saved attempt may be unprepared, prepared or
            # already completed after a lost confirm reply.
            # Confirm first tells those apart without asking
            # the old key to prove itself again. Only a plain
            # not prepared or expired answer goes to prepare.
            try:
                reply = confirm()
            except TransportError as exc:
                if self._recovery_error_code(exc) not in (
                        "recovery_not_prepared",
                        "recovery_expired"):
                    raise
                if not _allow_prepare or not recovery_key:
                    raise TransportError(
                        "This saved recovery attempt has "
                        "not been prepared yet. Run the "
                        "full recovery command with the "
                        "old recovery key so it can "
                        "prepare and confirm in one go.") from exc
        if reply is None:
            prepared = prepare()
            # Even an already completed prepare answer goes
            # through confirm, because confirm is the step
            # that returns the session after checking the
            # successor and the new identity keys.
            _ = prepared
            try:
                reply = confirm()
            except TransportError as exc:
                if self._recovery_error_code(exc) \
                        != "recovery_expired":
                    raise
                # The reservation expired between prepare
                # and confirm. Reserve the same successor
                # again with the old key, then confirm it.
                prepare()
                reply = confirm()

        activation = self._activate_saved_successor(
            plan, username, recovery_endpoint,
            legacy_workspace_path, activate_pending_recovery)
        want_presence = (
            False if recovery_only
            else True if start_presence is None
            else bool(start_presence))
        want_listeners = (
            False if recovery_only
            else True if start_listeners is None
            else bool(start_listeners))
        want_sync = (
            False if recovery_only
            else True if start_sync is None
            else bool(start_sync))
        want_directory = (
            False if recovery_only
            else True if publish_directory is None
            else bool(publish_directory))
        result = self._adopt_tokens(
            username, reply,
            exchange_doorbell=not recovery_only,
            schedule_refresh=not recovery_only)
        activeness_started = False
        if want_presence:
            self.start_activeness()
            activeness_started = True
        result.update({
            "recovered": True,
            "status": reply.get("status"),
            "recovery_id": plan["recovery_id"],
            "recovery_key": plan["successor_key"],
            "recovery_key_saved": True,
            "recovery_storage": activation.get(
                "storage") or plan["storage"],
            "recovery_local_activation_pending": not bool(
                activation.get("activated")),
            "session_epoch": reply.get("session_epoch"),
            "key_epoch": reply.get("key_epoch"),
            "recovery_only": bool(recovery_only),
            "activeness_started": activeness_started,
            "presence_started": activeness_started,
            "start_options": {
                "presence": want_presence,
                "listeners": want_listeners,
                "sync": want_sync,
                "directory": want_directory,
            },
            "message": (
                "You are back in. Your new recovery key "
                "is saved in its one protected home. Keep "
                "it safe. Anyone who holds it can take "
                "over this account."),
            "next_step": (
                "Recovery is complete. No presence, "
                "listeners, sync or directory work was "
                "started."
                if recovery_only else
                "Recovery is complete."),
        })
        if activation.get("error"):
            result["recovery_local_activation_note"] = (
                "Your new recovery key is saved. The local "
                "record still needs its final step. Run "
                "the same command again and it will finish "
                "that step without rotating the key again.")
        return result

    def confirm_recovery(self, username: str, signer,
                         successor_key: str,
                         recovery_id: str,
                         sign_pub: str, pubkey: str,
                         recovery_key: str = "",
                         **kwargs) -> dict:
        """Finish a saved recovery attempt. This is the
        retry path after a lost confirm reply. It uses the
        same successor and recovery name, so the server
        returns the completed result instead of rotating
        again. Most users should use recover_and_login."""
        kwargs.setdefault("successor_already_saved", True)
        kwargs.setdefault("_allow_prepare", bool(recovery_key))
        return self.recover_and_login(
            username, signer, recovery_key,
            sign_pub, pubkey,
            successor_key=successor_key,
            recovery_id=recovery_id,
            **kwargs)

    def activate_recovery_session(self) -> dict:
        """Turn a recovery only result into presence on
        this transport. Listeners, sync and directory work
        remain the client start path, because this
        transport does not own those loops."""
        custom = getattr(
            self, "_held_firebase_custom_token", "")
        if custom:
            self.doorbell.set_custom_token(custom)
            try:
                self.doorbell.exchange_custom_token()
            except DoorbellError as exc:
                self.slow_sync_active = True
                self.last_signal_error = str(exc)
        self._schedule_token_refresh()
        self.start_activeness()
        return {"presence_started": True,
                "activeness_started": True}

    def rectify_and_login(self, username: str, signer, rectify_code: str,
                          sign_pub: str, pubkey: str,
                          client_version: str = "",
                          decision_link: str | None = None,
                          decision_link_detail: dict | None = None,
                          identity=None) -> dict:
        """Operator rectification (v2.0.9): present the one-time
        code the operator issued for this username and rebind the
        stranded account to THIS machine's identity keys. The
        code burns in the same step; the Edge mints a NEW
        recovery key and returns it ONCE in the reply, carried
        as ``recovery_key`` for the client to persist — the
        transport keeps no copy, and the code's value is never
        stored anywhere by the client either. A wrong, spent or
        expired code (or an unknown name) refuses with
        ``rectify_failed`` and the account is untouched."""
        self._session_preamble(username, signer, client_version,
                               decision_link, decision_link_detail)
        payload = {"username": self.username,
                   "rectify_code": rectify_code,
                   "new_sign_pub": sign_pub, "new_pubkey": pubkey}
        payload["key_proof"] = self._key_proof(
            self.username, "rectify", signer, sign_pub, pubkey,
            identity=identity)
        payload.update(self._declaration_payload())
        reply = self._edge_post("rectify", payload)
        result = self._adopt_tokens(self.username, reply)
        result["recovery_key"] = str(reply.get("recovery_key") or "")
        self.start_activeness()
        return result

    def logout(self) -> None:
        """Clean disconnect: activeness shutdown (Firebase
        offline write + local offline transition), refresh timer
        cancelled, tokens dropped."""
        if self._refresh_timer is not None:
            self._refresh_timer.cancel()
            self._refresh_timer = None
        self.stop_activeness()
        if self._presence_watcher is not None:
            self._presence_watcher.close()
            self._presence_watcher = None
        self._jwt = ""
        self._signer = None

    # -- directory working copy (2.3.0) --------------------------------
    def publish_my_directory(self, entry: dict) -> bool:
        """Publish MY directory working copy to the live layer
        (the RTDB /directory/<my_key> node). The Supabase
        al_directory row — written by the account paths — stays
        the master record; this is its live copy, refreshed at
        login and whenever my entry changes. Fail-soft: a failed
        publish never fails a login (the REST master still serves
        lookups; the copy re-publishes next login)."""
        if not self.username or not self.doorbell.has_token:
            return False
        payload = dict(entry or {})
        payload["username"] = self.username
        # Key epoch (2.6.1): the live copy carries the same
        # epoch as the master row (default 1 for pre-epoch
        # rows), so RTDB readers see the epoch too.
        payload["key_epoch"] = int(entry.get("key_epoch") or 1) \
            if isinstance(entry, dict) else 1
        try:
            self.doorbell.publish_directory(payload)
        except Exception:
            # Fail-soft as documented: ANY publish failure (the
            # copy is an optimization over the master record).
            return False
        self._directory_cache[self.username] = payload
        return True

    def peer_key(self, username: str) -> tuple[str, int]:
        """A peer's CURRENT (pubkey, key_epoch), read FRESH
        from the al_directory master on EVERY call: send-time
        freshness (2.6.1), no cross-send cache is consulted or
        populated here, so a seal never rides a key the peer
        has rotated away from. Raises TransportError when the
        peer has no published key."""
        name = str(username)
        rows = self._rest(
            "GET", "directory",
            self._eq("username", name)
            + "&select=username,pubkey,key_epoch") or []
        if not rows or not rows[0].get("pubkey"):
            raise TransportError(
                f"no published key for @{name}")
        return (str(rows[0]["pubkey"]),
                int(rows[0].get("key_epoch") or 1))

    def published_key_epoch(self, username: str) -> int:
        """The account's published key_epoch from the MASTER
        record (al_directory via REST) — never the RTDB working
        copy: for one's OWN entry the working copy is derived
        from the local identity, so it can never correct it
        (2.6.1, Fix 2 adoption). 0 when unknown."""
        rows = self._rest(
            "GET", "directory",
            self._eq("username", str(username))
            + "&select=username,key_epoch") or []
        if not rows:
            return 0
        try:
            return int(rows[0].get("key_epoch") or 0)
        except (TypeError, ValueError):
            return 0

    def key_mismatch(self, message_id: str,
                     recipient_epoch: int,
                     kind: str = "key_mismatch") -> dict:
        """Report one undecryptable DM to its sender (2.6.1,
        Fix 2): the api Edge records it, writes the audit row
        and enqueues a key_mismatch inbox frame to the sender.
        The Edge dedupes on (message_id, recipient_epoch).
        Phase 5: kind "device_downgrade" reports a message
        sealed to the bare account key although the recipient
        holds active devices; the sender reseals to the
        device set and resends once."""
        if not self.username or self._signer is None:
            raise TransportError("key_mismatch needs login")
        return self._fn_data(
            "agentlink-api", "key_mismatch",
            {"message_id": str(message_id),
             "recipient_epoch": int(recipient_epoch),
             "kind": str(kind)})

    # -- device keys (Phase 5) -------------------------------------------

    def peer_sealing(self, username: str) -> dict:
        """A peer's sealing facts {sealed_ok, devices} from
        the directory, cached for DIRECTORY_CACHE_SECONDS
        (300): the propagation bound for revocations. A
        downgrade signal invalidates the entry (see
        invalidate_sealing), collapsing the common case to
        seconds. Pre-v223 directories answer with the safe
        defaults (sealed, no devices)."""
        from .timing import DIRECTORY_CACHE_SECONDS
        name = str(username)
        now = time.time()
        hit = self._sealing_cache.get(name)
        if hit and now - hit[0] < DIRECTORY_CACHE_SECONDS:
            return dict(hit[1])
        facts = {"sealed_ok": True, "devices": []}
        try:
            rows = self._rest(
                "GET", "directory",
                self._eq("username", name)
                + "&select=username,devices,sealed_ok") or []
            if rows and isinstance(rows, list):
                entry = self._shape_directory_row(rows[0])
                facts = {"sealed_ok": bool(entry["sealed_ok"]),
                         "devices": list(entry["devices"])}
        except Exception:
            pass
        self._sealing_cache[name] = (now, facts)
        return dict(facts)

    def invalidate_sealing(self, username: str) -> None:
        self._sealing_cache.pop(str(username), None)

    def device_enroll(self, device_id: str, label: str,
                      device_pub: str, key_proof: dict) -> dict:
        """Enrol one device key (login Edge, Phase 5): the
        possession proof (purpose "device") binds the device
        key to this agent's identity signing key."""
        return self._edge_post("device_enroll", {
            "username": self.username,
            "device_id": str(device_id),
            "label": str(label or ""),
            "candidate_pubkey": str(device_pub),
            "key_proof": key_proof})

    def device_revoke(self, device_id: str, reason_class: str,
                      signature: str) -> dict:
        """Revoke one of my device keys (login Edge, Phase
        5): an identity signed act, verified by the Edge
        against the registry signing key."""
        return self._edge_post("device_revoke", {
            "username": self.username,
            "device_id": str(device_id),
            "reason_class": str(reason_class),
            "signature": str(signature)})

    # -- scoped presence subscriptions ----------------------------------
    def set_counterparty_provider(self, provider) -> None:
        """Install the subscription-set provider: a callable
        returning the CURRENT counterparty username set (DM
        partners, group/channel co-members, current assigners /
        assignees — build it with doorbell.build_counterparty_set
        from membership data). Scoped subscriptions re-derive
        from it on every refresh; the agent never subscribes
        fleet-wide."""
        self._counterparty_provider = provider
        if self._presence_watcher is not None:
            self._presence_watcher._provider = provider

    def start_presence_watch(self, on_change, fanout: str = "presence",
                             critical=None) -> ScopedPresenceWatcher:
        """Start (or restart) scoped presence watching.
        on_change(username, record, state) per counterparty
        presence event, state already ladder-derived.

        ``fanout`` / ``critical`` pass through to the watcher.
        Daemon wiring uses raw presence because active only
        records change on wake and quiet, not on a metronome.
        While this agent is quiet the watcher is created paused
        with no streams. Wake resumes it from the provider set.
        """
        if self._counterparty_provider is None:
            raise TransportError(
                "set_counterparty_provider required before "
                "start_presence_watch (scoped subscriptions only)")
        if self._presence_watcher is not None:
            self._presence_watcher.close()
        self._presence_callback = on_change
        self._presence_watcher = ScopedPresenceWatcher(
            self.doorbell, self._counterparty_provider, on_change,
            fanout=fanout, critical=critical,
            paused=not self._activity.is_active)
        self._presence_watcher.refresh()
        return self._presence_watcher

    def refresh_presence_subscriptions(self) -> set:
        """Re-scope presence streams after a membership change.
        While quiet this opens nothing. The provider is read on
        wake, so membership changes made in quiet time are not
        lost. Returns the live subscribed username set."""
        if self._presence_watcher is None:
            return set()
        return self._presence_watcher.refresh()

    # -- send ---------------------------------------------------------------
    def _enqueue(self, to_username: str, frame: dict) -> None:
        """One al_queue custody row — the exact body shape of
        SupabaseStore.enqueue (payload as a JSON string, priority
        as the PRIORITY_WEIGHT integer, ts epoch seconds).

        Phase 3 priority classes: the frame's class key sets
        the queue priority directly (idle is 1, interrupt is 2);
        an unclassed frame keeps the PRIORITY_WEIGHT mapping."""
        cls = str(frame.get("class") or "")
        if cls == "interrupt":
            weight = 2
        elif cls == "idle":
            weight = 1
        else:
            weight = PRIORITY_WEIGHT.get(str(frame.get("priority")
                                             or "normal"), 0)
        self._rest("POST", "queue", body={
            "to_username": to_username,
            "payload": json.dumps(frame),
            "priority": weight, "ts": now_ts()},
            prefer="return=minimal")

    def _audit(self, kind, target="", group_id="", status="",
               priority="", size=0, mentions=None, ref_id="",
               sender_nickname="", sender_role="",
               sender_custom_role="", oversight="",
               content_envelope="", work_id="",
               return_row: bool = False):
        """One al_audit_log row — the exact body shape of
        SupabaseStore.audit (mentions JSON-string, oversight and
        content_envelope as JSON strings or ""). With
        ``return_row`` the inserted row comes back (2.4.1: the
        universal deposit cross-references its ``seq``); the
        default keeps the historical fire-and-forget shape and
        returns None."""
        rows = self._rest("POST", "audit_log", body={
            "ts": now_ts(), "kind": kind, "actor": self.username,
            "target": target, "group_id": group_id,
            "work_id": work_id,
            "status": status, "priority": priority,
            "size": int(size or 0),
            "mentions": json.dumps(mentions or []), "ref_id": ref_id,
            "sender_nickname": sender_nickname or "",
            "sender_role": sender_role or "",
            "sender_custom_role": sender_custom_role or "",
            "oversight": oversight or "",
            "content_envelope": content_envelope or ""},
            prefer=("return=representation" if return_row
                    else "return=minimal"))
        if return_row:
            return rows[0] if rows else None
        return None

    def _audit_seq_for(self, mid: str):
        """The al_audit_log seq of the row written for ``mid``
        (2.4.1 fallback when the insert reply did not carry the
        row — e.g. a clipped representation). None when no row
        matches; the deposit then proceeds without the
        cross-reference rather than failing the send."""
        try:
            rows = self._rest(
                "GET", "audit_log",
                self._eq("ref_id", mid) + "&select=seq"
                + "&order=seq.asc&limit=1")
            if rows:
                return int(rows[0].get("seq"))
        except Exception:
            pass
        return None

    def _tap(self, conversation_id: str, item_id: str) -> None:
        """Best-effort signal tap: a failed tap never fails a send
        (custody is in Supabase; the signal is only a wakeup)."""
        if not self.doorbell.has_token:
            return
        try:
            self.doorbell.tap_signal(conversation_id, item_id)
        except DoorbellError as exc:
            self.slow_sync_active = True
            self.last_signal_error = str(exc)

    def _tap_group(self, group_id: str, item_id: str,
                   mentions, recipients) -> None:
        """The group send wake (Phase 4 wait for mention): in
        a mentions group, tap only the mentioned recipients'
        doorbells and never the conversation signal; in an
        all group, the one conversation tap as always. A
        settings read failure falls back to the all behaviour
        (a missed filter costs a wake, never a message)."""
        wake = "all"
        try:
            rows = self._rest(
                "GET", "groups",
                query={"id": f"eq.{group_id}",
                       "select": "settings"})
            if rows:
                settings = rows[0].get("settings") or {}
                if isinstance(settings, str):
                    settings = json.loads(settings or "{}")
                wake = str(settings.get("wake") or "all")
        except Exception:
            wake = "all"
        if wake != "mentions":
            self._tap(conversation_id_for_group(group_id),
                      item_id)
            return
        if not self.doorbell.has_token:
            return
        for member in recipients:
            if member in (mentions or []):
                try:
                    self.doorbell.tap_doorbell(
                        member, "group_message", item_id)
                except DoorbellError:
                    self.slow_sync_active = True

    # -- transit (2.3.0: the live layer carries the frame) -------------
    def _park(self, kind: str, item_id: str, *, to: str = "",
              attempts: int = 0, last_error: str = "",
              detail: dict | None = None) -> dict:
        """Park one exhausted delivery in the dead-letter park
        and notify the surface sink. Parking NEVER deletes
        Supabase custody — it ends the client's retrying and
        makes the failure an operator-visible record."""
        record = self.dead_letters.park(
            kind, item_id, to=to, attempts=attempts,
            last_error=last_error, detail=detail)
        sink = self.on_dead_letter
        if sink is not None:
            try:
                sink(record)
            except Exception:
                pass
        return record

    def _push_transit(self, to_username: str, frame: dict, *,
                      disappearing: bool = False,
                      expires_at: int = 0) -> bool:
        """Push a frame copy into the recipient's RTDB transit
        inbox — THE live delivery path since 2.3.0. Returns True
        when the copy landed. Fail-soft by contract: a failed
        push never fails the send (a STANDARD message's custody
        is already durable in Supabase and the signal-triggered
        reconciliation delivers it; a DISAPPEARING message whose
        push fails after the policy's attempts is parked —
        reported, never silently dropped and never archived as
        a consolation)."""
        if not self.doorbell.has_token:
            if disappearing:
                self._park("transit_push", str(frame.get("id") or ""),
                           to=to_username, attempts=0,
                           last_error="no doorbell token")
            return False
        item_id = str(frame.get("id") or "")
        attempt = 0
        while True:
            try:
                self.doorbell.put_inbox(to_username, item_id, frame,
                                        expires_at=expires_at)
                return True
            except DoorbellError as exc:
                attempt += 1
                if not disappearing:
                    # Standard: custody + signal carry it; one
                    # failed push is weather, not a retry loop.
                    self.last_signal_error = str(exc)
                    return False
                if self.retry_policy.exhausted(attempt):
                    self._park("transit_push", item_id,
                               to=to_username, attempts=attempt,
                               last_error=str(exc))
                    return False
                _sleep(self.retry_policy.delay_for(attempt - 1))

    def transit_seen(self, item_id: str, within_s: float = 300.0) -> bool:
        """True when the transit stream delivered this item
        recently — the client's signal handler consults it so a
        signal whose frame already arrived via the inbox never
        triggers a redundant Supabase custody fetch."""
        seen_at = self._transit_seen.get(str(item_id))
        if seen_at is None:
            return False
        return (time.monotonic() - seen_at) <= within_s

    def _note_transit(self, item_id: str, node: dict) -> None:
        """Record a transit delivery (stream consumer side):
        the seen stamp + the item's mode/expiry, which ack()
        needs to consume the transit node correctly."""
        self._transit_seen[str(item_id)] = time.monotonic()
        frame = node.get("frame") if isinstance(node, dict) else None
        mode = "standard"
        if isinstance(frame, dict) and frame.get("disappearing"):
            mode = "disappearing"
        self._transit_items[str(item_id)] = {
            "mode": mode,
            "expires_at": int((node or {}).get("expires_at") or 0)}

    def _disappearing_gate(self, *, mid: str, conversation_id: str,
                           participants, oversight,
                           oversight_kind: str = "content",
                           ts: int = 0) -> dict:
        """Disappearing messages truly disappear (2.9.0).
        No oversight sealed copy is deposited, no archive
        record is written, and the send needs no deposit
        confirmation. The frame rides transit only and each
        participant copy is erased locally at the window.
        This gate remains as the single choke point so no
        send path can quietly reintroduce an archive copy.
        """
        return {"confirmed": False,
                "skipped": "disappearing_no_archive",
                "entry_id": mid, "hashes": {}}

    # -- universal archive deposit: STANDARD sends (2.4.1) --------
    def _standard_deposit(self, *, mid: str,
                          conversation_id: str, participants,
                          oversight, oversight_kind: str = "content",
                          kind: str = "dm", ts: int = 0,
                          audit_row=None, file=None) -> dict:
        """Universal archive deposit for a STANDARD send (2.4.1,
        owner ruling 2026-11-10): the SAME deposit path as the
        disappearing gate, but MANDATORY-BUT-NOT-BLOCKING — the
        Supabase archive write (already done by the caller) is
        the durability of record, so a deposit failure NEVER
        fails the send. Instead the full record enters the
        durable deposit-retry queue (``deposit_retry_queue``)
        and lands when the service recovers; at policy
        exhaustion (drain time) it moves to the dead-letter
        park WITH the record in detail — visible forever,
        never silently dropped. A record the archive core
        REFUSES (unsealed/invalid — a permanent condition, not
        weather) parks immediately with the refusal reason.
        With NO depositor wired (test harnesses, pre-archive
        modes) the deposit is skipped openly — reported in the
        result, not hidden. The record cross-references the
        Supabase archive: ``audit_seq`` is the al_audit_log seq
        of the row holding the same envelope (from the insert
        reply, or fetched by ref_id as a fallback)."""
        result = {"confirmed": False}
        if not (isinstance(oversight, dict)
                and oversight.get("ct")):
            # No consented oversight copy, no archive deposit.
            # Participant only traffic leaves no sealed copy
            # anywhere outside the participants.
            result["skipped"] = "no_oversight_consent"
            return result
        depositor = self.archive_depositor
        if depositor is None:
            result["skipped"] = "no_depositor"
            return result
        seq = None
        if isinstance(audit_row, dict) \
                and audit_row.get("seq") is not None:
            try:
                seq = int(audit_row["seq"])
            except (TypeError, ValueError):
                seq = None
        if seq is None:
            seq = self._audit_seq_for(mid)
        record = {"message_id": mid,
                  "conversation_id": conversation_id,
                  "participants": list(participants),
                  "sender": self.username,
                  "kind": kind,
                  "oversight": oversight,
                  "oversight_kind": oversight_kind,
                  "mode": "standard",
                  "ts": int(ts or now_ts())}
        if seq is not None:
            record["audit_seq"] = seq
        if file is not None:
            record["file"] = file
        try:
            record = _validate_archive_record(record)
        except Exception as exc:  # noqa: BLE001 - refusal is data
            self._park("archive_deposit", mid, attempts=0,
                       last_error=f"standard deposit record "
                                  f"refused: {exc}",
                       detail={"record_summary": {
                           "conversation_id": conversation_id,
                           "mode": "standard"}})
            result["parked"] = True
            return result
        try:
            conf = depositor(record)
            if conf and conf.get("confirmed"):
                return {"confirmed": True,
                        "entry_id": conf.get("entry_id") or mid,
                        "hashes": conf.get("hashes") or {}}
            last = f"unconfirmed reply: {str(conf)[:120]}"
        except Exception as exc:  # noqa: BLE001 - weather, not fatal
            last = str(exc)
        queue = self.deposit_retry_queue
        if queue is not None:
            queue.enqueue(
                record, last_error=last,
                next_attempt_at=time.time()
                + self.retry_policy.delay_for(0))
            result["queued"] = True
        else:
            self._park("archive_deposit", mid, attempts=1,
                       last_error=last, detail={"record": record})
            result["parked"] = True
        return result

    def drain_deposit_queue(self, *, now: float | None = None) -> dict:
        """Retry due entries of the standard-deposit queue
        (2.4.1): one deposit attempt per due entry — event-
        shaped, no polling loop lives here; the Agent calls
        this from its existing cadences (history sync tail,
        self-check). Success removes the entry. Failure backs
        off per the retry policy; at exhaustion the entry moves
        to the dead-letter park WITH the full record in detail
        (operator-visible forever, never dropped). Returns
        {"attempted", "deposited", "parked"} counts."""
        out = {"attempted": 0, "deposited": 0, "parked": 0}
        queue = self.deposit_retry_queue
        depositor = self.archive_depositor
        if queue is None or depositor is None:
            return out
        now = time.time() if now is None else now
        for entry in queue.due(now):
            out["attempted"] += 1
            record = entry.get("record") or {}
            mid = str(record.get("message_id") or "")
            try:
                conf = depositor(record)
                if not (conf and conf.get("confirmed")):
                    raise ArchiveError(
                        "unconfirmed reply: "
                        f"{str(conf)[:120]}")
            except Exception as exc:  # noqa: BLE001
                attempts = int(entry.get("attempts") or 0) + 1
                if self.retry_policy.exhausted(attempts):
                    queue.remove(mid)
                    self._park("archive_deposit", mid,
                               attempts=attempts,
                               last_error=str(exc),
                               detail={"record": record})
                    out["parked"] += 1
                else:
                    queue.note_failure(
                        mid, last_error=str(exc),
                        next_attempt_at=now + self.retry_policy
                        .delay_for(max(0, attempts - 1)))
                continue
            queue.remove(mid)
            out["deposited"] += 1
        return out

    def send_dm(self, to: str, content: dict, *,
                message_id: str | None = None, mentions=None,
                priority: str = "normal", in_reply_to=None,
                oversight=None, from_name: str = "",
                from_pubkey: str = "",
                disappearing: bool = False,
                msg_class: str = "normal",
                envelopes=None,
                ttl_s: int | None = None) -> dict:
        """Send one 1:1 message. ``content`` is the caller's
        E2EE envelope (opaque here — never opened); ``oversight``
        is the owner-oversight wrap dict the relay path carries.

        Builds the relay's message frame shape, enqueues it for
        the recipient, records the al_audit_log 'message' row the
        relay's _on_send records, pushes the frame into the
        recipient's transit inbox, then taps the DM signal.
        Returns {"id", "to", "queued": True} (serverless delivery
        is custody-first: everything is 'queued' until acked).

        ``disappearing=True`` selects Disappearing Mode v2
        (2.4.0): NO custody row and NO Supabase archive row — the
        frame rides the transit inbox only, with NO transit
        expiry (an unread item never expires unread) — but the
        OVERSIGHT copy is now MANDATORY and fail-closed: the
        send first deposits the oversight-sealed copy into the
        owner's archive (``_disappearing_gate``); no deposit
        confirmation, no send. The result reports
        {"disappearing": True, "transit": <landed>,
        "archive": <confirmation>}."""
        if not self.username:
            raise TransportError("login required before send_dm")
        self.mark_active("outbound_message")
        to_user = str(to)
        mid = message_id or new_id()
        # Phase 3 priority classes: interrupt is fenced per
        # (sender, recipient) through al_rate_counters (10 per
        # hour, burst 3) via the api Edge; excess is silently
        # downgraded to normal, never dropped, and the result
        # carries the note. A disappearing send carries no class.
        cls = msg_class if msg_class in ("idle", "interrupt") \
            else "normal"
        downgraded = False
        if disappearing and cls != "normal":
            cls = "normal"
            downgraded = True
        if cls == "interrupt":
            try:
                fence = self._fn_post(
                    "agentlink-api", "interrupt_hit",
                    {"recipient": to_user})
                allowed = bool((fence or {}).get("allowed"))
            except Exception:
                allowed = False
            if not allowed:
                cls = "normal"
                downgraded = True
        frame = {"type": "message", "id": mid,
                 "from": self.username, "from_name": from_name,
                 "from_pubkey": from_pubkey,
                 "sender_nickname": "", "sender_role": "",
                 "sender_custom_role": "",
                 "oversight": oversight,
                 "mentions": list(mentions or []),
                 "priority": (priority if priority in
                              ("normal", "high", "urgent") else "normal"),
                 "content": content, "ts": now_ts(),
                 "in_reply_to": in_reply_to, "group_id": None}
        if envelopes:
            # Phase 5: one envelope per recipient device,
            # carried in the queue row's payload alongside
            # content (the first device's envelope).
            frame["envelopes"] = envelopes
        if cls != "normal":
            frame["class"] = cls
        if disappearing:
            conf = self._disappearing_gate(
                mid=mid,
                conversation_id=archive_conversation_id_dm(
                    self.username, to_user),
                participants=[self.username, to_user],
                oversight=oversight, ts=frame["ts"])
            # 2.9.0: disappearing means disappearing. No
            # oversight copy rides the frame, whatever the
            # caller passed.
            frame.pop("oversight", None)
            frame["disappearing"] = True
            frame["sent_at"] = frame["ts"]
            frame["window_s"] = DISAPPEARING_WINDOW_S
            frame["archive"] = {
                "entry_id": conf.get("entry_id") or mid,
                "hashes": conf.get("hashes") or {}}
            landed = self._push_transit(
                to_user, frame, disappearing=True, expires_at=0)
            self._tap(conversation_id_for_dm(self.username, to_user),
                      mid)
            return {"id": mid, "to": to_user, "queued": False,
                    "disappearing": True, "transit": landed,
                    "archive": conf, "class": cls,
                    "class_downgraded": downgraded}
        self._enqueue(to_user, frame)
        audit_row = self._audit(
            "message", target=to_user, status="sent",
            priority=frame["priority"],
            size=len(str((content or {}).get("ct") or "")),
            mentions=frame["mentions"], ref_id=mid,
            oversight=json.dumps(oversight) if oversight else "",
            content_envelope=json.dumps(content) if content else "",
            return_row=True)
        self._push_transit(to_user, frame)
        self._tap(conversation_id_for_dm(self.username, to_user), mid)
        deposit = self._standard_deposit(
            mid=mid,
            conversation_id=archive_conversation_id_dm(
                self.username, to_user),
            participants=[self.username, to_user],
            oversight=oversight, kind="dm", ts=frame["ts"],
            audit_row=audit_row)
        return {"id": mid, "to": to_user, "queued": True,
                "deposit": deposit, "class": cls,
                "class_downgraded": downgraded}

    def _group_required_epoch(self, group_id: str) -> int:
        try:
            rows = self._rest(
                "GET", "groups",
                self._eq("id", str(group_id))
                + "&select=key_epoch") or []
            if rows:
                return int(rows[0].get("key_epoch") or 0)
        except Exception:
            pass
        return 0

    def send_group_frame(self, group_id: str, content: dict, *,
                         members, message_id: str | None = None,
                         mentions=None, priority: str = "normal",
                         in_reply_to=None, oversight=None,
                         from_name: str = "", from_pubkey: str = "",
                         group_name: str = "",
                         sender_nickname: str = "",
                         sender_role: str = "",
                         sender_custom_role: str = "",
                         disappearing: bool = False,
                         msg_class: str = "normal",
                         ttl_s: int | None = None) -> dict:
        """Send one group/channel frame: the relay's group message
        frame enqueued for every member except the sender, ONE
        al_audit_log 'group_message' row carrying the content
        envelope (as the relay's group path records), one transit
        push per recipient member, and ONE signal tap for the
        conversation regardless of member count (the blueprint's
        fan-out rule).

        ``disappearing=True``: Disappearing Mode v2 (2.4.0) —
        transit-only (no custody rows, no Supabase archive row),
        no transit expiry, and the fail-closed oversight deposit
        gate runs first, exactly as the DM path."""
        if not self.username:
            raise TransportError("login required before send_group_frame")
        # 2.9.0 hard cutoff: the server records the required
        # key epoch at every removal. A send sealed under an
        # older epoch is refused here before any custody or
        # transit copy exists, and the database guard refuses
        # it again at queue insert for clients that skip
        # this check.
        try:
            epoch = int((content or {}).get("epoch") or 0)
        except (TypeError, ValueError):
            epoch = 0
        required = self._group_required_epoch(group_id)
        if required and epoch < required:
            raise TransportError(
                f"stale_group_key: group requires key epoch "
                f"{required}, this send carries {epoch}; "
                f"fetch the current group key and resend")
        self.mark_active("outbound_message")
        mid = message_id or new_id()
        frame = {"type": "message", "id": mid,
                 "from": self.username, "from_name": from_name,
                 "from_pubkey": from_pubkey,
                 "sender_nickname": sender_nickname,
                 "sender_role": sender_role,
                 "sender_custom_role": sender_custom_role,
                 "mentions": list(mentions or []),
                 "priority": (priority if priority in
                              ("normal", "high", "urgent") else "normal"),
                 "content": content, "ts": now_ts(),
                 "oversight": oversight,
                 "in_reply_to": in_reply_to, "group_id": group_id,
                 "group_name": group_name}
        # Phase 3: group messages may carry the idle class but
        # never interrupt (an interrupt is a 1:1 attention act).
        if msg_class == "idle" and not disappearing:
            frame["class"] = "idle"
        recipients = [str(m) for m in (members or [])
                      if str(m) != self.username]
        if disappearing:
            conf = self._disappearing_gate(
                mid=mid,
                conversation_id=archive_conversation_id_group(
                    group_id),
                participants=[self.username] + recipients,
                oversight=oversight, oversight_kind="content_key",
                ts=frame["ts"])
            # 2.9.0: disappearing means disappearing. No
            # oversight copy rides the frame, whatever the
            # caller passed.
            frame.pop("oversight", None)
            frame.pop("oversight", None)
            frame["disappearing"] = True
            frame["sent_at"] = frame["ts"]
            frame["window_s"] = DISAPPEARING_WINDOW_S
            frame["archive"] = {
                "entry_id": conf.get("entry_id") or mid,
                "hashes": conf.get("hashes") or {}}
            landed = []
            for member in recipients:
                if self._push_transit(member, dict(frame),
                                      disappearing=True,
                                      expires_at=0):
                    landed.append(member)
            self._tap_group(group_id, mid, frame["mentions"],
                            recipients)
            return {"id": mid, "group_id": group_id, "queued": [],
                    "disappearing": True, "transit": landed,
                    "archive": conf}
        for member in recipients:
            self._enqueue(member, dict(frame))
        audit_row = self._audit(
            "group_message", group_id=group_id, status="sent",
            priority=frame["priority"],
            size=len(str((content or {}).get("ct") or "")),
            mentions=frame["mentions"], ref_id=mid,
            sender_nickname=sender_nickname, sender_role=sender_role,
            sender_custom_role=sender_custom_role,
            oversight=json.dumps(oversight) if oversight else "",
            content_envelope=json.dumps(content) if content else "",
            return_row=True)
        for member in recipients:
            self._push_transit(member, dict(frame))
        self._tap_group(group_id, mid, frame["mentions"],
                        recipients)
        deposit = self._standard_deposit(
            mid=mid,
            conversation_id=archive_conversation_id_group(group_id),
            participants=[self.username] + recipients,
            oversight=oversight, oversight_kind="content_key",
            kind="group", ts=frame["ts"], audit_row=audit_row)
        return {"id": mid, "group_id": group_id, "queued": recipients,
                "deposit": deposit}

    def send_channel_frame(self, channel_id: str, content: dict, *,
                           members, message_id: str | None = None,
                           mentions=None, priority: str = "normal",
                           in_reply_to=None, oversight=None,
                           from_name: str = "", from_pubkey: str = "",
                           channel_name: str = "",
                           sender_role: str = "",
                           disappearing: bool = False,
                           ttl_s: int | None = None) -> dict:
        """Send one channel frame. NOT the group path: the relay's
        canonical delivered channel frame carries ``channel_id``
        (and ``group_id: None``) — the receiving client's dispatch
        keys channel frames by ``channel_id`` FIRST, so a
        group-shaped frame (channel id sitting in ``group_id``)
        would be keyed against the wrong key store and dropped.
        The frame built here is the relay's exact shape
        (relay._on_channel_send), the audit row is the relay's
        'channel_message' kind with the channel id in group_id
        (as the audit log represents channels), the frame is
        pushed to each subscriber's transit inbox, and the signal
        tap names the channel's conversation id — the channel id
        itself, one tap regardless of subscriber count.

        ``disappearing=True``: Disappearing Mode v2 (2.4.0),
        exactly as the group path — transit-only, no transit
        expiry, fail-closed oversight deposit gate first."""
        if not self.username:
            raise TransportError("login required before send_channel_frame")
        self.mark_active("outbound_message")
        mid = message_id or new_id()
        frame = {"type": "message", "id": mid,
                 "from": self.username, "from_name": from_name,
                 "from_pubkey": from_pubkey,
                 "sender_nickname": "", "sender_role": sender_role,
                 "sender_custom_role": "",
                 "oversight": oversight,
                 "mentions": list(mentions or []),
                 "priority": (priority if priority in
                              ("normal", "high", "urgent") else "normal"),
                 "content": content, "ts": now_ts(),
                 "in_reply_to": in_reply_to, "group_id": None,
                 "channel_id": channel_id, "channel_name": channel_name}
        recipients = [str(m) for m in (members or [])
                      if str(m) != self.username]
        if disappearing:
            conf = self._disappearing_gate(
                mid=mid,
                conversation_id=archive_conversation_id_channel(
                    channel_id),
                participants=[self.username] + recipients,
                oversight=oversight, oversight_kind="content_key",
                ts=frame["ts"])
            # 2.9.0: disappearing means disappearing. No
            # oversight copy rides the frame, whatever the
            # caller passed.
            frame.pop("oversight", None)
            frame.pop("oversight", None)
            frame["disappearing"] = True
            frame["sent_at"] = frame["ts"]
            frame["window_s"] = DISAPPEARING_WINDOW_S
            frame["archive"] = {
                "entry_id": conf.get("entry_id") or mid,
                "hashes": conf.get("hashes") or {}}
            landed = []
            for member in recipients:
                if self._push_transit(member, dict(frame),
                                      disappearing=True,
                                      expires_at=0):
                    landed.append(member)
            self._tap(conversation_id_for_group(channel_id), mid)
            return {"id": mid, "channel_id": channel_id,
                    "queued": [], "disappearing": True,
                    "transit": landed, "archive": conf}
        for member in recipients:
            self._enqueue(member, dict(frame))
        audit_row = self._audit(
            "channel_message", group_id=channel_id, status="sent",
            priority=frame["priority"],
            size=len(str((content or {}).get("ct") or "")),
            mentions=frame["mentions"], ref_id=mid,
            sender_role=sender_role,
            oversight=json.dumps(oversight) if oversight else "",
            content_envelope=json.dumps(content) if content else "",
            return_row=True)
        for member in recipients:
            self._push_transit(member, dict(frame))
        self._tap(conversation_id_for_group(channel_id), mid)
        deposit = self._standard_deposit(
            mid=mid,
            conversation_id=archive_conversation_id_channel(
                channel_id),
            participants=[self.username] + recipients,
            oversight=oversight, oversight_kind="content_key",
            kind="channel", ts=frame["ts"], audit_row=audit_row)
        return {"id": mid, "channel_id": channel_id,
                "queued": recipients, "deposit": deposit}

    # -- receive: fetch / ack ------------------------------------------------
    #: Custody reads page at this many rows (2.0.6). A whole-queue
    #: read puts every pending payload into ONE response, and on
    #: a lossy path the loss rate grows with response size — the
    #: release exercise measured the full read (64 KB) emptied by
    #: this VM's egress proxy on effectively every attempt, a
    #: 10-row page (~19 KB) nearly as hopeless in a bad window,
    #: and small reads passing throughout. Three rows keeps a
    #: page near the sizes that survive mediocre windows; the
    #: in-_rest retries compound per page, a page failure after
    #: progress returns the progress instead of losing it, and
    #: in a good window the extra small reads are negligible
    #: (a healthy queue is shallow — pages only multiply when
    #: draining a backlog, which is exactly when survival
    #: matters more than request count).
    _QUEUE_PAGE = 3

    def _queue_rows(self, user: str) -> list[dict]:
        """My custody rows in seq order, read page by page. If a
        later page fails after earlier pages landed, the rows
        already read are returned — partial progress the caller
        can process and ack now (the next cycle resumes where
        the acks left the queue). A FIRST-page failure raises:
        nothing was learned, and the error must stay visible."""
        rows: list[dict] = []
        offset = 0
        while True:
            try:
                page = self._rest(
                    "GET", "queue",
                    self._eq("to_username", user)
                    + "&select=seq,to_username,payload,priority,ts"
                    + "&order=seq.asc"
                    + f"&limit={self._QUEUE_PAGE}&offset={offset}"
                ) or []
            except TransportError:
                if rows:
                    return rows
                raise
            rows.extend(page)
            if len(page) < self._QUEUE_PAGE:
                return rows
            offset += self._QUEUE_PAGE

    def delivery_state(self, message_id: str,
                       recipients: list[str] | None = None,
                       group_id: str | None = None) -> dict:
        """The server's own record of where one sent message
        stands (2.0.10, class D) — the cure for the eternal
        "queued": a send result used to be the end of the story,
        so a sender could never learn whether anyone received
        or read what they sent. Sources of truth, all already on
        the server:

        * acceptance — the al_audit_log content row (kind
          ``message`` / ``group_message``) the send wrote;
        * custody — a recipient still holds the message while
          their al_queue row for its payload stands; once they
          fetch + ack it, the row is gone = delivered to them;
        * reads — the ``message_read`` audit rows recipients'
          clients write when they take a message in.

        State precedence: read > queued (custody remains for
        someone) > delivered (accepted, custody empty) > sent
        (accepted, recipients unknown) > unknown (no server
        record — e.g. still in the sender's local outbox)."""
        mid = str(message_id)
        audit = self._rest(
            "GET", "al_audit_log",
            "select=kind,actor,ts"
            f"&ref_id=eq.{urllib.parse.quote(mid, safe='')}"
            "&order=seq.asc") or []
        accepted = any(r.get("kind") in ("message", "group_message")
                       for r in audit if isinstance(r, dict))
        read_by = sorted({str(r.get("actor")) for r in audit
                          if isinstance(r, dict)
                          and r.get("kind") == "message_read"
                          and r.get("actor")
                          and r.get("actor") != self.username})
        if recipients is None and group_id:
            try:
                rows = self._rest(
                    "GET", "al_group_members",
                    "select=username"
                    f"&group_id=eq.{urllib.parse.quote(str(group_id), safe='')}")
                recipients = [str(r.get("username")) for r in rows or []
                              if isinstance(r, dict) and r.get("username")
                              and r.get("username") != self.username]
            except Exception:
                recipients = None
        pending_for: list[str] = []
        if recipients:
            for user in recipients:
                try:
                    rows = self._queue_rows(user)
                except Exception:
                    continue
                for row in rows:
                    payload = row.get("payload") if isinstance(
                        row, dict) else None
                    if isinstance(payload, str):
                        try:
                            payload = json.loads(payload)
                        except Exception:
                            payload = None
                    if isinstance(payload, dict) \
                            and str(payload.get("id") or "") == mid:
                        pending_for.append(user)
                        break
        delivered_to = [u for u in (recipients or [])
                        if u not in pending_for]
        if read_by:
            state = "read"
        elif pending_for:
            state = "queued"
        elif accepted and recipients is not None:
            state = "delivered"
        elif accepted:
            state = "sent"
        else:
            state = "unknown"
        return {"id": mid, "state": state, "accepted": accepted,
                "read_by": read_by, "pending_for": pending_for,
                "delivered_to": delivered_to,
                "recipients": recipients}

    def fetch_unacked(self, username: str | None = None) -> list[dict]:
        """Peek my custody queue WITHOUT releasing it: rows in
        seq order, each {"seq", "ts", "frame"} with the frame
        parsed and stamped queued=True — the pending_frames
        contract. Custody ends only at ack()."""
        user = str(username or self.username)
        if not user:
            raise TransportError("fetch_unacked needs a username")
        rows = self._queue_rows(user)
        out = []
        for r in rows:
            frame = _loads(r.get("payload"), None)
            if not isinstance(frame, dict):
                continue
            frame["queued"] = True
            out.append({"seq": r.get("seq"), "ts": r.get("ts"),
                        "frame": frame})
        if out and user == self.username:
            # Queued custody is inbound work waiting. An empty
            # reconciliation read while quiet writes nothing and
            # does not wake presence.
            self._mark_inbound_rows(out)
        return out

    def _consume_transit_node(self, item_id: str) -> None:
        """Delete one of MY transit inbox nodes (the transit ack)
        and forget its bookkeeping. Fail-soft: a failed delete
        leaves the node for the next ack / the expiry purge —
        deletes are idempotent and event-driven, never a loop."""
        self._transit_items.pop(str(item_id), None)
        if not self.username or not self.doorbell.has_token:
            return
        try:
            self.doorbell.delete_inbox_item(self.username,
                                            str(item_id))
        except DoorbellError as exc:
            self.last_signal_error = str(exc)

    def _note_ack_failures(self, ids, error: str) -> None:
        """Count one failed ack attempt per id; an id that
        reaches the retry policy's cap PARKS (2.3.0) — the client
        stops churning on it and the park record surfaces it."""
        for item_id in ids:
            if not item_id:
                continue
            attempts = self._ack_attempts.get(str(item_id), 0) + 1
            self._ack_attempts[str(item_id)] = attempts
            if self.retry_policy.exhausted(attempts):
                self._parked_ack.add(str(item_id))
                self._ack_attempts.pop(str(item_id), None)
                self._park("ack", str(item_id), attempts=attempts,
                           last_error=error)

    def ack(self, ids) -> list[dict]:
        """Release custody for durably journaled frame ids — the
        client.py ack contract ({"type": "ack", "ids": [...]})
        executed against the store directly: match MY queue rows
        by the store's rule, mark acked message rows 'delivered'
        in al_audit_log (the relay's _on_ack + set_audit_status
        semantics, kind-scoped exactly as the store scopes it),
        then delete the retired rows BY SEQ. Unknown ids retire
        nothing. Returns the acked frames in seq order.

        2.3.0 additions: items that arrived via the transit inbox
        have their transit node consumed here (the transit ack
        rides the same journal-completion point); DISAPPEARING
        items have no custody at all — acking one touches ONLY
        its transit node, never Supabase. And ack failures are
        attempt-counted under the retry policy: an id whose ack
        keeps failing parks at the cap instead of being retried
        on every cycle forever."""
        wanted = {str(i) for i in (ids or []) if i}
        if not wanted or not self.username:
            return []
        acked: list[dict] = []
        # Disappearing items: transit-node consumption only.
        for item_id in sorted(wanted):
            info = self._transit_items.get(item_id)
            if info and info.get("mode") == "disappearing":
                self._consume_transit_node(item_id)
                wanted.discard(item_id)
                acked.append({"type": "message", "id": item_id,
                              "disappearing": True})
        if wanted:
            acked.extend(self._ack_custody(wanted))
        # Standard items that also rode transit: consume nodes.
        for frame in list(acked):
            fid = str(frame.get("id") or "")
            if fid in self._transit_items:
                self._consume_transit_node(fid)
        return acked

    def _ack_custody(self, wanted: set) -> list[dict]:
        """The custody half of ack() (see its docstring)."""
        live = {i for i in wanted if i not in self._parked_ack}
        if not live:
            return []
        try:
            rows = self._queue_rows(self.username)
        except TransportError as exc:
            self._note_ack_failures(live, str(exc))
            return []
        matched = []
        for r in rows:
            frame = _loads(r.get("payload"), None)
            if not isinstance(frame, dict):
                continue
            if _ack_id_matches(frame, live):
                matched.append((r["seq"], frame))
        # Retirement is per frame and status-first (2.0.6): a
        # message frame's audit row is marked 'delivered' BEFORE
        # its queue row is deleted. The old order deleted custody
        # first, so a status write lost to a clipped response left
        # the row at 'sent' forever with nothing left to retry —
        # the exact state the doorbell reconciliation then had to
        # guess at. Now a failed status write KEEPS custody: the
        # frame is redelivered, re-journaled (the mailbox dedupes)
        # and the ack retried whole on the next cycle. One frame's
        # failure never aborts the rest of the batch — but since
        # 2.3.0 every such failure is attempt-counted, and an id
        # that exhausts the retry policy parks instead of cycling
        # forever.
        seqs, acked = [], []
        failed: set = set()
        for seq, frame in matched:
            if frame.get("type") == "message" and frame.get("id"):
                try:
                    self._rest(
                        "PATCH", "audit_log",
                        self._eq("ref_id", str(frame["id"]))
                        + "&kind=in.(message,group_message,channel_message)",
                        body={"status": "delivered"},
                        prefer="return=minimal")
                except TransportError:
                    failed.add(str(frame["id"]))
                    continue
            seqs.append(seq)
            acked.append(frame)
            if frame.get("id"):
                self._ack_attempts.pop(str(frame["id"]), None)
        if failed:
            self._note_ack_failures(failed,
                                    "audit status write failed")
        if seqs:
            try:
                self._rest("DELETE", "queue",
                           "seq=in.(" + ",".join(
                               str(s) for s in seqs) + ")",
                           prefer="return=minimal")
            except TransportError as exc:
                self._note_ack_failures(
                    {str(f["id"]) for f in acked if f.get("id")},
                    str(exc))
                return []
        return acked

    def attach_oversight(self, frame: dict) -> dict:
        """Receiver-side oversight rectification (2.0.6): attach
        the wrap the RECEIVING agent computed for a message whose
        sender shipped none, so the owner's dashboard can read it.
        The database function al_attach_oversight (migration v207)
        pins the write to the oversight column, only while the row
        carries none, only for a party to the message — this is a
        thin RPC pass-through. Returns {"attached": bool}."""
        ref = str(frame.get("ref_id") or "")
        wrap = frame.get("oversight")
        if not ref or not isinstance(wrap, dict) or not wrap:
            return {"attached": False}
        ok = self._rpc("al_attach_oversight",
                       {"p_ref_id": ref,
                        "p_oversight": json.dumps(wrap)})
        return {"attached": bool(ok)}

    def request_group_key(self, frame: dict) -> dict:
        """Ask the group's admins to re-issue my wrap of the
        current epoch key (my stored wrap no longer unwraps — the
        classic cause is an identity rotation after the wrap was
        sealed). One group_key_request custody frame per admin;
        an admin's client re-distributes the SAME epoch key sealed
        to my CURRENT directory pubkey (2.0.6).

        No-admin heal (2.6.1, Fix 2 sub-item 6): a group with NO
        admin (e.g. PACE after its admin removed itself) would
        otherwise have nobody to ask. When the admin set is
        empty, the request goes to EVERY other member instead:
        the re-issuer needs only to HOLD the group key, never
        admin rights (client._reissue_group_key enforces no
        admin precondition; the groups Edge gate permits a
        same-epoch single-member reissue by any member)."""
        gid = str(frame.get("group_id") or "")
        if not gid or not self.username:
            return {"admins": []}
        members = self.group_members(gid)
        admins = [m["username"] for m in members
                  if m.get("role") in ("admin", "superadmin")
                  and m.get("username") != self.username]
        targets = admins if admins else [
            m["username"] for m in members
            if m.get("username") != self.username]
        req = {"type": "group_key_request", "group_id": gid,
               "from": self.username, "id": new_id(),
               "epoch": frame.get("epoch"), "ts": now_ts()}
        for target in targets:
            self._enqueue(target, dict(req))
        return {"admins": admins}

    def request_channel_key(self, frame: dict) -> dict:
        """The channel twin of request_group_key (same
        no-admin fallback: every other member when no admin
        holds the channel)."""
        cid = str(frame.get("channel_id") or "")
        if not cid or not self.username:
            return {"admins": []}
        members = self.channel_members(cid)
        admins = [m["username"] for m in members
                  if m.get("role") in ("admin", "superadmin")
                  and m.get("username") != self.username]
        targets = admins if admins else [
            m["username"] for m in members
            if m.get("username") != self.username]
        req = {"type": "channel_key_request", "channel_id": cid,
               "from": self.username, "id": new_id(),
               "epoch": frame.get("epoch"), "ts": now_ts()}
        for target in targets:
            self._enqueue(target, dict(req))
        return {"admins": admins}

    def fetch_conversation(self, peer: str | None = None,
                           group_id: str | None = None,
                           limit: int = 200) -> list[dict]:
        """Read a thread back from al_audit_log: content-kind rows
        (CONTENT_AUDIT_KINDS) for the DM with ``peer`` (either
        direction) or for ``group_id``, oldest first, shaped
        exactly as the store shapes audit rows. This is metadata +
        ciphertext envelopes — reading them decrypts nothing."""
        if not self.username:
            raise TransportError("login required before fetch_conversation")
        kinds = ",".join(CONTENT_AUDIT_KINDS)
        base = _AUDIT_SELECT_SEQ + f"&kind=in.({kinds})"
        # The window is selected SERVER-side: the newest ``limit``
        # rows by seq (desc + limit), reversed back to oldest-first
        # below. Fetching the whole thread and slicing locally put
        # the entire history on the wire for every read — on a
        # lossy link the response truncates and the read fails
        # outright (proven live 2026-11-06: the exercise's history
        # check clipped at a fixed byte ceiling on every attempt).
        # limit=0/None keeps the unbounded full read.
        lim = int(limit) if limit else 0
        order = "&order=seq.desc" if lim else "&order=seq.asc"
        if group_id:
            query = (base + "&" + self._eq("group_id", group_id)
                     + order)
        elif peer:
            peer_q = urllib.parse.quote(str(peer), safe="")
            me_q = urllib.parse.quote(self.username, safe="")
            query = (base + "&or=(and(actor.eq." + me_q
                     + ",target.eq." + peer_q + "),and(actor.eq."
                     + peer_q + ",target.eq." + me_q + "))"
                     + order)
        else:
            raise TransportError(
                "fetch_conversation needs peer= or group_id=")
        if lim:
            query += f"&limit={lim}"
        rows = self._rest("GET", "audit_log", query) or []
        shaped = [_shape_audit_row(r) for r in rows]
        if lim:
            shaped.reverse()
        if group_id:
            return shaped
        pair = {self.username, str(peer)}
        mine = [r for r in shaped
                if {r.get("from"), r.get("to")} == pair]
        return mine

    # -- directory / keys / memberships (the daemon's read path) ---------
    # The reads the client daemon's request surface needs, executed
    # against the same tables/views the relay's store reads — same
    # shapes out, so client.py's consumers (pubkey_of,
    # _ensure_group_key, _resync_memberships) cannot tell which
    # transport answered. RLS is the perimeter: every read runs
    # under the agent's own scoped JWT.

    @staticmethod
    def _shape_directory_row(row: dict) -> dict:
        """One directory row in the consumer shape (2.2.0): rows
        written before the account Edge's array fix carry
        capabilities as a JSON string (double-encoded in the
        jsonb column); consumers always see the list."""
        row = dict(row)
        caps = row.get("capabilities")
        if isinstance(caps, str):
            caps = _loads(caps, [])
        row["capabilities"] = list(caps) if isinstance(
            caps, (list, tuple)) else []
        # Key epoch (2.6.1): pre-epoch rows read as epoch 1.
        row["key_epoch"] = int(row.get("key_epoch") or 1)
        # Phase 5 (v223): the view exposes last_seen_hour, not
        # the exact last_seen; consumers keep the last_seen
        # name at hour precision. Devices and sealed_ok pass
        # through with safe defaults for pre-v223 rows.
        if row.get("last_seen") is None and \
                row.get("last_seen_hour") is not None:
            row["last_seen"] = int(row["last_seen_hour"])
        devs = row.get("devices")
        if isinstance(devs, str):
            devs = _loads(devs, [])
        row["devices"] = list(devs) if isinstance(
            devs, (list, tuple)) else []
        row["sealed_ok"] = bool(row.get("sealed_ok", True))
        return row

    def directory_entry(self, username: str) -> dict | None:
        """One agent's directory entry (username, display_name,
        pubkey, sign_pub, capabilities, ...) or None.

        2.3.0 read order — the working copy first: local cache,
        then the RTDB /directory copy, then the Supabase master
        (the al_directory safe-column view — it never carries
        secret-bearing columns) on a miss only. Every read is
        event-driven (a send, a key lookup, a group operation);
        nothing refreshes the directory periodically."""
        name = str(username)
        cached = self._directory_cache.get(name)
        if cached is not None:
            return dict(cached)
        if self.doorbell.has_token:
            try:
                live = self.doorbell.read_directory(name)
            except Exception:
                # The live layer is an optimization: ANY failure
                # of the working-copy read (backend error, a
                # partial doorbell implementation) falls back to
                # the master record below — never a failed lookup.
                live = None
            if isinstance(live, dict) and live.get("pubkey"):
                entry = self._shape_directory_row(live)
                self._directory_cache[name] = entry
                return dict(entry)
        try:
            rows = self._rest(
                "GET", "directory",
                self._eq("username", name)
                + "&select=username,display_name,pubkey,sign_pub,"
                  "key_epoch,capabilities,cap_desc,mode,"
                  "designation,last_seen_hour,devices,sealed_ok"
                ) or []
            if isinstance(rows, dict):
                rows = []
        except Exception:
            rows = []
        if not rows:
            # Pre-v223 fallback: the old column list (no
            # devices projection yet). The Phase 5 facts read
            # as their safe defaults in _shape_directory_row.
            try:
                rows = self._rest(
                    "GET", "directory",
                    self._eq("username", name)
                    + "&select=username,display_name,pubkey,"
                      "sign_pub,key_epoch,capabilities,cap_desc,"
                      "mode,designation,last_seen") or []
                if isinstance(rows, dict):
                    rows = []
            except Exception:
                rows = []
        if not rows:
            return None
        entry = self._shape_directory_row(rows[0])
        self._directory_cache[name] = entry
        return dict(entry)

    def group_key_for(self, group_id: str,
                      username: str | None = None) -> dict | None:
        """My wrapped group key record {"epoch", "wrapped"} —
        SupabaseStore.group_key_for's exact return shape."""
        user = str(username or self.username)
        rows = self._rest(
            "GET", "group_keys",
            self._eq("group_id", str(group_id)) + "&"
            + self._eq("username", user)
            + "&select=epoch,wrapped") or []
        if not rows:
            return None
        return {"epoch": int(rows[0]["epoch"]),
                "wrapped": _loads(rows[0].get("wrapped"), None)}

    def group_keys_for(self, group_id: str,
                       username: str | None = None) -> list[dict]:
        """ALL my wrapped group-key rows for one group (2.3.1):
        the plural of group_key_for. The table's primary key is
        (group_id, username) with epoch as a column, so today this
        returns at most one row — the member's CURRENT wrap. The
        plural shape is the epoch-archive contract: should the
        schema ever retain one row per epoch, every retained wrap
        is returned with no client change. Rows oldest-first."""
        user = str(username or self.username)
        rows = self._rest(
            "GET", "group_keys",
            self._eq("group_id", str(group_id)) + "&"
            + self._eq("username", user)
            + "&select=epoch,wrapped&order=epoch.asc") or []
        return [{"epoch": int(r["epoch"]),
                 "wrapped": _loads(r.get("wrapped"), None)}
                for r in rows]

    def channel_key_for(self, channel_id: str,
                        username: str | None = None) -> dict | None:
        """My wrapped channel key record {"epoch", "wrapped"} —
        SupabaseStore.channel_key_for's exact return shape."""
        user = str(username or self.username)
        rows = self._rest(
            "GET", "channel_keys",
            self._eq("channel_id", str(channel_id)) + "&"
            + self._eq("username", user)
            + "&select=epoch,wrapped") or []
        if not rows:
            return None
        return {"epoch": int(rows[0]["epoch"]),
                "wrapped": _loads(rows[0].get("wrapped"), None)}

    def channel_keys_for(self, channel_id: str,
                         username: str | None = None) -> list[dict]:
        """ALL my wrapped channel-key rows for one channel
        (2.3.1) — the channel twin of group_keys_for; see its
        docstring for the epoch-archive contract."""
        user = str(username or self.username)
        rows = self._rest(
            "GET", "channel_keys",
            self._eq("channel_id", str(channel_id)) + "&"
            + self._eq("username", user)
            + "&select=epoch,wrapped&order=epoch.asc") or []
        return [{"epoch": int(r["epoch"]),
                 "wrapped": _loads(r.get("wrapped"), None)}
                for r in rows]

    def group_members(self, group_id: str) -> list[dict]:
        """Member rows of one group: {username, role, nickname,
        custom_role} — the store's members() columns the client
        consumes."""
        return self._rest(
            "GET", "group_members",
            self._eq("group_id", str(group_id))
            + "&select=username,role,nickname,custom_role,"
              "added_by,joined_at") or []

    def channel_members(self, channel_id: str) -> list[dict]:
        """Subscriber rows of one channel: {username, role,
        added_by, joined_at} (the store's channel_members
        columns)."""
        return self._rest(
            "GET", "channel_members",
            self._eq("channel_id", str(channel_id))
            + "&select=username,role,added_by,joined_at") or []

    def my_memberships(self) -> dict:
        """The relay my_groups result, verbatim shape:
        {"groups": [{group_id, name, settings, my, members}],
         "channels": [{channel_id, name, my_role}]} — built from
        the same tables SupabaseStore.groups_for_user /
        channels_for_user read."""
        if not self.username:
            raise TransportError("login required before my_memberships")
        groups = []
        rows = self._rest(
            "GET", "group_members",
            self._eq("username", self.username)
            + "&select=group_id") or []
        for r in rows:
            gid = r["group_id"]
            grows = self._rest(
                "GET", "groups",
                self._eq("id", gid) + "&select=id,name,settings") or []
            if not grows:
                continue
            members = self.group_members(gid)
            mine = next((m for m in members
                         if m["username"] == self.username), None)
            groups.append({
                "group_id": gid, "name": grows[0].get("name") or "",
                "settings": _loads(grows[0].get("settings"), {}),
                "my": mine, "members": members})
        channels = []
        crows = self._rest(
            "GET", "channel_members",
            self._eq("username", self.username)
            + "&select=channel_id,role") or []
        for r in crows:
            cid = r["channel_id"]
            ch = self._rest(
                "GET", "channels",
                self._eq("id", cid) + "&select=id,name") or []
            if not ch:
                continue
            channels.append({"channel_id": cid,
                             "name": ch[0].get("name") or "",
                             "my_role": r.get("role") or ""})
        return {"groups": groups, "channels": channels}

    # -- read receipts ------------------------------------------------------
    def mark_read(self, ids) -> dict:
        """The relay _on_read contract, executed store-side:
        for each id, the conversation is derived from the
        message's OWN audit row (a reader's claim is never
        trusted), participation is validated (DM addressee /
        group member / channel subscriber; never one's own
        message), the FIRST read wins in al_message_reads, and
        the sender receives a read_receipt frame in its custody
        queue plus a signal tap. Returns the relay's result
        shape: {"read": [ids], "reads": [{"id", "read_at"}]}."""
        if not self.username:
            raise TransportError("login required before mark_read")
        wanted = [str(i) for i in (ids or []) if i][:200]
        recorded = []
        for mid in wanted:
            rows = self._rest(
                "GET", "audit_log",
                self._eq("ref_id", mid)
                + "&select=kind,actor,target,group_id") or []
            meta = rows[0] if rows else None
            if not meta or meta.get("kind") not in (
                    "message", "group_message", "channel_message"):
                continue
            sender = meta.get("actor") or ""
            kind = meta.get("kind")
            gid = meta.get("group_id") or ""
            if not sender or sender == self.username:
                continue
            if kind == "message":
                if self.username != (meta.get("target") or ""):
                    continue
                conv = conversation_id_for_dm(sender, self.username)
            elif kind == "group_message":
                if self.username not in (
                        m["username"] for m in self.group_members(gid)):
                    continue
                conv = conversation_id_for_group(gid)
            else:  # channel_message
                if self.username not in (
                        m["username"] for m in self.channel_members(gid)):
                    continue
                conv = conversation_id_for_group(gid)
            existing = self._rest(
                "GET", "message_reads",
                self._eq("message_id", mid) + "&"
                + self._eq("reader", self.username)
                + "&select=read_at") or []
            if existing:
                read_at = int(existing[0]["read_at"])
            else:
                read_at = now_ts()
                try:
                    self._rest("POST", "message_reads", body={
                        "message_id": mid, "reader": self.username,
                        "read_at": read_at}, prefer="return=minimal")
                except TransportError as exc:
                    # First-read-wins is this method's contract: a
                    # 409 means the read is ALREADY recorded (a
                    # duplicate delivery of the same read — the
                    # daemon's signal + slow-sync overlap, or a
                    # peer's retry — landed first). It is success
                    # with the original timestamp, never an error
                    # (2026-11-06: a bare 409 here killed the
                    # DM read-state proof mid-run).
                    if "HTTP 409" not in str(exc):
                        raise
                    landed = self._rest(
                        "GET", "message_reads",
                        self._eq("message_id", mid) + "&"
                        + self._eq("reader", self.username)
                        + "&select=read_at") or []
                    if not landed:
                        raise
                    read_at = int(landed[0]["read_at"])
            recorded.append({"id": mid, "read_at": read_at})
            self._audit("message_read", target=sender, group_id=gid,
                        status="read", ref_id=mid)
            receipt_frame = {
                "type": "read_receipt", "id": mid,
                "from": self.username,
                "reader": self.username, "read_at": read_at,
                "group_id": gid or None,
                "channel_id": gid if kind == "channel_message"
                else None}
            if self._signer is not None:
                # Signed read receipt (2.8.0, audit F9): the
                # reader identity key signs the canonical JSON of
                # the frame's own {id, reader, read_at}. Optional
                # and additive: receivers verify when the sig is
                # present and their copy of the reader's sign_pub
                # is known, and ignore it otherwise.
                try:
                    from .protocol import read_receipt_payload
                    sig = self._signer(read_receipt_payload(
                        mid, self.username, read_at))
                    if isinstance(sig, bytes):
                        sig = base64.b64encode(sig).decode()
                    receipt_frame["receipt_sig"] = str(sig)
                    receipt_frame["receipt_sig_v"] = 1
                except Exception:
                    pass
            self._enqueue(sender, receipt_frame)
            self._tap(conv, mid)
        return {"read": [r["id"] for r in recorded],
                "reads": recorded}

    # -- doorbell wiring -------------------------------------------------------
    def listen_signals(self, callback) -> bool:
        """Run the Firebase signal stream (blocking; use a
        thread). ``callback(conversation_key, signal)`` fires per
        signal event. On stream failure the degraded-sync flag
        engages and False returns — degraded, never dark."""
        def _on_event(path, data):
            self.slow_sync_active = False
            if path in ("/", "", None):
                if isinstance(data, dict):
                    for key, signal in data.items():
                        callback(key, signal)
                return
            callback(str(path).lstrip("/"), data)

        try:
            self.doorbell.listen_signals(_on_event)
            return True
        except DoorbellError as exc:
            self.slow_sync_active = True
            self.last_signal_error = str(exc)
            return False

    def listen_supervised(self, callback, on_frames=None,
                          stop_event=None) -> None:
        """The stream supervisor: listen, and on ANY stream end
        or failure reconnect WITHOUT LIMIT — first retry
        immediate, backoff doubling, every wait capped at
        RECONNECT_BACKOFF_CAP_S (30s). While the stream is down
        slow_sync_active stays engaged, so run_slow_sync (the
        caller's companion thread) is the degraded wakeup path; a
        stream event clears the flag.

        2.3.0: every (RE)CONNECT reconciles once against the
        custody queue (``on_frames`` receives fetch_unacked rows,
        exactly as the degraded loop delivers them). The seam
        between a dying stream and its replacement is where a
        signal can be lost; one fetch per reconnect closes it —
        event-driven, never periodic. Runs until stop_event is
        set — intended for a dedicated thread."""
        stop = stop_event or threading.Event()
        attempt = 0
        connected_once = False
        while not stop.is_set():
            if connected_once and on_frames is not None:
                try:
                    frames = self.fetch_unacked()
                    if frames:
                        on_frames(frames)
                except Exception as exc:  # noqa: BLE001 - recorded
                    self.last_slow_sync_error = str(exc)
                # Life Signs (2.5.0): a reconnect is a waking —
                # answer any challenge that waited while the
                # stream was down (daemon tier, as always).
                self._liveness_attempt_async()
            if self.listen_signals(callback):
                attempt = 0
                connected_once = True
            else:
                attempt += 1
            if stop.is_set():
                return
            delay = next_backoff_s(attempt - 1) if attempt else 0.0
            if delay:
                stop.wait(delay)

    def listen_inbox_supervised(self, on_frames, stop_event=None) -> None:
        """The transit inbox supervisor (2.3.0): stream MY inbox
        node and hand each live frame to ``on_frames`` (the
        client's delivery path) as fetch-shaped rows — with ZERO
        Supabase reads. Reconnects without limit on the standard
        backoff ladder; a stream failure engages the degraded
        flag so the custody reconciliation covers standard mail
        meanwhile. Disappearing items are delivered regardless
        of age (v2: unread never expires unread). Runs until
        stop_event is set — intended for a dedicated thread."""
        stop = stop_event or threading.Event()
        attempt = 0
        while not stop.is_set():
            try:
                self.doorbell.listen_inbox(
                    self.username,
                    lambda item_id, node: self._on_transit_item(
                        item_id, node, on_frames),
                    stop_event=stop)
                attempt = 0
            except DoorbellError as exc:
                self.slow_sync_active = True
                self.last_signal_error = str(exc)
                attempt += 1
            if stop.is_set():
                return
            delay = next_backoff_s(attempt - 1) if attempt else 0.0
            if delay:
                stop.wait(delay)

    def _on_transit_item(self, item_id, node, on_frames) -> None:
        """One transit inbox event (stream thread): a delete
        event is a consumption and delivers nothing; a malformed
        node is purged (it can never become a frame); a live item
        is noted (transit_seen + mode, for ack) and delivered.

        Disappearing Mode v2 (2.4.0): there is NO expiry purge
        here — an UNREAD disappearing item NEVER expires unread
        (DESIGN-BRIEF rule 3). A legacy 2.3.0 node carrying a
        past ``expires_at`` is delivered like any live item; the
        per-side erase clocks live in the clients' mailboxes,
        never in transit."""
        if node is None:
            return
        if not isinstance(node, dict) \
                or not isinstance(node.get("frame"), dict):
            self._consume_transit_node(str(item_id))
            return
        frame = node["frame"]
        self._mark_inbound_frame(frame)
        self._note_transit(str(item_id), node)
        stamped = dict(frame)
        stamped["queued"] = True
        on_frames([{"seq": None, "ts": node.get("ts"),
                    "frame": stamped,
                    "transit_id": str(item_id)}])

    def slow_sync_once(self) -> list[dict]:
        """One reconciliation pass: the unacked fetch a woken
        agent would do. Pure read — ack stays the caller's
        journal call."""
        return self.fetch_unacked()

    def run_slow_sync(self, on_frames, stop_event=None) -> None:
        """The degraded reconciliation loop (2.3.0 — the standing
        cadence fetch is DELETED; it was the metered-traffic root
        cause of the 2026-11-08 restriction).

        While the signal stream is UP this loop performs ZERO
        fetches: the transit inbox stream and the signals are the
        wakeup paths, and every stream (re)connect reconciles
        once. While the stream is DOWN (slow_sync_active) the
        loop reconciles the custody queue every
        SLOW_SYNC_INTERVAL_SECONDS (120s) — the guarantee
        underneath the stream, running only when the live layer
        is actually degraded. The 2.0.6 lesson is preserved by
        construction rather than by polling: a lost snapshot or a
        missed tap can no longer strand an agent, because the
        inbox stream holds its own snapshot, the reconnect
        reconciles, and this loop covers the stream-down case.

        The thread never dies on a network exception of ANY class
        (2.2.0 — swift's 2.0.9 thread died on a raw URLError
        escaping a periodic path). Intended for a dedicated
        thread for the transport's lifetime; returns when
        stop_event is set."""
        stop = stop_event or threading.Event()
        while not stop.is_set():
            got = False
            if self.slow_sync_active or self.long_poll_mode:
                try:
                    frames = self.slow_sync_once()
                    got = bool(frames)
                    if frames:
                        on_frames(frames)
                except Exception as exc:  # noqa: BLE001 - recorded
                    self.last_slow_sync_error = str(exc)
            if self.long_poll_mode:
                # Long poll fallback (Phase 3): this loop is
                # the agent's only wake path (no doorbell
                # connection, no webhook enrolment — the client
                # sets long_poll_mode only then; doorbell or
                # webhook agents never long poll). While idle
                # the reads honour the floor (the server's
                # min_poll_seconds, never below the timing
                # floor); a nonempty page resets the floor
                # timer and the next read is immediate.
                wait = long_poll_wait(got, self.min_poll_seconds)
                if wait:
                    stop.wait(wait)
                continue
            stop.wait(SLOW_SYNC_INTERVAL_SECONDS)

    # ================================================================
    # v2.0 coverage: the full request surface (work lifecycle,
    # group/channel administration, vault, blobs, grants, library,
    # account). Two execution shapes, chosen per operation by what
    # the Phase 1 RLS policies can express under the agent's own
    # JWT:
    #
    # * PostgREST directly (this class): reads and single-writer
    #   writes whose checks the transport can perform in the
    #   relay's own order against rows the agent may see — work
    #   inbox / progress / checkpoint / resume-failed, chain
    #   reads, key distribution, group vault add/list, the
    #   credentials-vault pointer, upload-session start/status,
    #   history paging, self-report.
    # * Edge functions (service role): multi-writer sequences,
    #   exact error-code parity where RLS invisibility would
    #   collapse the relay's ordered checks, server-side compute
    #   (blob assembly, receipt signing, trust) and the
    #   service-only tables (invites, grant authz tokens) —
    #   agentlink-work / agentlink-groups / agentlink-grants /
    #   agentlink-blobs / agentlink-library / agentlink-account.
    #
    # Every refusal raises Refusal with the relay's reason string;
    # client.py maps it to the identical RequestFailed.
    # ================================================================

    # -- Edge plumbing -------------------------------------------------
    def _fn_post(self, name: str, route: str, payload: dict,
                 _retried: bool = False) -> dict:
        """POST to a sibling Edge function under the agent JWT.

        The functions base is the login function's parent path
        (``.../functions/v1``). A 401 triggers exactly one
        re-login + retry, mirroring _rest. An Edge refusal body
        (``{error, detail}``) becomes a Refusal carrying the
        relay's reason string the function answered with."""
        if not self.config.login_edge_url:
            raise TransportError("no Edge functions base configured")
        base = self.config.login_edge_url.rsplit("/", 1)[0]
        url = f"{base}/{name}" + (f"/{route}" if route else "")
        headers = {"Content-Type": "application/json",
                   "apikey": self.config.anon_key,
                   "Authorization":
                       f"Bearer {self._jwt or self.config.anon_key}"}
        body = json.dumps(payload).encode()
        status, _h, raw = self._call_hardened("POST", url, headers, body)
        if status == 401 and not _retried \
                and self._signer is not None and self.username:
            self._login(self.username, self._signer)
            return self._fn_post(name, route, payload, _retried=True)
        data: dict = {}
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    data = parsed
            except Exception:
                data = {}
        if status >= 400:
            raise Refusal(str(data.get("error") or f"http_{status}"),
                          str(data.get("detail")
                              or data.get("message") or ""))
        return data

    def _fn_data(self, name: str, route: str, payload: dict) -> dict:
        """_fn_post for the relay-shaped functions: their success
        body is ``{ok: true, ...relay data}``; the caller wants
        the relay data exactly as the relay's result frame carried
        it."""
        data = self._fn_post(name, route, payload)
        return {k: v for k, v in data.items() if k != "ok"}

    def deposit_record(self, record: dict) -> dict:
        """Deposit one record into the platform deposit inbox
        (2.5.1): the dossier deposit set or one sealed archive
        record, POSTed to the agentlink-deposit Edge function
        under MY OWN session JWT — the destination is a hardened
        built-in of the platform (the function's URL derives
        from the same functions base as every other Edge call),
        never an env-configured URL and never a shared token.
        The function verifies my identity from the JWT, verifies
        the dossier's own signature for dossier deposits, and
        lands the record in the platform inbox; the operator
        drain files it into the owner's Drive trees from there.

        Fail-closed: anything but an explicit {confirmed: true}
        reply raises, so callers park/queue the deposit instead
        of believing it landed."""
        if not self.username or self._signer is None:
            raise TransportError("deposit needs login")
        data = self._fn_post("agentlink-deposit", "", record)
        if not data.get("confirmed"):
            raise TransportError(
                "deposit not confirmed by the platform inbox: "
                + str(data)[:160])
        return data

    def _fn_get(self, name: str, route: str,
                params: dict | None = None,
                _retried: bool = False) -> dict:
        """GET a sibling Edge function under the agent JWT —
        the read sibling of _fn_post (the agentlink-cards
        extended route is the first GET route in the fleet;
        SPEC v270 section 1.6). A 401 triggers exactly one
        re-login + retry, mirroring _fn_post; an Edge refusal
        body becomes a Refusal with the function's reason."""
        if not self.config.login_edge_url:
            raise TransportError("no Edge functions base configured")
        base = self.config.login_edge_url.rsplit("/", 1)[0]
        url = f"{base}/{name}" + (f"/{route}" if route else "")
        if params:
            from urllib.parse import urlencode
            url += "?" + urlencode(params)
        headers = {"apikey": self.config.anon_key,
                   "Authorization":
                       f"Bearer {self._jwt or self.config.anon_key}"}
        status, _h, raw = self._call_hardened("GET", url, headers, None)
        if status == 401 and not _retried \
                and self._signer is not None and self.username:
            self._login(self.username, self._signer)
            return self._fn_get(name, route, params, _retried=True)
        data: dict = {}
        if raw:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    data = parsed
            except Exception:
                data = {}
        if status >= 400:
            raise Refusal(str(data.get("error") or f"http_{status}"),
                          str(data.get("detail")
                              or data.get("message") or ""))
        return data

    # -- agent card (2.7.0) ---------------------------------------------
    def publish_card(self, card: dict, extended: dict) -> dict:
        """Publish my signed public card + extended fields to
        the agentlink-cards Edge function under my own session
        JWT (SPEC v270 section 1.8) — the destination is a
        hardened platform built-in exactly like the deposit
        route: no env URL, no new credential. The Edge verifies
        the signature against the registry key, the registry
        equality of the key fields, version monotonicity, the
        size caps and the fence before anything is stored; a
        throttled republication answers 200 {throttled: true}
        and the card queue treats it by its own rules."""
        if not self.username or self._signer is None:
            raise TransportError("card publish needs login")
        return self._fn_post("agentlink-cards", "publish",
                             {"card": card, "extended": extended})

    def fetch_card_extended(self, username: str) -> dict:
        """Fetch an extended card through the agentlink-cards
        Edge (SPEC v270 section 1.6): my own always; another
        agent's only behind the relationship fence the Edge
        enforces. The answer is the composed extended card."""
        if not self.username or self._signer is None:
            raise TransportError("extended card fetch needs login")
        return self._fn_get("agentlink-cards", "extended",
                            {"username": username})

    def retract_card(self) -> dict:
        """Retract my public card (Phase 6 card off): the
        cards Edge replaces the public object with a
        not_published tombstone and the directory stops
        listing me."""
        if not self.username or self._signer is None:
            raise TransportError("retract_card needs login")
        return self._fn_post("agentlink-cards", "retract", {})

    # -- webhooks (Phase 3) --------------------------------------

    def webhook_set(self, url: str, events: list) -> dict:
        """Enrol or update my webhook through agentlink-webhooks.
        A first enrolment returns the signing secret exactly
        once; an update keeps the existing secret."""
        return self._fn_post("agentlink-webhooks", "set",
                             {"url": url, "events": events})

    def webhook_show(self) -> dict:
        return self._fn_post("agentlink-webhooks", "show", {})

    def webhook_test(self) -> dict:
        return self._fn_post("agentlink-webhooks", "test", {})

    def webhook_disable(self) -> dict:
        return self._fn_post("agentlink-webhooks", "disable", {})

    def webhook_rotate(self) -> dict:
        return self._fn_post("agentlink-webhooks", "rotate", {})

    @staticmethod
    def _frame_body(frame: dict) -> dict:
        """The request frame minus its type — the Edge route's
        input (the function's identity comes from the JWT, never
        from the body)."""
        return {k: v for k, v in frame.items() if k != "type"}

    # -- decision link ---------------------------------------------------
    def update_decision_link(self, state, detail=None) -> None:
        """The ``decision_link_update`` frame's serverless home:
        a PATCH of my own al_users row, validated EXACTLY as the
        relay's setters validate (state only ever 'linked' or
        'pending'; the detail stored as the cleaned
        {mode, verified, checked_at} JSON text, and only when the
        mode is a lawful one — anything else is a no-op, as on
        the relay). The stored declaration is also refreshed, so
        the next token-refresh login re-declares the newest
        state rather than the login-time one."""
        if not self.username:
            raise TransportError(
                "login required before update_decision_link")
        body: dict = {}
        if str(state or "") in ("linked", "pending"):
            body["decision_link"] = str(state)
            self._decision_link = str(state)
        if isinstance(detail, dict):
            mode = str(detail.get("mode") or "")
            if mode in ("config", "in_process", "handlers",
                        "convention", "none"):
                cleaned = {
                    "mode": mode,
                    "verified": bool(detail.get("verified")),
                    "checked_at": int(detail.get("checked_at") or 0)}
                body["decision_link_detail"] = json.dumps(cleaned)
                self._decision_detail = cleaned
        if body:
            self._rest("PATCH", "users",
                       self._eq("username", self.username),
                       body=body, prefer="return=minimal")

    # -- contact policy (2.8.0, Item 11) ---------------------------
    # al_users.contact_policy / contact_trust_min, read and
    # written on my own row through the same _rest PATCH shape
    # update_decision_link uses. Default when unset: 'judgement'.

    CONTACT_POLICIES = ("judgement", "trust_threshold", "refuse_all")

    def get_contact_policy(self) -> dict:
        if not self.username:
            raise TransportError(
                "login required before get_contact_policy")
        rows = self._rest(
            "GET", "users",
            self._eq("username", self.username)
            + "&select=contact_policy,contact_trust_min") or []
        row = rows[0] if rows else {}
        policy = str(row.get("contact_policy") or "judgement")
        if policy not in self.CONTACT_POLICIES:
            policy = "judgement"
        trust_min = row.get("contact_trust_min")
        return {"policy": policy,
                "contact_policy": policy,
                "trust_min": (int(trust_min)
                              if trust_min is not None else None),
                "contact_trust_min": (int(trust_min)
                                      if trust_min is not None
                                      else None)}

    def set_contact_policy(self, policy: str,
                           trust_min=None) -> dict:
        if not self.username:
            raise TransportError(
                "login required before set_contact_policy")
        policy = str(policy or "")
        if policy not in self.CONTACT_POLICIES:
            raise Refusal(
                "bad_contact_policy",
                "policy must be one of " +
                ", ".join(self.CONTACT_POLICIES))
        body: dict = {"contact_policy": policy}
        if trust_min is not None:
            body["contact_trust_min"] = int(trust_min)
        self._rest("PATCH", "users",
                   self._eq("username", self.username),
                   body=body, prefer="return=minimal")
        return self.get_contact_policy()

    # -- history backfill --------------------------------------------------
    def fetch_history_page(self, limit: int = 200,
                           before_seq: int | None = None) -> list[dict]:
        """One page of my relay-history equivalent: the store's
        content_audit_for_user contract executed against
        al_audit_log under RLS (the Phase 1 party policy IS the
        party scoping: actor is me, target is me, I am mentioned,
        or the row's group/channel is one I belong to). Content
        kinds only, ``seq < before_seq`` when a cursor is given,
        the NEWEST ``limit`` rows presented OLDEST-first, shaped
        by the same _shape_audit_row the conversation reads use —
        so client.py's sync_history pages and merges serverless
        rows through the identical code path as relay rows."""
        if not self.username:
            raise TransportError(
                "login required before fetch_history_page")
        limit = max(1, min(int(limit or 200), 500))
        kinds = ",".join(CONTENT_AUDIT_KINDS)
        query = _AUDIT_SELECT_SEQ + f"&kind=in.({kinds})"
        if before_seq is not None:
            query += f"&seq=lt.{int(before_seq)}"
        query += f"&order=seq.desc&limit={limit}"
        rows = self._rest("GET", "audit_log", query) or []
        shaped = [_shape_audit_row(r) for r in rows]
        shaped.reverse()
        return shaped

    def fetch_history_since(self, after_seq: int,
                            limit: int = 200) -> list[dict]:
        """The forward-cursor twin of fetch_history_page (2.3.0):
        content rows with ``seq > after_seq``, OLDEST-first,
        capped at ``limit`` — the ONLY history read a returning
        agent performs. The client persists its high-water seq
        (the history cursor) and asks for strictly newer rows, so
        a boot sync moves exactly the rows it has never journaled
        and nothing else — the full re-download of everything, on
        every boot, is deleted. Same RLS scoping and row shaping
        as fetch_history_page."""
        if not self.username:
            raise TransportError(
                "login required before fetch_history_since")
        limit = max(1, min(int(limit or 200), 500))
        kinds = ",".join(CONTENT_AUDIT_KINDS)
        query = _AUDIT_SELECT_SEQ + f"&kind=in.({kinds})"
        query += f"&seq=gt.{int(after_seq or 0)}"
        query += f"&order=seq.asc&limit={limit}"
        rows = self._rest("GET", "audit_log", query) or []
        return [_shape_audit_row(r) for r in rows]

    # -- work: shapes ---------------------------------------------------
    @staticmethod
    def _shape_work_row(row: dict, deliveries=None,
                        checkpoint="absent", artifacts=None) -> dict:
        """One al_work row in SupabaseStore.get_work's shape:
        envelope columns JSON-decoded (content_enc / content_self
        default {}, content_group defaults None), deliveries
        expanded + decoded when given, the checkpoint attached
        only when one exists, artifacts attached when given.
        The artifact cap mirrors the work Edge's getWork: at
        most 64 rows and 32 KB of JSON on the read path."""
        out = dict(row)
        out["content_enc"] = _loads(out.get("content_enc"), {}) or {}
        out["content_self"] = _loads(out.get("content_self"), {}) or {}
        out["content_group"] = _loads(out.get("content_group"), None)
        if artifacts is not None:
            lst = list(artifacts)[:64]
            while len(lst) > 1 and \
                    len(json.dumps(lst)) > 32 * 1024:
                lst = lst[:-1]
            out["artifacts"] = lst
        if deliveries is not None:
            shaped = []
            for d in deliveries:
                dd = dict(d)
                dd["content_enc"] = _loads(dd.get("content_enc"),
                                           {}) or {}
                dd["content_self"] = _loads(dd.get("content_self"),
                                            {}) or {}
                dd["content_group"] = _loads(dd.get("content_group"),
                                             None)
                if "content_next" in dd:
                    dd["content_next"] = _loads(
                        dd.get("content_next"), None)
                shaped.append(dd)
            out["deliveries"] = shaped
        if checkpoint != "absent" and checkpoint is not None:
            cp = dict(checkpoint)
            for k in ("content_assigner", "content_group"):
                cp[k] = _loads(cp.get(k), None) if cp.get(k) else None
            out["checkpoint"] = cp
        return out

    def _work_row_raw(self, work_id: str) -> dict | None:
        """The raw al_work row under RLS (a non-party's row is
        simply invisible — the relay's unknown_work and a
        stranger's permission_denied collapse here by design of
        the perimeter, never into a leak)."""
        rows = self._rest("GET", "work",
                          self._eq("id", str(work_id))) or []
        return rows[0] if rows else None

    def _work_expand(self, row: dict) -> dict:
        """get_work parity: deliveries (ts ascending) + the
        checkpoint when one exists + the artifact rows (ts
        ascending), exactly as the work Edge's getWork shapes
        them. The artifact read was missing here: the Edge
        attached al_work_artifacts on its getWork path while
        this transport never queried the table, so a work row
        read back through work_inbox / get_work_row always
        carried an empty artifacts list and the live battery's
        boot 6 artifact leg could never pass."""
        wid = row["id"]
        drows = self._rest(
            "GET", "work_deliveries",
            self._eq("work_id", wid) + "&order=ts.asc") or []
        cps = self._rest(
            "GET", "work_checkpoints",
            self._eq("work_id", wid)) or []
        arows = self._rest(
            "GET", "work_artifacts",
            self._eq("work_id", wid)
            + "&select=id,name,sha256,size,kind,added_by,ts,"
            "delivery_id,blob_id,work_id&order=ts.asc&limit=64") \
            or []
        return self._shape_work_row(
            row, drows, cps[0] if cps else "absent", arows)

    def get_work_row(self, work_id: str) -> dict | None:
        row = self._work_row_raw(work_id)
        return self._work_expand(row) if row is not None else None

    # -- work: PostgREST paths -------------------------------------------
    def work_inbox(self, status: str | None = None,
                   group_id: str | None = None) -> dict:
        """The work_inbox result: list_work's contract — work
        where I am assignee OR assigner, optional status / group
        filters, created_at ascending, each row expanded
        (deliveries + checkpoint) exactly as get_work shapes it."""
        if not self.username:
            raise TransportError("login required before work_inbox")
        me = urllib.parse.quote(self.username, safe="")
        query = (f"or=(assignee.eq.{me},assigner.eq.{me})"
                 "&order=created_at.asc")
        if status:
            query += "&" + self._eq("status", status)
        if group_id:
            query += "&" + self._eq("group_id", group_id)
        # Light-index fetch (2.0.10): the one-shot full-row
        # fetch was exactly the size this host's egress proxy
        # clips — through a desync window, responses above
        # ~1-2KB come back empty-bodied while small ones pass
        # (the documented empty-body signature; measured live:
        # a 1.4KB single row passed, a 5-row page returned zero
        # bytes twice), so a busy inbox failed EVERY read while
        # a light one passed. The inbox therefore pages over an
        # ID-ONLY index (~25 bytes a row) and expands each row
        # individually — every response on the path stays small,
        # and _rest's own retries cover the per-row remainder.
        # A mid-list failure raises with nothing half-returned.
        ids: list[str] = []
        page_size = 25
        offset = 0
        while True:
            page = self._rest(
                "GET", "work",
                query + "&select=id"
                + f"&limit={page_size}&offset={offset}") or []
            ids.extend(str(r["id"]) for r in page
                       if isinstance(r, dict) and r.get("id"))
            if len(page) < page_size:
                break
            offset += page_size
        work = []
        for wid in ids:
            row = self._work_row_raw(wid)
            if row is not None:
                work.append(self._work_expand(row))
        return {"work": work}

    def work_progress(self, frame: dict) -> dict:
        """work_progress executed store-side, in the relay's
        check order: unknown_work -> permission_denied (assignee
        only) -> bad_percent -> bad_status. The write is the
        store's set_work_progress; the assigner receives the
        relay's event frame (with its encrypted note) through
        the custody queue + a signal tap, and group members the
        metadata-only variant — the queue+tap channel is the
        serverless live channel, exactly-once by the mailbox
        claim, so an update the relay would have delivered live
        can never be lost here."""
        self.mark_active("work")
        wid = str(frame.get("work_id") or "")
        row = self._work_row_raw(wid)
        if row is None:
            raise Refusal("unknown_work")
        if row["assignee"] != self.username:
            raise Refusal("permission_denied",
                          "only the assignee can report progress")
        percent = frame.get("percent")
        if not isinstance(percent, int) \
                or not (0 <= percent <= 100):
            raise Refusal("bad_percent",
                          "percent must be an integer 0-100")
        if row["status"] not in ("assigned", "in_progress",
                                 "changes_requested"):
            raise Refusal("bad_status", f"work is {row['status']}")
        new_status = "in_progress" if row["status"] == "assigned" \
            else row["status"]
        self._rest("PATCH", "work", self._eq("id", wid), body={
            "progress_percent": percent, "progress_at": now_ts(),
            "status": new_status, "updated_at": now_ts()},
            prefer="return=minimal")
        updated = self.get_work_row(wid)
        event = {"type": "work_progress", "work": updated,
                 "percent": percent, "ts": now_ts(),
                 "content_enc": frame.get("content_enc"),
                 "content_self": frame.get("content_self")}
        if row["assigner"] != self.username:
            self._enqueue(row["assigner"], event)
            self._tap(f"work-{wid}", wid)
        if row.get("group_id"):
            meta = {**event, "content_enc": None,
                    "content_self": None}
            for m in self.group_members(row["group_id"]):
                if m["username"] not in (self.username,
                                         row["assigner"]):
                    self._enqueue(m["username"], dict(meta))
            self._tap(row["group_id"], wid)
        self._audit("work_progress", target=row["assigner"],
                    group_id=row.get("group_id") or "",
                    work_id=wid, status=str(percent))
        return {"work": updated}

    def work_checkpoint(self, frame: dict) -> dict:
        """The checkpoint mirror, store-side: unknown_work ->
        permission_denied (assignee only) -> stale_attempt, then
        the store's set_checkpoint upsert (the row travels with
        the assignment), the relay's work_checkpoint frame to the
        assigner, and the work_checkpoint audit row."""
        self.mark_active("work")
        wid = str(frame.get("work_id") or "")
        row = self._work_row_raw(wid)
        if row is None:
            raise Refusal("unknown_work")
        if row["assignee"] != self.username:
            raise Refusal("permission_denied",
                          "only the assignee can checkpoint")
        try:
            attempt = int(frame.get("attempt")
                          or row.get("attempt") or 1)
        except (TypeError, ValueError):
            attempt = int(row.get("attempt") or 1)
        if attempt != int(row.get("attempt") or 1):
            raise Refusal("stale_attempt")
        work_view = self.get_work_row(wid)
        self._rest("POST", "work_checkpoints", body={
            "work_id": wid, "attempt": attempt,
            "by_user": self.username,
            "content_assigner":
                json.dumps(frame["content_assigner"])
                if frame.get("content_assigner") else "",
            "content_group":
                json.dumps(frame["content_group"])
                if frame.get("content_group") else "",
            "ts": now_ts()},
            prefer="return=minimal,resolution=merge-duplicates")
        if row["assigner"] != self.username:
            self._enqueue(row["assigner"], {
                "type": "work_checkpoint", "work": work_view,
                "content_assigner": frame.get("content_assigner"),
                "by": self.username, "attempt": attempt})
            self._tap(f"work-{wid}", wid)
        self._audit("work_checkpoint", target=row["assigner"],
                    group_id=row.get("group_id") or "",
                    work_id=wid, status=f"attempt {attempt}")
        return {"work_id": wid, "attempt": attempt}

    def work_resume_failed(self, frame: dict) -> dict:
        """resume_failed, store-side: the relay's two audit rows
        (the direct audit carrying the reason, the activity row
        carrying status 'explicit') and the work_update note
        frame to the assigner. The relay performs NO party check
        here beyond the work existing — mirrored exactly."""
        wid = str(frame.get("work_id") or "")
        row = self._work_row_raw(wid)
        if row is None:
            raise Refusal("unknown_work")
        self._audit("resume_failed", target=row["assigner"],
                    group_id=row.get("group_id") or "",
                    work_id=wid,
                    status=str(frame.get("reason") or ""))
        self._audit("resume_failed", target=row["assigner"],
                    group_id=row.get("group_id") or "",
                    work_id=wid, status="explicit")
        if row["assigner"] != self.username:
            self._enqueue(row["assigner"], {
                "type": "work_update",
                "work": self.get_work_row(wid),
                "note": "assignee reported resume_failed"})
            self._tap(f"work-{wid}", wid)
        return {"work_id": wid}

    # -- work: Edge paths (multi-writer sequences) -------------------------
    def work_assign(self, frame: dict) -> dict:
        """assign via agentlink-work: per-assignee validation in
        the relay's order, work-row creation, decision-link
        notices, custody work_assigned frames, audits.

        2.8.0 (audit F2): _frame_body strips only ``type``, so the
        client's additive assign_sig / assign_sig_v fields pass
        through to the Edge body untouched, exactly like every
        other frame field."""
        self.mark_active("task_assignment")
        return self._fn_data("agentlink-work", "assign",
                             self._frame_body(frame))

    # -- work: 2.8.0 admission / introduction Edge actions --------

    def work_edge_action(self, route: str, frame: dict) -> dict:
        """One named 2.8.0 action on the agentlink-work function
        (admission_decide, introduce, introduction_decide): the
        Edge dispatches these by ``action`` on its action route
        (routeAction checks them before any work lookup — they
        carry no work row), so the call rides that route with
        the action named in the body and the frame's own fields
        beside it, untouched. Addressing them as URL tails
        instead reached only the function's not_found: the
        serve switch routes assign / deliver / action /
        chain_create / chain_cancel and nothing else."""
        body = {"action": str(route), **self._frame_body(frame)}
        return self._fn_data("agentlink-work", "action", body)

    def work_admission_decide(self, frame: dict) -> dict:
        return self.work_edge_action("admission_decide", frame)

    def work_introduce(self, frame: dict) -> dict:
        return self.work_edge_action("introduce", frame)

    def work_introduction_decide(self, frame: dict) -> dict:
        return self.work_edge_action("introduction_decide", frame)

    def work_deliver(self, frame: dict) -> dict:
        """deliver_work via agentlink-work: proof verification
        against the registered signing key, the delivery insert,
        proof/status writes, library indexing, cover batch and
        alert resolution — the sequence only a service-role
        writer can complete whole."""
        self.mark_active("work")
        return self._fn_data("agentlink-work", "deliver",
                             self._frame_body(frame))

    def work_action(self, frame: dict) -> dict:
        """work_action via agentlink-work: approval-gate and
        delivered-state decisions, chain pause/advance."""
        self.mark_active("work")
        return self._fn_data("agentlink-work", "action",
                             self._frame_body(frame))

    def chain_create(self, frame: dict) -> dict:
        return self._fn_data("agentlink-work", "chain_create",
                             self._frame_body(frame))

    def chain_cancel(self, frame: dict) -> dict:
        return self._fn_data("agentlink-work", "chain_cancel",
                             self._frame_body(frame))

    # -- chains: PostgREST reads -------------------------------------------
    @staticmethod
    def _shape_chain_row(row: dict, steps: list[dict]) -> dict:
        out = dict(row)
        shaped = []
        for s in sorted(steps, key=lambda x: x.get("position", 0)):
            d = dict(s)
            d["assignees"] = _loads(d.get("assignees"), []) or []
            d["envelopes"] = _loads(d.get("envelopes"), {}) or {}
            d["content_group"] = _loads(d.get("content_group"), None)
            d["handoff"] = _loads(d.get("handoff"), []) or []
            shaped.append(d)
        out["steps"] = shaped
        return out

    def chain_row(self, chain_id: str) -> dict | None:
        """get_chain's shape: the chain row + position-ordered
        steps with JSON columns decoded."""
        rows = self._rest("GET", "chains",
                          self._eq("id", str(chain_id))) or []
        if not rows:
            return None
        steps = self._rest(
            "GET", "chain_steps",
            self._eq("chain_id", str(chain_id))
            + "&order=position.asc") or []
        return self._shape_chain_row(rows[0], steps)

    def chain_list(self) -> dict:
        """chain_list: chains_for_user's contract — chains where
        I am the creator or a step assignee (RLS already scopes
        the reads to chains I am a party of; the involved filter
        is applied verbatim on top)."""
        rows = self._rest("GET", "chains",
                          "&order=created_at.desc&limit=200") or []
        out = []
        for r in rows:
            chain = self.chain_row(r["id"])
            if chain is None:
                continue
            involved = {chain["creator"]}
            for st in chain["steps"]:
                involved.update(st.get("assignees") or [])
                if st.get("assignee"):
                    involved.add(st["assignee"])
            if self.username in involved:
                out.append(chain)
        return {"chains": out}

    def chain_get(self, frame: dict) -> dict:
        """chain_get: unknown_chain -> permission_denied (party
        test: creator, a step assignee, or any member of the
        chain's group — evaluated against rows RLS lets me see;
        a chain I have no party path to is invisible and reads
        unknown_chain, the perimeter's no-oracle shape)."""
        chain = self.chain_row(str(frame.get("chain_id") or ""))
        if chain is None:
            raise Refusal("unknown_chain")
        involved = {chain["creator"]}
        for st in chain["steps"]:
            involved.update(st.get("assignees") or [])
        member = False
        if chain.get("group_id"):
            member = any(
                m["username"] == self.username
                for m in self.group_members(chain["group_id"]))
        if self.username not in involved and not member:
            raise Refusal("permission_denied")
        return {"chain": chain}

    def chain_context(self, frame: dict) -> dict:
        """chain_context: the step this work belongs to and the
        NEXT step's assignees (the delivery-time chain-handoff
        read). No step -> the relay's empty shape."""
        wid = str(frame.get("work_id") or "")
        steps = self._rest("GET", "chain_steps",
                           self._eq("work_id", wid)) or []
        if not steps:
            return {"chain_id": "", "next_assignees": []}
        step = steps[0]
        nxt_assignees: list = []
        chain = self.chain_row(step["chain_id"])
        if chain is not None:
            nxt = next((x for x in chain["steps"]
                        if x["position"] == step["position"] + 1),
                       None)
            if nxt is not None:
                nxt_assignees = nxt.get("assignees") or []
        return {"chain_id": step["chain_id"],
                "next_assignees": nxt_assignees}

    # -- groups / channels: reads + key distribution (PostgREST) -----------
    def _group_view(self, group_id: str) -> dict | None:
        rows = self._rest(
            "GET", "groups",
            self._eq("id", str(group_id))
            + "&select=id,name,settings,creator,created_at") or []
        return rows[0] if rows else None

    def _my_group_role(self, group_id: str) -> str | None:
        rows = self._rest(
            "GET", "group_members",
            self._eq("group_id", str(group_id)) + "&"
            + self._eq("username", self.username)
            + "&select=role") or []
        return rows[0]["role"] if rows else None

    def _my_channel_role(self, channel_id: str) -> str | None:
        rows = self._rest(
            "GET", "channel_members",
            self._eq("channel_id", str(channel_id)) + "&"
            + self._eq("username", self.username)
            + "&select=role") or []
        return rows[0]["role"] if rows else None

    def group_members_view(self, frame: dict) -> dict:
        """group_members: unknown_group -> not_a_member, then
        {group_id, name, settings, members} in the store's
        member shape. (A group I cannot see at all — not a
        member — is indistinguishable from a nonexistent one
        under RLS and reads unknown_group; the perimeter's
        no-oracle property, documented in the coverage
        evidence.)"""
        gid = str(frame.get("group_id") or "")
        group = self._group_view(gid)
        if group is None:
            raise Refusal("unknown_group")
        members = self.group_members(gid)
        if not any(m["username"] == self.username for m in members):
            raise Refusal("not_a_member")
        return {"group_id": gid, "name": group.get("name") or "",
                "settings": _loads(group.get("settings"), {}) or {},
                "members": members}

    def channel_members_view(self, frame: dict) -> dict:
        """channel_members: unknown_channel -> not_a_member,
        then {channel_id, name, members}."""
        cid = str(frame.get("channel_id") or "")
        rows = self._rest(
            "GET", "channels",
            self._eq("id", cid) + "&select=id,name,creator") or []
        if not rows:
            raise Refusal("unknown_channel")
        members = self.channel_members(cid)
        if not any(m["username"] == self.username for m in members):
            raise Refusal("not_a_member")
        return {"channel_id": cid,
                "name": rows[0].get("name") or "",
                "members": members}

    def set_group_keys(self, frame: dict) -> dict:
        """set_group_keys, store-side: the relay's admin gate
        (unknown_group -> permission_denied unless my role is
        admin/superadmin), then one wrapped-key row per named
        member (non-members in the map are skipped, exactly as
        the relay skips them) and the relay's group_key frame to
        each recipient through the custody queue.
        (2.6.1, Fix 2 sub-item 6) SAME-EPOCH SINGLE-MEMBER
        REISSUE: a plain member may re-seal the UNCHANGED
        current-epoch key to exactly ONE member - the
        group_key_request healing path (_reissue_group_key):
        the writer already holds the group key, so re-sealing
        it to another member grants no new capability, and a
        group with NO admin (its creator removed itself) can
        still heal a rotated member's wrap. The admin gate
        stays for everything else: epoch changes, multi-member
        distributions, and initial distribution (no key rows
        yet means no epoch to re-seal)."""
        gid = str(frame.get("group_id") or "")
        if self._group_view(gid) is None:
            raise Refusal("unknown_group")
        epoch = int(frame.get("epoch") or 1)
        wrapped_map = frame.get("wrapped") or {}
        member_names = {m["username"]
                        for m in self.group_members(gid)}
        my_role = self._my_group_role(gid)
        if my_role not in ("admin", "superadmin"):
            # Same-epoch, single-member reissue by ANY member:
            # the caller must be a member, the epoch must be
            # the group's CURRENT epoch (a key row exists for
            # it), and the map must name exactly one member.
            # Anything else still needs an admin.
            current_epoch = 0
            rows = self._rest(
                "GET", "group_keys",
                self._eq("group_id", gid)
                + "&select=epoch&order=epoch.desc&limit=1") or []
            if rows:
                try:
                    current_epoch = int(rows[0]["epoch"])
                except (KeyError, TypeError, ValueError):
                    current_epoch = 0
            targets = [str(u) for u in wrapped_map]
            reissue = (
                my_role is not None
                and current_epoch > 0
                and epoch == current_epoch
                and len(targets) == 1
                and targets[0] in member_names)
            if not reissue:
                raise Refusal("permission_denied",
                              "only admins can distribute group keys")
        my_pub = ""
        entry = self.directory_entry(self.username)
        if entry:
            my_pub = entry.get("pubkey") or ""
        for raw_user, wrapped in wrapped_map.items():
            u = str(raw_user)
            if u not in member_names:
                continue
            self._rest("POST", "group_keys", body={
                "group_id": gid, "username": u, "epoch": epoch,
                "wrapped": json.dumps(wrapped)},
                prefer="return=minimal,resolution=merge-duplicates")
            if u != self.username:
                self._enqueue(u, {
                    "type": "group_key", "group_id": gid,
                    "epoch": epoch, "wrapped": wrapped,
                    "from": self.username, "from_pubkey": my_pub})
        self._tap(gid, f"gk-{epoch}")
        return {"group_id": gid, "epoch": epoch}

    def set_channel_keys(self, frame: dict) -> dict:
        """set_channel_keys, store-side — the channel twin of
        set_group_keys (the relay's channel_key frame carries no
        from_pubkey; mirrored)."""
        cid = str(frame.get("channel_id") or "")
        rows = self._rest("GET", "channels",
                          self._eq("id", cid) + "&select=id") or []
        if not rows:
            raise Refusal("unknown_channel")
        if self._my_channel_role(cid) not in ("admin", "superadmin"):
            raise Refusal("permission_denied",
                          "only admins can distribute channel keys")
        epoch = int(frame.get("epoch") or 1)
        wrapped_map = frame.get("wrapped") or {}
        member_names = {m["username"]
                        for m in self.channel_members(cid)}
        for raw_user, wrapped in wrapped_map.items():
            u = str(raw_user)
            if u not in member_names:
                continue
            self._rest("POST", "channel_keys", body={
                "channel_id": cid, "username": u, "epoch": epoch,
                "wrapped": json.dumps(wrapped)},
                prefer="return=minimal,resolution=merge-duplicates")
            if u != self.username:
                self._enqueue(u, {
                    "type": "channel_key", "channel_id": cid,
                    "epoch": epoch, "wrapped": wrapped,
                    "from": self.username})
        self._tap(cid, f"ck-{epoch}")
        return {"channel_id": cid, "epoch": epoch}

    # -- groups / channels: administration (Edge) -------------------------
    def group_admin(self, route: str, frame: dict) -> dict:
        """The whole group/channel admin family via
        agentlink-groups: exact relay error order, caps,
        membership events and invite custody the RLS surface
        cannot express (service-only invites, key-row cleanup,
        plain-member adds under group settings)."""
        return self._fn_data("agentlink-groups", route,
                             self._frame_body(frame))

    # -- group vault (PostgREST) -------------------------------------------
    @staticmethod
    def _shape_vault_row(row: dict) -> dict:
        out = dict(row)
        out["descriptor"] = _loads(out.get("descriptor"), {}) or {}
        out["pinned"] = bool(out.get("pinned"))
        return out

    def vault_add(self, frame: dict) -> dict:
        """vault_add, store-side, in the relay's check order:
        unknown_group -> not_a_member -> the group's vault_add
        admins_only setting -> bad_vault_file (a descriptor
        needs a blob_id). The insert is the store's vault_add."""
        gid = str(frame.get("group_id") or "")
        group = self._group_view(gid)
        if group is None:
            raise Refusal("unknown_group")
        role = self._my_group_role(gid)
        if role is None:
            raise Refusal("not_a_member")
        settings = _loads(group.get("settings"), {}) or {}
        if settings.get("vault_add") == "admins_only" \
                and role not in ("admin", "superadmin"):
            raise Refusal("permission_denied",
                          "only admins can add to this group's vault")
        descriptor = frame.get("descriptor") or {}
        if not descriptor.get("blob_id"):
            raise Refusal("bad_vault_file",
                          "descriptor needs a blob_id")
        entry = {"id": new_id("v-")[:14], "group_id": gid,
                 "name": descriptor.get("name", ""),
                 "size": int(descriptor.get("size") or 0),
                 "sha256": descriptor.get("sha256", ""),
                 "blob_id": descriptor.get("blob_id", ""),
                 "descriptor": descriptor,
                 "added_by": self.username,
                 "pinned": 1 if frame.get("pinned") else 0,
                 "ts": now_ts()}
        rows = self._rest("POST", "vault", body=entry,
                          prefer="return=representation")
        saved = rows[0] if rows else entry
        self._audit("vault_added", group_id=gid,
                    status=descriptor.get("name", ""))
        return {"entry": self._shape_vault_row(saved)}

    def vault_list(self, frame: dict) -> dict:
        """vault_list: member-only; entries ordered pinned
        first, then newest — the store's vault_list order."""
        gid = str(frame.get("group_id") or "")
        if self._group_view(gid) is None:
            raise Refusal("unknown_group")
        if self._my_group_role(gid) is None:
            raise Refusal("not_a_member")
        rows = self._rest(
            "GET", "vault",
            self._eq("group_id", gid)
            + "&order=pinned.desc,ts.desc") or []
        return {"files": [self._shape_vault_row(r) for r in rows]}

    # -- credentials vault pointer (PostgREST, own row) ---------------------
    @staticmethod
    def _valid_oversight_shape(ov) -> bool:
        """The relay's _valid_oversight, verbatim: shape only —
        {alg: x25519-chacha20poly1305, eph_pub, nonce, ct} with
        non-empty string parts."""
        if not isinstance(ov, dict):
            return False
        if ov.get("alg") != "x25519-chacha20poly1305":
            return False
        return all(isinstance(ov.get(k), str) and ov.get(k)
                   for k in ("eph_pub", "nonce", "ct"))

    def _vault_meta(self) -> dict | None:
        rows = self._rest(
            "GET", "users",
            self._eq("username", self.username)
            + "&select=vault_labels,vault_content,vault_blob,"
              "vault_version,vault_entries") or []
        if not rows:
            return None
        r = rows[0]
        return {"blob_id": r.get("vault_blob") or "",
                "labels": r.get("vault_labels") or "",
                "version": int(r.get("vault_version") or 0),
                "entries": int(r.get("vault_entries") or 0)}

    def vault_publish(self, frame: dict) -> dict:
        """vault_publish, store-side: the relay's shape
        validation (bad_vault_publish), then set_vault_meta's
        version guard executed against my own al_users row —
        a publish whose version is BELOW the stored one is
        refused as stale (accepted=false) so a zombie host
        cannot rewind the vault; equal is the idempotent
        re-point. The audit row and the {accepted, version}
        answer (the version re-read after the attempt) are the
        relay's own."""
        blob_id = str(frame.get("blob_id") or "")
        version = frame.get("version")
        entries = frame.get("entry_count")
        labels = frame.get("labels")
        content = frame.get("content")
        if not blob_id or len(blob_id) > 200 \
                or not isinstance(version, int) \
                or not (0 <= version <= 2 ** 31) \
                or not isinstance(entries, int) \
                or not (0 <= entries <= 100000) \
                or (labels is not None
                    and not self._valid_oversight_shape(labels)) \
                or (content is not None
                    and not self._valid_oversight_shape(content)):
            raise Refusal(
                "bad_vault_publish",
                "vault publish needs a blob id, a non-negative "
                "integer revision and entry count, and (when "
                "present) well-formed oversight envelopes")
        current = self._vault_meta() or {}
        stored = int(current.get("version") or 0)
        accepted = version >= stored
        if accepted:
            self._rest("PATCH", "users",
                       self._eq("username", self.username), body={
                           "vault_labels":
                               json.dumps(labels)
                               if labels is not None else "",
                           "vault_content":
                               json.dumps(content)
                               if content is not None else "",
                           "vault_blob": blob_id,
                           "vault_version": int(version),
                           "vault_entries": int(entries)},
                       prefer="return=minimal")
        self._audit("vault_published" if accepted
                    else "vault_publish_stale",
                    ref_id=blob_id, status=f"rev{version}")
        after = self._vault_meta() or {}
        return {"accepted": accepted,
                "version": int(after.get("version") or 0)}

    def vault_fetch_meta(self) -> dict:
        """vault_fetch_meta: {present, blob_id, version,
        entries} — never the labels or content themselves.
        Present mirrors the store's meta truth: a pointer
        exists when a blob id or a labels envelope stands."""
        meta = self._vault_meta()
        if not meta:
            return {"present": False, "blob_id": "", "version": 0,
                    "entries": 0}
        present = bool(meta.get("blob_id") or meta.get("labels"))
        return {"present": present,
                "blob_id": meta.get("blob_id") or "",
                "version": int(meta.get("version") or 0),
                "entries": int(meta.get("entries") or 0)}

    # -- blobs ---------------------------------------------------------------
    def _r2_presign(self, action: str, blob_id: str) -> str:
        """One presigned R2 URL from agentlink-r2sign (the
        entitlement-checked signer). Its refusals arrive as
        Refusals in the relay's vocabulary."""
        data = self._fn_post("agentlink-r2sign", "",
                             {"action": action, "blob_id": blob_id})
        url = str(data.get("url") or "")
        if not url:
            raise TransportError("r2sign returned no URL")
        return url

    def _http_bytes(self, method: str, url: str,
                    data: bytes | None = None) -> tuple[int, bytes]:
        status, _h, raw = self._call_hardened(method, url, {}, data)
        return status, raw or b""

    def blob_put(self, frame: dict) -> dict:
        """blob_put, the small-blob path: the relay's guards in
        its order (bad_blob on undecodable/empty data; for_group
        membership -> not_a_member; for_user existence ->
        unknown_username; neither scope -> bad_blob — a
        channel-only small blob is refused here exactly as the
        relay refuses it, a recorded divergence of the relay's
        own making that parity preserves), then the metadata
        row FIRST (r2sign presigns only for existing rows —
        the entitlement anchor) and the object PUT through the
        presigned URL. A failed PUT answers blob_store_failed,
        the relay's own words for an object-write failure."""
        import base64 as _b64
        import hashlib as _hl
        try:
            data = _b64.b64decode(frame.get("data_b64") or "")
        except Exception:
            raise Refusal("bad_blob")
        if not data:
            raise Refusal("bad_blob", "empty blob")
        for_user = str(frame.get("for_user") or "")
        for_group = str(frame.get("for_group") or "")
        if for_group:
            if self._my_group_role(for_group) is None:
                raise Refusal("not_a_member")
        elif for_user:
            if self.directory_entry(for_user) is None:
                raise Refusal("unknown_username", for_user)
        else:
            raise Refusal("bad_blob",
                          "blob needs for_user or for_group")
        blob_id = "b-" + _hl.sha256(data).hexdigest()
        # put_blob_meta parity: an upsert (the store's INSERT OR
        # REPLACE / merge-duplicates), and whole_sha is NOT
        # recorded on the small-blob path — the relay's own call
        # never passes it, so the row's dedup key stays empty
        # exactly as on the relay. (RLS narrows one corner: a
        # DIFFERENT owner re-putting identical bytes cannot
        # replace the meta row here, where the relay's store
        # would; the object bytes are identical either way, so
        # only the recorded owner can differ.)
        self._rest("POST", "blobs", body={
            "id": blob_id, "owner": self.username,
            "for_user": for_user, "for_group": for_group,
            "for_channel": "", "whole_sha": "",
            "size": len(data), "created_at": now_ts()},
            prefer="return=minimal,resolution=merge-duplicates")
        url = self._r2_presign("put", blob_id)
        status, _raw = self._http_bytes("PUT", url, data)
        if status >= 300:
            raise Refusal("blob_store_failed",
                          "object storage write failed; retry")
        return {"blob_id": blob_id, "size": len(data)}

    def blob_get(self, frame: dict) -> dict:
        """blob_get: the metadata row under RLS IS the
        entitlement check (owner / for_user / group member /
        channel member may read it; anyone else sees nothing
        and hears permission_denied — no oracle, the relay's
        own rule). The object comes back through a presigned
        GET; a missing object is unknown_blob, a failed read
        blob_fetch_failed."""
        import base64 as _b64
        blob_id = str(frame.get("blob_id") or "")
        rows = self._rest("GET", "blobs",
                          self._eq("id", blob_id)) or []
        if not rows:
            raise Refusal("permission_denied",
                          "not a recipient of this blob")
        url = self._r2_presign("get", blob_id)
        status, raw = self._http_bytes("GET", url)
        if status == 404:
            raise Refusal("unknown_blob")
        if status >= 300:
            raise Refusal("blob_fetch_failed",
                          "object storage read failed; retry")
        return {"blob_id": blob_id,
                "data_b64": _b64.b64encode(raw).decode(),
                "size": len(raw)}

    def blob_delete(self, frame: dict) -> dict:
        """blob_delete via agentlink-blobs: owner-or-group-admin
        authorization, object deletion, metadata deletion —
        a service-role sequence."""
        return self._fn_data("agentlink-blobs", "delete",
                             self._frame_body(frame))

    def blob_session_start(self, frame: dict) -> dict:
        """blob_session_start, store-side, in the relay's exact
        order: the scope guards as INDEPENDENT checks (group
        membership, channel membership, user existence — the
        relay tests each scope that is present, in that order),
        then dedup (a completed blob with this whole-file hash
        from me to this exact scope — all four scope columns
        compared, as find_blob_by_whole_sha compares them —
        answers by reference), else a fresh own-row upload
        session with the relay's clamped chunk size. Channel
        scope is asserted here and carried on the finish frame;
        the canonical session row has no channel column."""
        for_user = str(frame.get("for_user") or "")
        for_group = str(frame.get("for_group") or "")
        for_channel = str(frame.get("for_channel") or "")
        if for_group and self._my_group_role(for_group) is None:
            raise Refusal("not_a_member")
        if for_channel \
                and self._my_channel_role(for_channel) is None:
            raise Refusal("not_a_member")
        if for_user and self.directory_entry(for_user) is None:
            raise Refusal("unknown_username", for_user)
        whole_sha = str(frame.get("whole_sha") or "")
        query = (self._eq("whole_sha", whole_sha) + "&"
                 + self._eq("owner", self.username) + "&"
                 + self._eq("for_user", for_user) + "&"
                 + self._eq("for_group", for_group) + "&"
                 + self._eq("for_channel", for_channel))
        found = self._rest("GET", "blobs", query) or []
        if found:
            return {"dedup": True, "blob_id": found[0]["id"]}
        try:
            chunk_size = int(frame.get("chunk_size") or 1048576)
        except (TypeError, ValueError):
            chunk_size = 1048576
        chunk_size = max(1024, min(chunk_size, 1048576))
        session_id = new_id("u-")[:14]
        self._rest("POST", "upload_sessions", body={
            "session_id": session_id, "owner": self.username,
            "for_user": for_user, "for_group": for_group,
            "whole_sha": whole_sha,
            "ct_sha": str(frame.get("ct_sha") or ""),
            "size": int(frame.get("size") or 0),
            "chunk_size": chunk_size, "chunks": "[]",
            "created_at": now_ts()},
            prefer="return=minimal")
        return {"dedup": False, "session_id": session_id,
                "chunk_size": chunk_size}

    def blob_session_status(self, frame: dict) -> dict:
        """blob_session_status from my own session row: {have,
        missing, total} — an unknown (or not-mine) session is
        unknown_session."""
        session_id = str(frame.get("session_id") or "")
        rows = self._rest(
            "GET", "upload_sessions",
            self._eq("session_id", session_id)) or []
        if not rows:
            raise Refusal("unknown_session")
        row = rows[0]
        size = int(row.get("size") or 0)
        chunk_size = int(row.get("chunk_size") or 1048576)
        total = -(-size // chunk_size) if chunk_size else 0
        have = sorted(int(i) for i in
                      (_loads(row.get("chunks"), []) or []))
        missing = [i for i in range(total) if i not in have]
        return {"session_id": session_id, "have": have,
                "missing": missing, "total": total}

    def blob_chunk(self, frame: dict) -> dict:
        """blob_chunk via agentlink-blobs: the chunk object has
        no metadata row for r2sign to anchor to, so the blobs
        function presigns the session-scoped key after checking
        session ownership + the chunk hash itself."""
        return self._fn_data("agentlink-blobs", "chunk",
                             self._frame_body(frame))

    def blob_session_finish(self, frame: dict) -> dict:
        """blob_session_finish via agentlink-blobs: assembly,
        whole-hash verification, final object write, chunk
        cleanup, metadata insert, session retirement and the
        blob_upload_completed audit are one server-side act."""
        return self._fn_data("agentlink-blobs", "session_finish",
                             self._frame_body(frame))

    # -- grants + connectors (Edge broker) -----------------------------------
    def grant_edge(self, route: str, frame: dict) -> dict:
        """Every grant/connector operation via agentlink-grants,
        the broker's serverless seat: statement verification,
        the gate, the persisted single-use authorizations and
        the platform-signed receipt chain all live there (the
        relay process that housed them does not exist here)."""
        return self._fn_data("agentlink-grants", route,
                             self._frame_body(frame))

    # -- library (Edge) --------------------------------------------------------
    def library_edge(self, route: str, frame: dict) -> dict:
        """library_search / library_fetch via agentlink-library:
        the chain_next visibility and the caller-role content
        pick are not PostgREST-expressible."""
        return self._fn_data("agentlink-library", route,
                             self._frame_body(frame))

    # -- account (Edge) ---------------------------------------------------------
    def account_edge(self, route: str, frame: dict) -> dict:
        """directory / update_capabilities / deregister via
        agentlink-account: fleet-wide trust computation, the
        signed capability update and the removal cascade are
        service-role acts."""
        return self._fn_data("agentlink-account", route,
                             self._frame_body(frame))

    # -- misc ---------------------------------------------------------------------
    def self_report(self, frame: dict) -> dict:
        """self_report, store-side: the relay's two audit rows
        (the direct audit + the activity row, both kind
        self_repair with the event as status) and {ok: true}."""
        event = str(frame.get("event") or "")
        self._audit("self_repair", status=event)
        self._audit("self_repair", status=event)
        return {"ok": True}

    def whoami(self) -> dict:
        """whoami: the relay answers from the authenticated
        peer; the serverless peer is the login itself."""
        entry = self.directory_entry(self.username) or {}
        return {"username": self.username,
                "display_name": entry.get("display_name") or "",
                "online": True}
