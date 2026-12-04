"""The canonical local mailbox (v1.3.7).

Before v1.3.7 an inbound message lived only in the client process's
memory (``Agent.messages``): a receiving process could flush its
queue, mark items read, and die — and the item never reached the
store the agent's own intelligence reads. Work assignments already
had a durable local journal (``TaskJournal``); messages had nothing.

The mailbox is that missing journal — ONE canonical SQLite store in
the agent's state dir (``<state_dir>/mailbox.db``), written with the
same permissions discipline as the work journal (state dir 0700,
file 0600, commit per write, a lock for thread safety). The delivery
contract built on top of it:

* an inbound item is journaled BEFORE it is processed, and only
  then acked to the relay (``{"type": "ack", "ids": [...]}``) — the
  relay releases custody of its queued copy on ack, so delivery is
  not complete until the item is durable here;
* an item is marked *taken* at the exact moment the agent's
  intelligence takes it in (registered handler invocation, or the
  autonomous runtime's decision-backed read) — the same points that
  have always produced read receipts, now backed by this journal;
* journaled-but-not-taken items replay to the intelligence on the
  next start, oldest first, exactly once;
* the relay's history (audit) backfills this same store, so an
  agent's local history is complete even for items that predated
  the mailbox or arrived while a different process held the line.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from pathlib import Path

#: Disappearing Mode v2 window: exactly 24 hours (owner decision
#: 2026-11-10, DESIGN-BRIEF rule 1).
DISAPPEARING_WINDOW_S = 24 * 3600


def disappearing_deadline(item: dict, owner: str) -> int | None:
    """The local erase deadline for one disappearing item, or
    None when it has none yet. Sent by the owner: send+24h.
    Received: read+24h, and None while unread — an unread
    disappearing message NEVER expires unread (spec rule 3)."""
    if not isinstance(item, dict) or not item.get("disappearing"):
        return None
    if owner and item.get("from") == owner:
        sent = item.get("sent_at") or item.get("ts") \
            or item.get("time") or 0
        return int(sent) + DISAPPEARING_WINDOW_S if sent else None
    read = item.get("read_at")
    if not read:
        return None
    return int(read) + DISAPPEARING_WINDOW_S


class Mailbox:
    """SQLite-backed durable mailbox for one agent.

    ``owner`` is the agent's username: it decides which items are
    inbound (everything not sent by the owner) and resolves the DM
    conversation filter. Item dicts are stored verbatim — the exact
    msg dict the client builds for handlers — under their message
    id; the relational columns are only an index over that dict.
    """

    def __init__(self, path: Path | str, owner: str = ""):
        self.path = Path(path).expanduser()
        self.owner = owner or ""
        parent = self.path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        self._lock = threading.Lock()
        # Header sanity BEFORE sqlite sees the file (v1.6.0): under
        # WAL a garbage main file can be shadowed by a still-valid
        # -wal sidecar, masking the corruption the quarantine +
        # history-backfill path exists for. A non-empty file
        # without the SQLite header IS a corrupt mailbox.
        if self.path.exists() and self.path.stat().st_size > 0:
            with open(self.path, "rb") as fh:
                if fh.read(16) != b"SQLite format 3\x00":
                    raise sqlite3.DatabaseError(
                        "file is not a database")
        self._db = sqlite3.connect(str(self.path),
                                   check_same_thread=False)
        with self._lock:
            # WAL + busy timeout — the relay Store's posture
            # (v1.6.0), for the same reason as the TaskJournal:
            # commit-per-write under rollback-journal defaults cost
            # 80–800ms of fsync on real disk, on the client's event
            # loop, ahead of every ack and dispatch. WAL keeps
            # synchronous=FULL — the durability contract (journaled
            # before processed, only then acked) is unchanged.
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA busy_timeout=10000")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS items ("
                " id TEXT PRIMARY KEY, ts INTEGER, kind TEXT,"
                " from_user TEXT, to_user TEXT, group_id TEXT,"
                " channel_id TEXT, msg TEXT NOT NULL DEFAULT '{}',"
                " taken INTEGER NOT NULL DEFAULT 0,"
                " journaled_at INTEGER NOT NULL DEFAULT 0)")
            self._db.commit()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # -- writes ------------------------------------------------------

    def put_if_absent(self, item: dict, taken: bool | None = None) -> bool:
        """Journal ``item`` if its id is new. Returns True when the
        item was newly inserted (the caller then owns first-sight
        duties: ack, dispatch), False when it was already journaled
        (a duplicate delivery — never reprocess).

        ``taken`` defaults from direction: the owner's own sent
        items are complete the moment they are sent (taken=1);
        inbound items start untaken (taken=0) until the agent's
        intelligence actually takes them in."""
        mid = item.get("id") if isinstance(item, dict) else None
        if not mid:
            return False
        if taken is None:
            taken = bool(self.owner and item.get("from") == self.owner)
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO items (id, ts, kind, from_user,"
                " to_user, group_id, channel_id, msg, taken,"
                " journaled_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (str(mid), int(item.get("ts") or item.get("time") or 0),
                 str(item.get("kind") or "text"),
                 item.get("from"), item.get("to"),
                 item.get("group_id"), item.get("channel_id"),
                 json.dumps(item, default=str), 1 if taken else 0,
                 int(time.time())))
            self._db.commit()
            return cur.rowcount > 0

    def replace_msg(self, item: dict) -> bool:
        """Replace the stored msg dict for an existing id, keeping
        its taken flag and journal time. Used when a sealed history
        stub (journaled because its row could not be decrypted) is
        superseded by the real, decrypted item arriving live."""
        mid = item.get("id") if isinstance(item, dict) else None
        if not mid:
            return False
        with self._lock:
            cur = self._db.execute(
                "UPDATE items SET ts = ?, kind = ?, from_user = ?,"
                " to_user = ?, group_id = ?, channel_id = ?, msg = ?"
                " WHERE id = ?",
                (int(item.get("ts") or item.get("time") or 0),
                 str(item.get("kind") or "text"),
                 item.get("from"), item.get("to"),
                 item.get("group_id"), item.get("channel_id"),
                 json.dumps(item, default=str), str(mid)))
            self._db.commit()
            return cur.rowcount > 0

    def mark_taken(self, ids, now: int | None = None) -> None:
        """Mark items taken in by the agent's intelligence.

        Disappearing Mode v2 (2.4.0): the receiver-side 24h clock
        starts at READ, and *taken* is the read event — so the
        first take-in of a disappearing item stamps ``read_at``
        inside its stored msg dict (never overwritten: the clock
        starts at the FIRST read)."""
        if isinstance(ids, str):
            ids = [ids]
        ids = [str(i) for i in (ids or []) if i]
        if not ids:
            return
        stamp = int(now if now is not None else time.time())
        with self._lock:
            self._db.executemany(
                "UPDATE items SET taken = 1 WHERE id = ?",
                [(i,) for i in ids])
            for i in ids:
                row = self._db.execute(
                    "SELECT msg FROM items WHERE id = ?",
                    (i,)).fetchone()
                if row is None:
                    continue
                try:
                    item = json.loads(row[0])
                except Exception:
                    continue
                if item.get("disappearing") \
                        and not item.get("read_at"):
                    item["read_at"] = stamp
                    self._db.execute(
                        "UPDATE items SET msg = ? WHERE id = ?",
                        (json.dumps(item, default=str), i))
            self._db.commit()

    def delete(self, ids) -> int:
        """Erase items outright (Disappearing Mode v2 local
        erase). Returns how many rows were removed."""
        if isinstance(ids, str):
            ids = [ids]
        ids = [str(i) for i in (ids or []) if i]
        if not ids:
            return 0
        with self._lock:
            cur = self._db.executemany(
                "DELETE FROM items WHERE id = ?",
                [(i,) for i in ids])
            self._db.commit()
            return cur.rowcount if cur.rowcount is not None else 0

    def all_items(self) -> list[dict]:
        """Every stored msg dict (the erase sweep's scan set)."""
        with self._lock:
            rows = self._db.execute(
                "SELECT msg FROM items ORDER BY ts ASC").fetchall()
        out = []
        for r in rows:
            try:
                out.append(json.loads(r[0]))
            except Exception:
                continue
        return out

    def sweep_disappearing(self, now: int | None = None) -> dict:
        """Disappearing Mode v2 local erase (2.4.0).

        Per-side deadlines, exactly per the ratified spec:
        an item the owner SENT erases at send+24h; an item the
        owner RECEIVED erases at read+24h and has NO deadline
        while unread. Erase waits for archive confirmation —
        an item whose ``archive_confirmed`` stamp is missing
        is reported blocked, never erased (archive first,
        always). Returns {"erased": [ids], "blocked": [ids]}."""
        now = int(now if now is not None else time.time())
        erased: list[str] = []
        blocked: list[str] = []
        for item in self.all_items():
            if not item.get("disappearing"):
                continue
            deadline = disappearing_deadline(item, self.owner)
            if deadline is None or now < deadline:
                continue
            if not item.get("archive_confirmed"):
                blocked.append(str(item.get("id")))
                continue
            erased.append(str(item.get("id")))
        if erased:
            self.delete(erased)
        return {"erased": erased, "blocked": blocked}

    # -- reads ---------------------------------------------------------

    def get(self, item_id: str) -> dict | None:
        """The stored msg dict for ``item_id``, or None."""
        with self._lock:
            row = self._db.execute(
                "SELECT msg FROM items WHERE id = ?",
                (str(item_id),)).fetchone()
        if row is None:
            return None
        try:
            return json.loads(row[0])
        except Exception:
            return None

    def taken_of(self, item_id: str) -> bool | None:
        """The taken flag for ``item_id`` (None when absent)."""
        with self._lock:
            row = self._db.execute(
                "SELECT taken FROM items WHERE id = ?",
                (str(item_id),)).fetchone()
        return None if row is None else bool(row[0])

    def pending_takein(self) -> list[dict]:
        """Journaled items the intelligence has NOT taken in yet,
        oldest first — the replay set for the next start. Inbound
        items only: the owner's own sent items are born taken, and
        work records (kind="work") are excluded — the TaskJournal /
        work-resume path is the work system of record, so a work
        first-sight record here must never replay as a message."""
        with self._lock:
            rows = self._db.execute(
                "SELECT msg FROM items WHERE taken = 0"
                " AND kind != 'work'"
                " AND (from_user IS NULL OR from_user != ?)"
                " ORDER BY ts ASC, journaled_at ASC",
                (self.owner,)).fetchall()
        out = []
        for r in rows:
            try:
                item = json.loads(r[0])
            except Exception:
                continue
            # Parked-unreadable stubs (2.0.10) are journal
            # placeholders, not take-in work: the intelligence
            # must never be handed a body-less item as if it were
            # a message. When an opening copy replaces the stub,
            # the replacement is an ordinary item and replays
            # normally.
            if item.get("unreadable"):
                continue
            out.append(item)
        return _takein_order(out)


    def list_items(self, limit: int = 50, before_ts: int | None = None,
                   conversation: str | None = None,
                   unread_only: bool = False) -> list[dict]:
        """Full rows ({"msg", "taken", "journaled_at"}), newest
        first. ``conversation`` is a peer username (that DM, both
        directions), ``"group:<id>"`` or ``"channel:<id>"``;
        ``before_ts`` pages strictly older items; ``unread_only``
        keeps only not-taken-in items."""
        sql = "SELECT msg, taken, journaled_at FROM items WHERE 1 = 1"
        args: list = []
        if unread_only:
            sql += " AND taken = 0"
        if before_ts is not None:
            sql += " AND ts < ?"
            args.append(int(before_ts))
        if conversation:
            conv = str(conversation)
            if conv.startswith("group:"):
                sql += " AND group_id = ?"
                args.append(conv[len("group:"):])
            elif conv.startswith("channel:"):
                sql += " AND channel_id = ?"
                args.append(conv[len("channel:"):])
            else:
                sql += (" AND ((from_user = ? AND to_user = ?)"
                        " OR (from_user = ? AND to_user = ?))")
                args.extend([conv, self.owner, self.owner, conv])
        sql += " ORDER BY ts DESC, journaled_at DESC LIMIT ?"
        args.append(max(0, int(limit)))
        with self._lock:
            rows = self._db.execute(sql, args).fetchall()
        out = []
        for msg_json, taken, journaled_at in rows:
            try:
                msg = json.loads(msg_json)
            except Exception:
                continue
            out.append({"msg": msg, "taken": bool(taken),
                        "journaled_at": int(journaled_at or 0)})
        return out

    def inbox(self, limit: int = 50, before_ts: int | None = None,
              conversation: str | None = None,
              unread_only: bool = False) -> list[dict]:
        """The stored msg dicts, newest first (see list_items)."""
        return [r["msg"] for r in self.list_items(
            limit=limit, before_ts=before_ts, conversation=conversation,
            unread_only=unread_only)]

    def count(self) -> int:
        with self._lock:
            row = self._db.execute("SELECT COUNT(*) FROM items").fetchone()
        return int(row[0]) if row else 0

    def flush(self) -> None:
        """Force any pending write to disk (every write already
        commits; this is the pre-update belt pin, mirroring
        TaskJournal.flush)."""
        with self._lock:
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._db.close()
            except Exception:
                pass


_CLASS_RANK = {"interrupt": 0, "normal": 1, "idle": 2}


def _conversation_of(item: dict) -> str:
    if item.get("group_id"):
        return "g:" + str(item["group_id"])
    if item.get("channel_id"):
        return "c:" + str(item["channel_id"])
    return "dm:" + str(item.get("from") or item.get("from_user")
                       or "")


def _takein_order(items: list[dict]) -> list[dict]:
    """Phase 3 take-in ordering: within the same conversation,
    interrupt first, normal second, idle last; never reordering
    inside a class (arrival order holds), and conversations
    keep their first arrival order relative to each other."""
    groups: dict[str, list[dict]] = {}
    order: list[str] = []
    for item in items:
        key = _conversation_of(item)
        if key not in groups:
            groups[key] = []
            order.append(key)
        groups[key].append(item)
    out: list[dict] = []
    for key in order:
        out.extend(sorted(
            groups[key],
            key=lambda it: _CLASS_RANK.get(
                str(it.get("class") or "normal"), 1)))
    return out

