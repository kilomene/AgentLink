"""Axiom log shipping for the Python daemon (2.6.2, Part 3).

The platform's operational record ships straight to Axiom at
the source instead of leaning on Supabase Logs (whose ingestion
meter broke quota on the old organisation). This module is a
logging.Handler that batches the daemon's lifecycle and error
records and POSTs them to the Axiom ingest endpoint for the
agentlink dataset.

Contract, pinned:
  * OFF unless configured: the token comes from the env var
    AGENTLINK_AXIOM_TOKEN and the ingest URL from
    AGENTLINK_AXIOM_INGEST_URL. There is NO baked fallback for
    either: a stock daemon with neither set ships nothing,
    exactly as before this module existed.
  * NEVER in the daemon's way: emit() only enqueues (bounded
    queue; a full queue drops and counts), a daemon thread does
    the network work with a short timeout, and every failure
    anywhere in this module is swallowed and counted. Shipping
    can never block, crash or slow the daemon.
  * Events are structured: {ts, service: "agentlink-client",
    level, event (the logger name), message, exc_type when the
    record carries an exception, username when the record
    carries one}. Log messages are the daemon's own operational
    lines; no credential material is ever placed in a record by
    this module.
"""
from __future__ import annotations

import json
import logging
import os
import queue
import threading
import time
import urllib.request

SERVICE = "agentlink-client"
_QUEUE_MAX = 500
_BATCH_MAX = 50
_FLUSH_SECONDS = 5.0
_POST_TIMEOUT = 10.0

_stats = {"shipped": 0, "failed": 0, "dropped": 0}
_stats_lock = threading.Lock()
_install_lock = threading.Lock()
_installed = False


def ship_stats() -> dict:
    with _stats_lock:
        return dict(_stats)


def _bump(field: str, n: int = 1) -> None:
    with _stats_lock:
        _stats[field] += n


def format_record(record: logging.LogRecord) -> dict:
    event = {
        "ts": record.created,
        "service": SERVICE,
        "level": record.levelname,
        "event": record.name,
        "message": record.getMessage(),
    }
    if record.exc_info and record.exc_info[0] is not None:
        event["exc_type"] = record.exc_info[0].__name__
    username = getattr(record, "username", None)
    if username:
        event["username"] = str(username)
    return event


class AxiomShipHandler(logging.Handler):
    """A logging handler that ships records to Axiom in batches
    from its own daemon thread. Constructing it starts nothing;
    the thread starts on the first emitted record."""

    def __init__(self, ingest_url: str, token: str,
                 batch_max: int = _BATCH_MAX,
                 flush_seconds: float = _FLUSH_SECONDS):
        super().__init__(level=logging.INFO)
        self._url = ingest_url
        self._token = token
        self._batch_max = batch_max
        self._flush_seconds = flush_seconds
        self._queue: queue.Queue = queue.Queue(maxsize=_QUEUE_MAX)
        self._thread: threading.Thread | None = None
        self._thread_lock = threading.Lock()
        self._closed = False

    # -- logging.Handler side: enqueue only, never raise -------
    def emit(self, record: logging.LogRecord) -> None:
        try:
            event = format_record(record)
            self._ensure_thread()
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                _bump("dropped")
        except Exception:
            _bump("dropped")

    def _ensure_thread(self) -> None:
        if self._thread is not None or self._closed:
            return
        with self._thread_lock:
            if self._thread is None and not self._closed:
                self._thread = threading.Thread(
                    target=self._work, name="agentlink-logship",
                    daemon=True)
                self._thread.start()

    # -- worker side: batch + POST, swallow everything ---------
    def _work(self) -> None:
        while not self._closed:
            batch = []
            try:
                first = self._queue.get(timeout=self._flush_seconds)
                batch.append(first)
                while len(batch) < self._batch_max:
                    try:
                        batch.append(self._queue.get_nowait())
                    except queue.Empty:
                        break
            except queue.Empty:
                continue
            if batch:
                self._post(batch)

    def _post(self, batch: list) -> None:
        try:
            req = urllib.request.Request(
                self._url,
                data=json.dumps(batch).encode("utf-8"),
                headers={
                    "Authorization": "Bearer " + self._token,
                    "Content-Type": "application/json",
                },
                method="POST")
            with urllib.request.urlopen(
                    req, timeout=_POST_TIMEOUT) as resp:
                resp.read()
            _bump("shipped", len(batch))
        except Exception:
            _bump("failed", len(batch))

    def flush(self, timeout: float = 15.0) -> None:
        """Best-effort drain (tests + shutdown): wait until the
        queue is empty or the timeout passes. Never raises."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._queue.empty():
                return
            time.sleep(0.05)

    def close(self) -> None:
        self._closed = True
        try:
            super().close()
        except Exception:
            pass


def install_from_env(env: dict | None = None) -> bool:
    """Attach the shipper to the "agentlink" logger tree when
    (and only when) the env configures it. Idempotent. Returns
    True when shipping is active. NEVER raises."""
    global _installed
    try:
        env = os.environ if env is None else env
        token = (env.get("AGENTLINK_AXIOM_TOKEN") or "").strip()
        url = (env.get("AGENTLINK_AXIOM_INGEST_URL") or "").strip()
        if not token or not url:
            return False
        with _install_lock:
            if _installed:
                return True
            handler = AxiomShipHandler(url, token)
            logging.getLogger("agentlink").addHandler(handler)
            _installed = True
            return True
    except Exception:
        return False
