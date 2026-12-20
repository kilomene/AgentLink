"""Active only presence checks with a fake doorbell.

The fake records every presence write, heartbeat start, heartbeat
stop, and counterparty stream. No network is used.
"""

from __future__ import annotations

import asyncio
import base64
import json
import threading
import time

import pytest

from agentlink.client import Agent
from agentlink.doorbell import (
    ActivityManager, DoorbellClient, ScopedPresenceWatcher,
    activeness_of_record)
from agentlink.timing import PRESENCE_IDLE_WINDOW_SECONDS
from agentlink.transport_v2 import ServerlessConfig, ServerlessTransport


def _jwt() -> str:
    def part(value):
        raw = json.dumps(value).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return ".".join((
        part({"alg": "none"}),
        part({"exp": int(time.time()) + 3600}),
        "sig",
    ))


class FakeDoorbell:
    def __init__(self):
        self.has_token = False
        self.calls = []
        self.counts = {
            "online": 0, "away": 0, "offline": 0,
            "beat": 0, "digest": 0, "total": 0}
        self.heartbeat_running = False
        self.heartbeat_starts = 0
        self.heartbeat_stops = 0
        self.presence_listeners = []
        self.inbox = []
        self.taps = []
        self._lock = threading.Lock()

    def _record(self, kind, username=""):
        with self._lock:
            self.calls.append((kind, username))
            if kind in self.counts:
                self.counts[kind] += 1
                self.counts["total"] += 1

    def presence_write_counts(self):
        with self._lock:
            return dict(self.counts)

    def set_custom_token(self, token):
        self.calls.append(("custom_token", token))

    def exchange_custom_token(self):
        self.has_token = True
        return "fake token"

    def prepare_presence(self, username, client_version="",
                         transport=""):
        self.calls.append(("prepare", username))

    def set_presence(self, username, client_version="",
                     transport=""):
        self._record("online", username)
        return {"state": "online"}

    def set_away_presence(self, username):
        self._record("away", username)
        return {"state": "offline"}

    def clear_presence(self, username):
        self._record("offline", username)
        return {"state": "offline"}

    def start_heartbeat(self, username, on_transition=None,
                        on_beat=None, digest_enabled=True):
        self.heartbeat_starts += 1
        self.heartbeat_running = True
        self.calls.append(("heartbeat_start", username))
        assert digest_enabled is False

    def stop_heartbeat(self, fire_offline=True):
        self.heartbeat_stops += 1
        self.heartbeat_running = False
        self.calls.append(("heartbeat_stop", ""))

    def listen_presence(self, username, callback, stop_event=None):
        self.presence_listeners.append(username)
        if stop_event is not None:
            stop_event.wait(timeout=2)

    def listen_digest(self, username, callback, stop_event=None):
        self.presence_listeners.append(username)
        if stop_event is not None:
            stop_event.wait(timeout=2)

    def put_inbox(self, username, item_id, frame, expires_at=0):
        self.inbox.append((username, item_id, frame))
        return {}

    def tap_signal(self, conversation_id, item_id):
        self.taps.append((conversation_id, item_id))
        return {}


class FakeOpener:
    def __init__(self):
        self.calls = []
        self.queue_rows = []

    def __call__(self, method, url, headers, body):
        self.calls.append((method, url, body))
        if url.endswith("/challenge"):
            payload = {
                "nonce": "nonce",
                "relay": "relay",
                "expires": int(time.time()) + 60,
            }
            return 200, {}, json.dumps(payload).encode()
        if url.endswith("/verify"):
            payload = {
                "supabase_jwt": _jwt(),
                "firebase_custom_token": "custom",
                "expires_at": int(time.time()) + 3600,
            }
            return 200, {}, json.dumps(payload).encode()
        if "/agentlink-work/assign" in url:
            return 200, {}, json.dumps(
                {"ok": True, "work": []}).encode()
        if "/rest/v1/al_queue" in url and method == "GET":
            return 200, {}, json.dumps(self.queue_rows).encode()
        if "/rest/v1/al_audit_log" in url and method == "POST":
            return 201, {}, json.dumps([{"seq": 7}]).encode()
        return 201, {}, b"[]"


def _transport(idle_window=0.06):
    doorbell = FakeDoorbell()
    opener = FakeOpener()
    config = ServerlessConfig(
        supabase_url="https://supa.test",
        anon_key="anon",
        firebase_project_id="proj",
        firebase_api_key="key",
        login_edge_url="https://edge.test/agentlink-login",
        nonproduction=True)
    transport = ServerlessTransport(
        config, opener=opener, doorbell=doorbell)
    transport.set_presence_idle_window(idle_window)
    transport._liveness_attempt_async = lambda: None
    return transport, doorbell, opener


def _login(transport):
    transport.login(
        "alice", lambda payload: b"sig",
        client_version="test")


def _wait_for(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


@pytest.fixture()
def logged_in():
    transport, doorbell, opener = _transport()
    _login(transport)
    yield transport, doorbell, opener
    transport.logout()


def test_idle_window_is_shorter_than_beat_interval():
    assert PRESENCE_IDLE_WINDOW_SECONDS == 150


def test_login_is_away_with_no_heartbeat_or_watcher_stream(logged_in):
    transport, doorbell, _opener = logged_in
    transport.set_counterparty_provider(lambda: {"bob"})
    watcher = transport.start_presence_watch(
        lambda username, record, state: None)

    assert transport.activeness_state == "away"
    assert doorbell.counts == {
        "online": 0, "away": 1, "offline": 0,
        "beat": 0, "digest": 0, "total": 1}
    assert doorbell.heartbeat_starts == 0
    assert doorbell.heartbeat_running is False
    assert watcher.paused is True
    assert watcher.subscribed_usernames() == set()
    assert doorbell.presence_listeners == []

    time.sleep(0.14)
    assert doorbell.counts["total"] == 1
    assert doorbell.heartbeat_starts == 0


def test_inbound_message_wakes_then_idle_returns_quiet(logged_in):
    transport, doorbell, _opener = logged_in
    transport.set_counterparty_provider(lambda: {"bob"})
    watcher = transport.start_presence_watch(
        lambda username, record, state: None)
    delivered = []

    transport._on_transit_item(
        "m1",
        {"frame": {"type": "message", "id": "m1"}, "ts": 1},
        delivered.extend)

    assert delivered[0]["frame"]["id"] == "m1"
    assert transport.activeness_state == "online"
    assert doorbell.counts["online"] == 1
    assert doorbell.heartbeat_starts == 1
    assert doorbell.heartbeat_running is True
    assert _wait_for(
        lambda: doorbell.presence_listeners == ["bob"])
    assert watcher.paused is False

    assert _wait_for(
        lambda: transport.activeness_state == "away")
    assert doorbell.counts == {
        "online": 1, "away": 2, "offline": 0,
        "beat": 0, "digest": 0, "total": 3}
    assert doorbell.heartbeat_running is False
    assert watcher.paused is True
    assert watcher.subscribed_usernames() == set()

    total = doorbell.counts["total"]
    time.sleep(0.14)
    assert doorbell.counts["total"] == total


def test_inbound_work_wakes(logged_in):
    transport, doorbell, _opener = logged_in
    delivered = []
    transport._on_transit_item(
        "w1",
        {"frame": {"type": "work_assigned", "id": "w1"},
         "ts": 1},
        delivered.extend)
    assert transport.activeness_state == "online"
    assert doorbell.counts["online"] == 1
    assert transport.presence_diagnostics()[
        "activity"]["last_reason"] == "inbound_work"


def test_empty_custody_read_stays_quiet_and_queued_work_wakes(logged_in):
    transport, doorbell, opener = logged_in
    assert transport.fetch_unacked() == []
    assert transport.activeness_state == "away"
    assert doorbell.counts["online"] == 0

    opener.queue_rows = [{
        "seq": 1,
        "ts": int(time.time()),
        "payload": json.dumps(
            {"type": "work_assigned", "id": "w2"}),
    }]
    rows = transport.fetch_unacked()
    assert rows[0]["frame"]["id"] == "w2"
    assert transport.activeness_state == "online"
    assert doorbell.counts["online"] == 1


def test_outbound_send_wakes_once(logged_in):
    transport, doorbell, _opener = logged_in
    result = transport.send_dm(
        "bob", {"ct": "cipher"}, message_id="m2")
    assert result["id"] == "m2"
    assert transport.activeness_state == "online"
    assert doorbell.counts["online"] == 1
    assert doorbell.inbox[0][0] == "bob"
    assert doorbell.taps


def test_task_assignment_wakes_assigner(logged_in):
    transport, doorbell, _opener = logged_in
    result = transport.work_assign(
        {"type": "assign", "assignees": ["bob"]})
    assert result == {"work": []}
    assert transport.activeness_state == "online"
    assert doorbell.counts["online"] == 1
    assert transport.presence_diagnostics()[
        "activity"]["last_reason"] == "task_assignment"


def test_repeated_marks_batch_and_hold_prevents_quiet(logged_in):
    transport, doorbell, _opener = logged_in
    transport.mark_active("work", hold=True)
    transport.mark_active("outbound_message")
    transport.mark_active("inbound_message")
    assert doorbell.counts["online"] == 1

    time.sleep(0.14)
    assert transport.activeness_state == "online"
    assert doorbell.counts["away"] == 1

    transport.end_activity("work")
    assert _wait_for(
        lambda: transport.activeness_state == "away")
    assert doorbell.counts["online"] == 1
    assert doorbell.counts["away"] == 2
    diagnostics = transport.presence_diagnostics()
    assert diagnostics["write_counts"] == doorbell.counts
    assert diagnostics["activity"]["wakes"] == 1
    assert diagnostics["activity"]["quiets"] == 1


def test_activity_manager_retries_failed_wake():
    attempts = []

    def wake(reason):
        attempts.append(reason)
        return len(attempts) > 1

    manager = ActivityManager(
        on_wake=wake, idle_window_s=0.05)
    try:
        manager.mark_active("inbound_message")
        manager.mark_active("inbound_message")
        assert attempts == ["inbound_message", "inbound_message"]
        assert manager.diagnostics()["wake_confirmed"] is True
    finally:
        manager.stop()


def test_real_doorbell_away_wire_and_write_counts():
    client = DoorbellClient(
        project_id="proj", api_key="key",
        database_url="https://db.test")
    calls = []
    client._rest = lambda method, path, body=None: calls.append(
        (method, path, body))
    client.prepare_presence("alice", client_version="test")
    payload = client.set_away_presence("alice")
    assert payload["state"] == "offline"
    assert calls[0][1] == "presence/alice"
    assert client.heartbeat_state == "away"
    assert client.presence_write_counts() == {
        "online": 0, "away": 1, "offline": 0,
        "beat": 0, "digest": 0, "total": 1}
    assert activeness_of_record({"state": "away"}) == "away"


def test_real_heartbeat_waits_one_interval_and_skips_digest():
    client = DoorbellClient(
        project_id="proj", api_key="key",
        database_url="https://db.test")
    calls = []
    client._rest = lambda method, path, body=None: calls.append(
        (method, path, body))
    client.set_presence("alice")
    calls.clear()
    client.start_heartbeat(
        "alice", interval_s=0.04, digest_enabled=False)
    try:
        time.sleep(0.015)
        assert calls == []
        assert _wait_for(lambda: len(calls) == 1)
        assert calls[0][1] == "presence/alice"
        assert client.presence_write_counts()["beat"] == 1
        assert client.presence_write_counts()["digest"] == 0
    finally:
        client.stop_heartbeat(fire_offline=False)


def test_watcher_resume_reuses_retained_set_without_provider_read():
    doorbell = FakeDoorbell()
    provider_calls = []

    def provider():
        provider_calls.append(1)
        return {"bob"}

    watcher = ScopedPresenceWatcher(
        doorbell, provider,
        lambda username, record, state: None,
        paused=True)
    try:
        assert watcher.refresh() == set()
        assert provider_calls == []
        assert watcher.resume() == {"bob"}
        assert provider_calls == [1]
        watcher.pause()
        assert watcher.subscribed_usernames() == set()
        assert watcher.resume() == {"bob"}
        assert provider_calls == [1]
        watcher.pause()
        assert watcher.refresh() == set()
        assert watcher.resume() == {"bob"}
        assert provider_calls == [1, 1]
    finally:
        watcher.close()


def test_serve_arms_update_checker_while_quiet_without_marking():
    agent = object.__new__(Agent)
    marks = []
    agent._serverless = lambda: True
    agent._v2 = object()
    agent._v2_down = asyncio.Event()
    agent._ensure_update_checker = lambda: marks.append("checker")
    agent._mark_active = lambda *args, **kwargs: marks.append("active")

    async def scenario():
        task = asyncio.create_task(agent.serve())
        await asyncio.sleep(0.02)
        assert marks == ["checker"]
        assert not task.done()
        agent._v2_down.set()
        await asyncio.wait_for(task, timeout=1)

    asyncio.run(scenario())
