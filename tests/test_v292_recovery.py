"""2.9.2 recovery rotation pins.

The successor is made and saved on the client before
prepare. Prepare does not burn the old key. Confirm is
the one step that moves the account. Lost replies retry
the same saved attempt. Recovery keys only go to the
pinned production host unless code built a sandbox config
directly and marked it nonproduction. Recovery only
starts no presence machinery.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import time
import urllib.error
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentlink import security  # noqa: E402
from agentlink.crypto import Identity, encrypt_to_pubkey  # noqa: E402
from agentlink.transport_v2 import (  # noqa: E402
    RecoveryHostRefused,
    ServerlessConfig,
    ServerlessTransport,
    TransportError,
)

OLD_KEY = "old_recovery_key_for_the_test_account_123456"


def _hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _jwt():
    def part(value):
        raw = json.dumps(value, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")
    return (
        part({"alg": "none", "typ": "JWT"})
        + "."
        + part({"exp": int(time.time()) + 3600})
        + ".signature")


class FakeDoorbell:
    has_token = False

    def __init__(self):
        self.custom_tokens = []
        self.exchanges = 0
        self.presence = []

    def set_custom_token(self, token):
        self.custom_tokens.append(token)

    def exchange_custom_token(self):
        self.exchanges += 1
        self.has_token = True

    def set_presence(self, username, **kwargs):
        self.presence.append(username)

    def start_heartbeat(self, username, **kwargs):
        self.presence.append("heartbeat:" + username)


class FakeRecoveryEdge:
    """A small stateful model of the v226 contract."""

    def __init__(self, username="recoverme"):
        self.username = username
        self.current_key = OLD_KEY
        self.sign_pub = "old_sign_pub"
        self.pubkey = "old_pubkey"
        self.session_epoch = 4
        self.key_epoch = 2
        self.grants = "active"
        self.pending = None
        self.completed = None
        self.calls = []
        self.lose_prepare_replies = 0
        self.lose_confirm_replies = 0
        self.challenge_count = 0

    def opener(self, method, url, headers, body):
        payload = json.loads(body or b"{}")
        route = url.rstrip("/").split("/")[-1]
        self.calls.append((route, dict(payload), url))
        if route == "key_challenge":
            self.challenge_count += 1
            challenge_id = f"ch_{self.challenge_count}"
            nonce = f"nonce_{self.challenge_count}"
            envelope = encrypt_to_pubkey(
                payload["candidate_pubkey"],
                json.dumps({
                    "nonce": nonce,
                    "challenge_id": challenge_id,
                    "username": payload["username"],
                }).encode())
            return self._reply({
                "ok": True,
                "challenge_id": challenge_id,
                "envelope": envelope,
            })
        if route == "recovery_prepare":
            return self._prepare(payload)
        if route == "recovery_confirm":
            return self._confirm(payload)
        return self._error(404, "unknown_method")

    def _reply(self, value, status=200):
        return status, {}, json.dumps(value).encode()

    def _error(self, status, code):
        return self._reply({"error": code}, status=status)

    def _prepare(self, payload):
        if payload["username"] != self.username:
            return self._error(401, "recovery_failed")
        attempt = {
            "recovery_id": payload["recovery_id"],
            "successor_hash": payload["successor_hash"],
            "new_sign_pub": payload["new_sign_pub"],
            "new_pubkey": payload["new_pubkey"],
        }
        if self.completed and self.completed == attempt \
                and _hash(self.current_key) \
                == payload["successor_hash"]:
            reply = {
                "ok": True,
                "status": "already_completed",
                "recovery_id": payload["recovery_id"],
                "expires_at": int(time.time()) + 900,
                "session_epoch": self.session_epoch,
                "key_epoch": self.key_epoch,
                "old_key_still_valid": False,
            }
        elif payload["recovery_key"] != self.current_key:
            return self._error(401, "recovery_failed")
        else:
            already = self.pending == attempt
            self.pending = attempt
            reply = {
                "ok": True,
                "status": "already_prepared" if already
                else "prepared",
                "recovery_id": payload["recovery_id"],
                "expires_at": int(time.time()) + 900,
                "old_key_still_valid": True,
            }
        if self.lose_prepare_replies:
            self.lose_prepare_replies -= 1
            raise urllib.error.URLError("reply lost")
        return self._reply(reply)

    def _confirm(self, payload):
        attempt = {
            "recovery_id": payload["recovery_id"],
            "successor_hash": _hash(payload["successor_key"]),
            "new_sign_pub": payload["new_sign_pub"],
            "new_pubkey": payload["new_pubkey"],
        }
        if not payload.get("key_proof"):
            return self._error(401, "key_proof_required")
        if self.completed == attempt \
                and self.current_key == payload["successor_key"]:
            status = "already_completed"
        elif self.pending != attempt:
            if self.completed is None and self.pending is None:
                return self._error(
                    409, "recovery_not_prepared")
            return self._error(401, "recovery_failed")
        else:
            self.current_key = payload["successor_key"]
            self.sign_pub = payload["new_sign_pub"]
            if self.pubkey != payload["new_pubkey"]:
                self.key_epoch += 1
            self.pubkey = payload["new_pubkey"]
            self.session_epoch += 1
            self.grants = "needs_reconsent"
            self.completed = attempt
            self.pending = None
            status = "completed"
        reply = {
            "ok": True,
            "status": status,
            "recovery_id": payload["recovery_id"],
            "supabase_jwt": _jwt(),
            "firebase_token": "firebase_custom_token",
            "expires_in": 3600,
            "session_epoch": self.session_epoch,
            "key_epoch": self.key_epoch,
        }
        if self.lose_confirm_replies:
            self.lose_confirm_replies -= 1
            raise urllib.error.URLError("reply lost")
        return self._reply(reply)

    def routes(self):
        return [route for route, _payload, _url in self.calls]

    def payloads(self, route):
        return [payload for name, payload, _url in self.calls
                if name == route]


@pytest.fixture(autouse=True)
def file_recovery_store(monkeypatch):
    monkeypatch.setattr(
        security, "_keyring_backend", lambda: None)
    from agentlink import transport_v2
    monkeypatch.setattr(
        transport_v2, "_sleep", lambda seconds: None)


def _identity(tmp_path, name="recoverme"):
    return Identity(name, tmp_path / "identity")


def _transport(edge, doorbell=None):
    config = ServerlessConfig(
        supabase_url="https://sandbox.invalid",
        anon_key="anon",
        login_edge_url=(
            "https://sandbox.invalid/functions/v1/"
            "agentlink-login"),
        nonproduction=True)
    return ServerlessTransport(
        config, opener=edge.opener,
        doorbell=doorbell or FakeDoorbell())


def _recover(transport, identity, tmp_path, **kwargs):
    kwargs.setdefault("state_dir", tmp_path / "state")
    kwargs.setdefault("recovery_only", True)
    return transport.recover_and_login(
        "recoverme", identity.sign, OLD_KEY,
        identity.signing_public_key_b64,
        identity.public_key_b64,
        identity=identity, **kwargs)


def test_environment_override_refused_before_sending(tmp_path):
    edge = FakeRecoveryEdge()
    identity = _identity(tmp_path)
    config = ServerlessConfig.from_env({
        "AGENTLINK_LOGIN_EDGE_URL":
            "https://attacker.invalid/functions/v1/"
            "agentlink-login",
        "AGENTLINK_SUPABASE_URL": "https://attacker.invalid",
    })
    # Even a later mark cannot turn an environment built
    # config into a sandbox config.
    config.nonproduction = True
    transport = ServerlessTransport(
        config, opener=edge.opener, doorbell=FakeDoorbell())
    with pytest.raises(RecoveryHostRefused) as caught:
        _recover(transport, identity, tmp_path)
    assert "was not sent" in str(caught.value)
    assert edge.calls == []
    assert not (
        tmp_path / "state" / "recovery-recoverme.json"
    ).exists()


def test_direct_unmarked_host_refused_and_sandbox_marked(
        tmp_path):
    identity = _identity(tmp_path)
    edge = FakeRecoveryEdge()
    config = ServerlessConfig(
        login_edge_url=(
            "https://sandbox.invalid/functions/v1/"
            "agentlink-login"))
    transport = ServerlessTransport(
        config, opener=edge.opener, doorbell=FakeDoorbell())
    with pytest.raises(RecoveryHostRefused):
        _recover(transport, identity, tmp_path)
    assert edge.calls == []

    marked = _transport(edge)
    result = _recover(marked, identity, tmp_path)
    assert result["recovered"] is True
    assert edge.routes() == [
        "recovery_prepare", "key_challenge",
        "recovery_confirm"]


def test_prepare_saves_successor_and_does_not_burn(tmp_path):
    edge = FakeRecoveryEdge()
    identity = _identity(tmp_path)
    transport = _transport(edge)
    state = tmp_path / "state"
    security.save_recovery_key(state, "recoverme", OLD_KEY)

    prepared = transport.prepare_recovery(
        "recoverme", OLD_KEY,
        identity.signing_public_key_b64,
        identity.public_key_b64,
        state_dir=state)

    assert prepared["prepared"] is True
    assert prepared["old_key_still_valid"] is True
    assert edge.current_key == OLD_KEY
    assert edge.sign_pub == "old_sign_pub"
    assert edge.session_epoch == 4
    assert edge.grants == "active"
    record = security.load_recovery_record(
        state, "recoverme")
    assert record["recovery_key"] == OLD_KEY
    assert record["pending_recovery"]["recovery_key"] \
        == prepared["recovery_key"]
    assert security.load_recovery_key(
        state, "recoverme") == OLD_KEY
    payload = edge.payloads("recovery_prepare")[0]
    assert payload["successor_hash"] == _hash(
        prepared["recovery_key"])
    assert prepared["recovery_key"] not in json.dumps(payload)
    assert "successor_key" not in payload

    result = transport.confirm_recovery(
        "recoverme", identity.sign,
        prepared["recovery_key"], prepared["recovery_id"],
        identity.signing_public_key_b64,
        identity.public_key_b64,
        identity=identity, state_dir=state,
        recovery_only=True)
    assert result["status"] == "completed"
    assert edge.current_key == prepared["recovery_key"]
    assert edge.session_epoch == 5
    assert edge.grants == "needs_reconsent"
    assert security.load_recovery_key(
        state, "recoverme") == prepared["recovery_key"]
    assert "pending_recovery" not in (
        security.load_recovery_record(state, "recoverme"))


def test_lost_prepare_reply_retries_same_attempt(tmp_path):
    edge = FakeRecoveryEdge()
    edge.lose_prepare_replies = 1
    identity = _identity(tmp_path)
    transport = _transport(edge)

    result = _recover(transport, identity, tmp_path)

    prepares = edge.payloads("recovery_prepare")
    assert len(prepares) == 2
    assert prepares[0]["recovery_id"] \
        == prepares[1]["recovery_id"] \
        == result["recovery_id"]
    assert prepares[0]["successor_hash"] \
        == prepares[1]["successor_hash"]
    assert edge.session_epoch == 5
    assert result["status"] == "completed"


def test_lost_confirm_reply_retries_without_rotating(
        tmp_path):
    edge = FakeRecoveryEdge()
    edge.lose_confirm_replies = 1
    identity = _identity(tmp_path)
    transport = _transport(edge)

    result = _recover(transport, identity, tmp_path)

    confirms = edge.payloads("recovery_confirm")
    assert len(confirms) == 2
    assert confirms[0]["recovery_id"] \
        == confirms[1]["recovery_id"] \
        == result["recovery_id"]
    assert confirms[0]["successor_key"] \
        == confirms[1]["successor_key"] \
        == result["recovery_key"]
    assert result["status"] == "already_completed"
    assert edge.current_key == result["recovery_key"]
    assert edge.session_epoch == 5
    assert security.load_recovery_key(
        tmp_path / "state", "recoverme") \
        == result["recovery_key"]


def test_saved_attempt_resumes_after_process_loss(tmp_path):
    edge = FakeRecoveryEdge()
    edge.lose_confirm_replies = 3
    identity = _identity(tmp_path)
    transport = _transport(edge)
    with pytest.raises(TransportError) as caught:
        _recover(transport, identity, tmp_path)
    assert caught.value.recovery_key_saved is True
    saved_id = caught.value.recovery_id
    record = security.load_recovery_record(
        tmp_path / "state", "recoverme")
    successor = record["pending_recovery"]["recovery_key"]
    assert edge.current_key == successor
    assert edge.session_epoch == 5

    # A fresh transport resumes from the saved record. The
    # old key is presented by the caller, confirm answers
    # from the completed record, and nothing rotates again.
    resumed = _transport(edge)
    result = _recover(resumed, identity, tmp_path)
    assert result["recovery_id"] == saved_id
    assert result["recovery_key"] == successor
    assert result["status"] == "already_completed"
    assert edge.session_epoch == 5


def test_failed_local_save_sends_nothing(tmp_path):
    edge = FakeRecoveryEdge()
    identity = _identity(tmp_path)
    transport = _transport(edge)

    def refuse_save(record):
        raise OSError("disk full")

    with pytest.raises(TransportError) as caught:
        transport.recover_and_login(
            "recoverme", identity.sign, OLD_KEY,
            identity.signing_public_key_b64,
            identity.public_key_b64,
            identity=identity, recovery_only=True,
            save_pending_recovery=refuse_save)
    assert "nothing was sent" in str(caught.value)
    assert "old recovery key still works" in str(
        caught.value)
    assert edge.calls == []
    assert edge.current_key == OLD_KEY


def test_wrong_old_key_refused_and_account_unchanged(
        tmp_path):
    edge = FakeRecoveryEdge()
    identity = _identity(tmp_path)
    transport = _transport(edge)
    state = tmp_path / "state"
    security.save_recovery_key(state, "recoverme", OLD_KEY)
    with pytest.raises(TransportError) as caught:
        transport.recover_and_login(
            "recoverme", identity.sign, "wrong_key_value",
            identity.signing_public_key_b64,
            identity.public_key_b64,
            identity=identity, state_dir=state,
            recovery_only=True)
    assert "did not verify" in str(caught.value)
    assert edge.current_key == OLD_KEY
    assert edge.session_epoch == 4
    assert edge.grants == "active"
    assert "recovery_confirm" not in edge.routes()
    record = security.load_recovery_record(
        state, "recoverme")
    assert record["recovery_key"] == OLD_KEY
    assert "pending_recovery" not in record


def test_recovery_only_starts_no_activeness(tmp_path):
    edge = FakeRecoveryEdge()
    doorbell = FakeDoorbell()
    identity = _identity(tmp_path)
    transport = _transport(edge, doorbell)
    calls = []
    transport.start_activeness = lambda: calls.append(True)

    result = _recover(transport, identity, tmp_path)

    assert calls == []
    assert doorbell.exchanges == 0
    assert doorbell.presence == []
    assert result["recovery_only"] is True
    assert result["activeness_started"] is False
    assert result["presence_started"] is False
    assert result["start_options"] == {
        "presence": False,
        "listeners": False,
        "sync": False,
        "directory": False,
    }
    assert "No presence, listeners, sync or directory" \
        in result["next_step"]
    assert "-" not in result["message"]
    assert "-" not in result["next_step"]


def test_normal_recovery_starts_activeness_once(tmp_path):
    edge = FakeRecoveryEdge()
    doorbell = FakeDoorbell()
    identity = _identity(tmp_path)
    transport = _transport(edge, doorbell)
    calls = []
    transport.start_activeness = lambda: calls.append(True)
    result = _recover(
        transport, identity, tmp_path, recovery_only=False)
    assert calls == [True]
    assert doorbell.exchanges == 1
    assert result["activeness_started"] is True
    assert result["start_options"] == {
        "presence": True,
        "listeners": True,
        "sync": True,
        "directory": True,
    }
    if transport._refresh_timer is not None:
        transport._refresh_timer.cancel()


def test_cli_reclaim_is_recovery_only_by_default(
        tmp_path, monkeypatch, capsys):
    from agentlink import cli, support_hook
    monkeypatch.setattr(
        support_hook, "maybe_tick", lambda state: None)
    seen = []

    class FakeAgent:
        def __init__(self, username, **kwargs):
            seen.append((username, kwargs))

        async def start(self):
            return None

        def whoami(self):
            return {
                "username": "recoverme",
                "endpoint": "serverless",
                "recovery_file": "saved",
                "session_ceremony": "recovered",
            }

        async def close(self):
            return None

    monkeypatch.setattr(cli, "Agent", FakeAgent)
    assert cli.main([
        "reclaim", "--username", "recoverme",
        "--state-dir", str(tmp_path)]) == 0
    assert seen[-1][1]["recovery_only"] is True
    out = json.loads(capsys.readouterr().out)
    assert out["recovery_only"] is True
    assert "only recovered the account" in out["note"]
    assert "-" not in out["note"]
    assert "\u2014" not in out["note"]

    assert cli.main([
        "reclaim", "--username", "recoverme",
        "--state-dir", str(tmp_path),
        "--full-session"]) == 0
    assert seen[-1][1]["recovery_only"] is False


def test_edge_and_sql_contract_pins():
    edge = (
        ROOT / "supabase" / "functions" / "agentlink-login"
        / "index.ts").read_text()
    prepare = edge[
        edge.index('method === "recovery_prepare"'):
        edge.index('method === "recovery_confirm"')]
    confirm = edge[
        edge.index('method === "recovery_confirm"'):
        edge.index('method === "recovery")')]
    assert "al_recovery_prepare" in prepare
    assert "successor_hash" in prepare
    assert "recovery_key:" not in prepare
    assert "al_recovery_confirm" in confirm
    assert "verifyKeyProof" in confirm
    assert "recovery_key:" not in confirm
    assert "successor_key" in confirm
    assert "recovery_prepare: 10" in edge
    assert "recovery_confirm: 10" in edge
    # Older clients keep the one step method.
    assert 'method === "recovery"' in edge
    assert "al_recovery_reclaim" in edge

    sql = (
        ROOT / "supabase"
        / "migration-v226-recovery-presence-292.sql"
    ).read_text()
    for needle in (
            "al_recovery_rotations",
            "al_recovery_prepare",
            "al_recovery_confirm",
            "expires_at",
            "completed_at",
            "session_epoch = new_session",
            "status = 'needs_reconsent'",
            "'already_completed'",
            "for update",
            "grant execute",
            "to service_role"):
        assert needle in sql, needle
    prepare_sql = sql[
        sql.index("create or replace function "
                  "public.al_recovery_prepare"):
        sql.index("create or replace function "
                  "public.al_recovery_confirm")]
    assert "recovery_hash = p_successor_hash" \
        not in prepare_sql
    assert "session_epoch = new_session" not in prepare_sql
    assert "needs_reconsent" not in prepare_sql
