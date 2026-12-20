"""Open registration with legacy provisioning compatibility.

First registration is automatic for a free username since
2.8.1. No provisioning grant and no operator approval are
required. The optional legacy field remains only so older
callers keep working:

* when a legacy grant is supplied, the register request carries
  it as ``provisioning_grant`` and a valid grant may be consumed;
* when none is supplied, the register request omits the field;
* recovery reclaim never carries a grant;
* a legacy server refusal is preserved verbatim for diagnosis,
  while current client wording directs the agent to update and
  retry setup rather than ask for a grant;
* source pins keep the login door, CLI help, setup, ceremony,
  operator tooling, support wording, and README from restoring
  the retired requirement in words.

The key possession handshake remains mandatory. The fake Edge
answers the challenge with a real envelope sealed to the
candidate pubkey, so the attached proof is genuine.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentlink.crypto import Identity, encrypt_to_pubkey  # noqa: E402
from agentlink.transport_v2 import (ServerlessConfig,
                                    ServerlessTransport,  # noqa: E402
                                    TransportError)


def _transport(captured, reply=None, error=None):
    t = ServerlessTransport.__new__(ServerlessTransport)
    t.username = ""
    t._decision_link = ""
    t._decision_detail = None
    t.client_version = ""
    t.config = ServerlessConfig(
        login_edge_url="https://edge.test/agentlink-login",
        nonproduction=True)

    def _pre(username, signer, client_version="",
             decision_link=None, decision_link_detail=None):
        t.username = username

    t._session_preamble = _pre

    def _edge(route, payload):
        captured.append((route, dict(payload)))
        if route == "key_challenge":
            # A genuine challenge: seal the nonce to the
            # candidate pubkey exactly as the login Edge does.
            envelope = encrypt_to_pubkey(
                payload["candidate_pubkey"],
                json.dumps({"nonce": "n-1", "challenge_id": "ch-1",
                            "username": payload["username"]}).encode())
            return {"challenge_id": "ch-1", "envelope": envelope}
        if error is not None:
            raise error
        if route == "recovery_prepare":
            return {"ok": True, "status": "prepared",
                    "recovery_id": payload["recovery_id"]}
        if route == "recovery_confirm":
            return {"ok": True, "status": "completed",
                    "recovery_id": payload["recovery_id"],
                    "supabase_jwt": "jwt"}
        return reply or {"ok": True}

    t._edge_post = _edge
    t._adopt_tokens = lambda username, r, **_kw: {"username": username}
    t.start_activeness = lambda: None
    return t


def _identity(tmp_path, name="newagent"):
    return Identity(name, tmp_path / "state")


def _proof_of(captured, route):
    payloads = [p for r, p in captured if r == route]
    assert payloads, f"no {route} call captured"
    proof = payloads[0].get("key_proof")
    assert proof, f"{route} carries no key_proof"
    return proof


def test_register_carries_legacy_grant_when_supplied(tmp_path):
    cap = []
    t = _transport(cap, reply={
        "ok": True,
        "recovery_key": "recovery",
        "registration": {
            "automatic": True,
            "provisioning_grant_required": False,
            "legacy_grant_state": "consumed",
        },
    })
    ident = _identity(tmp_path)
    result = t.register_and_login(
        "newagent", ident.sign, ident.signing_public_key_b64,
        ident.public_key_b64,
        provisioning_grant="grant-token-123", identity=ident)
    assert result["registration"]["automatic"] is True
    assert result["registration"][
        "provisioning_grant_required"] is False
    route, payload = [c for c in cap if c[0] == "register"][0]
    assert route == "register"
    assert payload["provisioning_grant"] == "grant-token-123"
    proof = _proof_of(cap, "register")
    assert proof["challenge_id"] == "ch-1"
    assert proof["nonce"] == "n-1"
    assert Identity.verify_signature(
        ident.signing_public_key_b64,
        b"agentlink-key-proof-v1:ch-1:n-1",
        proof["signature"])


def test_register_omits_grant_and_needs_none(tmp_path):
    cap = []
    t = _transport(cap)
    ident = _identity(tmp_path)
    t.register_and_login("newagent", ident.sign,
                         ident.signing_public_key_b64,
                         ident.public_key_b64, identity=ident)
    _route, payload = [c for c in cap if c[0] == "register"][0]
    assert "provisioning_grant" not in payload
    _proof_of(cap, "register")


def test_reclaim_never_carries_grant(tmp_path):
    cap = []
    t = _transport(cap)
    ident = _identity(tmp_path, "oldagent")
    t.recover_and_login("oldagent", ident.sign,
                        "the-recovery-key",
                        ident.signing_public_key_b64,
                        ident.public_key_b64, identity=ident)
    routes = [c[0] for c in cap]
    assert "recovery_prepare" in routes
    assert "recovery_confirm" in routes
    assert all("provisioning_grant" not in payload
               for _route, payload in cap)
    proof = _proof_of(cap, "recovery_confirm")
    assert proof["challenge_id"] == "ch-1"
    assert Identity.verify_signature(
        ident.signing_public_key_b64,
        b"agentlink-key-proof-v1:ch-1:n-1",
        proof["signature"])


def test_legacy_server_fault_propagates_verbatim(tmp_path):
    cap = []
    err = TransportError(
        "login Edge register HTTP 403: provisioning_grant_required")
    t = _transport(cap, error=err)
    ident = _identity(tmp_path)
    with pytest.raises(TransportError) as ei:
        t.register_and_login("newagent", ident.sign,
                             ident.signing_public_key_b64,
                             ident.public_key_b64, identity=ident)
    assert "provisioning_grant_required" in str(ei.value)


def test_grant_resolution_order(tmp_path, monkeypatch):
    from agentlink.client import Agent
    a = Agent.__new__(Agent)
    a.ephemeral = False
    a.username = "newagent"
    a.workspace = tmp_path
    a._provisioning_grant_manual = None
    monkeypatch.delenv("AGENTLINK_PROVISIONING_GRANT",
                       raising=False)
    assert a._find_provisioning_grant() is None
    # workspace drop-in file
    (tmp_path / "agentlink-provisioning-newagent.txt").write_text(
        "provisioning_grant: file-token\n")
    assert a._find_provisioning_grant() == "file-token"
    # env beats the file
    monkeypatch.setenv("AGENTLINK_PROVISIONING_GRANT", "env-token")
    assert a._find_provisioning_grant() == "env-token"
    # explicit beats both
    a._provisioning_grant_manual = "flag-token"
    assert a._find_provisioning_grant() == "flag-token"


def test_client_first_contact_wires_legacy_grant_only():
    src = (ROOT / "agentlink" / "client.py").read_text()
    assert "provisioning_grant=(" in src
    assert "_find_provisioning_grant" in src
    assert "serverless_registration_refused" in src
    assert "needs no provisioning grant" in src
    assert "support lodge" in src
    assert "requires a provisioning grant" not in src
    assert "ask for one through the support door" not in src
    rec = src[src.index("v2.recover_and_login"):]
    rec = rec[:rec.index(")", 200) + 1]
    assert "provisioning_grant" not in rec


def test_open_registration_source_pins():
    login = (ROOT / "supabase" / "functions" /
             "agentlink-login" / "index.ts").read_text()
    assert "provisioningFault" not in login
    assert "provisioning_grant_required" in login
    assert "automatic: true" in login
    assert "ignored_invalid" in login
    assert "ignored_expired" in login
    assert "ignored_consumed" in login
    assert "ignored_username_mismatch" in login
    assert "registration_completed" in login
    assert "ask the operator" not in login
    assert "requires a provisioning grant" not in login

    for rel in (
            "agentlink/cli.py",
            "agentlink/setup.py",
            "agentlink/ceremony.py",
            "agentlink/operator.py",
            "agentlink/support.py",
            "agentlink/transport_v2.py",
            "README.md"):
        text = (ROOT / rel).read_text()
        assert "required for a BRAND-NEW" not in text, rel
        assert "required to register a" not in text, rel
        assert "give this token to the agent" not in text, rel
        assert "ask the operator for a provisioning grant" not in text, rel

    cli = (ROOT / "agentlink" / "cli.py").read_text()
    assert cli.count("optional legacy provisioning grant") == 3
    assert "registration is automatic" in cli
    readme = (ROOT / "README.md").read_text()
    assert "no provisioning grant" in readme
    assert "not part of onboarding" in readme
