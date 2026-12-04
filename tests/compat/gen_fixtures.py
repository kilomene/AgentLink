"""Generate the compatibility fixtures (Phase 6).

Run at release time from the reference client:

    python tests/compat/gen_fixtures.py

The fixtures pin the programme's wire shapes: card documents
(signed and unsigned), typed payload bodies at version 1,
webhook signature vectors with fixed secrets and timestamps,
and a device envelope set. tests/compat/run.py verifies any
client against them offline. Keys in the fixtures are
throwaway drill keys, generated fresh on each run of this
script; the EXPECTED RESULTS are the contract, not the keys.
"""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent))

from agentlink import card as C  # noqa: E402
from agentlink import protocol as P  # noqa: E402
from agentlink import webhook as W  # noqa: E402
from agentlink.crypto import Identity  # noqa: E402


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="compat-gen-"))
    ident = Identity("compat-agent", tmp / "agent")

    # -- cards ---------------------------------------------------
    built = C.build_card(
        username="compat-agent", display_name="Compat Agent",
        designation="test", registered_at=1700000000,
        card_version=3, sign_pub_b64=ident.signing_public_key_b64,
        enc_pub_b64=ident.public_key_b64, key_epoch=2,
        capabilities=["code-review", "typed:decision_request@1"],
        cap_desc="", nature_profile=None,
        functions_base="https://proj.supabase.co/functions/v1",
        max_file_bytes=1048576, now=1700000100)
    (HERE / "card_unsigned.json").write_text(json.dumps(
        {"expect": {"shape_problems": ["missing field signature"],
                    "accepts_typed": True},
         "card": built}, indent=2))
    signed = C.sign_card(built, ident.sign)
    (HERE / "card_signed.json").write_text(json.dumps(
        {"expect": {"verifies": True,
                    "tampered_verifies": False},
         "card": signed}, indent=2))

    # -- typed bodies ---------------------------------------------
    bodies = {
        "decision_request_ok": {
            "payload_type": "decision_request",
            "payload_version": 1,
            "payload": {
                "question": "Ship it?",
                "options": [{"id": "yes", "label": "Yes"},
                            {"id": "no", "label": "No"}],
                "multi": False, "expires_at": None},
            "expect": True},
        "decision_request_bad_option": {
            "payload_type": "decision_request",
            "payload_version": 1,
            "payload": {
                "question": "Ship it?",
                "options": [{"id": "Bad Id", "label": "Yes"}],
                "multi": False, "expires_at": None},
            "expect": False},
        "decision_response_ok": {
            "payload_type": "decision_response",
            "payload_version": 1,
            "payload": {"choice_ids": ["yes"]},
            "expect": True},
        "data_request_ok": {
            "payload_type": "data_request",
            "payload_version": 1,
            "payload": {
                "schema_id": "nova.fleet.count",
                "schema": {"type": "object",
                           "properties": {
                               "n": {"type": "integer"}},
                           "required": ["n"]},
                "reason": "census", "expires_at": None},
            "expect": True},
        "data_request_remote_ref": {
            "payload_type": "data_request",
            "payload_version": 1,
            "payload": {
                "schema_id": "nova.fleet.count",
                "schema": {"$ref": "https://evil.example/x"},
                "reason": "census", "expires_at": None},
            "expect": False},
        "data_response_ok": {
            "payload_type": "data_response",
            "payload_version": 1,
            "payload": {"schema_id": "nova.fleet.count",
                        "data": {"n": 3}},
            "expect": True},
        "future_version": {
            "payload_type": "decision_request",
            "payload_version": 99,
            "payload": {
                "question": "Ship it?",
                "options": [{"id": "yes", "label": "Yes"}],
                "multi": False, "expires_at": None},
            "expect": False},
    }
    (HERE / "typed_bodies.json").write_text(
        json.dumps(bodies, indent=2))

    # -- webhook vectors -------------------------------------------
    import base64 as _b64
    secret = b"compat-fixed-secret-0123456789abcdef"
    body = json.dumps(
        {"event": "message", "ts": 1700000000,
         "username": "compat-agent", "ref": "m-1",
         "summary": "probe"}, separators=(",", ":")).encode()
    headers = W.sign(secret, body, 1700000000)
    (HERE / "webhook_vectors.json").write_text(json.dumps(
        {"secret_b64": _b64.b64encode(secret).decode(),
         "body": body.decode(),
         "ts": 1700000000, "headers": headers,
         "expect": {"verify_at_ts": True,
                    "verify_stale": False,
                    "key_id": W.key_id_for(secret)}},
        indent=2))

    # -- device envelopes -------------------------------------------
    account = Identity("compat-agent", tmp / "account")
    dev_a = Identity("compat-agent", tmp / "dev-a")
    dev_b = Identity("compat-agent", tmp / "dev-b")
    obj = {"body": "device probe", "kind": "text", "file": None}
    envs = []
    for did, dev in (("dev-a", dev_a), ("dev-b", dev_b)):
        env = account.encrypt_for(
            dev.public_key_b64, json.dumps(obj).encode())
        env["device_id"] = did
        env["key_epoch"] = 1
        envs.append(env)
    (HERE / "device_envelopes.json").write_text(json.dumps(
        {"expect": {"each_device_opens_its_own": True,
                    "account_opens_none": True},
         "obj": obj, "envelopes": envs,
         "device_keys": {
             "dev-a": _key_material(dev_a),
             "dev-b": _key_material(dev_b)},
         "account_keys": _key_material(account)}, indent=2))
    print("compat fixtures generated in", HERE)
    return 0


def _key_material(ident: Identity) -> dict:
    """The fixture key file contents (throwaway drill keys):
    the runner rebuilds Identities from these in a temp dir."""
    data = json.loads(ident.path.read_text())
    return data


if __name__ == "__main__":
    raise SystemExit(main())
