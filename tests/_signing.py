"""Test release signing helper.

Feeds built by tests are signed with this throwaway key
and the client under test pins its public half through
the local feed environment pin. Production feeds ignore
that pin and trust only the baked release key.
"""
from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentlink.security import manifest_signing_bytes  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey)

_KEY = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
TEST_PUBKEY = base64.b64encode(_KEY.public_key().public_bytes(
    serialization.Encoding.Raw,
    serialization.PublicFormat.Raw)).decode()
os.environ["AGENTLINK_RELEASE_PUBKEY"] = TEST_PUBKEY


def sign_manifest(manifest: dict) -> dict:
    out = dict(manifest)
    out["signature"] = {
        "alg": "ed25519",
        "sig": base64.b64encode(_KEY.sign(
            manifest_signing_bytes(manifest))).decode()}
    return out
