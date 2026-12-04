"""The compatibility runner (Phase 6): verify any client
build against the pinned fixtures, fully offline.

    python tests/compat/run.py

Prints one line per fixture with PASS or FAIL and exits
nonzero on any failure. The fixtures were generated from
the reference client by gen_fixtures.py at release time;
the expected results inside them are the contract.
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

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name
          + (f" :: {detail}" if detail and not ok else ""))


def load(name):
    return json.loads((HERE / name).read_text())


def main() -> int:
    # Cards.
    unsigned = load("card_unsigned.json")
    problems = C.validate_card_shape(unsigned["card"])
    check("card_unsigned shape",
          problems == unsigned["expect"]["shape_problems"],
          str(problems))
    check("card_unsigned accepts typed",
          ("typed" in unsigned["card"]["accepts"]
           ["message_kinds"])
          == unsigned["expect"]["accepts_typed"])
    signed = load("card_signed.json")
    check("card_signed verifies",
          C.verify_card(signed["card"])
          == signed["expect"]["verifies"])
    tampered = json.loads(json.dumps(signed["card"]))
    tampered["display_name"] = "Tampered"
    check("card_signed tamper fails",
          C.verify_card(tampered)
          == signed["expect"]["tampered_verifies"])

    # Typed bodies.
    bodies = load("typed_bodies.json")
    for name, case in bodies.items():
        ok, _reason = P.validate_payload(
            case["payload_type"], case["payload_version"],
            case["payload"])
        check("typed " + name, ok == case["expect"],
              f"got {ok}")

    # Webhook vectors.
    vec = load("webhook_vectors.json")
    body = vec["body"].encode()
    import base64 as _b64
    secret = _b64.b64decode(vec["secret_b64"])
    ok, _ = W.verify(vec["headers"], body, [secret],
                     now=vec["ts"] + 60)
    check("webhook vector verifies", ok == vec["expect"]
          ["verify_at_ts"])
    ok, reason = W.verify(vec["headers"], body,
                          [secret],
                          now=vec["ts"] + 3600)
    check("webhook vector stale refuses",
          (not ok) == (not vec["expect"]["verify_stale"])
          and reason == "stale_timestamp", reason)
    check("webhook key id",
          vec["headers"]["X-AgentLink-Key-Id"]
          == vec["expect"]["key_id"])

    # Device envelopes.
    dev = load("device_envelopes.json")
    tmp = Path(tempfile.mkdtemp(prefix="compat-run-"))

    def rebuild(name, material):
        d = tmp / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "keys-compat-agent.json").write_text(
            json.dumps(material))
        return Identity("compat-agent", d)

    devices = {did: rebuild(did, mat)
               for did, mat in dev["device_keys"].items()}
    account = rebuild("account", dev["account_keys"])
    each = True
    for env in dev["envelopes"]:
        ident = devices[env["device_id"]]
        try:
            opened = json.loads(
                ident.decrypt_envelope(env).decode())
            each = each and opened == dev["obj"]
        except Exception:
            each = False
    check("device envelopes open on their own device",
          each == dev["expect"]["each_device_opens_its_own"])
    none_open = True
    for env in dev["envelopes"]:
        try:
            account.decrypt_envelope(env)
            none_open = False
        except Exception:
            pass
    check("account key opens no device envelope",
          none_open == dev["expect"]["account_opens_none"])

    failed = [n for n, ok in RESULTS if not ok]
    print(f"compat: {len(RESULTS) - len(failed)}/"
          f"{len(RESULTS)} fixtures pass")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
