"""2.9.2 auto update reach proofs.

The signed feed must reach every connected agent through the
daemon checker without a fleet stampede, the owner off switch
must stop the automatic path before any fetch, and the staged
path must carry an older installed tree to a newer signed feed
in a temp install while a badly signed manifest is refused
before any write.

Feeds here are signed with the throwaway test key from
``_signing`` and pinned through the explicit constructor pin.
That pin is a tooling seam only. The production default stays
the baked release key, and one test below proves a remote feed
cannot borrow the test pin from the environment.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from _signing import TEST_PUBKEY, sign_manifest  # noqa: E402

from agentlink import timing  # noqa: E402
from agentlink import updater as updater_module  # noqa: E402
from agentlink.config import self_update_enabled  # noqa: E402
from agentlink.updater import (  # noqa: E402
    UpdateError, Updater, first_update_check_delay,
    pip_visible_version, update_check_delay,
    update_jitter_seconds, write_fresh_metadata)

OLD_VERSION = "2.9.0"
NEW_VERSION = "2.9.2"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_tree(root: Path, version: str, marker: str,
                broken: bool = False) -> Path:
    pkg = root / "agentlink"
    pkg.mkdir(parents=True, exist_ok=True)
    init = f'__version__ = "{version}"\n'
    if broken:
        init += 'raise RuntimeError("broken staged tree")\n'
    (pkg / "__init__.py").write_text(init)
    (pkg / "client.py").write_text(f'MARKER = "{marker} client"\n')
    (pkg / "updater.py").write_text(f'MARKER = "{marker} updater"\n')
    return pkg


def _make_install(tmp_path: Path) -> tuple[Path, Path, Path]:
    install = tmp_path / "install"
    pkg = _write_tree(install, OLD_VERSION, "old")
    (pkg / "legacy.py").write_text('MARKER = "legacy cargo"\n')
    write_fresh_metadata(install, OLD_VERSION)
    state = tmp_path / "state"
    state.mkdir()
    sentinel = state / "secret-agent.json"
    sentinel.write_text('{"username": "agent", "secret": "same"}')
    return install, state, sentinel


def _make_feed(tmp_path: Path, *, broken: bool = False,
               tamper: bool = False, sign: bool = True) -> Path:
    feed = tmp_path / "feed"
    pkg = _write_tree(feed, NEW_VERSION, "new", broken=broken)
    (pkg / "newmod.py").write_text('MARKER = "new module"\n')
    files = {}
    for path in sorted(pkg.glob("*.py")):
        files[f"agentlink/{path.name}"] = _sha(path.read_bytes())
    manifest = {"version": NEW_VERSION, "files": files}
    if sign:
        manifest = sign_manifest(manifest)
    if tamper:
        # Mutate after signing. The hashes now describe other
        # bytes than the signature covers, so signature
        # verification must refuse before any hash is trusted.
        manifest["files"] = dict(files)
        manifest["files"]["agentlink/client.py"] = "0" * 64
    (feed / "update-manifest.json").write_text(json.dumps(manifest))
    return feed


def _updater(feed: Path, install: Path, state: Path) -> Updater:
    return Updater(base_url=feed.as_uri(), install_dir=install,
                   state_dir=state, current_version=OLD_VERSION,
                   trusted_pubkey=TEST_PUBKEY)


def _tree_snapshot(root: Path) -> dict:
    return {path.relative_to(root).as_posix(): _sha(path.read_bytes())
            for path in sorted(root.rglob("*")) if path.is_file()}


# ------------------------------------------------------------------
# cadence helpers
# ------------------------------------------------------------------

def test_jitter_bounds_and_determinism():
    assert timing.UPDATE_CHECK_SECONDS == 900
    assert timing.UPDATE_JITTER_SECONDS == 300
    assert timing.UPDATE_FIRST_CHECK_MIN_SECONDS == 15
    assert timing.UPDATE_FIRST_CHECK_WINDOW_SECONDS == 300
    for seed in ("phoenix", "instinct", "lean", "", None):
        first = first_update_check_delay(seed)
        steady = update_check_delay(seed)
        jitter = update_jitter_seconds(seed)
        assert 15 <= first <= 315
        assert 900 <= steady <= 1200
        assert 0 <= jitter <= 300
        assert steady == 900 + jitter
        assert first == first_update_check_delay(seed)
        assert steady == update_check_delay(seed)


def test_jitter_spreads_a_fleet():
    seeds = [f"agent{index}" for index in range(240)]
    firsts = [first_update_check_delay(seed) for seed in seeds]
    steadies = [update_check_delay(seed) for seed in seeds]
    assert len({round(value, 6) for value in firsts}) > 200
    assert len({round(value, 6) for value in steadies}) > 200
    assert min(firsts) < 60
    assert max(firsts) > 270
    assert min(steadies) < 960
    assert max(steadies) > 1140
    mean_first = sum(firsts) / len(firsts)
    mean_steady = sum(steadies) / len(steadies)
    assert 120 < mean_first < 210
    assert 990 < mean_steady < 1110


def test_jitter_scales_with_a_pinned_interval():
    for seed in ("phoenix", "instinct", "lean"):
        assert 0.15 <= first_update_check_delay(seed, 3) <= 3.15
        assert 3 <= update_check_delay(seed, 3) <= 4
    with pytest.raises(ValueError):
        update_check_delay("phoenix", 0)
    with pytest.raises(ValueError):
        first_update_check_delay("phoenix", -1)


# ------------------------------------------------------------------
# off switch and pin seam
# ------------------------------------------------------------------

def test_off_switch_helper(monkeypatch, tmp_path):
    monkeypatch.delenv("AGENTLINK_SELF_UPDATE", raising=False)
    assert self_update_enabled(tmp_path) is True
    (tmp_path / "security.json").write_text(
        json.dumps({"auto_update": False}))
    assert self_update_enabled(tmp_path) is False
    monkeypatch.setenv("AGENTLINK_SELF_UPDATE", "1")
    assert self_update_enabled(tmp_path) is True
    monkeypatch.setenv("AGENTLINK_SELF_UPDATE", "off")
    assert self_update_enabled(tmp_path) is False
    assert self_update_enabled() is False


def test_off_switch_stops_auto_path_before_any_fetch(
        monkeypatch, tmp_path):
    monkeypatch.delenv("AGENTLINK_SELF_UPDATE", raising=False)
    install, state, sentinel = _make_install(tmp_path)
    (state / "security.json").write_text(
        json.dumps({"auto_update": False}))
    feed = _make_feed(tmp_path)
    before = _tree_snapshot(install)
    calls = []
    real_fetch = updater_module._fetch

    def counting_fetch(url, timeout=30.0):
        calls.append(url)
        return real_fetch(url, timeout=timeout)

    monkeypatch.setattr(updater_module, "_fetch", counting_fetch)
    up = _updater(feed, install, state)
    outcome = up.prepare_auto_update()
    assert outcome["disabled"] is True
    assert outcome["prepared"] is False
    assert calls == []
    assert _tree_snapshot(install) == before
    assert sentinel.read_text() == \
        '{"username": "agent", "secret": "same"}'
    # Manual update remains available with the switch off.
    prepared = up.prepare_staged()
    assert prepared["prepared"] is True
    up.discard_staged(prepared)
    assert _tree_snapshot(install) == before


def test_test_pin_cannot_weaken_a_remote_feed(monkeypatch, tmp_path):
    monkeypatch.setenv("AGENTLINK_RELEASE_PUBKEY", TEST_PUBKEY)
    state = tmp_path / "state"
    state.mkdir()
    remote = Updater(
        base_url="https://raw.githubusercontent.com/example/feed",
        install_dir=tmp_path / "install", state_dir=state,
        current_version=OLD_VERSION)
    assert remote.trusted_pubkey is None
    local = Updater(base_url=(tmp_path / "feed").as_uri(),
                    install_dir=tmp_path / "install",
                    state_dir=state, current_version=OLD_VERSION)
    assert local.trusted_pubkey == TEST_PUBKEY
    # The baked default refuses a manifest signed by the test
    # key, before any file fetch or write could happen.
    manifest = sign_manifest({"version": NEW_VERSION, "files": {}})
    with pytest.raises(UpdateError, match="signature"):
        remote.apply_staged(manifest)


# ------------------------------------------------------------------
# staged update, bad signature, rollback
# ------------------------------------------------------------------

def test_older_install_updates_itself_from_signed_feed(tmp_path):
    install, state, sentinel = _make_install(tmp_path)
    feed = _make_feed(tmp_path)
    up = _updater(feed, install, state)
    prepared = up.prepare_auto_update()
    assert prepared["prepared"] is True
    assert prepared["new_version"] == NEW_VERSION
    # Staging and smoke testing touched nothing installed.
    assert OLD_VERSION in (install / "agentlink" / "__init__.py") \
        .read_text()
    assert pip_visible_version(install) == OLD_VERSION
    outcome = up.finish_staged(prepared)
    assert outcome["updated"] is True
    assert outcome["from"] == OLD_VERSION
    assert outcome["to"] == NEW_VERSION
    assert outcome["staged_smoke"] is True
    assert outcome["metadata_version"] == NEW_VERSION
    pkg = install / "agentlink"
    assert NEW_VERSION in (pkg / "__init__.py").read_text()
    assert "new client" in (pkg / "client.py").read_text()
    assert (pkg / "newmod.py").exists()
    assert not (pkg / "legacy.py").exists()
    assert pip_visible_version(install) == NEW_VERSION
    slot = Path(outcome["backup"])
    assert (slot / "VERSION").read_text() == OLD_VERSION
    assert "old client" in (slot / "agentlink" / "client.py") \
        .read_text()
    assert (slot / "agentlink" / "legacy.py").exists()
    assert sentinel.read_text() == \
        '{"username": "agent", "secret": "same"}'


def test_bad_signature_refused_before_writes(monkeypatch, tmp_path):
    install, state, sentinel = _make_install(tmp_path)
    feed = _make_feed(tmp_path, tamper=True)
    before = _tree_snapshot(install)
    calls = []
    real_fetch = updater_module._fetch

    def counting_fetch(url, timeout=30.0):
        calls.append(url)
        return real_fetch(url, timeout=timeout)

    monkeypatch.setattr(updater_module, "_fetch", counting_fetch)
    outcome = _updater(feed, install, state) \
        .check_and_apply_auto_staged()
    assert outcome["updated"] is False
    assert "signature" in outcome["error"]
    # Only the manifest was fetched. No file hash from a badly
    # signed manifest was ever acted on.
    assert len(calls) == 1
    assert calls[0].endswith("update-manifest.json")
    assert _tree_snapshot(install) == before
    assert not (state / "update-staging").exists()
    assert not (state / "update-rollback-slot").exists()
    assert not (state / "update-backups").exists()
    assert sentinel.read_text() == \
        '{"username": "agent", "secret": "same"}'


def test_unsigned_manifest_refused_before_writes(tmp_path):
    install, state, _sentinel = _make_install(tmp_path)
    feed = _make_feed(tmp_path, sign=False)
    before = _tree_snapshot(install)
    outcome = _updater(feed, install, state) \
        .check_and_apply_auto_staged()
    assert outcome["updated"] is False
    assert "signature" in outcome["error"]
    assert _tree_snapshot(install) == before
    assert not (state / "update-staging").exists()


def test_wrong_key_signature_refused(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey)
    other = Ed25519PrivateKey.from_private_bytes(bytes(range(32, 64)))
    other_pubkey = base64.b64encode(other.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw)).decode()
    install, state, _sentinel = _make_install(tmp_path)
    feed = _make_feed(tmp_path)
    before = _tree_snapshot(install)
    up = Updater(base_url=feed.as_uri(), install_dir=install,
                 state_dir=state, current_version=OLD_VERSION,
                 trusted_pubkey=other_pubkey)
    outcome = up.check_and_apply_auto_staged()
    assert outcome["updated"] is False
    assert "signature" in outcome["error"]
    assert _tree_snapshot(install) == before


def test_broken_staged_tree_never_swaps(tmp_path):
    install, state, _sentinel = _make_install(tmp_path)
    feed = _make_feed(tmp_path, broken=True)
    before = _tree_snapshot(install)
    outcome = _updater(feed, install, state) \
        .check_and_apply_auto_staged()
    assert outcome["updated"] is False
    assert "smoke" in outcome["error"]
    assert _tree_snapshot(install) == before
    staging = state / "update-staging"
    assert not staging.exists() or not list(staging.iterdir())


def test_health_failure_rolls_back_whole_old_tree(
        monkeypatch, tmp_path):
    install, state, sentinel = _make_install(tmp_path)
    feed = _make_feed(tmp_path)
    before = _tree_snapshot(install)
    up = _updater(feed, install, state)
    monkeypatch.setattr(up, "_health_check", lambda version: False)
    with pytest.raises(UpdateError, match="rolled back"):
        up.apply_staged()
    pkg = install / "agentlink"
    assert OLD_VERSION in (pkg / "__init__.py").read_text()
    assert "old client" in (pkg / "client.py").read_text()
    assert (pkg / "legacy.py").exists()
    assert not (pkg / "newmod.py").exists()
    assert pip_visible_version(install) == OLD_VERSION
    restored = _tree_snapshot(install)
    for rel, digest in before.items():
        if "__pycache__" not in rel:
            assert restored[rel] == digest, rel
    assert sentinel.read_text() == \
        '{"username": "agent", "secret": "same"}'
