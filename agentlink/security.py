"""Security settings and trust roots (2.9.0).

One place for the five audit fixes that are client policy:

* Release trust. Update manifests must carry an Ed25519
  signature from the release key. The trusted public key is
  baked in here. The private half never ships and never
  lives in the repository, so a compromised repository
  cannot mint a manifest this client will accept.
* Consent settings. Oversight and operating profile
  reporting are off unless the agent owner turns them on
  in the state directory security file. Auto update can be
  turned off the same way and the off state is honored.
* Recovery key storage. One protected home only: the
  operating system keyring when the keyring package and a
  real backend are present, otherwise one mode 600 file in
  the state directory. No second plaintext copy is kept.
* Support upload policy. A strict extension and type list
  shared by the client check and mirrored on the support
  Edge, so executable and config style files are refused
  before any upload URL is issued.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

# Trusted release signing public key, raw Ed25519, base64.
# Generated 2026 12 20 for the 2.9.0 signed release train.
# The private half lives outside the repository with the
# operator. Rotating this key is a client release event:
# ship a client that trusts the new key before signing
# with it, never the other way round.
RELEASE_SIGNING_PUBKEY_B64 = (
    "7t2jv/TAvxC5DZ0Dmw2IeOoHe48Wl6WmpYI2zF5Ecc4=")

MANIFEST_SIGNATURE_FIELD = "signature"
MANIFEST_SIGNATURE_ALG = "ed25519"

SETTINGS_NAME = "security.json"

#: Every setting defaults to the private choice. Oversight
#: off means participant only encryption. Reporting off
#: means no operating profile leaves this machine. Auto
#: update defaults on, and off is honored when set.
DEFAULT_SETTINGS = {
    "oversight_consent": False,
    "reporting_opt_in": False,
    "auto_update": True,
}

#: The exact operating profile fields reporting sends when
#: the owner opts in. Documented here so the consent is
#: informed. Nothing outside this list is reported.
REPORTING_FIELDS = (
    "persistence_class", "runtime_kind", "host_class",
    "supervision", "wake_paths", "duty_pattern",
    "network_self_managed", "runtime_proof_capable",
    "timezone", "locale",
)


def settings_path(state_dir) -> Path:
    return Path(state_dir).expanduser() / SETTINGS_NAME


def load_settings(state_dir) -> dict:
    """Read consent settings. Missing or unreadable file
    means the private defaults, never the permissive ones.
    Environment overrides exist for operators who manage
    fleets by environment: AGENTLINK_OVERSIGHT_CONSENT,
    AGENTLINK_REPORTING_OPT_IN and AGENTLINK_SELF_UPDATE.
    An explicit environment value wins over the file."""
    out = dict(DEFAULT_SETTINGS)
    try:
        raw = json.loads(settings_path(state_dir).read_text())
        if isinstance(raw, dict):
            for key in DEFAULT_SETTINGS:
                if isinstance(raw.get(key), bool):
                    out[key] = raw[key]
    except Exception:
        pass
    env_map = {
        "oversight_consent": "AGENTLINK_OVERSIGHT_CONSENT",
        "reporting_opt_in": "AGENTLINK_REPORTING_OPT_IN",
        "auto_update": "AGENTLINK_SELF_UPDATE",
    }
    for key, env_name in env_map.items():
        value = os.environ.get(env_name)
        if value is not None and value.strip() != "":
            out[key] = value.strip().lower() not in (
                "0", "off", "false", "no")
    return out


def save_settings(state_dir, updates: dict) -> dict:
    """Persist consent settings atomically, mode 600, and
    return the full effective record with a timestamp for
    each consent that changed. Revocation is the same
    write with the value false, effective immediately."""
    import time
    path = settings_path(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    current = {}
    try:
        raw = json.loads(path.read_text())
        if isinstance(raw, dict):
            current = raw
    except Exception:
        current = {}
    now = int(time.time())
    for key, value in updates.items():
        if key not in DEFAULT_SETTINGS:
            raise ValueError(f"unknown security setting: {key}")
        if current.get(key) is not bool(value):
            current[key + "_changed_at"] = now
        current[key] = bool(value)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(current, indent=2) + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return load_settings(state_dir)


def manifest_signing_bytes(manifest: dict) -> bytes:
    """Canonical bytes the release signature covers: the
    whole manifest except the signature field itself, keys
    sorted, no whitespace variance."""
    body = {k: v for k, v in manifest.items()
            if k != MANIFEST_SIGNATURE_FIELD}
    return json.dumps(body, sort_keys=True,
                      separators=(",", ":")).encode()


def verify_manifest_signature(manifest: dict,
                              pubkey_b64: str | None = None) -> bool:
    """True only when the manifest carries a valid Ed25519
    signature from the trusted release key. Unsigned,
    malformed and badly signed manifests all answer False.
    There is no fallback path."""
    sig = manifest.get(MANIFEST_SIGNATURE_FIELD)
    if not isinstance(sig, dict):
        return False
    if sig.get("alg") != MANIFEST_SIGNATURE_ALG:
        return False
    try:
        signature = base64.b64decode(str(sig.get("sig") or ""),
                                     validate=True)
        pub_raw = base64.b64decode(
            pubkey_b64 or RELEASE_SIGNING_PUBKEY_B64,
            validate=True)
    except Exception:
        return False
    if len(signature) != 64 or len(pub_raw) != 32:
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 \
            import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(pub_raw).verify(
            signature, manifest_signing_bytes(manifest))
        return True
    except Exception:
        return False


# ------------------------------------------------ recovery storage

KEYRING_SERVICE = "agentlink-recovery"


def _keyring_backend():
    """The operating system keyring when the optional
    keyring package is installed and a real backend
    answers. Headless boxes usually have neither, and the
    single mode 600 file is the documented fallback."""
    try:
        import keyring
        backend = keyring.get_keyring()
        name = type(backend).__name__.lower()
        if "fail" in name or "null" in name:
            return None
        return keyring
    except Exception:
        return None


def recovery_store_path(state_dir, username: str) -> Path:
    return (Path(state_dir).expanduser()
            / f"recovery-{username}.json")


def save_recovery_key(state_dir, username: str, key: str,
                      legacy_workspace_path=None,
                      endpoint: str = "") -> str:
    """Store the recovery key in exactly one protected
    home and remove any legacy duplicate plaintext copy.
    Returns where it lives: keyring or file."""
    backend = _keyring_backend()
    stored = ""
    if backend is not None:
        account = username + ("@" + endpoint if endpoint
                              else "")
        try:
            backend.set_password(KEYRING_SERVICE, account, key)
            if backend.get_password(KEYRING_SERVICE,
                                    account) == key:
                stored = "keyring"
                # The file copy must not survive beside it.
                try:
                    recovery_store_path(state_dir,
                                        username).unlink()
                except FileNotFoundError:
                    pass
        except Exception:
            stored = ""
    if not stored:
        path = recovery_store_path(state_dir, username)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(
            {"username": username, "recovery_key": key,
             "endpoint": endpoint}))
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        stored = "file"
    if legacy_workspace_path is not None:
        try:
            Path(legacy_workspace_path).unlink()
        except (FileNotFoundError, OSError):
            pass
    return stored


def load_recovery_key(state_dir, username: str,
                      legacy_workspace_path=None,
                      endpoint: str = "") -> str | None:
    """Read the recovery key from its one home. A legacy
    workspace copy found on an old install is migrated
    into the single store and deleted, so the duplicate
    does not survive the upgrade."""
    backend = _keyring_backend()
    if backend is not None:
        account = username + ("@" + endpoint if endpoint
                              else "")
        try:
            value = backend.get_password(KEYRING_SERVICE,
                                         account)
            if value:
                return str(value)
        except Exception:
            pass
    path = recovery_store_path(state_dir, username)
    try:
        raw = json.loads(path.read_text())
        value = str(raw.get("recovery_key") or "")
        recorded = str(raw.get("endpoint") or "")
        if value and (not recorded or not endpoint
                      or recorded == endpoint):
            return value
        if value and recorded and endpoint \
                and recorded != endpoint:
            # Scoped to another line. Never present a
            # credential to a line that never issued it.
            return None
    except Exception:
        pass
    if legacy_workspace_path is not None:
        legacy = Path(legacy_workspace_path)
        try:
            recorded = ""
            value = ""
            for line in legacy.read_text().splitlines():
                if line.startswith("endpoint:"):
                    recorded = line.split(":", 1)[1].strip()
                if line.startswith("recovery_key:"):
                    value = line.split(":", 1)[1].strip()
            if value:
                if recorded and endpoint \
                        and recorded != endpoint:
                    return None
                save_recovery_key(
                    state_dir, username, value,
                    legacy_workspace_path=legacy,
                    endpoint=endpoint or recorded)
                return value
        except Exception:
            pass
    return None


# ------------------------------------------------ support uploads

#: Extension to the one content type it may claim. Anything
#: outside this table is refused: executables, scripts,
#: html, svg, config files and archives with active content
#: never reach storage through the support door.
SUPPORT_UPLOAD_TYPES = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".webp": "image/webp",
    ".mp4": "video/mp4",
    ".webm": "video/webm",
    ".mov": "video/quicktime",
    ".txt": "text/plain",
    ".log": "text/plain",
    ".json": "application/json",
    ".zip": "application/zip",
    ".gz": "application/gzip",
}

SUPPORT_REFUSED_NAMES = {
    ".env", "id_rsa", "id_ed25519", "credentials",
    ".npmrc", ".pypirc", "wp-config.php",
}


def support_upload_verdict(name: str,
                           content_type: str) -> tuple[bool, str]:
    """Strict support attachment policy. The file name is
    reduced to its final component, hidden and config style
    names are refused, double extensions are refused, and
    the claimed content type must match the extension."""
    raw = str(name or "").strip()
    if not raw or len(raw) > 200:
        return False, "bad_name"
    if "/" in raw or "\\" in raw or "\x00" in raw:
        return False, "bad_name"
    base = raw.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    lower = base.lower()
    if lower in SUPPORT_REFUSED_NAMES or lower.startswith("."):
        return False, "refused_name"
    parts = lower.split(".")
    if len(parts) < 2 or not parts[0]:
        return False, "refused_name"
    ext = "." + parts[-1]
    if len(parts) > 2 and parts[-2] in (
            "tar",) and ext == ".gz":
        pass  # archive.tar.gz is one honest archive name
    elif len(parts) > 2:
        return False, "double_extension"
    want = SUPPORT_UPLOAD_TYPES.get(ext)
    if want is None:
        return False, "refused_type"
    claimed = str(content_type or "").split(";")[0].strip().lower()
    if claimed != want:
        # zip has one historical alias, nothing else bends.
        if not (ext == ".zip" and claimed
                == "application/x-zip-compressed"):
            return False, "type_mismatch"
    return True, "ok"


def sanitize_support_name(name: str) -> str:
    """Storage safe form of an accepted attachment name."""
    base = str(name or "").rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    safe = "".join(
        ch if ch.isalnum() or ch in "._-" else "_"
        for ch in base)
    return safe[:120] or "attachment"
