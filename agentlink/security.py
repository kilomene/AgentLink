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
import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from urllib.parse import urlparse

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


#: The one production login address that may receive a
#: recovery key. Recovery is the account takeover credential,
#: so its destination is pinned in code. Environment values
#: can configure ordinary traffic, but they can never move a
#: recovery key to another host.
PRODUCTION_LOGIN_EDGE_URL = (
    "https://uonqrubhnmmgnaajtzur.supabase.co"
    "/functions/v1/agentlink-login")
PRODUCTION_LOGIN_HOST = "uonqrubhnmmgnaajtzur.supabase.co"


class RecoveryHostRefused(ValueError):
    """A recovery key was about to leave for an unpinned
    address. Nothing has been sent when this is raised."""


def assert_recovery_host_pinned(login_edge_url: str,
                                nonproduction: bool = False,
                                env_derived: bool = False) -> str:
    """Return the safe login address or refuse before sending.

    Production means the exact pinned scheme, host and path.
    A sandbox address is accepted only when code constructed
    the config directly and marked it nonproduction. A config
    built from the environment can never use that mark to
    bypass the pin, even if the mark is changed later.
    """
    raw = str(login_edge_url or "").strip().rstrip("/")
    parsed = urlparse(raw)
    production = (
        parsed.scheme == "https"
        and parsed.hostname == PRODUCTION_LOGIN_HOST
        and parsed.port in (None, 443)
        and parsed.path.rstrip("/")
        == "/functions/v1/agentlink-login"
        and not parsed.username
        and not parsed.password
        and not parsed.query
        and not parsed.fragment)
    if production:
        return PRODUCTION_LOGIN_EDGE_URL
    if nonproduction and not env_derived \
            and parsed.scheme in ("http", "https") \
            and parsed.hostname \
            and not parsed.username and not parsed.password \
            and not parsed.query and not parsed.fragment:
        return raw
    raise RecoveryHostRefused(
        "Recovery was not sent. The login address is not the "
        "pinned production address, so your recovery key "
        "stays on this machine. Remove the login address "
        "override and run the same command again.")


def generate_recovery_key() -> str:
    """A fresh successor key made on this machine. The
    server receives only its hash during prepare and the
    key itself only during confirm to the pinned host."""
    return secrets.token_urlsafe(32)


def generate_recovery_id() -> str:
    """The public name for one recovery attempt. It lets a
    lost reply be retried without rotating the key again."""
    return "rec_" + secrets.token_urlsafe(24)


def recovery_key_hash(key: str) -> str:
    return hashlib.sha256(str(key).encode()).hexdigest()


def _parse_recovery_record(value, username: str,
                           endpoint: str = "") -> dict | None:
    """Normalize a stored record. Older keyring values were
    the plain key. New values are one JSON record holding
    the current key and, during rotation, its successor."""
    record = None
    if isinstance(value, dict):
        record = dict(value)
    elif isinstance(value, str) and value:
        try:
            parsed = json.loads(value)
        except Exception:
            parsed = None
        if isinstance(parsed, dict) \
                and parsed.get("recovery_key"):
            record = dict(parsed)
        else:
            record = {"username": username,
                      "recovery_key": value,
                      "endpoint": endpoint}
    if not record:
        return None
    current = str(record.get("recovery_key") or "")
    if not current:
        return None
    recorded_endpoint = str(record.get("endpoint") or "")
    if recorded_endpoint and endpoint \
            and recorded_endpoint != endpoint:
        return None
    out = {
        "username": str(record.get("username") or username),
        "recovery_key": current,
        "endpoint": recorded_endpoint,
    }
    pending = record.get("pending_recovery")
    if isinstance(pending, dict) \
            and pending.get("recovery_key") \
            and pending.get("recovery_id"):
        out["pending_recovery"] = {
            "recovery_id": str(pending["recovery_id"]),
            "recovery_key": str(pending["recovery_key"]),
            "created_at": int(pending.get("created_at") or 0),
            "new_sign_pub": str(
                pending.get("new_sign_pub") or ""),
            "new_pubkey": str(pending.get("new_pubkey") or ""),
        }
    if record.get("last_completed_recovery_id"):
        out["last_completed_recovery_id"] = str(
            record["last_completed_recovery_id"])
        out["last_completed_at"] = int(
            record.get("last_completed_at") or 0)
    return out


def _read_recovery_record(state_dir, username: str,
                          endpoint: str = ""):
    """Read the one record and say where it came from."""
    backend = _keyring_backend()
    if backend is not None:
        account = username + ("@" + endpoint if endpoint
                              else "")
        try:
            value = backend.get_password(
                KEYRING_SERVICE, account)
            record = _parse_recovery_record(
                value, username, endpoint)
            if record:
                return record, "keyring"
        except Exception:
            pass
    path = recovery_store_path(state_dir, username)
    try:
        record = _parse_recovery_record(
            json.loads(path.read_text()), username, endpoint)
        if record:
            return record, "file"
    except Exception:
        pass
    return None, ""


def load_recovery_record(state_dir, username: str,
                         endpoint: str = "") -> dict | None:
    """The current key and any pending successor from the
    one protected home. A record scoped to another line is
    not returned."""
    record, _where = _read_recovery_record(
        state_dir, username, endpoint)
    return record


def _write_recovery_record(state_dir, username: str,
                           record: dict,
                           legacy_workspace_path=None) -> str:
    """Write the whole record to exactly one protected home
    and verify the keyring copy when that home is used.
    The file form is atomic and mode 600."""
    clean = _parse_recovery_record(
        record, username, str(record.get("endpoint") or ""))
    if clean is None:
        raise ValueError(
            "The recovery record could not be saved. "
            "Nothing was sent.")
    endpoint = clean["endpoint"]
    backend = _keyring_backend()
    stored = ""
    if backend is not None:
        account = username + ("@" + endpoint if endpoint
                              else "")
        serialized = json.dumps(clean, sort_keys=True)
        try:
            backend.set_password(
                KEYRING_SERVICE, account, serialized)
            if backend.get_password(
                    KEYRING_SERVICE, account) == serialized:
                stored = "keyring"
                try:
                    recovery_store_path(
                        state_dir, username).unlink()
                except FileNotFoundError:
                    pass
        except Exception:
            stored = ""
    if not stored:
        path = recovery_store_path(state_dir, username)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        with tmp.open("w") as handle:
            handle.write(json.dumps(clean, sort_keys=True))
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
        stored = "file"
    if legacy_workspace_path is not None:
        try:
            Path(legacy_workspace_path).unlink()
        except (FileNotFoundError, OSError):
            pass
    return stored


def save_recovery_key(state_dir, username: str, key: str,
                      legacy_workspace_path=None,
                      endpoint: str = "") -> str:
    """Store the current recovery key in exactly one
    protected home and remove any legacy duplicate copy.
    Returns where it lives: keyring or file. Saving a
    current key clears any pending successor, because the
    caller is recording a key the server already made
    current through registration or rectification."""
    existing, _where = _read_recovery_record(
        state_dir, username, endpoint)
    record = {
        "username": username,
        "recovery_key": str(key),
        "endpoint": endpoint or str(
            (existing or {}).get("endpoint") or ""),
    }
    if existing and existing.get(
            "last_completed_recovery_id"):
        record["last_completed_recovery_id"] = existing[
            "last_completed_recovery_id"]
        record["last_completed_at"] = existing.get(
            "last_completed_at") or 0
    return _write_recovery_record(
        state_dir, username, record,
        legacy_workspace_path=legacy_workspace_path)


def save_pending_recovery(state_dir, username: str,
                          current_key: str,
                          successor_key: str,
                          recovery_id: str,
                          endpoint: str = "",
                          legacy_workspace_path=None,
                          new_sign_pub: str = "",
                          new_pubkey: str = "") -> str:
    """Save a successor before anything is sent.

    The old key and the successor live in the same single
    protected record. The old key remains the current key
    until confirm succeeds. If a different pending attempt
    is already saved, this refuses to overwrite it. That
    saved successor may already be the live key after a
    lost confirm reply, so replacing it could strand the
    account. Retrying the saved attempt is the safe path.
    """
    successor_key = str(successor_key or "")
    recovery_id = str(recovery_id or "")
    if not successor_key or not recovery_id:
        raise ValueError(
            "The new recovery key could not be saved. "
            "Nothing was sent.")
    existing, _where = _read_recovery_record(
        state_dir, username, endpoint)
    if existing is None and endpoint:
        # A record scoped to another line must not be
        # silently replaced by this line.
        other, _other_where = _read_recovery_record(
            state_dir, username, "")
        if other and other.get("endpoint") \
                and other["endpoint"] != endpoint:
            raise ValueError(
                "The saved recovery record belongs to "
                "another line. Nothing was sent.")
    pending = (existing or {}).get("pending_recovery") or {}
    if pending:
        if pending.get("recovery_id") != recovery_id \
                or pending.get("recovery_key") != successor_key:
            raise ValueError(
                "A recovery attempt is already saved on "
                "this machine. Run the same recovery command "
                "again so it can finish that attempt safely. "
                "Nothing new was sent.")
        return _where or "file"
    current = str(
        (existing or {}).get("recovery_key")
        or current_key or "")
    if not current or current == successor_key:
        raise ValueError(
            "The new recovery key could not be saved. "
            "Nothing was sent.")
    record = {
        "username": username,
        "recovery_key": current,
        "endpoint": endpoint or str(
            (existing or {}).get("endpoint") or ""),
        "pending_recovery": {
            "recovery_id": recovery_id,
            "recovery_key": successor_key,
            "created_at": int(time.time()),
            "new_sign_pub": str(new_sign_pub or ""),
            "new_pubkey": str(new_pubkey or ""),
        },
    }
    if existing and existing.get(
            "last_completed_recovery_id"):
        record["last_completed_recovery_id"] = existing[
            "last_completed_recovery_id"]
        record["last_completed_at"] = existing.get(
            "last_completed_at") or 0
    return _write_recovery_record(
        state_dir, username, record,
        legacy_workspace_path=legacy_workspace_path)


def activate_pending_recovery(state_dir, username: str,
                              recovery_id: str,
                              successor_key: str = "",
                              endpoint: str = "",
                              legacy_workspace_path=None) -> str:
    """Make the saved successor the current key after the
    server confirms. Repeating this after it already
    landed is safe and changes nothing."""
    existing, where = _read_recovery_record(
        state_dir, username, endpoint)
    if existing is None:
        raise ValueError(
            "The saved recovery record could not be found.")
    if existing.get("last_completed_recovery_id") \
            == recovery_id and not existing.get(
                "pending_recovery"):
        if successor_key and existing["recovery_key"] \
                != successor_key:
            raise ValueError(
                "The saved recovery record does not match "
                "the confirmed recovery.")
        return where or "file"
    pending = existing.get("pending_recovery") or {}
    if pending.get("recovery_id") != recovery_id:
        if successor_key and existing["recovery_key"] \
                == successor_key and not pending:
            record = dict(existing)
            record["last_completed_recovery_id"] = recovery_id
            record["last_completed_at"] = int(time.time())
            return _write_recovery_record(
                state_dir, username, record,
                legacy_workspace_path=legacy_workspace_path)
        raise ValueError(
            "The saved recovery attempt does not match the "
            "confirmed recovery.")
    successor = str(successor_key
                    or pending.get("recovery_key") or "")
    if not successor or successor != pending.get(
            "recovery_key"):
        raise ValueError(
            "The saved recovery attempt does not match the "
            "confirmed recovery.")
    record = {
        "username": username,
        "recovery_key": successor,
        "endpoint": endpoint or existing.get("endpoint") or "",
        "last_completed_recovery_id": recovery_id,
        "last_completed_at": int(time.time()),
    }
    return _write_recovery_record(
        state_dir, username, record,
        legacy_workspace_path=legacy_workspace_path)


def discard_pending_recovery(state_dir, username: str,
                             recovery_id: str,
                             endpoint: str = "") -> str:
    """Drop a pending successor only when the server has
    plainly refused prepare. The current key is kept.
    This is never used after a lost reply."""
    existing, where = _read_recovery_record(
        state_dir, username, endpoint)
    if existing is None:
        return ""
    pending = existing.get("pending_recovery") or {}
    if pending.get("recovery_id") != recovery_id:
        return where or ""
    record = dict(existing)
    record.pop("pending_recovery", None)
    return _write_recovery_record(
        state_dir, username, record)


def load_recovery_key(state_dir, username: str,
                      legacy_workspace_path=None,
                      endpoint: str = "") -> str | None:
    """Read the current recovery key from its one home.
    During a pending rotation this is still the old key,
    because the successor is not current until confirm
    succeeds. A legacy workspace copy found on an old
    install is migrated into the single store and deleted,
    so the duplicate does not survive the upgrade."""
    record, _where = _read_recovery_record(
        state_dir, username, endpoint)
    if record:
        return record["recovery_key"]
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
