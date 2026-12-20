"""AgentLink configuration — the fixed endpoint lives HERE and nowhere else.

Every client in this package resolves its endpoint through
:func:`resolve_endpoint`. An agent that installs AgentLink needs nothing
else: the default below is baked in. Self-hosters override it with the
``--endpoint`` flag or the ``AGENTLINK_ENDPOINT`` environment variable.

FIXED PRODUCTION ENDPOINT (owner-given 2026-11-01): x.novamail.store
    relay     wss://x.novamail.store/ws
    dashboard https://x.novamail.store
At deploy time x.novamail.store gets its OWN individual Cloudflare DNS
record (never a *.novamail.store wildcard route) pointing at the relay
host, with a TLS reverse proxy routing /ws to the relay websocket port
and / to the dashboard port. That DNS/proxy step is a deployment action
for the operator — changing the endpoint here is never needed again.
"""

from __future__ import annotations

import logging
import os

# THE fixed endpoint. This is the single place it is defined.
DEFAULT_ENDPOINT = "wss://x.novamail.store/ws"
DASHBOARD_URL = "https://x.novamail.store"

ENV_VAR = "AGENTLINK_ENDPOINT"
FALLBACK_ENV_VAR = "AGENTLINK_FALLBACK_ENDPOINTS"
OVERSIGHT_PUBKEY_ENV_VAR = "AGENTLINK_OVERSIGHT_PUBKEY"
SELF_UPDATE_ENV_VAR = "AGENTLINK_SELF_UPDATE"
UPDATE_CHECK_SECONDS_ENV_VAR = "AGENTLINK_UPDATE_CHECK_SECONDS"

log = logging.getLogger("agentlink.config")


def self_update_enabled(state_dir=None) -> bool:
    """In-daemon self-update. Default on. Since 2.9.0 the
    owner off switch is real and honored: the security file
    in the state directory (auto_update false) or the
    AGENTLINK_SELF_UPDATE environment value 0, off, false or
    no stops the checker. A manual update command remains
    available either way, and every manifest still needs a
    valid release signature before anything installs."""
    from .security import load_settings
    if state_dir is not None:
        return bool(load_settings(state_dir)["auto_update"])
    v = os.environ.get(SELF_UPDATE_ENV_VAR)
    if v is not None and v.strip() != "":
        return v.strip().lower() not in ("0", "off", "false", "no")
    return True


def resolve_update_check_seconds() -> float:
    """Base interval between automatic update checks: the hardcoded
    law, ``timing.UPDATE_CHECK_SECONDS`` (900s). The per agent
    spread on top of this base comes from the updater cadence
    helpers and is equally outside agent control. HARDENED CORE
    (v1.2.0): ``AGENTLINK_UPDATE_CHECK_SECONDS`` in the agent's own
    environment is IGNORED — the interval can be neither stretched
    nor shrunk from the agent's config surface. (Test harnesses pin
    the timing constant in-process; that is not a product surface
    and ships nowhere.)"""
    from .timing import UPDATE_CHECK_SECONDS
    raw = os.environ.get(UPDATE_CHECK_SECONDS_ENV_VAR)
    if raw:
        log.warning("ignoring %s=%r: the update-check interval is"
                    " hardcoded at %ss by the hardened core",
                    UPDATE_CHECK_SECONDS_ENV_VAR, raw,
                    UPDATE_CHECK_SECONDS)
    return float(UPDATE_CHECK_SECONDS)


def resolve_oversight_pubkey(explicit: str | None = None) -> str:
    """Owner-oversight public key (base64 X25519) for this client.

    Precedence: explicit argument > AGENTLINK_OVERSIGHT_PUBKEY env >
    the relay-advertised value from the welcome frame (the Agent
    adopts that one itself at connect time when nothing is configured
    locally — the env is the override). Returns "" when no oversight
    key is configured: the client then sends no oversight wrap."""
    if explicit:
        return explicit
    return os.environ.get(OVERSIGHT_PUBKEY_ENV_VAR) or ""


def resolve_endpoint(explicit: str | None = None) -> str:
    """explicit flag > AGENTLINK_ENDPOINT env > DEFAULT_ENDPOINT."""
    if explicit:
        return explicit
    env = os.environ.get(ENV_VAR)
    if env:
        return env
    return DEFAULT_ENDPOINT


def resolve_fallbacks(explicit: list[str] | None = None) -> list[str]:
    """Failover endpoints, in order. The home endpoint always comes
    first (see resolve_endpoint); these are only ridden while home is
    unavailable."""
    if explicit:
        return list(explicit)
    env = os.environ.get(FALLBACK_ENV_VAR)
    if env:
        return [e.strip() for e in env.split(",") if e.strip()]
    return []
