"""Configuration helpers and environment overrides."""

from __future__ import annotations

import os
from pathlib import Path

from .models import AppConfig, SettingsPublic, SettingsUpdateRequest

ENV_DATA_DIR = "CPA_COCKPIT_DATA_DIR"
ENV_ADMIN_TOKEN = "CPA_COCKPIT_ADMIN_TOKEN"
ENV_CPA_BASE_URL = "CPA_BASE_URL"
ENV_CPA_MANAGEMENT_KEY = "CPA_MANAGEMENT_KEY"
ENV_CPA_CONFIG_PATH = "CPA_CONFIG_PATH"
ENV_LISTEN_HOST = "CPA_COCKPIT_HOST"
ENV_LISTEN_PORT = "CPA_COCKPIT_PORT"

# Legacy env var fallbacks for seamless upgrades from cpa-clean-login
LEGACY_ENV_DATA_DIR = "CPA_CLEAN_LOGIN_DATA_DIR"
LEGACY_ENV_ADMIN_TOKEN = "CPA_CLEAN_LOGIN_ADMIN_TOKEN"
LEGACY_ENV_LISTEN_HOST = "CPA_CLEAN_LOGIN_HOST"
LEGACY_ENV_LISTEN_PORT = "CPA_CLEAN_LOGIN_PORT"


def _get_env(primary: str, legacy: str = "") -> str:
    val = os.environ.get(primary, "").strip()
    if val:
        return val
    if legacy:
        return os.environ.get(legacy, "").strip()
    return ""


def resolve_data_dir(explicit: str | Path | None = None) -> Path:
    """Resolve the persistent data directory (prefers cpa-cockpit, falls back to legacy dir if present)."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    env_val = _get_env(ENV_DATA_DIR, LEGACY_ENV_DATA_DIR)
    if env_val:
        return Path(env_val).expanduser().resolve()
    new_dir = (Path.home() / ".config" / "cpa-cockpit").resolve()
    legacy_dir = (Path.home() / ".config" / "cpa-clean-login").resolve()
    if not new_dir.exists() and legacy_dir.exists():
        return legacy_dir
    return new_dir


def apply_env_overrides(cfg: AppConfig) -> AppConfig:
    """Apply environment variable overrides to a loaded AppConfig."""
    updates: dict[str, object] = {}
    if v := _get_env(ENV_ADMIN_TOKEN, LEGACY_ENV_ADMIN_TOKEN):
        updates["admin_token"] = v
    if v := os.environ.get(ENV_CPA_BASE_URL, "").strip():
        updates["cpa_base_url"] = v.rstrip("/")
    if v := os.environ.get(ENV_CPA_MANAGEMENT_KEY, "").strip():
        updates["cpa_management_key"] = v
    if v := os.environ.get(ENV_CPA_CONFIG_PATH, "").strip():
        updates["cpa_config_path"] = v
    if v := _get_env(ENV_LISTEN_HOST, LEGACY_ENV_LISTEN_HOST):
        updates["listen_host"] = v
    if v := _get_env(ENV_LISTEN_PORT, LEGACY_ENV_LISTEN_PORT):
        try:
            updates["listen_port"] = int(v)
        except ValueError:
            pass
    if not updates:
        return cfg
    return cfg.model_copy(update=updates)


def mask_secret(secret: str) -> str:
    """Return a masked representation of a secret without leaking it."""
    if not secret:
        return ""
    if len(secret) <= 6:
        return "*" * len(secret)
    return f"{secret[:3]}...{secret[-3:]}"


def to_public_settings(cfg: AppConfig) -> SettingsPublic:
    return SettingsPublic(
        cpa_base_url=cfg.cpa_base_url,
        cpa_management_key_set=bool(cfg.cpa_management_key),
        cpa_management_key_masked=mask_secret(cfg.cpa_management_key),
        cpa_config_path=cfg.cpa_config_path,
        listen_host=cfg.listen_host,
        listen_port=cfg.listen_port,
        display_width=cfg.display_width,
        display_height=cfg.display_height,
        default_os=cfg.default_os,
        score_url=cfg.score_url,
        identity_check_url=cfg.identity_check_url,
        score_timeout_sec=cfg.score_timeout_sec,
        identity_check_timeout_sec=cfg.identity_check_timeout_sec,
        login_timeout_sec=cfg.login_timeout_sec,
        probe_url=cfg.probe_url,
        openai_probe_url=cfg.openai_probe_url,
        auto_prune_missing_accounts=cfg.auto_prune_missing_accounts,
        auto_identity_check_on_new=cfg.auto_identity_check_on_new,
        auto_probe_on_add=cfg.auto_probe_on_add,
        enable_websockets_on_new=cfg.enable_websockets_on_new,
        prewarm_browser_worker=cfg.prewarm_browser_worker,
        auto_siwc_on_new=cfg.auto_siwc_on_new,
        enable_model_attestation=cfg.enable_model_attestation,
    )


def merge_settings_update(cfg: AppConfig, patch: SettingsUpdateRequest) -> AppConfig:
    data = patch.model_dump(exclude_none=True)
    # Ignore blank management key on update unless explicitly set non-empty
    if "cpa_management_key" in data and not str(data["cpa_management_key"]).strip():
        data.pop("cpa_management_key")
    return cfg.model_copy(update=data)
