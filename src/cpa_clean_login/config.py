"""Configuration helpers and environment overrides."""

from __future__ import annotations

import os
from pathlib import Path

from .models import AppConfig, SettingsPublic, SettingsUpdateRequest

ENV_DATA_DIR = "CPA_CLEAN_LOGIN_DATA_DIR"
ENV_ADMIN_TOKEN = "CPA_CLEAN_LOGIN_ADMIN_TOKEN"
ENV_CPA_BASE_URL = "CPA_BASE_URL"
ENV_CPA_MANAGEMENT_KEY = "CPA_MANAGEMENT_KEY"
ENV_LISTEN_HOST = "CPA_CLEAN_LOGIN_HOST"
ENV_LISTEN_PORT = "CPA_CLEAN_LOGIN_PORT"


def resolve_data_dir(explicit: str | Path | None = None) -> Path:
    """Resolve the persistent data directory."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    env_val = os.environ.get(ENV_DATA_DIR, "").strip()
    if env_val:
        return Path(env_val).expanduser().resolve()
    return (Path.home() / ".config" / "cpa-clean-login").resolve()


def apply_env_overrides(cfg: AppConfig) -> AppConfig:
    """Apply environment variable overrides to a loaded AppConfig."""
    updates: dict[str, object] = {}
    if v := os.environ.get(ENV_ADMIN_TOKEN, "").strip():
        updates["admin_token"] = v
    if v := os.environ.get(ENV_CPA_BASE_URL, "").strip():
        updates["cpa_base_url"] = v.rstrip("/")
    if v := os.environ.get(ENV_CPA_MANAGEMENT_KEY, "").strip():
        updates["cpa_management_key"] = v
    if v := os.environ.get(ENV_LISTEN_HOST, "").strip():
        updates["listen_host"] = v
    if v := os.environ.get(ENV_LISTEN_PORT, "").strip():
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
    )


def merge_settings_update(cfg: AppConfig, patch: SettingsUpdateRequest) -> AppConfig:
    data = patch.model_dump(exclude_none=True)
    # Ignore blank management key on update unless explicitly set non-empty
    if "cpa_management_key" in data and not str(data["cpa_management_key"]).strip():
        data.pop("cpa_management_key")
    return cfg.model_copy(update=data)
