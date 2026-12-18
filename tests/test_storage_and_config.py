"""Tests for config, atomic storage, permissions, staging promotion, and fingerprint rotation."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from cpa_clean_login.models import AccountRecord
from cpa_clean_login.storage import StateStore, make_account_key


@pytest.mark.asyncio
async def test_bootstrap_permissions_and_env_overrides(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("CPA_CLEAN_LOGIN_ADMIN_TOKEN", raising=False)
    store = StateStore(tmp_path / "secure_data")
    assert store.generated_admin_token is not None
    assert len(store.generated_admin_token) >= 32

    cfg_mode = stat.S_IMODE(os.stat(store.config_path).st_mode)
    px_mode = stat.S_IMODE(os.stat(store.proxies_path).st_mode)
    assert cfg_mode == 0o600
    assert px_mode == 0o600

    # Reload picks up same generated admin token
    store2 = StateStore(tmp_path / "secure_data")
    assert store2.generated_admin_token is None
    assert store2.get_config().admin_token == store.generated_admin_token


@pytest.mark.asyncio
async def test_staging_promotion_and_safe_rotation(tmp_store: StateStore) -> None:
    key = make_account_key("codex", "User@Example.COM")
    assert key == make_account_key("codex", "user@example.com")

    id1 = {"schema_version": 1, "os": "windows", "window": [1280, 820], "fingerprint": {"seed": 1}}
    sdir = await tmp_store.prepare_staging("s1", id1)
    (sdir / "profile" / "cookies.sqlite").write_text("session-cookie-1", encoding="utf-8")

    rec = AccountRecord(
        account_key=key,
        cpa_name="codex-user@example.com.json",
        email="user@example.com",
        proxy_id="px_1",
    )
    await tmp_store.promote_staging("s1", rec)

    assert not sdir.exists()
    assert (tmp_store.profile_dir(key) / "cookies.sqlite").read_text(encoding="utf-8") == "session-cookie-1"
    assert tmp_store.get_identity(key)["fingerprint"]["seed"] == 1

    # Rotate fingerprint wipes old profile and stores new identity
    id2 = {"schema_version": 1, "os": "macos", "window": [1280, 820], "fingerprint": {"seed": 2}}
    await tmp_store.rotate_identity_and_wipe_profile(key, id2)

    assert not (tmp_store.profile_dir(key) / "cookies.sqlite").exists()
    assert tmp_store.profile_dir(key).exists()
    assert tmp_store.get_identity(key)["fingerprint"]["seed"] == 2
