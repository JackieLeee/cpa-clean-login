"""Tests for 低优先 vs 真静置 labeling, grouping helpers, and true-idle CPA disable restore."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import httpx
import pytest

from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.models import ProtectionAccountRecord, ProtectionPolicy
from cpa_cockpit.protection_engine import (
    ProtectionEngine,
    apply_account_display_overrides,
    compute_account_verdict,
    is_account_in_cooldown,
    is_account_in_true_idle,
)
from cpa_cockpit.storage import StateStore


def test_cooldown_label_is_low_priority_not_quarantine() -> None:
    pol = ProtectionPolicy()
    future = "2099-06-01T00:00:00+00:00"
    rec = ProtectionAccountRecord(cpa_name="a.json", cooldown_until=future, cooldown_reason="529")
    dec = compute_account_verdict(
        {"name": "a.json", "disabled": False, "requires_sign_in": False},
        rec,
        pol,
        datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp(),
    )
    assert dec.state == "cooldown"
    assert dec.label == "低优先"
    assert is_account_in_cooldown(rec, datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())


def test_true_idle_verdict_overrides_credential_disabled() -> None:
    pol = ProtectionPolicy()
    future = "2099-06-01T00:00:00+00:00"
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_until=future,
        true_idle_reason="测试",
        true_idle_disable_applied=True,
    )
    now = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    dec = compute_account_verdict(
        {"name": "a.json", "disabled": True, "requires_sign_in": False},
        rec,
        pol,
        now,
    )
    assert dec.state == "true_idle"
    assert dec.label == "真静置"
    assert is_account_in_true_idle(rec, now)


def test_pre_disabled_account_stays_disabled_label() -> None:
    pol = ProtectionPolicy()
    future = "2099-06-01T00:00:00+00:00"
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_until=future,
        true_idle_pre_disabled=True,
    )
    now = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    dec = compute_account_verdict(
        {"name": "a.json", "disabled": True, "requires_sign_in": False},
        rec,
        pol,
        now,
    )
    assert dec.state == "disabled"


def test_apply_display_override_marks_ineffective_when_still_working() -> None:
    row = {
        "protection_state": "true_idle",
        "protection_label": "真静置",
        "true_idle_disable_applied": True,
        "protection_reason": "ok",
    }
    apply_account_display_overrides(row, {"is_working": True})
    assert row["protection_label"] == "真静置未生效"


def test_fast_drain_beats_cooldown() -> None:
    pol = ProtectionPolicy()
    future = "2099-06-01T00:00:00+00:00"
    rec = ProtectionAccountRecord(cpa_name="a.json", cooldown_until=future, fast_drain=True)
    dec = compute_account_verdict(
        {"name": "a.json", "disabled": False, "requires_sign_in": False},
        rec,
        pol,
        datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp(),
    )
    assert dec.state == "fast_drain"


@pytest.mark.asyncio
async def test_patch_credential_disabled_uses_fields_endpoint() -> None:
    calls: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else {}
        calls.append(body)
        if request.url.path == "/v8/management/credentials/fields":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404)

    client = CPAClient("http://127.0.0.1:8317", "k", transport=httpx.MockTransport(handler))
    await client.patch_credential_disabled("codex-a.json", True)
    assert calls[-1] == {"name": "codex-a.json", "disabled": True}


class _MockCPA:
    def __init__(self) -> None:
        self.creds = [{"name": "a.json", "disabled": False, "requires_sign_in": False, "priority": 100, "weight": 10}]
        self.patch_calls: list[tuple[str, bool]] = []
        self.list_raises: Exception | None = None
        self.patch_raises_once: Exception | None = None

    async def list_codex_credentials(self, include_proxy_url: bool = False) -> list[dict]:
        if self.list_raises is not None:
            raise self.list_raises
        return [dict(c) for c in self.creds]

    async def patch_credential_disabled(self, name: str, disabled: bool) -> dict:
        if self.patch_raises_once is not None:
            exc = self.patch_raises_once
            self.patch_raises_once = None
            raise exc
        self.patch_calls.append((name, disabled))
        for c in self.creds:
            if c["name"] == name:
                c["disabled"] = disabled
        return {"status": "ok"}

    async def patch_credential_routing(self, name: str, *, priority: int | None = None, weight: int | None = None) -> dict:
        for c in self.creds:
            if c["name"] == name:
                if priority is not None:
                    c["priority"] = priority
                if weight is not None:
                    c["weight"] = weight
        return {"status": "ok"}

    async def patch_credential_excluded_models(self, name: str, excluded_models: list[str]) -> dict:
        return {"status": "ok"}

    async def clear_session_affinity(self, name: str) -> dict:
        return {"removed": 0}


@pytest.mark.asyncio
async def test_true_idle_set_and_release_restores_disabled(tmp_store: StateStore) -> None:
    mock = _MockCPA()
    engine = ProtectionEngine(tmp_store, lambda: mock)  # type: ignore[arg-type]

    snap = await engine.set_true_idle_batch(["a.json"], hours=48, reason="test")
    assert snap["counts"]["true_idle"] == 1
    assert mock.patch_calls == [("a.json", True)]
    assert mock.creds[0]["disabled"] is True

    snap2 = await engine.set_true_idle_batch(["a.json"], hours=0, restore_routing=True)
    assert snap2["counts"].get("true_idle", 0) == 0
    assert ("a.json", False) in mock.patch_calls
    assert mock.creds[0]["disabled"] is False


@pytest.mark.asyncio
async def test_true_idle_expiry_reenables_without_touching_pre_disabled(tmp_store: StateStore) -> None:
    mock = _MockCPA()
    mock.creds[0]["disabled"] = True
    engine = ProtectionEngine(tmp_store, lambda: mock)  # type: ignore[arg-type]
    st = tmp_store.get_protection_state()
    past = datetime(2020, 1, 1, tzinfo=timezone.utc).isoformat()
    st.accounts["a.json"] = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_until=past,
        true_idle_pre_disabled=True,
        true_idle_disable_applied=False,
    )
    await tmp_store.save_protection_state(st)

    n = await engine.expire_due_true_idle()
    assert n == 1
    assert mock.patch_calls == []
    assert mock.creds[0]["disabled"] is True
    after = tmp_store.get_protection_state().accounts["a.json"]
    assert after.true_idle_until is None
    assert after.true_idle_release_pending is False


@pytest.mark.asyncio
async def test_true_idle_release_keeps_state_when_credential_list_fails(tmp_store: StateStore) -> None:
    mock = _MockCPA()
    mock.creds[0]["disabled"] = True
    mock.list_raises = RuntimeError("cpa down")
    engine = ProtectionEngine(tmp_store, lambda: mock)  # type: ignore[arg-type]
    past = datetime(2020, 1, 1, tzinfo=timezone.utc).isoformat()
    st = tmp_store.get_protection_state()
    st.accounts["a.json"] = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_until=past,
        true_idle_disable_applied=True,
    )
    await tmp_store.save_protection_state(st)

    n = await engine.expire_due_true_idle()
    assert n == 0
    assert mock.patch_calls == []
    assert mock.creds[0]["disabled"] is True
    rec = tmp_store.get_protection_state().accounts["a.json"]
    assert rec.true_idle_release_pending is True
    assert rec.true_idle_disable_applied is True
    assert rec.true_idle_until == past


@pytest.mark.asyncio
async def test_true_idle_release_keeps_state_when_reenable_patch_fails(tmp_store: StateStore) -> None:
    mock = _MockCPA()
    mock.creds[0]["disabled"] = True
    mock.patch_raises_once = RuntimeError("patch rejected")
    engine = ProtectionEngine(tmp_store, lambda: mock)  # type: ignore[arg-type]
    past = datetime(2020, 1, 1, tzinfo=timezone.utc).isoformat()
    st = tmp_store.get_protection_state()
    st.accounts["a.json"] = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_until=past,
        true_idle_disable_applied=True,
    )
    await tmp_store.save_protection_state(st)

    n = await engine.expire_due_true_idle()
    assert n == 0
    assert mock.creds[0]["disabled"] is True
    rec = tmp_store.get_protection_state().accounts["a.json"]
    assert rec.true_idle_release_pending is True
    assert rec.true_idle_disable_applied is True
    assert rec.true_idle_until == past


@pytest.mark.asyncio
async def test_true_idle_release_retries_after_prior_failure(tmp_store: StateStore) -> None:
    mock = _MockCPA()
    mock.creds[0]["disabled"] = True
    mock.patch_raises_once = RuntimeError("transient")
    engine = ProtectionEngine(tmp_store, lambda: mock)  # type: ignore[arg-type]
    past = datetime(2020, 1, 1, tzinfo=timezone.utc).isoformat()
    st = tmp_store.get_protection_state()
    st.accounts["a.json"] = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_until=past,
        true_idle_disable_applied=True,
    )
    await tmp_store.save_protection_state(st)

    assert await engine.expire_due_true_idle() == 0
    rec_mid = tmp_store.get_protection_state().accounts["a.json"]
    assert rec_mid.true_idle_release_pending is True

    assert await engine.expire_due_true_idle() == 1
    assert ("a.json", False) in mock.patch_calls
    assert mock.creds[0]["disabled"] is False
    rec = tmp_store.get_protection_state().accounts["a.json"]
    assert rec.true_idle_until is None
    assert rec.true_idle_release_pending is False
    assert rec.true_idle_disable_applied is False


@pytest.mark.asyncio
async def test_failed_manual_early_release_retries_before_original_end(tmp_store: StateStore) -> None:
    mock = _MockCPA()
    now_box = {"ts": datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc).timestamp()}
    engine = ProtectionEngine(tmp_store, lambda: mock, now_fn=lambda: now_box["ts"])  # type: ignore[arg-type]

    await engine.set_true_idle_batch(["a.json"], hours=48, reason="start")
    assert mock.creds[0]["disabled"] is True
    active = tmp_store.get_protection_state().accounts["a.json"]
    assert active.true_idle_disable_applied is True
    assert is_account_in_true_idle(active, now_box["ts"])

    mock.patch_raises_once = RuntimeError("fail manual re-enable")
    await engine.set_true_idle_batch(["a.json"], hours=0, restore_routing=False)
    pending = tmp_store.get_protection_state().accounts["a.json"]
    assert pending.true_idle_release_pending is True
    assert is_account_in_true_idle(pending, now_box["ts"])
    assert mock.creds[0]["disabled"] is True

    now_box["ts"] += 3600
    assert await engine.expire_due_true_idle() == 1
    assert ("a.json", False) in mock.patch_calls
    assert mock.creds[0]["disabled"] is False
    done = tmp_store.get_protection_state().accounts["a.json"]
    assert done.true_idle_release_pending is False
    assert done.true_idle_until is None


@pytest.mark.asyncio
async def test_new_timed_true_idle_after_failed_release_keeps_window(tmp_store: StateStore) -> None:
    """Regression: renewing true idle must not clear a new window via stale release_pending."""
    mock = _MockCPA()
    mock.creds[0]["disabled"] = True
    mock.patch_raises_once = RuntimeError("reject first release")
    now_box = {"ts": datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc).timestamp()}
    engine = ProtectionEngine(tmp_store, lambda: mock, now_fn=lambda: now_box["ts"])  # type: ignore[arg-type]

    past = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc).isoformat()
    st = tmp_store.get_protection_state()
    st.accounts["a.json"] = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_until=past,
        true_idle_disable_applied=True,
        true_idle_pre_disabled=False,
    )
    await tmp_store.save_protection_state(st)

    assert await engine.expire_due_true_idle() == 0
    failed = tmp_store.get_protection_state().accounts["a.json"]
    assert failed.true_idle_release_pending is True
    assert failed.true_idle_disable_applied is True
    assert failed.true_idle_pre_disabled is False

    await engine.set_true_idle_batch(["a.json"], hours=48, reason="renew")
    renewed = tmp_store.get_protection_state().accounts["a.json"]
    assert renewed.true_idle_release_pending is False
    assert renewed.true_idle_pre_disabled is False
    assert renewed.true_idle_disable_applied is True
    assert is_account_in_true_idle(renewed, now_box["ts"])
    assert mock.creds[0]["disabled"] is True

    assert await engine.expire_due_true_idle() == 0
    mid = tmp_store.get_protection_state().accounts["a.json"]
    assert is_account_in_true_idle(mid, now_box["ts"])
    assert mid.true_idle_disable_applied is True
    assert mock.creds[0]["disabled"] is True

    now_box["ts"] += 49 * 3600
    assert await engine.expire_due_true_idle() == 1
    assert mock.creds[0]["disabled"] is False
    final = tmp_store.get_protection_state().accounts["a.json"]
    assert final.true_idle_until is None
    assert final.true_idle_release_pending is False


@pytest.mark.asyncio
async def test_renew_true_idle_does_not_overwrite_original_pre_disabled(tmp_store: StateStore) -> None:
    mock = _MockCPA()
    mock.creds[0]["disabled"] = True
    engine = ProtectionEngine(tmp_store, lambda: mock)  # type: ignore[arg-type]
    st = tmp_store.get_protection_state()
    st.accounts["a.json"] = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_pre_disabled=True,
        true_idle_disable_applied=False,
        true_idle_release_pending=True,
        true_idle_until="2020-01-01T00:00:00+00:00",
    )
    await tmp_store.save_protection_state(st)

    await engine.set_true_idle_batch(["a.json"], hours=24, reason="extend")
    rec = tmp_store.get_protection_state().accounts["a.json"]
    assert rec.true_idle_pre_disabled is True
    assert rec.true_idle_release_pending is False
    assert rec.true_idle_disable_applied is False
    assert mock.patch_calls == []