"""Unit tests for per-account health confirmation and true-idle checkpoint policy."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.health_protection_policy import (
    HealthScreenSignals,
    advance_checkpoint,
    checkpoint_due_timestamp,
    checkpoint_outcome_to_action,
    decide_post_confirmation,
    is_checkpoint_due,
    is_low_priority_retest_due,
    screen_marked_degraded,
    true_idle_continuous_hours,
)
from cpa_cockpit.models import (
    HealthProbeUpdate,
    ProtectionAccountRecord,
    ProtectionPolicyUpdate,
)
from cpa_cockpit.protection_engine import (
    ProtectionEngine,
    account_health_managed_cap_reached,
    account_health_warrants_probe_model_isolate,
    compute_account_verdict,
    is_account_in_cooldown,
    is_account_in_true_idle,
    parse_iso_ts,
)
from cpa_cockpit.models import ProtectionPolicy
from test_health_engine_and_siwc import MockHealthCPA

SERIES_START = "2026-01-01T00:00:00+00:00"
NAME_BAD = "codex-audio-bad+1@icloud.com-plus.json"


def _ts_iso(offset_hours: float) -> str:
    base = parse_iso_ts(SERIES_START) or 0.0
    return datetime.fromtimestamp(base + offset_hours * 3600.0, tz=timezone.utc).isoformat()


def test_decide_confirmation_audio_only_low_priority() -> None:
    sig = HealthScreenSignals(audio_status="unavailable", candy_status="pass")
    assert decide_post_confirmation(sig) == "low_priority"


def test_decide_confirmation_candy_degraded_true_idle() -> None:
    sig = HealthScreenSignals(audio_status="ok", candy_status="degraded")
    assert decide_post_confirmation(sig) == "true_idle"


def test_decide_confirmation_false_positive() -> None:
    sig = HealthScreenSignals(audio_status="ok", candy_status="pass")
    assert decide_post_confirmation(sig) == "false_positive_clear"


def test_decide_confirmation_inconclusive_low_priority() -> None:
    sig = HealthScreenSignals(audio_status="ok", candy_status="inconclusive")
    assert decide_post_confirmation(sig) == "inconclusive_low_priority"


def test_96h_cap_moves_to_low_priority_bucket() -> None:
    action = checkpoint_outcome_to_action(
        "true_idle",
        continuous_hours=96.0,
        max_continuous_hours=96.0,
    )
    assert action == "cap_to_low_priority"


def test_checkpoint_schedule_offsets() -> None:
    t0 = 1_700_000_000.0
    assert checkpoint_due_timestamp(t0, 0) == t0 + 24 * 3600
    assert checkpoint_due_timestamp(t0, 1) == t0 + 36 * 3600
    assert checkpoint_due_timestamp(t0, 2) == t0 + 36 * 3600 + 24 * 3600


def test_advance_checkpoint_uses_series_anchor() -> None:
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_series_started_at=SERIES_START,
        true_idle_started_at="2026-06-01T00:00:00+00:00",
        true_idle_checkpoint_index=0,
    )
    advance_checkpoint(rec)
    assert rec.true_idle_checkpoint_index == 1
    due = parse_iso_ts(rec.true_idle_next_checkpoint_at)
    assert due == parse_iso_ts(SERIES_START) + 36 * 3600


def test_low_priority_retest_due_when_never_probed() -> None:
    rec = ProtectionAccountRecord(cpa_name="a.json")
    now = datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp()
    assert is_low_priority_retest_due(rec, now_ts=now, interval_hours=24)


def test_checkpoint_due_when_past() -> None:
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_series_started_at=SERIES_START,
        true_idle_next_checkpoint_at="2020-01-02T00:00:00+00:00",
    )
    assert is_checkpoint_due(rec, datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())


def test_screen_marked_degraded() -> None:
    assert screen_marked_degraded(HealthScreenSignals("unavailable", None))
    assert not screen_marked_degraded(HealthScreenSignals("ok", "pass"))


def test_true_idle_continuous_hours() -> None:
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_series_started_at=SERIES_START,
    )
    now = datetime(2026, 1, 5, tzinfo=timezone.utc).timestamp()
    hours = true_idle_continuous_hours(rec, now)
    assert hours is not None
    assert hours >= 95.0


@pytest.mark.asyncio
async def test_529_cooldown_not_upgraded_to_true_idle_on_health_confirm(tmp_store) -> None:
    mock = MockHealthCPA()
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        sleep_fn=lambda _s: None,
    )
    st = tmp_store.get_protection_state()
    st.policy.health_probe.enabled = True
    rec = st.accounts.setdefault(
        NAME_BAD,
        ProtectionAccountRecord(cpa_name=NAME_BAD),
    )
    rec.cooldown_reason = "529 窗口命中 4 次"
    rec.cooldown_until = "2099-01-01T00:00:00+00:00"
    rec.cooldown_started_at = "2026-01-01T00:00:00+00:00"
    await tmp_store.save_protection_state(st)

    snap = await engine.run_health_inspection(cpa_names=[NAME_BAD], mode="full")
    acct = snap["accounts"][NAME_BAD]
    assert acct["in_cooldown"] is True
    assert acct["in_true_idle"] is False


@pytest.mark.asyncio
async def test_health_managed_series_timeline_with_expire(tmp_store) -> None:
    """24h / 36h / 60h / 84h checkpoints; expire_due must not release before 96h cap."""
    mock = MockHealthCPA()
    clock = [parse_iso_ts(SERIES_START) or 0.0]

    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: clock[0],
        sleep_fn=lambda _s: None,
    )
    await engine.update_policy(
        ProtectionPolicyUpdate(
            health_probe=HealthProbeUpdate(
                enabled=True,
                candy_recovery_delay_sec=0,
                true_idle_max_continuous_hours=96,
                true_idle_initial_hours=36,
            ),
        )
    )
    await engine.run_health_inspection(cpa_names=[NAME_BAD], mode="full")
    cred = next(c for c in mock.credentials if c["name"] == NAME_BAD)
    assert cred["disabled"] is True
    rec = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert rec.true_idle_health_managed is True
    series_ts = parse_iso_ts(rec.true_idle_series_started_at)
    assert series_ts is not None
    assert parse_iso_ts(rec.true_idle_until) == series_ts + 96 * 3600

    checkpoints_run = 0
    for offset_h in (24, 36, 60, 84):
        clock[0] = series_ts + offset_h * 3600
        released = await engine.expire_due_true_idle()
        assert released == 0
        n = await engine.run_true_idle_checkpoints()
        assert n == 1, f"checkpoint at +{offset_h}h"
        checkpoints_run += 1
        assert cred["disabled"] is True
        assert tmp_store.get_protection_state().accounts[NAME_BAD].true_idle_health_managed is True

    clock[0] = series_ts + 60 * 3600
    await engine.expire_due_true_idle()
    assert cred["disabled"] is True
    assert is_checkpoint_due(rec, clock[0]) or parse_iso_ts(rec.true_idle_next_checkpoint_at) is not None

    clock[0] = series_ts + 96 * 3600
    assert await engine.expire_due_true_idle() == 0
    n = await engine.run_true_idle_checkpoints()
    assert n == 1
    rec_after = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert rec_after.true_idle_health_managed is False
    assert rec_after.in_cooldown if hasattr(rec_after, "in_cooldown") else rec_after.cooldown_until
    assert rec_after.cooldown_until is not None
    assert rec_after.cooldown_reason and "96h" in rec_after.cooldown_reason
    assert cred["disabled"] is False
    assert account_health_managed_cap_reached(rec_after)


async def _run_health_series_to_96h_cap(
    tmp_store,
    mock: MockHealthCPA,
    engine: ProtectionEngine,
    clock: list[float],
) -> tuple[dict, ProtectionAccountRecord, float]:
    await engine.update_policy(
        ProtectionPolicyUpdate(
            health_probe=HealthProbeUpdate(
                enabled=True,
                candy_recovery_delay_sec=0,
                true_idle_max_continuous_hours=96,
                true_idle_initial_hours=36,
                low_priority_retest_hours=24,
            ),
        )
    )
    await engine.run_health_inspection(cpa_names=[NAME_BAD], mode="full")
    cred = next(c for c in mock.credentials if c["name"] == NAME_BAD)
    rec = tmp_store.get_protection_state().accounts[NAME_BAD]
    series_ts = parse_iso_ts(rec.true_idle_series_started_at)
    assert series_ts is not None
    for offset_h in (24, 36, 60, 84):
        clock[0] = series_ts + offset_h * 3600
        await engine.run_true_idle_checkpoints()
    clock[0] = series_ts + 96 * 3600
    await engine.run_true_idle_checkpoints()
    rec_cap = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert account_health_managed_cap_reached(rec_cap)
    assert cred["disabled"] is False
    return cred, rec_cap, series_ts


@pytest.mark.asyncio
async def test_scheduled_health_inspection_after_96h_cap_does_not_reenter_true_idle(tmp_store) -> None:
    """After cap fallback, periodic scheduled inspection must stay enabled in low priority."""
    mock = MockHealthCPA()
    for c in mock.credentials:
        c.setdefault("excluded_models", [])
    clock = [parse_iso_ts(SERIES_START) or 0.0]
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: clock[0],
        sleep_fn=lambda _s: None,
    )
    cred, rec_cap, series_ts = await _run_health_series_to_96h_cap(tmp_store, mock, engine, clock)
    probe_at_cap = parse_iso_ts(rec_cap.health_last_probe_at)
    assert probe_at_cap is not None

    clock[0] = series_ts + 120 * 3600
    assert is_account_in_cooldown(rec_cap, clock[0])
    assert (clock[0] - probe_at_cap) >= 24 * 3600

    await engine.run_health_inspection(mode="full")

    rec = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert cred["disabled"] is False
    assert not is_account_in_true_idle(rec, clock[0])
    assert rec.true_idle_health_managed is False
    assert account_health_managed_cap_reached(rec)
    assert is_account_in_cooldown(rec, clock[0])
    assert "gpt-6.3-astra" in (cred.get("excluded_models") or [])
    assert cred.get("priority") == 0


@pytest.mark.asyncio
async def test_targeted_inspection_after_96h_cap_stays_low_priority(tmp_store) -> None:
    mock = MockHealthCPA()
    for c in mock.credentials:
        c.setdefault("excluded_models", [])
    clock = [parse_iso_ts(SERIES_START) or 0.0]
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: clock[0],
        sleep_fn=lambda _s: None,
    )
    cred, _, series_ts = await _run_health_series_to_96h_cap(tmp_store, mock, engine, clock)

    clock[0] = series_ts + 120 * 3600
    await engine.run_health_inspection(cpa_names=[NAME_BAD], mode="full")

    rec = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert cred["disabled"] is False
    assert not is_account_in_true_idle(rec, clock[0])
    assert account_health_managed_cap_reached(rec)


@pytest.mark.asyncio
async def test_after_cap_cooldown_expiry_scheduled_inspection_still_no_true_idle(tmp_store) -> None:
    """48h low-priority window ending must not allow a new health-managed true-idle series."""
    mock = MockHealthCPA()
    for c in mock.credentials:
        c.setdefault("excluded_models", [])
    clock = [parse_iso_ts(SERIES_START) or 0.0]
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: clock[0],
        sleep_fn=lambda _s: None,
    )
    cred, rec_cap, series_ts = await _run_health_series_to_96h_cap(tmp_store, mock, engine, clock)
    cooldown_until = parse_iso_ts(rec_cap.cooldown_until)
    assert cooldown_until is not None

    clock[0] = cooldown_until + 3600.0
    assert not is_account_in_cooldown(tmp_store.get_protection_state().accounts[NAME_BAD], clock[0])

    await engine.run_health_inspection(mode="full")

    rec = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert cred["disabled"] is False
    assert not is_account_in_true_idle(rec, clock[0])
    assert account_health_managed_cap_reached(rec)
    assert rec.health_verdict == "degraded"


@pytest.mark.asyncio
async def test_checkpoint_audio_only_releases_to_low_priority(tmp_store, monkeypatch) -> None:
    mock = MockHealthCPA()
    clock = [parse_iso_ts(SERIES_START) or 0.0]
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: clock[0],
        sleep_fn=lambda _s: None,
    )
    st = tmp_store.get_protection_state()
    st.policy.health_probe.enabled = True
    rec = ProtectionAccountRecord(
        cpa_name=NAME_BAD,
        true_idle_started_at=SERIES_START,
        true_idle_until=_ts_iso(96),
        true_idle_reason="测试",
        true_idle_disable_applied=True,
        true_idle_health_managed=True,
        true_idle_series_started_at=SERIES_START,
        true_idle_next_checkpoint_at=SERIES_START,
        health_verdict="degraded",
    )
    st.accounts[NAME_BAD] = rec
    await tmp_store.save_protection_state(st)
    cred = next(c for c in mock.credentials if c["name"] == NAME_BAD)
    cred["disabled"] = True

    async def _audio_only_bundle(*_a, **_k):
        from cpa_cockpit.health_protection_policy import HealthScreenSignals

        return HealthScreenSignals(audio_status="unavailable", candy_status="pass")

    monkeypatch.setattr(engine, "_probe_account_health_bundle", _audio_only_bundle)
    clock[0] = parse_iso_ts(SERIES_START) + 25 * 3600
    assert await engine.run_true_idle_checkpoints() == 1
    rec2 = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert rec2.true_idle_health_managed is False
    assert rec2.cooldown_until is not None
    assert cred["disabled"] is False


@pytest.mark.asyncio
async def test_cap_release_failure_keeps_true_idle_retryable(tmp_store, monkeypatch) -> None:
    mock = MockHealthCPA()
    clock = [parse_iso_ts(SERIES_START) or 0.0]
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: clock[0],
        sleep_fn=lambda _s: None,
    )
    st = tmp_store.get_protection_state()
    st.policy.health_probe.enabled = True
    st.policy.health_probe.true_idle_max_continuous_hours = 96
    rec = ProtectionAccountRecord(
        cpa_name=NAME_BAD,
        true_idle_started_at=SERIES_START,
        true_idle_until=_ts_iso(96),
        true_idle_disable_applied=True,
        true_idle_health_managed=True,
        true_idle_series_started_at=SERIES_START,
        true_idle_next_checkpoint_at=_ts_iso(96),
        health_verdict="degraded",
    )
    st.accounts[NAME_BAD] = rec
    await tmp_store.save_protection_state(st)
    cred = next(c for c in mock.credentials if c["name"] == NAME_BAD)
    cred["disabled"] = True

    from cpa_cockpit.protection_engine import TrueIdleReleaseError

    async def _boom_release(*_a, **_k):
        raise TrueIdleReleaseError("mock fail")

    monkeypatch.setattr(engine, "_release_true_idle_account", _boom_release)

    clock[0] = parse_iso_ts(SERIES_START) + 96 * 3600
    await engine.run_true_idle_checkpoints()
    rec2 = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert rec2.true_idle_health_managed is True
    assert rec2.true_idle_series_started_at is not None
    assert rec2.cooldown_until is None
    assert cred["disabled"] is True


@pytest.mark.asyncio
async def test_requires_sign_in_skips_auto_protection(tmp_store) -> None:
    mock = MockHealthCPA()
    cred = next(c for c in mock.credentials if c["name"] == NAME_BAD)
    cred["requires_sign_in"] = True
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        sleep_fn=lambda _s: None,
    )
    st = tmp_store.get_protection_state()
    st.policy.health_probe.enabled = True
    st.accounts[NAME_BAD] = ProtectionAccountRecord(
        cpa_name=NAME_BAD,
        true_idle_health_managed=True,
        true_idle_started_at=SERIES_START,
        true_idle_until=_ts_iso(96),
        true_idle_disable_applied=True,
        true_idle_series_started_at=SERIES_START,
        true_idle_next_checkpoint_at=SERIES_START,
    )
    await tmp_store.save_protection_state(st)
    engine2 = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: (parse_iso_ts(SERIES_START) or 0.0) + 25 * 3600,
        sleep_fn=lambda _s: None,
    )
    assert await engine2.run_true_idle_checkpoints() == 0
    await engine.run_health_inspection(cpa_names=[NAME_BAD], mode="full")
    rec = tmp_store.get_protection_state().accounts.get(NAME_BAD)
    assert rec is not None
    assert rec.true_idle_until is not None


def test_cooldown_with_health_degraded_keeps_probe_model_isolated() -> None:
    pol = ProtectionPolicy()
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        cooldown_until="2099-01-01T00:00:00+00:00",
        cooldown_reason="音频拒收",
        health_verdict="degraded",
        audio_status="unavailable",
    )
    cred = {"name": "a.json", "priority": 100, "weight": 10}
    dec = compute_account_verdict(cred, rec, pol, 1_800_000_000.0)
    assert dec.state == "cooldown"
    assert dec.target_priority == 0
    assert dec.managed_excluded_models == ["gpt-6.3-astra"]


def test_cooldown_529_only_has_no_model_isolation() -> None:
    pol = ProtectionPolicy()
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        cooldown_until="2099-01-01T00:00:00+00:00",
        cooldown_reason="529 窗口命中 4 次",
        health_verdict="healthy",
    )
    cred = {"name": "a.json", "priority": 100, "weight": 10}
    dec = compute_account_verdict(cred, rec, pol, 1_800_000_000.0)
    assert dec.state == "cooldown"
    assert dec.managed_excluded_models == []


@pytest.mark.asyncio
async def test_96h_cap_keeps_probe_model_excluded_in_low_priority(tmp_store) -> None:
    mock = MockHealthCPA()
    for c in mock.credentials:
        c.setdefault("excluded_models", [])
    clock = [parse_iso_ts(SERIES_START) or 0.0]
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=lambda: clock[0],
        sleep_fn=lambda _s: None,
    )
    await engine.update_policy(
        ProtectionPolicyUpdate(
            health_probe=HealthProbeUpdate(
                enabled=True,
                candy_recovery_delay_sec=0,
                true_idle_max_continuous_hours=96,
            ),
        )
    )
    await engine.run_health_inspection(cpa_names=[NAME_BAD], mode="full")
    cred = next(c for c in mock.credentials if c["name"] == NAME_BAD)
    series_ts = parse_iso_ts(SERIES_START) or 0.0
    for offset_h in (24, 36, 60, 84):
        clock[0] = series_ts + offset_h * 3600
        await engine.run_true_idle_checkpoints()
    clock[0] = series_ts + 96 * 3600
    await engine.run_true_idle_checkpoints()
    rec = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert rec.cooldown_until is not None
    assert account_health_warrants_probe_model_isolate(rec, tmp_store.get_protection_state().policy)
    assert "gpt-6.3-astra" in (cred.get("excluded_models") or [])
    assert rec.isolated_models == ["gpt-6.3-astra"]
    assert cred.get("priority") == 0
    assert cred.get("weight") == 0


@pytest.mark.asyncio
async def test_low_priority_recovery_clears_managed_isolation(tmp_store) -> None:
    mock = MockHealthCPA()
    for c in mock.credentials:
        c.setdefault("excluded_models", [])
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        sleep_fn=lambda _s: None,
    )
    st = tmp_store.get_protection_state()
    st.policy.health_probe.enabled = True
    rec = st.accounts.setdefault(NAME_BAD, ProtectionAccountRecord(cpa_name=NAME_BAD))
    rec.cooldown_until = "2099-01-01T00:00:00+00:00"
    rec.cooldown_reason = "音频拒收"
    rec.health_verdict = "degraded"
    rec.audio_status = "unavailable"
    rec.isolated_models = ["gpt-6.3-astra"]
    await tmp_store.save_protection_state(st)
    cred = next(c for c in mock.credentials if c["name"] == NAME_BAD)
    cred["excluded_models"] = ["gpt-6.3-astra"]
    cred["priority"] = 0
    cred["weight"] = 0

    async def _all_ok_bundle(*_a, **_k):
        from cpa_cockpit.health_protection_policy import HealthScreenSignals

        return HealthScreenSignals(audio_status="ok", candy_status="pass")

    engine._probe_account_health_bundle = _all_ok_bundle  # type: ignore[method-assign]
    await engine.run_health_inspection(
        cpa_names=[NAME_BAD],
        mode="full",
    )
    rec2 = tmp_store.get_protection_state().accounts[NAME_BAD]
    assert rec2.health_verdict == "healthy"
    assert rec2.cooldown_until is None
    assert cred.get("excluded_models") == []
    assert rec2.isolated_models == []
    assert rec2.health_managed_cap_reached_at is None