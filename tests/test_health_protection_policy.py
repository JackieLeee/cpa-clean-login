"""Unit tests for per-account health confirmation and true-idle checkpoint policy."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cpa_cockpit.health_protection_policy import (
    HealthScreenSignals,
    checkpoint_due_timestamp,
    checkpoint_outcome_to_action,
    decide_post_confirmation,
    is_checkpoint_due,
    is_low_priority_retest_due,
    screen_marked_degraded,
    true_idle_continuous_hours,
)
from cpa_cockpit.models import ProtectionAccountRecord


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


def test_low_priority_retest_due_when_never_probed() -> None:
    rec = ProtectionAccountRecord(cpa_name="a.json")
    now = datetime(2026, 6, 1, tzinfo=timezone.utc).timestamp()
    assert is_low_priority_retest_due(rec, now_ts=now, interval_hours=24)


def test_checkpoint_due_when_past() -> None:
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_started_at="2020-01-01T00:00:00+00:00",
        true_idle_next_checkpoint_at="2020-01-02T00:00:00+00:00",
    )
    assert is_checkpoint_due(rec, datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp())


def test_screen_marked_degraded() -> None:
    assert screen_marked_degraded(HealthScreenSignals("unavailable", None))
    assert not screen_marked_degraded(HealthScreenSignals("ok", "pass"))


def test_true_idle_continuous_hours() -> None:
    rec = ProtectionAccountRecord(
        cpa_name="a.json",
        true_idle_series_started_at="2026-01-01T00:00:00+00:00",
    )
    now = datetime(2026, 1, 5, tzinfo=timezone.utc).timestamp()
    hours = true_idle_continuous_hours(rec, now)
    assert hours is not None
    assert hours >= 95.0


@pytest.mark.asyncio
async def test_529_cooldown_not_upgraded_to_true_idle_on_health_confirm(tmp_store) -> None:
    from cpa_cockpit.cpa_client import CPAClient
    from cpa_cockpit.protection_engine import ProtectionEngine
    from test_health_engine_and_siwc import MockHealthCPA

    mock = MockHealthCPA()
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        sleep_fn=lambda _s: None,
    )
    st = tmp_store.get_protection_state()
    st.policy.health_probe.enabled = True
    rec = st.accounts.setdefault(
        "codex-audio-bad+1@icloud.com-plus.json",
        ProtectionAccountRecord(cpa_name="codex-audio-bad+1@icloud.com-plus.json"),
    )
    rec.cooldown_reason = "529 窗口命中 4 次"
    rec.cooldown_until = "2099-01-01T00:00:00+00:00"
    rec.cooldown_started_at = "2026-01-01T00:00:00+00:00"
    await tmp_store.save_protection_state(st)

    snap = await engine.run_health_inspection(
        cpa_names=["codex-audio-bad+1@icloud.com-plus.json"],
        mode="full",
    )
    acct = snap["accounts"]["codex-audio-bad+1@icloud.com-plus.json"]
    assert acct["in_cooldown"] is True
    assert acct["in_true_idle"] is False


@pytest.mark.asyncio
async def test_true_idle_checkpoint_re_disables_after_probe(tmp_store) -> None:
    from datetime import timedelta

    from cpa_cockpit.cpa_client import CPAClient
    from cpa_cockpit.protection_engine import ProtectionEngine, parse_iso_ts
    from test_health_engine_and_siwc import MockHealthCPA

    mock = MockHealthCPA()
    clock = [1_750_000_000.0]

    def now() -> float:
        return clock[0]

    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock.transport()),
        now_fn=now,
        sleep_fn=lambda _s: None,
    )
    st = tmp_store.get_protection_state()
    st.policy.health_probe.enabled = True
    name = "codex-audio-bad+1@icloud.com-plus.json"
    rec = ProtectionAccountRecord(
        cpa_name=name,
        true_idle_started_at="2026-01-01T00:00:00+00:00",
        true_idle_until="2099-01-01T00:00:00+00:00",
        true_idle_reason="测试",
        true_idle_disable_applied=True,
        true_idle_series_started_at="2026-01-01T00:00:00+00:00",
        true_idle_next_checkpoint_at="2026-01-01T00:00:00+00:00",
    )
    st.accounts[name] = rec
    await tmp_store.save_protection_state(st)
    cred = next(c for c in mock.credentials if c["name"] == name)
    cred["disabled"] = True

    clock[0] = parse_iso_ts("2026-01-02T00:00:00+00:00") or clock[0]
    n = await engine.run_true_idle_checkpoints()
    assert n == 1
    assert cred["disabled"] is True