"""Per-account health confirmation, true-idle checkpoints, and recovery policy (pure logic)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal

from .models import ProtectionAccountRecord


def parse_iso_ts(val: str | None) -> float | None:
    if not val or not isinstance(val, str):
        return None
    try:
        dt = datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).timestamp()
    except Exception:
        return None

HealthProtectionOutcome = Literal[
    "false_positive_clear",
    "low_priority",
    "true_idle",
    "inconclusive_low_priority",
    "still_pending",
]

SECONDS_PER_HOUR = 3600.0


def checkpoint_due_timestamp(true_idle_started_ts: float, checkpoint_index: int) -> float:
    """Checkpoint schedule: 24h, 36h after start, then every 24h after the 36h mark."""
    if checkpoint_index <= 0:
        return true_idle_started_ts + 24 * SECONDS_PER_HOUR
    if checkpoint_index == 1:
        return true_idle_started_ts + 36 * SECONDS_PER_HOUR
    return true_idle_started_ts + 36 * SECONDS_PER_HOUR + (checkpoint_index - 1) * 24 * SECONDS_PER_HOUR


def schedule_first_checkpoint(true_idle_started_ts: float) -> float:
    return checkpoint_due_timestamp(true_idle_started_ts, 0)


def true_idle_continuous_hours(rec: ProtectionAccountRecord, now_ts: float) -> float | None:
    raw = rec.true_idle_series_started_at or rec.true_idle_started_at
    started = parse_iso_ts(raw)
    if started is None:
        return None
    return max(0.0, (now_ts - started) / SECONDS_PER_HOUR)


def is_low_priority_retest_due(
    rec: ProtectionAccountRecord | None,
    *,
    now_ts: float,
    interval_hours: float,
) -> bool:
    if rec is None:
        return True
    last = parse_iso_ts(rec.health_last_probe_at)
    if last is None:
        return True
    return (now_ts - last) >= float(interval_hours) * SECONDS_PER_HOUR


def series_anchor_timestamp(rec: ProtectionAccountRecord) -> float | None:
    return parse_iso_ts(rec.true_idle_series_started_at) or parse_iso_ts(rec.true_idle_started_at)


def is_checkpoint_due(rec: ProtectionAccountRecord, now_ts: float) -> bool:
    due = parse_iso_ts(rec.true_idle_next_checkpoint_at)
    if due is None:
        started = series_anchor_timestamp(rec)
        if started is None:
            return False
        due = schedule_first_checkpoint(started)
    return now_ts >= due


def advance_checkpoint(rec: ProtectionAccountRecord) -> None:
    started = series_anchor_timestamp(rec)
    if started is None:
        return
    idx = int(rec.true_idle_checkpoint_index or 0) + 1
    rec.true_idle_checkpoint_index = idx
    next_at = checkpoint_due_timestamp(started, idx)
    rec.true_idle_next_checkpoint_at = datetime.fromtimestamp(next_at, tz=timezone.utc).isoformat()


def health_managed_cap_timestamp(rec: ProtectionAccountRecord, max_continuous_hours: float) -> float | None:
    started = series_anchor_timestamp(rec)
    if started is None:
        return None
    return started + float(max_continuous_hours) * SECONDS_PER_HOUR


@dataclass(frozen=True)
class HealthScreenSignals:
    audio_status: str | None
    candy_status: str | None


def screen_marked_degraded(signals: HealthScreenSignals) -> bool:
    return signals.audio_status == "unavailable" or signals.candy_status == "degraded"


def decide_post_confirmation(signals: HealthScreenSignals) -> HealthProtectionOutcome:
    """Apply approved rules 2–5 after a confirmation retest (not initial low-effort screen)."""
    audio_bad = signals.audio_status == "unavailable"
    candy_deg = signals.candy_status == "degraded"
    candy_pass = signals.candy_status == "pass"
    inconclusive = signals.candy_status == "inconclusive" or signals.audio_status not in (None, "ok", "unavailable")

    if not screen_marked_degraded(signals) and not inconclusive:
        return "false_positive_clear"

    if inconclusive and not candy_deg:
        return "inconclusive_low_priority"

    if audio_bad and not candy_deg:
        return "low_priority"

    if candy_deg or (screen_marked_degraded(signals) and not candy_pass):
        if audio_bad and (candy_pass or signals.candy_status == "inconclusive"):
            return "low_priority"
        if candy_deg:
            return "true_idle"
        if screen_marked_degraded(signals):
            return "true_idle"

    if screen_marked_degraded(signals):
        return "low_priority"

    return "false_positive_clear"


def checkpoint_outcome_to_action(
    outcome: HealthProtectionOutcome,
    *,
    continuous_hours: float | None,
    max_continuous_hours: float,
) -> HealthProtectionOutcome | Literal["cap_to_low_priority"]:
    if (
        continuous_hours is not None
        and continuous_hours >= float(max_continuous_hours)
        and outcome in ("true_idle", "inconclusive_low_priority", "low_priority")
    ):
        return "cap_to_low_priority"
    if outcome == "false_positive_clear":
        return outcome
    if outcome == "inconclusive_low_priority":
        return "true_idle"
    return outcome