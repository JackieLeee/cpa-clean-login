"""Unified anti-ban protection engine with a single deterministic routing arbiter.

Replaces the legacy PriorityGuardService + HealthEngineService dual-engine architecture.
One state file (protection.json), one arbitration function (compute_account_verdict),
and three decoupled background schedulers:
  1. Overload 529 log/status scanner (high frequency, seconds)
  2. Lightweight quota & auth watcher via wham/usage (medium frequency, minutes, zero LLM tokens)
  3. Deep health inspection via input_audio probe + built-in candy 1+2 eval (low frequency, hours)
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import random
import re
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from .audio_probe import probe_credential_audio, probe_credential_auth
from .cpa_client import CPAClient
from .health_protection_policy import (
    HealthScreenSignals,
    checkpoint_outcome_to_action,
    decide_post_confirmation,
    is_checkpoint_due,
    is_low_priority_retest_due,
    schedule_first_checkpoint,
    screen_marked_degraded,
    true_idle_continuous_hours,
    advance_checkpoint,
    health_managed_cap_timestamp,
    series_anchor_timestamp,
)
from .model_routing import evaluate_pool_routing, simulate_policy_diff
from .models import (
    AccountRoutingUpdateRequest,
    CooldownConfig,
    DotBridgeConfig,
    DotBridgeConfigUpdate,
    HealthProbeConfig,
    ModelRoutingConfig,
    NotificationConfig,
    NotificationTestRequest,
    Overload529Config,
    PriorityTier,
    ProtectionAccountRecord,
    ProtectionEvent,
    ProtectionEventCategory,
    ProtectionPolicy,
    ProtectionPolicyUpdate,
    ProtectionPresetName,
    ProtectionState,
    ProtectionVerdictState,
    QuotaGuardConfig,
    RoutingPolicyConfig,
    utc_now_iso,
)
from .notifications import is_notification_configured, send_notifications
from .storage import StateStore

MAX_RECENT_EVENTS = 160
MAX_LIVE_LOGS = 200
RETENTION_SECONDS = 86400.0

_CAPACITY_PHRASES_RE = re.compile(
    r"(?:"
    r"selected\s+model\s+is\s+at\s+capacity"
    r"|model_is_at_capacity"
    r"|model\s+is\s+at\s+capacity"
    r"|server_is_overloaded"
    r"|server\s+is\s+overloaded"
    r"|overloaded_error"
    r")",
    re.IGNORECASE,
)

_HTTP_529_RE = re.compile(
    r"(?:"
    r"status(?:\s*code)?[\s:=]+529\b"
    r"|http(?:/\d(?:\.\d)?)?[\s:]+529\b"
    r"|\bcode[\s:=]+529\b"
    r"|\b529\b(?=[^\n]*(?:overload|capacity|limit|too\s+many|error|codex|upstream))"
    r"|(?:overload|capacity|upstream|codex|status|error)[^\n]{0,40}\b529\b"
    r")",
    re.IGNORECASE,
)

VERDICT_LABELS: dict[ProtectionVerdictState, str] = {
    "disabled": "已禁用",
    "requires_sign_in": "需续登",
    "fast_drain": "⚡ 速刷",
    "locked": "已锁定",
    "true_idle": "真静置",
    "cooldown": "低优先",
    "quota_brake": "额度休眠",
    "health_degraded": "降智/异常",
    "overload_529": "529 降权",
    "healthy": "健康就绪",
}

PROTECTION_PRESETS: dict[str, dict[str, Any]] = {
    "conservative": {
        "id": "conservative",
        "name": "保守防封",
        "summary": "低水位早刹车 + 3次529即静置48h + 4h低频深检",
        "badge": "最稳妥",
    },
    "balanced": {
        "id": "balanced",
        "name": "均衡日常",
        "summary": "新号80%/老号95%软刹车 + 4阶529梯队 + 48h静置",
        "badge": "推荐",
    },
    "throughput": {
        "id": "throughput",
        "name": "高吞吐",
        "summary": "放宽至90%/98%水位 + 6次529静置24h + 纯音频低耗巡检",
        "badge": "激进",
    },
}


def build_preset_policy(name: str, current: ProtectionPolicy) -> ProtectionPolicy:
    """Build a preset policy while preserving locked accounts and notification credentials."""
    key = (name or "").strip().lower()
    if key not in PROTECTION_PRESETS:
        raise ValueError(f"Unsupported preset: {name!r}")

    locked = list(current.routing.locked_accounts)
    notif = current.notifications

    if key == "conservative":
        return ProtectionPolicy(
            preset="conservative",
            routing=RoutingPolicyConfig(
                adjust_priority=True,
                sync_weight=True,
                normal_priority=100,
                normal_weight=10,
                degraded_priority=0,
                degraded_weight=0,
                clear_affinity_on_degrade=False,
                locked_accounts=locked,
            ),
            quota_guard=QuotaGuardConfig(
                enabled=True,
                interval_minutes=3,
                new_account_days=14,
                new_account_weekly_limit_pct=75,
                old_account_weekly_limit_pct=90,
                five_hour_warn_pct=50,
                five_hour_warn_priority=40,
                five_hour_warn_weight=2,
                five_hour_limit_pct=70,
            ),
            overload_529=Overload529Config(
                enabled=True,
                poll_interval_sec=15,
                window_minutes=60,
                dedup_seconds=10,
                cooldown_on_hits=3,
                tiers=[
                    PriorityTier(min_hits=0, priority=100, weight=10),
                    PriorityTier(min_hits=1, priority=75, weight=4),
                    PriorityTier(min_hits=2, priority=40, weight=2),
                ],
            ),
            cooldown=CooldownConfig(enabled=True, hours=48, skip_probes_in_cooldown=True),
            health_probe=HealthProbeConfig(
                enabled=True,
                interval_minutes=240,
                model=current.health_probe.model,
                effort=current.health_probe.effort,
                skip_free=True,
                enable_audio_probe=True,
                enable_candy_eval=True,
                audio_probe_url=current.health_probe.audio_probe_url,
                audio_probe_concurrency=2,
                candy_recovery_delay_sec=240,
                include_patterns=list(current.health_probe.include_patterns),
                exclude_patterns=list(current.health_probe.exclude_patterns),
            ),
            notifications=notif,
        )

    if key == "throughput":
        return ProtectionPolicy(
            preset="throughput",
            routing=RoutingPolicyConfig(
                adjust_priority=True,
                sync_weight=True,
                normal_priority=100,
                normal_weight=10,
                degraded_priority=0,
                degraded_weight=0,
                clear_affinity_on_degrade=False,
                locked_accounts=locked,
            ),
            quota_guard=QuotaGuardConfig(
                enabled=True,
                interval_minutes=10,
                new_account_days=14,
                new_account_weekly_limit_pct=90,
                old_account_weekly_limit_pct=98,
                five_hour_warn_pct=75,
                five_hour_warn_priority=60,
                five_hour_warn_weight=4,
                five_hour_limit_pct=88,
            ),
            overload_529=Overload529Config(
                enabled=True,
                poll_interval_sec=15,
                window_minutes=60,
                dedup_seconds=10,
                cooldown_on_hits=6,
                tiers=[
                    PriorityTier(min_hits=0, priority=100, weight=10),
                    PriorityTier(min_hits=1, priority=85, weight=6),
                    PriorityTier(min_hits=2, priority=60, weight=3),
                    PriorityTier(min_hits=3, priority=25, weight=1),
                ],
            ),
            cooldown=CooldownConfig(enabled=True, hours=24, skip_probes_in_cooldown=True),
            health_probe=HealthProbeConfig(
                enabled=False,
                interval_minutes=360,
                model=current.health_probe.model,
                effort=current.health_probe.effort,
                skip_free=True,
                enable_audio_probe=True,
                enable_candy_eval=False,
                audio_probe_url=current.health_probe.audio_probe_url,
                audio_probe_concurrency=3,
                candy_recovery_delay_sec=240,
                include_patterns=list(current.health_probe.include_patterns),
                exclude_patterns=list(current.health_probe.exclude_patterns),
            ),
            notifications=notif,
        )

    # balanced
    return ProtectionPolicy(
        preset="balanced",
        routing=RoutingPolicyConfig(
            adjust_priority=True,
            sync_weight=True,
            normal_priority=100,
            normal_weight=10,
            degraded_priority=0,
            degraded_weight=0,
            clear_affinity_on_degrade=False,
            locked_accounts=locked,
        ),
        quota_guard=QuotaGuardConfig(
            enabled=True,
            interval_minutes=5,
            new_account_days=14,
            new_account_weekly_limit_pct=80,
            old_account_weekly_limit_pct=95,
            five_hour_warn_pct=65,
            five_hour_warn_priority=50,
            five_hour_warn_weight=3,
            five_hour_limit_pct=80,
        ),
        overload_529=Overload529Config(
            enabled=True,
            poll_interval_sec=15,
            window_minutes=60,
            dedup_seconds=10,
            cooldown_on_hits=4,
            tiers=[
                PriorityTier(min_hits=0, priority=100, weight=10),
                PriorityTier(min_hits=1, priority=80, weight=5),
                PriorityTier(min_hits=2, priority=50, weight=2),
                PriorityTier(min_hits=3, priority=10, weight=1),
            ],
        ),
        cooldown=CooldownConfig(enabled=True, hours=48, skip_probes_in_cooldown=True),
        health_probe=HealthProbeConfig(
            enabled=False,
            interval_minutes=180,
            model=current.health_probe.model,
            effort=current.health_probe.effort,
            skip_free=True,
            enable_audio_probe=True,
            enable_candy_eval=True,
            audio_probe_url=current.health_probe.audio_probe_url,
            audio_probe_concurrency=3,
            candy_recovery_delay_sec=240,
            include_patterns=list(current.health_probe.include_patterns),
            exclude_patterns=list(current.health_probe.exclude_patterns),
        ),
        notifications=notif,
    )


# ---- Pure Utility Helpers ----

def is_529_capacity_text(text: str | None) -> bool:
    """Return True if log/status text represents a 529 or model-at-capacity event."""
    if not text:
        return False
    return bool(_CAPACITY_PHRASES_RE.search(text) or _HTTP_529_RE.search(text))


def match_credential_in_line(line: str, creds: list[dict[str, Any]]) -> str | None:
    """Attribute a CPA log line to a live Codex credential name in specificity order."""
    if not line or not creds:
        return None
    line_lower = line.lower()

    by_name = sorted(
        (str(c.get("name") or "") for c in creds if c.get("name")),
        key=len,
        reverse=True,
    )
    for name in by_name:
        if name.lower() in line_lower:
            return name

    stem_pairs: list[tuple[str, str]] = []
    for c in creds:
        name = str(c.get("name") or "")
        if not name:
            continue
        stem = name[:-5] if name.lower().endswith(".json") else name
        if len(stem) >= 6:
            stem_pairs.append((stem, name))
    for stem, name in sorted(stem_pairs, key=lambda p: len(p[0]), reverse=True):
        if stem.lower() in line_lower:
            return name

    email_pairs = [
        (str(c.get("email") or "").strip(), str(c.get("name") or ""))
        for c in creds
        if c.get("email") and c.get("name")
    ]
    for email, name in sorted(email_pairs, key=lambda p: len(p[0]), reverse=True):
        pat = re.compile(rf"(?<![A-Za-z0-9._%+-]){re.escape(email)}(?![A-Za-z0-9._%+-])", re.IGNORECASE)
        if pat.search(line):
            return name

    id_pairs: list[tuple[str, str]] = []
    for c in creds:
        name = str(c.get("name") or "")
        if not name:
            continue
        for key in ("auth_index", "id"):
            tok = str(c.get(key) or "").strip()
            if len(tok) >= 4:
                id_pairs.append((tok, name))
    for tok, name in sorted(id_pairs, key=lambda p: len(p[0]), reverse=True):
        pat = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(tok)}(?![A-Za-z0-9_-])")
        if pat.search(line):
            return name

    return None


def resolve_tier(hits: int, tiers: list[PriorityTier]) -> PriorityTier:
    selected = tiers[0]
    for tier in tiers:
        if hits >= tier.min_hits:
            selected = tier
        else:
            break
    return selected


def parse_iso_ts(val: str | None) -> float | None:
    if not val or not isinstance(val, str):
        return None
    s = val.strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).timestamp()
    except Exception:
        return None


def _get_field(rec: ProtectionAccountRecord | dict[str, Any] | None, key: str) -> Any:
    if rec is None:
        return None
    if isinstance(rec, dict):
        return rec.get(key)
    return getattr(rec, key, None)


def is_account_in_cooldown(rec: ProtectionAccountRecord | dict[str, Any] | None, now_ts: float) -> bool:
    ts = parse_iso_ts(_get_field(rec, "cooldown_until"))
    return ts is not None and ts > now_ts


def is_account_in_true_idle(
    rec: ProtectionAccountRecord | dict[str, Any] | None,
    now_ts: float,
    *,
    max_continuous_hours: float = 96.0,
) -> bool:
    if rec is not None and not isinstance(rec, dict):
        if rec.true_idle_health_managed and rec.true_idle_series_started_at and rec.true_idle_disable_applied:
            cap = health_managed_cap_timestamp(rec, max_continuous_hours)
            if cap is not None and now_ts < cap:
                return True
    ts = parse_iso_ts(_get_field(rec, "true_idle_until"))
    return ts is not None and ts > now_ts


def _clear_true_idle_fields(rec: ProtectionAccountRecord) -> None:
    rec.true_idle_started_at = None
    rec.true_idle_until = None
    rec.true_idle_reason = None
    rec.true_idle_pre_disabled = False
    rec.true_idle_disable_applied = False
    rec.true_idle_disable_error = None
    rec.true_idle_release_pending = False
    rec.true_idle_request_baseline = None
    rec.true_idle_series_started_at = None
    rec.true_idle_next_checkpoint_at = None
    rec.true_idle_checkpoint_index = 0
    rec.true_idle_health_managed = False


def _account_blocks_auto_protection(
    cred: dict[str, Any] | None,
    rec: ProtectionAccountRecord | None,
    policy: ProtectionPolicy,
) -> bool:
    name = str((cred or {}).get("name") or (rec.cpa_name if rec else "") or "")
    if name and name in set(policy.routing.locked_accounts):
        return True
    if rec is not None and rec.fast_drain:
        return True
    if cred is not None and bool(cred.get("requires_sign_in")):
        return True
    if rec is not None and rec.auth_status == "requires_sign_in":
        return True
    return False


def account_needs_true_idle_release(
    rec: ProtectionAccountRecord | None,
    now_ts: float,
    *,
    max_continuous_hours: float = 96.0,
) -> bool:
    if rec is None:
        return False
    if rec.true_idle_release_pending:
        return True
    if is_account_in_true_idle(rec, now_ts, max_continuous_hours=max_continuous_hours):
        return False
    if rec.true_idle_health_managed and rec.true_idle_series_started_at and rec.true_idle_disable_applied:
        cap = health_managed_cap_timestamp(rec, max_continuous_hours)
        if cap is not None and now_ts < cap:
            return False
    return rec.true_idle_until is not None


class TrueIdleReleaseError(RuntimeError):
    """Timed or manual true-idle release could not re-enable the CPA credential yet."""


def is_account_quota_throttled(rec: ProtectionAccountRecord | dict[str, Any] | None, now_ts: float) -> bool:
    if not bool(_get_field(rec, "quota_throttled")):
        return False
    until_raw = _get_field(rec, "quota_throttled_until")
    if until_raw is None:
        return True
    ts = parse_iso_ts(until_raw)
    return ts is None or ts > now_ts


def _cred_request_total(cred: dict[str, Any]) -> int | None:
    s = cred.get("request_success")
    f = cred.get("request_failed")
    if s is None and f is None:
        return None
    return int(s or 0) + int(f or 0)


def _should_probe_quota_in_background(
    cred: dict[str, Any],
    rec: ProtectionAccountRecord | None,
    policy: ProtectionPolicy,
    now_ts: float,
) -> tuple[bool, str]:
    """Decide whether an account needs a wham/usage probe during scheduled background sync."""
    if is_account_in_true_idle(rec, now_ts):
        return False, "true_idle"
    if bool(cred.get("disabled")):
        return False, "disabled"
    if bool(cred.get("requires_sign_in")) or (rec is not None and rec.auth_status == "requires_sign_in"):
        return False, "requires_sign_in"
    if is_account_in_cooldown(rec, now_ts):
        return False, "cooldown"
    if rec is not None and rec.quota_throttled:
        if is_account_quota_throttled(rec, now_ts):
            return False, "throttled_waiting_reset"
        return True, "reset_due"
    if (
        rec is not None
        and rec.five_hour_used_pct is not None
        and policy.quota_guard.five_hour_warn_pct > 0
        and float(rec.five_hour_used_pct) >= float(policy.quota_guard.five_hour_warn_pct)
        and rec.five_hour_reset_at
    ):
        reset_ts = parse_iso_ts(rec.five_hour_reset_at)
        if reset_ts is not None and reset_ts <= now_ts:
            return True, "5h_reset_due"
    req_total = _cred_request_total(cred)
    if req_total is None:
        return True, "no_counter"
    if rec is None or rec.last_seen_request_total is None:
        return (True, "initial_active") if req_total > 0 else (False, "idle_zero")
    if req_total != rec.last_seen_request_total:
        return True, "active_traffic"
    return False, "idle"


def is_account_five_hour_soft_yield(
    rec: ProtectionAccountRecord | dict[str, Any] | None,
    policy: ProtectionPolicy,
    now_ts: float,
) -> bool:
    """Stage-1 5h protection: lower priority early so new sessions prefer accounts with more headroom."""
    if rec is None:
        return False
    warn_pct = policy.quota_guard.five_hour_warn_pct
    if warn_pct <= 0:
        return False
    used = _get_field(rec, "five_hour_used_pct")
    if used is None:
        return False
    reset_raw = _get_field(rec, "five_hour_reset_at")
    if reset_raw is not None:
        reset_ts = parse_iso_ts(reset_raw)
        if reset_ts is not None and reset_ts <= now_ts:
            return False
    return float(used) >= float(warn_pct)


def compute_account_age_days(
    cred: dict[str, Any],
    local_created_at: str | None,
    now_ts: float,
) -> float | None:
    candidates = [
        parse_iso_ts(local_created_at),
        parse_iso_ts(cred.get("created_at")),
        parse_iso_ts(cred.get("adopted_at")),
    ]
    valid = [t for t in candidates if t is not None]
    if not valid:
        return None
    return max(0.0, (now_ts - min(valid)) / 86400.0)


def _is_free_plan(plan_type: Any) -> bool:
    return str(plan_type or "").strip().lower() == "free"


def _matches_patterns(name: str, email: str | None, patterns: list[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatchcase(name, pat) or (email and fnmatch.fnmatchcase(email, pat)):
            return True
    return False


def _extract_cred_error_text(cred: dict[str, Any]) -> str:
    parts: list[str] = []
    for field in ("status_message", "last_error"):
        val = cred.get(field)
        if isinstance(val, str) and val.strip():
            parts.append(val.strip())
        elif val is not None and not isinstance(val, bool):
            parts.append(json.dumps(val, ensure_ascii=False, sort_keys=True))
    ms = cred.get("model_states")
    if isinstance(ms, dict) and ms:
        parts.append(json.dumps(ms, ensure_ascii=False, sort_keys=True))
    return " | ".join(parts)


# ---- Single Deterministic Arbiter ----


def _health_probe_model(policy: ProtectionPolicy) -> str:
    return (policy.health_probe.model or "gpt-6.3-astra").strip()


def account_health_managed_cap_reached(rec: ProtectionAccountRecord | None) -> bool:
    return rec is not None and bool(rec.health_managed_cap_reached_at)


def account_health_warrants_probe_model_isolate(
    rec: ProtectionAccountRecord | None,
    policy: ProtectionPolicy,
) -> bool:
    """Health-driven model isolation (not 529-only low priority)."""
    if rec is None or policy.health_probe.degrade_action != "model_isolate":
        return False
    if rec.health_verdict == "healthy":
        return False
    return (
        rec.health_verdict == "degraded"
        or rec.audio_status == "unavailable"
        or rec.candy_status == "degraded"
    )


@dataclass(frozen=True)
class ArbiterDecision:
    state: ProtectionVerdictState
    label: str
    reason: str
    target_priority: int | None
    target_weight: int | None
    controllable: bool
    window_529_hits: int
    in_cooldown: bool
    quota_throttled: bool
    managed_excluded_models: list[str] = field(default_factory=list)


def apply_account_display_overrides(row: dict[str, Any], live_work: dict[str, Any] | None = None) -> None:
    """Adjust user-facing labels using live traffic signals (does not change routing arbiter)."""
    lw = live_work if live_work is not None else row.get("live_work") or {}
    if row.get("protection_state") != "true_idle":
        return
    if not row.get("true_idle_disable_applied"):
        row["protection_label"] = "真静置未生效"
        return
    if lw.get("is_working"):
        row["protection_label"] = "真静置未生效"
        row["protection_reason"] = "禁用后仍检测到近期请求或活跃会话"
        return
    baseline = row.get("true_idle_request_baseline")
    current = row.get("last_seen_request_total")
    if baseline is not None and current is not None and int(current) > int(baseline):
        row["protection_label"] = "真静置未生效"
        row["protection_reason"] = "禁用后请求计数仍在增长"


def compute_account_verdict(
    cred: dict[str, Any],
    rec: ProtectionAccountRecord | None,
    policy: ProtectionPolicy,
    now_ts: float,
) -> ArbiterDecision:
    """Resolve an account's single canonical protection state and target routing.

    Strict precedence:
      true_idle (cockpit-timed) > disabled > requires_sign_in > fast_drain > locked
      > cooldown > quota_brake > health_degraded > overload_529 > healthy
    """
    cpa_name = str(cred.get("name") or (rec.cpa_name if rec else ""))
    window_cutoff = now_ts - float(policy.overload_529.window_minutes) * 60.0
    window_hits = (
        sum(1 for ts in rec.hit_timestamps if ts >= window_cutoff)
        if rec and rec.hit_timestamps
        else 0
    )
    in_cd = is_account_in_cooldown(rec, now_ts)
    q_thr = is_account_quota_throttled(rec, now_ts)
    locked = cpa_name in set(policy.routing.locked_accounts)
    deg_p = policy.routing.degraded_priority
    deg_w = policy.routing.degraded_weight if policy.routing.sync_weight else None
    norm_p = policy.routing.normal_priority
    norm_w = policy.routing.normal_weight if policy.routing.sync_weight else None
    in_ti = is_account_in_true_idle(rec, now_ts)

    if in_ti and rec is not None and not rec.true_idle_pre_disabled:
        ti_reason = (rec.true_idle_reason or "定时停止承接新请求").strip()
        if rec.true_idle_disable_applied:
            ti_label = VERDICT_LABELS["true_idle"]
        else:
            ti_label = "真静置未生效"
            ti_reason = (rec.true_idle_disable_error or "未能通过 CPA 禁用凭证")[:200]
        return ArbiterDecision(
            state="true_idle",
            label=ti_label,
            reason=ti_reason,
            target_priority=None,
            target_weight=None,
            controllable=False,
            window_529_hits=window_hits,
            in_cooldown=in_cd,
            quota_throttled=q_thr,
        )

    if bool(cred.get("disabled")):
        return ArbiterDecision(
            state="disabled",
            label=VERDICT_LABELS["disabled"],
            reason="CPA 凭证已禁用",
            target_priority=None,
            target_weight=None,
            controllable=False,
            window_529_hits=window_hits,
            in_cooldown=in_cd,
            quota_throttled=q_thr,
        )

    if bool(cred.get("requires_sign_in")) or (rec is not None and rec.auth_status == "requires_sign_in"):
        msg = (rec.auth_message if rec and rec.auth_message else "") or "需要重新 OAuth 登录"
        return ArbiterDecision(
            state="requires_sign_in",
            label=VERDICT_LABELS["requires_sign_in"],
            reason=msg,
            target_priority=None,
            target_weight=None,
            controllable=False,
            window_529_hits=window_hits,
            in_cooldown=in_cd,
            quota_throttled=q_thr,
        )

    if rec is not None and rec.fast_drain:
        warnings: list[str] = []
        if window_hits > 0:
            warnings.append(f"529×{window_hits}")
        if rec.audio_status == "unavailable":
            warnings.append("音频拒收")
        if rec.candy_status == "degraded":
            warnings.append("糖果降智")
        if (
            policy.quota_guard.five_hour_warn_pct > 0
            and rec.five_hour_used_pct is not None
            and float(rec.five_hour_used_pct) >= float(policy.quota_guard.five_hour_warn_pct)
        ):
            warnings.append(f"5h {float(rec.five_hour_used_pct):.0f}%")
        if (
            rec.weekly_used_pct is not None
            and float(rec.weekly_used_pct) >= float(policy.quota_guard.new_account_weekly_limit_pct)
        ):
            warnings.append(f"周 {float(rec.weekly_used_pct):.0f}%")
        fd_prio = max(policy.routing.fast_drain_priority, norm_p + 400)
        fd_weight = (
            max(policy.routing.fast_drain_weight, (norm_w or 10) * 10)
            if policy.routing.sync_weight
            else None
        )
        return ArbiterDecision(
            state="fast_drain",
            label="⚡ 速刷 · 标记异常" if warnings else VERDICT_LABELS["fast_drain"],
            reason=(
                f"速刷模式（仅标记不拦截：{' / '.join(warnings)}）"
                if warnings
                else "速刷模式：最高优先级全量承接顶尖模型流量"
            ),
            target_priority=fd_prio,
            target_weight=fd_weight,
            controllable=True,
            window_529_hits=window_hits,
            in_cooldown=False,
            quota_throttled=False,
            managed_excluded_models=[],
        )

    if locked:
        return ArbiterDecision(
            state="locked",
            label=VERDICT_LABELS["locked"],
            reason="已人工锁定调度优先级",
            target_priority=None,
            target_weight=None,
            controllable=False,
            window_529_hits=window_hits,
            in_cooldown=in_cd,
            quota_throttled=q_thr,
        )

    if in_cd:
        cd_reason = (rec.cooldown_reason if rec and rec.cooldown_reason else "低优先调度中")
        managed_excl: list[str] = []
        cd_label = VERDICT_LABELS["cooldown"]
        if account_health_warrants_probe_model_isolate(rec, policy):
            probe_model = _health_probe_model(policy)
            managed_excl = [probe_model]
            cd_label = f"低优先 · 已隔离 {probe_model}"
            cd_reason = f"{cd_reason}；降智隔离 {probe_model}"
        return ArbiterDecision(
            state="cooldown",
            label=cd_label,
            reason=cd_reason,
            target_priority=deg_p,
            target_weight=deg_w,
            controllable=True,
            window_529_hits=window_hits,
            in_cooldown=True,
            quota_throttled=q_thr,
            managed_excluded_models=managed_excl,
        )

    if q_thr:
        return ArbiterDecision(
            state="quota_brake",
            label=VERDICT_LABELS["quota_brake"],
            reason=(rec.quota_throttle_reason if rec and rec.quota_throttle_reason else "额度触及安全水位"),
            target_priority=deg_p,
            target_weight=deg_w,
            controllable=True,
            window_529_hits=window_hits,
            in_cooldown=False,
            quota_throttled=True,
        )

    if (
        rec is not None
        and rec.health_verdict != "healthy"
        and (
            rec.health_verdict == "degraded"
            or rec.audio_status == "unavailable"
            or rec.candy_status == "degraded"
        )
    ):
        h_reasons: list[str] = []
        if rec.audio_status == "unavailable":
            h_reasons.append("音频拒收")
        if rec.candy_status == "degraded":
            h_reasons.append("糖果降智")
        base_reason = " + ".join(h_reasons) or "健康巡检异常"

        if policy.health_probe.degrade_action == "model_isolate":
            target_model = (policy.health_probe.model or "gpt-6.3-astra").strip()
            p_val = min(norm_p, policy.health_probe.degrade_fallback_priority)
            w_val = min(norm_w, policy.health_probe.degrade_fallback_weight) if norm_w is not None else None
            extra_notes: list[str] = []
            if window_hits > 0:
                tier = resolve_tier(window_hits, policy.overload_529.tiers)
                p_val = min(p_val, tier.priority)
                if w_val is not None:
                    w_val = min(w_val, tier.weight)
                extra_notes.append(f"529×{window_hits}")
            if is_account_five_hour_soft_yield(rec, policy, now_ts):
                p_val = min(p_val, policy.quota_guard.five_hour_warn_priority)
                if w_val is not None:
                    w_val = min(w_val, policy.quota_guard.five_hour_warn_weight)
                extra_notes.append("5h预警分流")
            suffix = f"（叠加 {' / '.join(extra_notes)}）" if extra_notes else ""
            return ArbiterDecision(
                state="health_degraded",
                label=f"已隔离 {target_model}",
                reason=f"{base_reason} → 仅屏蔽 {target_model}，其余模型正常分流{suffix}",
                target_priority=p_val,
                target_weight=w_val,
                controllable=True,
                window_529_hits=window_hits,
                in_cooldown=False,
                quota_throttled=False,
                managed_excluded_models=[target_model],
            )

        return ArbiterDecision(
            state="health_degraded",
            label=VERDICT_LABELS["health_degraded"],
            reason=base_reason,
            target_priority=deg_p,
            target_weight=deg_w,
            controllable=True,
            window_529_hits=window_hits,
            in_cooldown=False,
            quota_throttled=False,
        )

    fh_yield = is_account_five_hour_soft_yield(rec, policy, now_ts)
    if window_hits > 0:
        tier = resolve_tier(window_hits, policy.overload_529.tiers)
        t_prio = tier.priority
        t_weight = tier.weight if policy.routing.sync_weight else None
        reason = f"窗口内 529 命中 {window_hits} 次"
        if fh_yield:
            t_prio = min(t_prio, policy.quota_guard.five_hour_warn_priority)
            if t_weight is not None:
                t_weight = min(t_weight, policy.quota_guard.five_hour_warn_weight)
            reason += " + 5h 预警分流"
        return ArbiterDecision(
            state="overload_529",
            label=VERDICT_LABELS["overload_529"],
            reason=reason,
            target_priority=t_prio,
            target_weight=t_weight,
            controllable=True,
            window_529_hits=window_hits,
            in_cooldown=False,
            quota_throttled=False,
        )

    if fh_yield and rec is not None and rec.five_hour_used_pct is not None:
        fh_used = float(rec.five_hour_used_pct)
        fh_rem = max(0.0, 100.0 - fh_used)
        return ArbiterDecision(
            state="healthy",
            label="5h 预警分流",
            reason=f"5h 剩余 {fh_rem:.0f}%（已用 {fh_used:.0f}% ≥ {policy.quota_guard.five_hour_warn_pct}%），提前降权分流",
            target_priority=min(norm_p, policy.quota_guard.five_hour_warn_priority),
            target_weight=(min(norm_w, policy.quota_guard.five_hour_warn_weight) if norm_w is not None else None),
            controllable=True,
            window_529_hits=0,
            in_cooldown=False,
            quota_throttled=False,
        )

    return ArbiterDecision(
        state="healthy",
        label=VERDICT_LABELS["healthy"],
        reason="正常参与路由调度",
        target_priority=norm_p,
        target_weight=norm_w,
        controllable=True,
        window_529_hits=0,
        in_cooldown=False,
        quota_throttled=False,
    )


class ProtectionEngine:
    """Single unified anti-ban engine managing 529 guard, quota brake, cooldown, and health probes."""

    def __init__(
        self,
        store: StateStore,
        cpa_client_provider: Callable[[], CPAClient],
        *,
        native_eval: Any | None = None,
        now_fn: Callable[[], float] | None = None,
        sleep_fn: Callable[[float], Any] | None = None,
        notify_transport: Any | None = None,
    ) -> None:
        self.store = store
        self._cpa_client_provider = cpa_client_provider
        if native_eval is None:
            from .native_eval import NativeEvalService

            native_eval = NativeEvalService(store, cpa_client_provider)
        self._native_eval = native_eval
        self._now = now_fn or time.time
        self._sleep = sleep_fn or asyncio.sleep
        self._notify_transport = notify_transport

        self._lock_529 = asyncio.Lock()
        self._lock_quota = asyncio.Lock()
        self._lock_health = asyncio.Lock()
        self._stop_event = asyncio.Event()

        self._task_529: asyncio.Task[None] | None = None
        self._task_quota: asyncio.Task[None] | None = None
        self._task_health: asyncio.Task[None] | None = None
        self._manual_health_task: asyncio.Task[None] | None = None

        self._seen_lines: deque[str] = deque(maxlen=1200)
        self._seen_lines_set: set[str] = set()

        self._quota_running = False
        self._quota_next_run_at: float | None = None
        self._health_running = False
        self._health_next_run_at: float | None = None
        self._current_phase: str | None = None
        self._progress: dict[str, Any] = {
            "total": 0,
            "done": 0,
            "phase_label": "",
            "current_account": "",
            "started_at": None,
            "finished_at": None,
            "live_logs": [],
        }

    # ---- Lifecycle & 3 Independent Loops ----

    def start(self) -> None:
        self._stop_event.clear()
        if self._task_529 is None or self._task_529.done():
            self._task_529 = asyncio.create_task(self._loop_529(), name="protection-529-loop")
        if self._task_quota is None or self._task_quota.done():
            self._task_quota = asyncio.create_task(self._loop_quota(), name="protection-quota-loop")
        if self._task_health is None or self._task_health.done():
            self._task_health = asyncio.create_task(self._loop_health(), name="protection-health-loop")

    async def stop(self) -> None:
        self._stop_event.set()
        for t in (self._task_529, self._task_quota, self._task_health, self._manual_health_task):
            if t is not None and not t.done():
                t.cancel()
                try:
                    await t
                except (asyncio.CancelledError, Exception):
                    pass
        self._task_529 = None
        self._task_quota = None
        self._task_health = None
        self._manual_health_task = None
        self._quota_next_run_at = None
        self._health_next_run_at = None

    async def _loop_529(self) -> None:
        while not self._stop_event.is_set():
            try:
                pol = self.store.get_protection_state().policy.overload_529
                if pol.enabled:
                    await self.scan_529_once()
                wait_sec = max(5, int(pol.poll_interval_sec))
            except asyncio.CancelledError:
                raise
            except Exception:
                wait_sec = 15
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait_sec)
                break
            except asyncio.TimeoutError:
                continue

    async def _loop_quota(self) -> None:
        while not self._stop_event.is_set():
            try:
                st = self.store.get_protection_state()
                pol = st.policy.quota_guard
                if not pol.enabled:
                    self._quota_next_run_at = None
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=15.0)
                        break
                    except asyncio.TimeoutError:
                        continue
                interval_sec = max(60.0, float(pol.interval_minutes) * 60.0)
                now = self._now()
                if self._quota_next_run_at is None:
                    last_ts = parse_iso_ts(st.last_quota_sync_at)
                    jittered = interval_sec * random.uniform(0.8, 1.2)
                    self._quota_next_run_at = (last_ts + interval_sec) if (last_ts and last_ts + interval_sec > now) else (now + jittered)
                wait_sec = max(1.0, min(30.0, self._quota_next_run_at - now))
                if now >= self._quota_next_run_at:
                    await self.sync_quotas(active_only=pol.active_only_background, stagger=True)
                    self._quota_next_run_at = self._now() + interval_sec * random.uniform(0.8, 1.2)
                    continue
            except asyncio.CancelledError:
                raise
            except Exception:
                wait_sec = 30.0
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait_sec)
                break
            except asyncio.TimeoutError:
                continue

    async def _loop_health(self) -> None:
        while not self._stop_event.is_set():
            try:
                st = self.store.get_protection_state()
                pol = st.policy.health_probe
                if not pol.enabled:
                    self._health_next_run_at = None
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=15.0)
                        break
                    except asyncio.TimeoutError:
                        continue
                interval_sec = max(600.0, float(pol.interval_minutes) * 60.0)
                now = self._now()
                if self._health_next_run_at is None:
                    last_ts = parse_iso_ts(st.last_health_run_at)
                    self._health_next_run_at = (last_ts + interval_sec) if (last_ts and last_ts + interval_sec > now) else (now + interval_sec)
                wait_sec = max(1.0, min(30.0, self._health_next_run_at - now))
                if now >= self._health_next_run_at:
                    await self.run_true_idle_checkpoints()
                    await self.run_health_inspection(mode="full")
                    self._health_next_run_at = self._now() + interval_sec
                    continue
            except asyncio.CancelledError:
                raise
            except Exception:
                wait_sec = 30.0
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait_sec)
                break
            except asyncio.TimeoutError:
                continue

    # ---- Helpers ----

    def _ensure_record(self, st: ProtectionState, cpa_name: str) -> ProtectionAccountRecord:
        rec = st.accounts.get(cpa_name)
        if rec is None:
            rec = ProtectionAccountRecord(cpa_name=cpa_name)
            st.accounts[cpa_name] = rec
        return rec

    def _append_event(self, st: ProtectionState, event: ProtectionEvent) -> None:
        st.recent_events.append(event)
        if len(st.recent_events) > MAX_RECENT_EVENTS:
            st.recent_events = st.recent_events[-MAX_RECENT_EVENTS:]

    def record_audit_event(self, message: str, *, kind: str = "audit") -> None:
        """Append an audit event (fire-and-forget async save done by caller via save_audit_event)."""
        st = self.store.get_protection_state()
        self._append_event(st, ProtectionEvent(category="audit", kind=kind, message=message))

    async def save_audit_event(self, message: str, *, kind: str = "audit") -> None:
        st = self.store.get_protection_state()
        self._append_event(st, ProtectionEvent(category="audit", kind=kind, message=message))
        await self.store.save_protection_state(st)

    def _push_log(self, msg: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        logs: list[str] = list(self._progress.get("live_logs") or [])
        logs.append(f"[{ts}] {msg}")
        if len(logs) > MAX_LIVE_LOGS:
            logs = logs[-MAX_LIVE_LOGS:]
        self._progress["live_logs"] = logs

    def _remember_line(self, line: str) -> bool:
        if line in self._seen_lines_set:
            return False
        if len(self._seen_lines) == self._seen_lines.maxlen:
            oldest = self._seen_lines.popleft()
            self._seen_lines_set.discard(oldest)
        self._seen_lines.append(line)
        self._seen_lines_set.add(line)
        return True

    def _record_529_hit(
        self,
        rec: ProtectionAccountRecord,
        *,
        now_ts: float,
        dedup_seconds: int,
        source: str,
        excerpt: str,
    ) -> bool:
        if rec.hit_timestamps and (now_ts - rec.hit_timestamps[-1]) < dedup_seconds:
            return False
        rec.hit_timestamps.append(now_ts)
        rec.total_529_hits += 1
        rec.last_529_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
        rec.last_529_source = source  # type: ignore[assignment]
        rec.last_529_excerpt = excerpt[:220]
        return True

    def _public_policy(self, policy: ProtectionPolicy) -> dict[str, Any]:
        data = policy.model_dump(mode="json")
        notif = dict(data.get("notifications") or {})
        pw = notif.pop("ntfy_password", "")
        bark = notif.pop("bark_url", "")
        notif["ntfy_password_set"] = bool(pw)
        notif["bark_url_set"] = bool(bark)
        notif["configured"] = is_notification_configured(policy.notifications)
        data["notifications"] = notif
        return data

    # ---- Core Single-Arbiter Reconciler ----

    async def _reconcile_routing(
        self,
        cpa: CPAClient,
        cred: dict[str, Any],
        rec: ProtectionAccountRecord,
        policy: ProtectionPolicy,
        now_ts: float,
        st: ProtectionState,
        *,
        reason_override: str | None = None,
        plan_override: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        """Apply single-arbiter routing target to CPA only when needed."""
        decision = compute_account_verdict(cred, rec, policy, now_ts)
        if not policy.routing.adjust_priority or not decision.controllable:
            return None
        target_p = (
            plan_override.get("target_priority")
            if plan_override is not None and plan_override.get("target_priority") is not None
            else decision.target_priority
        )
        if target_p is None:
            return None

        cpa_name = str(cred.get("name") or rec.cpa_name)
        cur_prio = cred.get("priority") if cred.get("priority") is not None else 0
        cur_weight = cred.get("weight") if cred.get("weight") is not None else 1
        target_w = (
            plan_override.get("target_weight")
            if plan_override is not None and "target_weight" in plan_override
            else decision.target_weight
        )

        cur_excl = [str(m).strip() for m in (cred.get("excluded_models") or []) if str(m).strip()]
        prev_managed = set(rec.isolated_models or [])
        raw_want = (
            plan_override.get("managed_excluded_models")
            if plan_override is not None
            else decision.managed_excluded_models
        )
        want_managed = [str(m).strip() for m in (raw_want or []) if str(m).strip()]
        desired_excl = [m for m in cur_excl if (m not in prev_managed) or (m in want_managed)]
        for m in want_managed:
            if m not in desired_excl:
                desired_excl.append(m)

        need_p = cur_prio != target_p
        need_w = target_w is not None and cur_weight != target_w
        need_excl = desired_excl != cur_excl
        if not (need_p or need_w or need_excl):
            return None

        if need_p or need_w:
            await cpa.patch_credential_routing(cpa_name, priority=target_p, weight=target_w)
            # Keep in-memory cred synced for subsequent callers in the same batch
            cred["priority"] = target_p
            if target_w is not None:
                cred["weight"] = target_w

        excl_note = ""
        if need_excl:
            try:
                await cpa.patch_credential_excluded_models(cpa_name, desired_excl)
                cred["excluded_models"] = list(desired_excl)
                rec.isolated_models = list(want_managed)
                excl_note = f"，模型屏蔽={desired_excl or '无'}"
            except Exception as excl_exc:
                excl_note = f"，模型屏蔽同步失败({excl_exc})"

        is_degrade = target_p < cur_prio or (
            target_p == cur_prio and target_w is not None and target_w < cur_weight
        ) or len(want_managed) > len(prev_managed)
        affinity_note = ""
        if is_degrade and policy.routing.clear_affinity_on_degrade:
            try:
                aff = await cpa.clear_session_affinity(cpa_name)
                affinity_note = f"，已清粘性 {aff.get('removed', 0)} 条"
            except Exception as aff_exc:
                affinity_note = f"，清粘性失败({aff_exc})"

        now_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
        rec.managed_priority = target_p
        rec.managed_weight = target_w if target_w is not None else cur_weight
        rec.last_applied_at = now_iso
        rec.last_transition_at = now_iso

        reason_text = reason_override or (
            str(plan_override.get("reason"))
            if plan_override is not None and plan_override.get("reason")
            else decision.reason
        )
        w_note = f", W {cur_weight}→{target_w}" if target_w is not None else ""
        line = f"{cpa_name}：P {cur_prio}→{target_p}{w_note}{excl_note}（{reason_text}）{affinity_note}"
        self._append_event(
            st,
            ProtectionEvent(
                cpa_name=cpa_name,
                category="routing",
                kind="adjusted" if is_degrade else "recovered",
                message=line,
                priority=target_p,
                weight=target_w,
            ),
        )
        return {"is_degrade": is_degrade, "line": line, "decision": decision}

    # ---- Quota Evaluation ----

    def _evaluate_quota_brake(
        self,
        quota: dict[str, Any],
        policy: ProtectionPolicy,
        cred: dict[str, Any],
        local_created_at: str | None,
        now_ts: float,
    ) -> tuple[bool, str | None, str | None]:
        qp = policy.quota_guard
        age_days = compute_account_age_days(cred, local_created_at, now_ts)
        is_new = (age_days is None) or (age_days < qp.new_account_days)
        w_cap = qp.new_account_weekly_limit_pct if is_new else qp.old_account_weekly_limit_pct
        wk_pct = quota.get("weekly_used_pct")
        fh_pct = quota.get("five_hour_used_pct")
        wk_rst = quota.get("weekly_reset_at")
        fh_rst = quota.get("five_hour_reset_at")
        tag = "新号" if is_new else "老号"
        if quota.get("limit_reached"):
            return True, f"{tag}已触发上游限额", wk_rst or fh_rst
        if wk_pct is not None and float(wk_pct) >= w_cap:
            return True, f"{tag}周额度 {float(wk_pct):.0f}% ≥ {w_cap}%", wk_rst or fh_rst
        if fh_pct is not None and float(fh_pct) >= qp.five_hour_limit_pct:
            return True, f"5h 额度 {float(fh_pct):.0f}% ≥ {qp.five_hour_limit_pct}%", fh_rst or wk_rst
        return False, None, None

    # ---- Snapshot & Verdict Map ----

    def get_snapshot(self, *, state: ProtectionState | None = None) -> dict[str, Any]:
        st = state or self.store.get_protection_state()
        pol = st.policy
        now_ts = self._now()
        window_cutoff = now_ts - float(pol.overload_529.window_minutes) * 60.0
        cutoff_24h = now_ts - RETENTION_SECONDS
        locked_set = set(pol.routing.locked_accounts)

        counts: dict[str, int] = {
            "healthy": 0,
            "fast_drain": 0,
            "overload_529": 0,
            "quota_brake": 0,
            "cooldown": 0,
            "true_idle": 0,
            "health_degraded": 0,
            "requires_sign_in": 0,
            "locked": 0,
            "disabled": 0,
        }
        accounts_out: dict[str, dict[str, Any]] = {}
        quarantine_queue: list[dict[str, Any]] = []

        for name, rec in st.accounts.items():
            hits_w = sum(1 for ts in rec.hit_timestamps if ts >= window_cutoff)
            hits_24 = sum(1 for ts in rec.hit_timestamps if ts >= cutoff_24h)
            pseudo_cred = {"name": name, "disabled": False, "requires_sign_in": False}
            dec = compute_account_verdict(pseudo_cred, rec, pol, now_ts)
            counts[dec.state] = counts.get(dec.state, 0) + 1
            dump = rec.model_dump(mode="json")
            dump.update(
                {
                    "protection_state": dec.state,
                    "protection_label": dec.label,
                    "protection_reason": dec.reason,
                    "hits_529_window": hits_w,
                    "hits_529_24h": hits_24,
                    "locked": name in locked_set,
                    "in_cooldown": dec.in_cooldown,
                    "in_true_idle": is_account_in_true_idle(rec, now_ts),
                    "quota_throttled": dec.quota_throttled,
                }
            )
            accounts_out[name] = dump
            if dec.state in ("cooldown", "true_idle", "quota_brake", "health_degraded"):
                until_iso = (
                    rec.true_idle_until
                    if dec.state == "true_idle"
                    else (
                        rec.cooldown_until
                        if dec.in_cooldown
                        else (rec.quota_throttled_until if dec.quota_throttled else None)
                    )
                )
                quarantine_queue.append(
                    {
                        "cpa_name": name,
                        "state": dec.state,
                        "label": dec.label,
                        "reason": dec.reason,
                        "until": until_iso,
                        "started_at": (
                            rec.true_idle_started_at
                            if dec.state == "true_idle"
                            else (rec.cooldown_started_at if dec.in_cooldown else rec.quota_updated_at)
                        ),
                        "weekly_used_pct": rec.weekly_used_pct,
                        "five_hour_used_pct": rec.five_hour_used_pct,
                        "audio_status": rec.audio_status,
                        "candy_status": rec.candy_status,
                    }
                )

        quarantine_queue.sort(
            key=lambda q: (
                0
                if q["state"] == "true_idle"
                else (1 if q["state"] == "cooldown" else (2 if q["state"] == "health_degraded" else 3)),
                q["cpa_name"],
            )
        )

        def _iso_or_none(ts: float | None) -> str | None:
            return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat() if ts else None

        return {
            "schema_version": st.schema_version,
            "policy": self._public_policy(pol),
            "presets": list(PROTECTION_PRESETS.values()),
            "schedulers": {
                "quota_guard": {
                    "enabled": pol.quota_guard.enabled,
                    "running": self._quota_running,
                    "interval_minutes": pol.quota_guard.interval_minutes,
                    "last_run_at": st.last_quota_sync_at,
                    "next_run_at": _iso_or_none(self._quota_next_run_at) if pol.quota_guard.enabled else None,
                },
                "overload_529": {
                    "enabled": pol.overload_529.enabled,
                    "running": self._lock_529.locked(),
                    "poll_interval_sec": pol.overload_529.poll_interval_sec,
                    "last_run_at": st.last_529_poll_at,
                    "logs_disabled": st.logs_disabled,
                },
                "health_probe": {
                    "enabled": pol.health_probe.enabled,
                    "running": self._health_running,
                    "interval_minutes": pol.health_probe.interval_minutes,
                    "last_run_at": st.last_health_run_at,
                    "last_summary": st.last_health_summary,
                    "next_run_at": _iso_or_none(self._health_next_run_at) if pol.health_probe.enabled else None,
                    "current_phase": self._current_phase,
                },
            },
            "health_progress": dict(self._progress),
            "logs_disabled": st.logs_disabled,
            "last_error": st.last_error,
            "counts": counts,
            "quarantine_queue": quarantine_queue,
            "accounts": accounts_out,
            "recent_events": [e.model_dump(mode="json") for e in reversed(st.recent_events)],
        }

    def get_account_verdict_map(
        self,
        creds: list[dict[str, Any]],
        local_created_map: dict[str, str | None],
        *,
        state: ProtectionState | None = None,
    ) -> dict[str, dict[str, Any]]:
        st = state or self.store.get_protection_state()
        pol = st.policy
        now_ts = self._now()
        cutoff_24h = now_ts - RETENTION_SECONDS
        locked_set = set(pol.routing.locked_accounts)
        out: dict[str, dict[str, Any]] = {}

        for cred in creds:
            name = str(cred.get("name") or "")
            if not name:
                continue
            rec = st.accounts.get(name)
            dec = compute_account_verdict(cred, rec, pol, now_ts)
            age_days = compute_account_age_days(cred, local_created_map.get(name), now_ts)
            is_new = (age_days is None) or (age_days < pol.quota_guard.new_account_days)
            hits_24h = sum(1 for ts in rec.hit_timestamps if ts >= cutoff_24h) if rec else 0
            out[name] = {
                "protection_state": dec.state,
                "protection_label": dec.label,
                "protection_reason": dec.reason,
                "age_days": round(age_days, 1) if age_days is not None else None,
                "is_new_account": is_new,
                "hits_529_window": dec.window_529_hits,
                "hits_529_24h": hits_24h,
                "last_529_at": rec.last_529_at if rec else None,
                "routing_locked": name in locked_set,
                "fast_drain": bool(rec.fast_drain) if rec else False,
                "dot_enabled": bool(rec.dot_enabled) if rec else False,
                "in_cooldown": dec.in_cooldown,
                "cooldown_until": rec.cooldown_until if (rec and dec.in_cooldown) else None,
                "cooldown_reason": rec.cooldown_reason if (rec and dec.in_cooldown) else None,
                "in_true_idle": is_account_in_true_idle(rec, now_ts) if rec else False,
                "true_idle_until": rec.true_idle_until if (rec and is_account_in_true_idle(rec, now_ts)) else None,
                "true_idle_reason": rec.true_idle_reason if (rec and is_account_in_true_idle(rec, now_ts)) else None,
                "true_idle_disable_applied": bool(rec.true_idle_disable_applied) if rec else False,
                "true_idle_request_baseline": rec.true_idle_request_baseline if rec else None,
                "true_idle_health_managed": bool(rec.true_idle_health_managed) if rec else False,
                "true_idle_next_checkpoint_at": rec.true_idle_next_checkpoint_at if rec else None,
                "isolated_models": list(rec.isolated_models or []) if rec else [],
                "last_seen_request_total": rec.last_seen_request_total if rec else None,
                "five_hour_used_pct": rec.five_hour_used_pct if rec else None,
                "five_hour_reset_at": rec.five_hour_reset_at if rec else None,
                "weekly_used_pct": rec.weekly_used_pct if rec else None,
                "weekly_reset_at": rec.weekly_reset_at if rec else None,
                "quota_updated_at": rec.quota_updated_at if rec else None,
                "quota_throttled": dec.quota_throttled,
                "quota_throttle_reason": rec.quota_throttle_reason if (rec and dec.quota_throttled) else None,
                "auth_status": rec.auth_status if rec else None,
                "auth_message": rec.auth_message if rec else None,
                "auth_checked_at": rec.auth_checked_at if rec else None,
                "audio_status": rec.audio_status if rec else None,
                "audio_http_status": rec.audio_http_status if rec else None,
                "audio_message": rec.audio_message if rec else None,
                "audio_checked_at": rec.audio_checked_at if rec else None,
                "candy_status": rec.candy_status if rec else None,
                "candy_message": rec.candy_message if rec else None,
                "candy_checked_at": rec.candy_checked_at if rec else None,
                "health_verdict": rec.health_verdict if rec else "unknown",
            }
        return out

    # ---- Policy & Presets ----

    def build_draft_policy(
        self,
        patch: ProtectionPolicyUpdate | None,
        *,
        base_policy: ProtectionPolicy | None = None,
    ) -> ProtectionPolicy:
        """Pure in-memory merge of a policy update patch without persisting or mutating state."""
        pol = base_policy or self.store.get_protection_state().policy
        if patch is None:
            return pol.model_copy(deep=True)

        routing = pol.routing.model_copy(update=patch.routing.model_dump(exclude_none=True)) if patch.routing else pol.routing
        quota = pol.quota_guard.model_copy(update=patch.quota_guard.model_dump(exclude_none=True)) if patch.quota_guard else pol.quota_guard
        ov529 = pol.overload_529.model_copy(update=patch.overload_529.model_dump(exclude_none=True)) if patch.overload_529 else pol.overload_529
        cooldown = pol.cooldown.model_copy(update=patch.cooldown.model_dump(exclude_none=True)) if patch.cooldown else pol.cooldown
        hp_updates = patch.health_probe.model_dump(exclude_none=True) if patch.health_probe else {}
        if "model" in hp_updates and isinstance(hp_updates["model"], str):
            hp_updates["model"] = hp_updates["model"].strip() or pol.health_probe.model
        health = pol.health_probe.model_copy(update=hp_updates) if hp_updates else pol.health_probe

        model_routing: ModelRoutingConfig = pol.model_routing
        if patch.model_routing is not None:
            mr_updates: dict[str, Any] = {}
            if patch.model_routing.enabled is not None:
                mr_updates["enabled"] = patch.model_routing.enabled
            if patch.model_routing.sticky_hysteresis_bonus is not None:
                mr_updates["sticky_hysteresis_bonus"] = patch.model_routing.sticky_hysteresis_bonus
            if patch.model_routing.rules is not None:
                mr_updates["rules"] = list(patch.model_routing.rules)
            model_routing = model_routing.model_copy(update=mr_updates)

        notif = pol.notifications
        if patch.notifications is not None:
            np = patch.notifications
            nu: dict[str, Any] = {}
            if np.ntfy_server is not None:
                nu["ntfy_server"] = np.ntfy_server.strip()
            if np.ntfy_topic is not None:
                nu["ntfy_topic"] = np.ntfy_topic.strip()
            if np.ntfy_username is not None:
                nu["ntfy_username"] = np.ntfy_username.strip()
            if np.clear_ntfy_password:
                nu["ntfy_password"] = ""
            elif np.ntfy_password is not None and np.ntfy_password != "":
                nu["ntfy_password"] = np.ntfy_password
            if np.clear_bark_url:
                nu["bark_url"] = ""
            elif np.bark_url is not None and np.bark_url.strip() != "":
                nu["bark_url"] = np.bark_url.strip()
            notif = notif.model_copy(update=nu)

        preset: ProtectionPresetName = patch.preset if patch.preset is not None else "custom"
        return ProtectionPolicy(
            preset=preset,
            routing=routing,
            quota_guard=quota,
            overload_529=ov529,
            cooldown=cooldown,
            health_probe=health,
            model_routing=model_routing,
            notifications=notif,
        )

    async def reconcile_model_routing(
        self,
        *,
        creds: list[dict[str, Any]] | None = None,
        proxy_scores: dict[str, float] | None = None,
        local_created_map: dict[str, str | None] | None = None,
    ) -> dict[str, Any]:
        """Reconcile per-model routing pools and managed excluded_models against CPA."""
        st = self.store.get_protection_state()
        cpa = self._cpa_client_provider()
        cred_list = creds if creds is not None else await cpa.list_codex_credentials(include_proxy_url=True)
        now_ts = self._now()
        plan = evaluate_pool_routing(
            cred_list,
            st.accounts,
            st.policy,
            now_ts,
            proxy_scores=proxy_scores,
            local_created_map=local_created_map,
            previous_memberships=st.model_rule_memberships,
        )
        applied = 0
        errors: list[str] = []
        for cred in cred_list:
            name = str(cred.get("name") or "")
            if not name:
                continue
            acc_plan = plan["accounts"].get(name)
            if not acc_plan:
                continue
            rec = self._ensure_record(st, name)
            try:
                tr = await self._reconcile_routing(
                    cpa, cred, rec, st.policy, now_ts, st, plan_override=acc_plan
                )
                if tr:
                    applied += 1
            except Exception as exc:
                errors.append(f"{name}: {exc}")
        st.model_rule_memberships = dict(plan["new_memberships"])
        if applied > 0:
            self._append_event(
                st,
                ProtectionEvent(
                    category="routing",
                    kind="model_pool",
                    message=f"模型分流规则已同步：调整 {applied} 个账号",
                ),
            )
        await self.store.save_protection_state(st)
        return {"applied": applied, "errors": errors, "routing_flow": plan}

    async def simulate_policy(
        self,
        draft_update: ProtectionPolicyUpdate | None,
        *,
        creds: list[dict[str, Any]] | None = None,
        proxy_scores: dict[str, float] | None = None,
        local_created_map: dict[str, str | None] | None = None,
    ) -> dict[str, Any]:
        """Read-only simulation comparing active policy against an unsaved draft policy."""
        st = self.store.get_protection_state()
        draft_policy = self.build_draft_policy(draft_update, base_policy=st.policy)
        cred_list = creds
        if cred_list is None:
            try:
                cred_list = await self._cpa_client_provider().list_codex_credentials(include_proxy_url=True)
            except Exception:
                cred_list = [
                    {"name": name, "disabled": False, "requires_sign_in": False}
                    for name in st.accounts.keys()
                ]
        now_ts = self._now()
        diff = simulate_policy_diff(
            cred_list,
            st.accounts,
            st.policy,
            draft_policy,
            now_ts,
            proxy_scores=proxy_scores,
            local_created_map=local_created_map,
            previous_memberships=st.model_rule_memberships,
        )
        diff["draft_policy"] = self._public_policy(draft_policy)
        return diff

    async def update_policy(self, patch: ProtectionPolicyUpdate) -> dict[str, Any]:
        st = self.store.get_protection_state()
        pol = st.policy
        was_529_enabled = pol.overload_529.enabled
        was_quota_enabled = pol.quota_guard.enabled
        was_health_enabled = pol.health_probe.enabled
        was_mr_enabled = pol.model_routing.enabled

        new_pol = self.build_draft_policy(patch, base_policy=pol)
        st.policy = new_pol
        quota = new_pol.quota_guard
        ov529 = new_pol.overload_529
        health = new_pol.health_probe

        now = self._now()
        if quota.enabled and (not was_quota_enabled or patch.quota_guard and patch.quota_guard.interval_minutes is not None):
            self._quota_next_run_at = now + max(300.0, float(quota.interval_minutes) * 60.0)
        elif not quota.enabled:
            self._quota_next_run_at = None

        if health.enabled and (not was_health_enabled or patch.health_probe and patch.health_probe.interval_minutes is not None):
            self._health_next_run_at = now + max(600.0, float(health.interval_minutes) * 60.0)
        elif not health.enabled:
            self._health_next_run_at = None

        await self.store.save_protection_state(st)

        if ov529.enabled and not was_529_enabled:
            return await self.scan_529_once()
        if new_pol.model_routing.enabled or (was_mr_enabled and patch.model_routing is not None):
            try:
                await self.reconcile_model_routing()
                st = self.store.get_protection_state()
            except Exception:
                pass
        return self.get_snapshot(state=st)

    async def apply_preset(self, preset_name: str) -> dict[str, Any]:
        st = self.store.get_protection_state()
        st.policy = build_preset_policy(preset_name, st.policy)
        now = self._now()
        self._quota_next_run_at = (
            now + max(300.0, float(st.policy.quota_guard.interval_minutes) * 60.0)
            if st.policy.quota_guard.enabled
            else None
        )
        self._health_next_run_at = (
            now + max(600.0, float(st.policy.health_probe.interval_minutes) * 60.0)
            if st.policy.health_probe.enabled
            else None
        )
        label = PROTECTION_PRESETS[st.policy.preset]["name"]
        self._append_event(
            st,
            ProtectionEvent(category="audit", kind="preset", message=f"已应用风控预设：{label}"),
        )
        await self.store.save_protection_state(st)
        return self.get_snapshot(state=st)

    # ---- Auth & Manual Sync Hooks ----

    async def set_account_auth_status(self, cpa_name: str, status: str, message: str = "") -> None:
        st = self.store.get_protection_state()
        rec = self._ensure_record(st, cpa_name)
        rec.auth_status = status  # type: ignore[assignment]
        rec.auth_message = message[:220]
        rec.auth_checked_at = utc_now_iso()
        await self.store.save_protection_state(st)

    async def sync_manual_audio_probe(self, cpa_name: str, res: dict[str, Any], now_iso: str) -> None:
        st = self.store.get_protection_state()
        rec = self._ensure_record(st, cpa_name)
        rec.audio_status = res.get("status")  # type: ignore[assignment]
        rec.audio_http_status = res.get("http_status")
        rec.audio_message = str(res.get("message") or "")[:240]
        rec.audio_checked_at = now_iso
        if res.get("status") == "unavailable":
            rec.health_verdict = "degraded"
        elif res.get("status") == "ok" and rec.candy_status != "degraded":
            rec.health_verdict = "healthy"
        await self.store.save_protection_state(st)

    # ---- Account Routing & Batch Cooldown ----

    async def set_account_routing(self, cpa_name: str, req: AccountRoutingUpdateRequest) -> dict[str, Any]:
        cpa = self._cpa_client_provider()
        if req.priority is not None or req.weight is not None:
            await cpa.patch_credential_routing(cpa_name, priority=req.priority, weight=req.weight)

        st = self.store.get_protection_state()
        rec = self._ensure_record(st, cpa_name)
        locked_list = list(st.policy.routing.locked_accounts)
        if req.locked is True and cpa_name not in locked_list:
            locked_list.append(cpa_name)
        elif req.locked is False and cpa_name in locked_list:
            locked_list.remove(cpa_name)
        st.policy = st.policy.model_copy(
            update={"routing": st.policy.routing.model_copy(update={"locked_accounts": locked_list})}
        )
        if req.priority is not None:
            rec.managed_priority = req.priority
        if req.weight is not None:
            rec.managed_weight = req.weight
        rec.last_applied_at = utc_now_iso()
        parts: list[str] = []
        if req.priority is not None:
            parts.append(f"P={req.priority}")
        if req.weight is not None:
            parts.append(f"W={req.weight}")
        if req.locked is not None:
            parts.append("锁定" if req.locked else "解锁")
        self._append_event(
            st,
            ProtectionEvent(
                cpa_name=cpa_name,
                category="routing",
                kind="manual",
                message=f"手动调度：{', '.join(parts) or '无变更'}",
                priority=req.priority,
                weight=req.weight,
            ),
        )
        await self.store.save_protection_state(st)
        return self.get_snapshot(state=st)

    def get_dot_bridge_config(self) -> DotBridgeConfig:
        return self.store.get_protection_state().dot_bridge.model_copy()

    async def update_dot_bridge_config(self, patch: DotBridgeConfigUpdate) -> DotBridgeConfig:
        st = self.store.get_protection_state()
        updates = patch.model_dump(exclude_none=True)
        if "bridge_url" in updates and isinstance(updates["bridge_url"], str):
            updates["bridge_url"] = updates["bridge_url"].strip().rstrip("/") or "http://127.0.0.1:14326"
        if "model_prefix" in updates and isinstance(updates["model_prefix"], str):
            updates["model_prefix"] = updates["model_prefix"].strip()
        if updates:
            st.dot_bridge = st.dot_bridge.model_copy(update=updates)
            await self.store.save_protection_state(st)
        return st.dot_bridge.model_copy()

    async def set_account_dot_enabled(self, cpa_names: list[str], enabled: bool) -> dict[str, Any]:
        """Manually enable or disable ChatGPT Dot opt-in for specific accounts."""
        clean = list(dict.fromkeys(str(n).strip() for n in cpa_names if str(n).strip()))
        if not clean:
            return self.get_snapshot()
        st = self.store.get_protection_state()
        for name in clean:
            rec = self._ensure_record(st, name)
            rec.dot_enabled = bool(enabled)
            self._append_event(
                st,
                ProtectionEvent(
                    cpa_name=name,
                    category="routing",
                    kind="dot_enabled" if enabled else "dot_disabled",
                    message=(
                        "已手动授权该账号接入 ChatGPT Dot"
                        if enabled
                        else "已取消该账号的 ChatGPT Dot 授权"
                    ),
                ),
            )
        await self.store.save_protection_state(st)
        return self.get_snapshot(state=st)

    async def set_fast_drain(self, cpa_names: list[str], enabled: bool) -> dict[str, Any]:
        """Enable or disable fast-drain mode (highest priority, mark-only risk control)."""
        clean = list(dict.fromkeys(str(n).strip() for n in cpa_names if str(n).strip()))
        if not clean:
            return self.get_snapshot()
        st = self.store.get_protection_state()
        now_ts = self._now()
        cpa = self._cpa_client_provider()
        cred_by_name: dict[str, dict[str, Any]] = {}
        try:
            creds = await cpa.list_codex_credentials(include_proxy_url=False)
            cred_by_name = {str(c.get("name")): c for c in creds if c.get("name")}
        except Exception:
            cred_by_name = {}

        for name in clean:
            rec = self._ensure_record(st, name)
            rec.fast_drain = bool(enabled)
            if enabled:
                rec.cooldown_started_at = None
                rec.cooldown_until = None
                rec.cooldown_reason = None
                rec.quota_throttled = False
                rec.quota_throttle_reason = None
                rec.quota_throttled_until = None
            cred = cred_by_name.get(name)
            if cred is not None:
                try:
                    await self._reconcile_routing(cpa, cred, rec, st.policy, now_ts, st)
                except Exception as exc:
                    st.last_error = f"fast_drain patch {name}: {exc}"
            self._append_event(
                st,
                ProtectionEvent(
                    cpa_name=name,
                    category="routing",
                    kind="fast_drain_on" if enabled else "fast_drain_off",
                    message=(
                        "已开启速刷模式（最高优先级承接顶尖模型，风控仅标记不拦截）"
                        if enabled
                        else "已退出速刷模式，恢复常规风控与路由仲裁"
                    ),
                ),
            )
        await self.store.save_protection_state(st)
        return self.get_snapshot(state=st)

    async def set_cooldown_batch(
        self,
        cpa_names: list[str],
        *,
        hours: float,
        reason: str = "手动低优先",
        restore_routing: bool = True,
    ) -> dict[str, Any]:
        names = [n.strip() for n in cpa_names if n and n.strip()]
        if not names:
            return self.get_snapshot()

        cpa = self._cpa_client_provider()
        creds = await cpa.list_codex_credentials(include_proxy_url=False)
        cred_map = {str(c.get("name")): c for c in creds if c.get("name")}
        st = self.store.get_protection_state()
        now_ts = self._now()
        errors: list[str] = []

        for name in names:
            rec = self._ensure_record(st, name)
            if hours > 0:
                rec.cooldown_started_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
                rec.cooldown_until = datetime.fromtimestamp(now_ts + float(hours) * 3600.0, tz=timezone.utc).isoformat()
                rec.cooldown_reason = (reason or "手动低优先").strip()[:160]
                self._append_event(
                    st,
                    ProtectionEvent(
                        cpa_name=name,
                        category="cooldown",
                        kind="entered",
                        message=f"进入低优先 {hours:g}h（{rec.cooldown_reason}）",
                    ),
                )
            else:
                rec.cooldown_started_at = None
                rec.cooldown_until = None
                rec.cooldown_reason = None
                if restore_routing and rec.health_verdict == "degraded":
                    rec.health_verdict = "unknown"
                self._append_event(
                    st,
                    ProtectionEvent(
                        cpa_name=name,
                        category="cooldown",
                        kind="released",
                        message="已手动提前解除低优先",
                    ),
                )

            cred = cred_map.get(name)
            if cred is not None and (hours > 0 or restore_routing):
                try:
                    await self._reconcile_routing(cpa, cred, rec, st.policy, now_ts, st)
                except Exception as exc:
                    errors.append(f"{name}: {exc}")

        st.last_error = "; ".join(errors) if errors else None
        await self.store.save_protection_state(st)
        return self.get_snapshot(state=st)

    async def _release_true_idle_account(
        self,
        cpa: CPAClient,
        cred: dict[str, Any] | None,
        rec: ProtectionAccountRecord,
        policy: ProtectionPolicy,
        now_ts: float,
        st: ProtectionState,
        *,
        message: str,
        restore_routing: bool,
    ) -> None:
        was_applied = bool(rec.true_idle_disable_applied)
        pre_disabled = bool(rec.true_idle_pre_disabled)
        cpa_name = str(cred.get("name") if cred else rec.cpa_name)

        if not was_applied or pre_disabled:
            _clear_true_idle_fields(rec)
            self._append_event(
                st,
                ProtectionEvent(
                    cpa_name=cpa_name,
                    category="true_idle",
                    kind="released",
                    message=message,
                ),
            )
            if cred is not None and restore_routing:
                await self._reconcile_routing(cpa, cred, rec, policy, now_ts, st)
            return

        if cred is None:
            rec.true_idle_release_pending = True
            rec.true_idle_disable_error = "解除真静置失败：无法在 CPA 中定位凭证"
            raise TrueIdleReleaseError(rec.true_idle_disable_error)

        try:
            await cpa.patch_credential_disabled(cpa_name, False)
            cred["disabled"] = False
        except Exception as exc:
            rec.true_idle_release_pending = True
            rec.true_idle_disable_error = str(exc)[:200]
            raise TrueIdleReleaseError(rec.true_idle_disable_error) from exc

        _clear_true_idle_fields(rec)
        self._append_event(
            st,
            ProtectionEvent(
                cpa_name=cpa_name,
                category="true_idle",
                kind="released",
                message=message,
            ),
        )
        if restore_routing:
            await self._reconcile_routing(cpa, cred, rec, policy, now_ts, st)

    async def expire_due_true_idle(self, *, state: ProtectionState | None = None) -> int:
        """Re-enable credentials whose timed true-idle window has ended."""
        st = state or self.store.get_protection_state()
        now_ts = self._now()
        max_h = float(st.policy.health_probe.true_idle_max_continuous_hours)
        due = [
            (name, rec)
            for name, rec in st.accounts.items()
            if account_needs_true_idle_release(rec, now_ts, max_continuous_hours=max_h)
            and not (
                rec.true_idle_health_managed
                and rec.true_idle_disable_applied
                and not rec.true_idle_release_pending
            )
        ]
        if not due:
            return 0

        cpa = self._cpa_client_provider()
        list_error: str | None = None
        try:
            creds = await cpa.list_codex_credentials(include_proxy_url=False)
        except Exception as exc:
            creds = []
            list_error = str(exc)
        cred_map = {str(c.get("name")): c for c in creds if c.get("name")}
        errors: list[str] = []
        released = 0

        for name, rec in due:
            cred = cred_map.get(name)
            try:
                await self._release_true_idle_account(
                    cpa,
                    cred,
                    rec,
                    st.policy,
                    now_ts,
                    st,
                    message="真静置定时结束，已恢复此前调度",
                    restore_routing=True,
                )
                released += 1
            except TrueIdleReleaseError as exc:
                errors.append(f"{name}: {exc}")

        if list_error:
            errors.insert(0, f"list_credentials: {list_error}")
        if errors:
            st.last_error = "; ".join(errors)
        await self.store.save_protection_state(st)
        return released

    async def set_true_idle_batch(
        self,
        cpa_names: list[str],
        *,
        hours: float,
        reason: str = "手动真静置",
        restore_routing: bool = True,
    ) -> dict[str, Any]:
        names = [n.strip() for n in cpa_names if n and n.strip()]
        if not names:
            return self.get_snapshot()

        await self.expire_due_true_idle()
        cpa = self._cpa_client_provider()
        creds = await cpa.list_codex_credentials(include_proxy_url=False)
        cred_map = {str(c.get("name")): c for c in creds if c.get("name")}
        st = self.store.get_protection_state()
        now_ts = self._now()
        errors: list[str] = []

        for name in names:
            rec = self._ensure_record(st, name)
            cred = cred_map.get(name)
            if hours <= 0:
                if not (
                    is_account_in_true_idle(rec, now_ts)
                    or rec.true_idle_release_pending
                    or rec.true_idle_until is not None
                ):
                    continue
                try:
                    await self._release_true_idle_account(
                        cpa,
                        cred,
                        rec,
                        st.policy,
                        now_ts,
                        st,
                        message="已手动提前解除真静置",
                        restore_routing=restore_routing,
                    )
                except TrueIdleReleaseError as exc:
                    errors.append(f"{name}: {exc}")
                continue

            cockpit_owns_disable = bool(
                rec.true_idle_release_pending or rec.true_idle_disable_applied
            )
            rec.true_idle_started_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
            rec.true_idle_until = datetime.fromtimestamp(
                now_ts + float(hours) * 3600.0,
                tz=timezone.utc,
            ).isoformat()
            rec.true_idle_reason = (reason or "手动真静置").strip()[:160]
            rec.true_idle_disable_error = None
            rec.true_idle_release_pending = False
            rec.true_idle_request_baseline = rec.last_seen_request_total
            rec.true_idle_health_managed = False
            if hours > 0 and not rec.true_idle_series_started_at:
                self._init_true_idle_checkpoint_schedule(rec, anchor_ts=now_ts, reset_index=True)

            if cockpit_owns_disable:
                # CPA may still be disabled from an earlier cockpit true idle — not user pre-disabled.
                if cred is not None and cred.get("disabled"):
                    rec.true_idle_disable_applied = True
                elif cred is not None and not rec.true_idle_pre_disabled:
                    try:
                        await cpa.patch_credential_disabled(name, True)
                        cred["disabled"] = True
                        rec.true_idle_disable_applied = True
                    except Exception as exc:
                        rec.true_idle_disable_applied = False
                        rec.true_idle_disable_error = str(exc)[:200]
                        errors.append(f"{name}: {exc}")
                else:
                    rec.true_idle_disable_applied = bool(cred and cred.get("disabled"))
            else:
                rec.true_idle_pre_disabled = bool(cred.get("disabled")) if cred else False
                rec.true_idle_disable_applied = False
                if cred is not None and not rec.true_idle_pre_disabled:
                    try:
                        await cpa.patch_credential_disabled(name, True)
                        cred["disabled"] = True
                        rec.true_idle_disable_applied = True
                    except Exception as exc:
                        rec.true_idle_disable_applied = False
                        rec.true_idle_disable_error = str(exc)[:200]
                        errors.append(f"{name}: {exc}")
                elif rec.true_idle_pre_disabled:
                    rec.true_idle_disable_error = "账号在 CPA 中已为禁用状态，不重复写入"

            self._append_event(
                st,
                ProtectionEvent(
                    cpa_name=name,
                    category="true_idle",
                    kind="entered",
                    message=(
                        f"进入真静置 {hours:g}h（{rec.true_idle_reason}）"
                        if rec.true_idle_disable_applied
                        else f"真静置 {hours:g}h 未生效：{rec.true_idle_disable_error or '未知原因'}"
                    ),
                ),
            )

        st.last_error = "; ".join(errors) if errors else None
        await self.store.save_protection_state(st)
        return self.get_snapshot(state=st)

    # ---- Quota & Auth Watcher ----

    async def sync_quotas(
        self,
        *,
        cpa_names: list[str] | None = None,
        local_created_map: dict[str, str | None] | None = None,
        active_only: bool = False,
        stagger: bool = False,
    ) -> dict[str, Any]:
        if self._lock_quota.locked():
            return {"probed": 0, "skipped": 0, "counts": {}, "throttled_count": 0, "snapshot": self.get_snapshot()}

        async with self._lock_quota:
            self._quota_running = True
            try:
                await self.expire_due_true_idle()
                cpa = self._cpa_client_provider()
                creds = await cpa.list_codex_credentials(include_proxy_url=False)
                if cpa_names:
                    wanted = set(cpa_names)
                    creds = [c for c in creds if c.get("name") in wanted]
                if local_created_map is None:
                    local_created_map = {a.cpa_name: a.created_at for a in self.store.list_accounts()}

                st = self.store.get_protection_state()
                now_ts = self._now()
                now_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
                cred_by_name = {str(c.get("name")): c for c in creds if c.get("name")}

                seeded_any = False
                if active_only and not cpa_names:
                    to_probe: list[dict[str, Any]] = []
                    for c in creds:
                        cname = str(c.get("name") or "")
                        if not cname:
                            continue
                        rec_existing = st.accounts.get(cname)
                        should_probe, _ = _should_probe_quota_in_background(c, rec_existing, st.policy, now_ts)
                        if should_probe:
                            to_probe.append(c)
                        else:
                            req_total = _cred_request_total(c)
                            if req_total is not None and (rec_existing is None or rec_existing.last_seen_request_total is None):
                                rec_seed = self._ensure_record(st, cname)
                                rec_seed.last_seen_request_total = req_total
                                seeded_any = True
                else:
                    to_probe = [c for c in creds if c.get("name")]

                if stagger and len(to_probe) > 1:
                    random.shuffle(to_probe)

                sem = asyncio.Semaphore(2 if stagger else 4)
                results: dict[str, dict[str, Any]] = {}

                async def _probe_one(idx: int, cred: dict[str, Any]) -> None:
                    name = str(cred.get("name") or "")
                    if not name:
                        return
                    async with sem:
                        if stagger and idx > 0:
                            await self._sleep(random.uniform(0.6, 1.8))
                        results[name] = await probe_credential_auth(cpa, cred)

                await asyncio.gather(*(_probe_one(i, c) for i, c in enumerate(to_probe)))

                counts = {"ok": 0, "requires_sign_in": 0, "error": 0, "unknown": 0}
                throttled_count = 0
                errors: list[str] = []
                skipped_count = max(0, len([c for c in creds if c.get("name")]) - len(to_probe))

                for name, res in results.items():
                    rec = self._ensure_record(st, name)
                    status = str(res.get("status") or "unknown")
                    if status not in counts:
                        status = "unknown"
                    counts[status] += 1
                    rec.auth_status = status  # type: ignore[assignment]
                    rec.auth_message = str(res.get("message") or "")
                    rec.auth_checked_at = now_iso

                    cred = cred_by_name.get(name, {})
                    req_total = _cred_request_total(cred)
                    if req_total is not None:
                        rec.last_seen_request_total = req_total
                    quota = res.get("quota")
                    if isinstance(quota, dict):
                        rec.five_hour_used_pct = quota.get("five_hour_used_pct")
                        rec.five_hour_reset_at = quota.get("five_hour_reset_at")
                        rec.weekly_used_pct = quota.get("weekly_used_pct")
                        rec.weekly_reset_at = quota.get("weekly_reset_at")
                        rec.quota_updated_at = now_iso

                        if rec.fast_drain:
                            rec.quota_throttled = False
                            rec.quota_throttle_reason = None
                            rec.quota_throttled_until = None
                        elif st.policy.quota_guard.enabled:
                            should_brake, reason, until_iso = self._evaluate_quota_brake(
                                quota, st.policy, cred, local_created_map.get(name), now_ts
                            )
                            if should_brake:
                                was_thr = rec.quota_throttled
                                rec.quota_throttled = True
                                rec.quota_throttle_reason = reason
                                rec.quota_throttled_until = until_iso
                                if not was_thr:
                                    self._append_event(
                                        st,
                                        ProtectionEvent(
                                            cpa_name=name,
                                            category="quota",
                                            kind="brake_on",
                                            message=f"额度软刹车：{reason}，已休眠降权",
                                        ),
                                    )
                            elif rec.quota_throttled:
                                rec.quota_throttled = False
                                rec.quota_throttle_reason = None
                                rec.quota_throttled_until = None
                                self._append_event(
                                    st,
                                    ProtectionEvent(
                                        cpa_name=name,
                                        category="quota",
                                        kind="brake_off",
                                        message="额度窗口已重置回落，解除软刹车",
                                    ),
                                )

                    if is_account_quota_throttled(rec, now_ts):
                        throttled_count += 1

                    try:
                        await self._reconcile_routing(cpa, cred, rec, st.policy, now_ts, st)
                    except Exception as exc:
                        errors.append(f"quota patch {name}: {exc}")

                st.last_quota_sync_at = now_iso
                st.last_error = "; ".join(errors) if errors else None
                if results or seeded_any or not active_only:
                    await self.store.save_protection_state(st)
                if st.policy.model_routing.enabled:
                    try:
                        await self.reconcile_model_routing(
                            creds=creds, local_created_map=local_created_map
                        )
                        st = self.store.get_protection_state()
                    except Exception as exc:
                        errors.append(f"model_routing: {exc}")
                return {
                    "probed": len(results),
                    "skipped": skipped_count,
                    "counts": counts,
                    "throttled_count": throttled_count,
                    "snapshot": self.get_snapshot(state=st),
                }
            finally:
                self._quota_running = False

    # ---- 529 Overload Scanner ----

    async def scan_529_once(self) -> dict[str, Any]:
        if self._lock_529.locked():
            return self.get_snapshot()

        async with self._lock_529:
            st = self.store.get_protection_state()
            pol = st.policy
            cpa = self._cpa_client_provider()
            now_ts = self._now()
            cutoff_24h = now_ts - RETENTION_SECONDS
            window_cutoff = now_ts - float(pol.overload_529.window_minutes) * 60.0
            errors: list[str] = []

            try:
                creds = await cpa.list_codex_credentials(include_proxy_url=False)
            except Exception as exc:
                st.last_error = str(exc)
                st.last_529_poll_at = utc_now_iso()
                await self.store.save_protection_state(st)
                return self.get_snapshot(state=st)

            for rec in st.accounts.values():
                rec.hit_timestamps = [ts for ts in rec.hit_timestamps if ts >= cutoff_24h]

            # 1. Scan CPA logs
            try:
                logs_res = await cpa.fetch_observability_logs(after=st.last_log_timestamp, limit=500)
            except Exception as exc:
                logs_res = {"disabled": False, "lines": [], "latest_timestamp": st.last_log_timestamp, "error": str(exc)}
            if logs_res.get("disabled"):
                st.logs_disabled = True
            elif not logs_res.get("error"):
                st.logs_disabled = False
                latest_ts = logs_res.get("latest_timestamp")
                if isinstance(latest_ts, int):
                    st.last_log_timestamp = latest_ts
                for raw_line in logs_res.get("lines") or []:
                    line = str(raw_line or "").strip()
                    if not line or not self._remember_line(line):
                        continue
                    if not is_529_capacity_text(line):
                        continue
                    matched = match_credential_in_line(line, creds)
                    if not matched:
                        continue
                    rec = self._ensure_record(st, matched)
                    if self._record_529_hit(
                        rec,
                        now_ts=now_ts,
                        dedup_seconds=pol.overload_529.dedup_seconds,
                        source="log",
                        excerpt=line,
                    ):
                        self._append_event(
                            st,
                            ProtectionEvent(
                                cpa_name=matched,
                                category="overload_529",
                                kind="hit_529",
                                message=f"检测到 529 过载日志：{line[:120]}",
                            ),
                        )
            else:
                errors.append(str(logs_res["error"]))

            # 2. Credential status fallback
            for cred in creds:
                cpa_name = str(cred.get("name") or "")
                if not cpa_name:
                    continue
                err_text = _extract_cred_error_text(cred)
                rec = self._ensure_record(st, cpa_name)
                if not err_text or not is_529_capacity_text(err_text):
                    if rec.last_seen_cred_error_sig is not None:
                        rec.last_seen_cred_error_sig = None
                    continue
                sig = f"{err_text}|{cred.get('updated_at') or ''}"
                if sig == rec.last_seen_cred_error_sig:
                    continue
                rec.last_seen_cred_error_sig = sig
                if self._record_529_hit(
                    rec,
                    now_ts=now_ts,
                    dedup_seconds=pol.overload_529.dedup_seconds,
                    source="credential_status",
                    excerpt=err_text,
                ):
                    self._append_event(
                        st,
                        ProtectionEvent(
                            cpa_name=cpa_name,
                            category="overload_529",
                            kind="hit_529",
                            message=f"凭证状态捕获 529：{err_text[:120]}",
                        ),
                    )

            # 3. Trigger cooldown on repeated 529 hits & reconcile via single arbiter
            cd_threshold = pol.overload_529.cooldown_on_hits if pol.cooldown.enabled else 0
            for cred in creds:
                cpa_name = str(cred.get("name") or "")
                if not cpa_name:
                    continue
                rec = self._ensure_record(st, cpa_name)
                window_hits = sum(1 for ts in rec.hit_timestamps if ts >= window_cutoff)
                if (
                    cd_threshold > 0
                    and window_hits >= cd_threshold
                    and not rec.fast_drain
                    and not is_account_in_cooldown(rec, now_ts)
                    and cpa_name not in set(pol.routing.locked_accounts)
                ):
                    rec.cooldown_started_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
                    rec.cooldown_until = datetime.fromtimestamp(
                        now_ts + float(pol.cooldown.hours) * 3600.0,
                        tz=timezone.utc,
                    ).isoformat()
                    rec.cooldown_reason = f"529 窗口命中 {window_hits} 次"
                    self._append_event(
                        st,
                        ProtectionEvent(
                            cpa_name=cpa_name,
                            category="cooldown",
                            kind="entered",
                            message=f"窗口内 529={window_hits} 次 ≥ {cd_threshold} → 进入 {pol.cooldown.hours}h 低优先",
                        ),
                    )
                try:
                    await self._reconcile_routing(cpa, cred, rec, pol, now_ts, st)
                except Exception as exc:
                    errors.append(f"patch {cpa_name}: {exc}")

            st.last_529_poll_at = utc_now_iso()
            st.last_error = "; ".join(errors) if errors else None
            await self.store.save_protection_state(st)
            if pol.model_routing.enabled:
                try:
                    await self.reconcile_model_routing(creds=creds)
                    st = self.store.get_protection_state()
                except Exception as exc:
                    st.last_error = (st.last_error + "; " if st.last_error else "") + f"model_routing: {exc}"
            return self.get_snapshot(state=st)

    async def reset_529(self, *, cpa_name: str | None = None) -> dict[str, Any]:
        async with self._lock_529:
            st = self.store.get_protection_state()
            pol = st.policy
            cpa = self._cpa_client_provider()
            now_ts = self._now()
            creds = await cpa.list_codex_credentials(include_proxy_url=False)
            targets = [c for c in creds if not cpa_name or c.get("name") == cpa_name]

            for cred in targets:
                name = str(cred.get("name") or "")
                if not name:
                    continue
                rec = self._ensure_record(st, name)
                rec.hit_timestamps = []
                rec.last_seen_cred_error_sig = None
                self._append_event(
                    st,
                    ProtectionEvent(
                        cpa_name=name,
                        category="overload_529",
                        kind="reset",
                        message="已重置 529 计数",
                    ),
                )
                try:
                    await self._reconcile_routing(cpa, cred, rec, pol, now_ts, st)
                except Exception as exc:
                    st.last_error = f"reset patch {name}: {exc}"

            await self.store.save_protection_state(st)
            return self.get_snapshot(state=st)

    # ---- Deep Health Inspection (Audio Probe + Built-in Candy 1+2 + Alerts) ----

    def _init_true_idle_checkpoint_schedule(
        self,
        rec: ProtectionAccountRecord,
        *,
        anchor_ts: float,
        reset_index: bool = True,
    ) -> None:
        if not rec.true_idle_series_started_at:
            rec.true_idle_series_started_at = datetime.fromtimestamp(anchor_ts, tz=timezone.utc).isoformat()
        series_ts = parse_iso_ts(rec.true_idle_series_started_at) or anchor_ts
        if reset_index:
            rec.true_idle_checkpoint_index = 0
            rec.true_idle_next_checkpoint_at = datetime.fromtimestamp(
                schedule_first_checkpoint(series_ts),
                tz=timezone.utc,
            ).isoformat()

    def _begin_health_managed_true_idle(
        self,
        rec: ProtectionAccountRecord,
        pol: ProtectionPolicy,
        now_ts: float,
        *,
        reason: str,
        is_new_series: bool,
    ) -> None:
        hp = pol.health_probe
        rec.true_idle_health_managed = True
        rec.true_idle_reason = reason[:160]
        if is_new_series:
            rec.true_idle_started_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
            rec.true_idle_series_started_at = rec.true_idle_started_at
            cap_ts = now_ts + float(hp.true_idle_max_continuous_hours) * 3600.0
            rec.true_idle_until = datetime.fromtimestamp(cap_ts, tz=timezone.utc).isoformat()
            self._init_true_idle_checkpoint_schedule(rec, anchor_ts=now_ts, reset_index=True)
        cap_ts = health_managed_cap_timestamp(rec, hp.true_idle_max_continuous_hours)
        if cap_ts is not None:
            rec.true_idle_until = datetime.fromtimestamp(cap_ts, tz=timezone.utc).isoformat()

    def _529_low_priority_blocks_true_idle(self, rec: ProtectionAccountRecord) -> bool:
        reason = (rec.cooldown_reason or "").strip()
        return "529" in reason

    async def _candy_eval_1_plus_2(
        self,
        cpa: CPAClient,
        cred: dict[str, Any],
        *,
        model: str,
        effort: str,
        policy: ProtectionPolicy,
        recovery_delay_sec: int | None = None,
    ) -> tuple[str, str]:
        """Built-in candy 1+2 at arbitrary effort; returns (candy_status, candy_message)."""
        delay = (
            policy.health_probe.candy_recovery_delay_sec
            if recovery_delay_sec is None
            else recovery_delay_sec
        )

        async def _run_one(cred_obj: dict[str, Any], runs: int) -> list[bool] | None:
            recs = await self._native_eval.run_candy_sync(
                cpa,
                cred_obj,
                model=model.strip(),
                effort=effort.strip(),
                runs=runs,
                source="health",
            )
            if len(recs) == runs and all(r.get("status") in ("correct", "wrong") for r in recs):
                return [r["status"] == "correct" for r in recs]
            return None

        first = await _run_one(cred, 1)
        if first is None:
            return "inconclusive", "首测无有效结论"
        cur_prio = cred.get("priority") if cred.get("priority") is not None else 0
        if cur_prio == policy.routing.degraded_priority and first[0]:
            grp_target = policy.routing.normal_priority
            want_ok = True
        elif cur_prio == policy.routing.normal_priority and not first[0]:
            grp_target = policy.routing.degraded_priority
            want_ok = False
        else:
            return ("pass" if first[0] else "degraded", "首测答对" if first[0] else "首测答错")

        if want_ok and delay > 0:
            await self._sleep(float(delay))
        rep = await _run_one(cred, 2)
        if rep is None:
            return "inconclusive", "复测无有效结论"
        if rep == [want_ok, want_ok]:
            return (
                ("pass" if want_ok else "degraded"),
                "三次均答对" if want_ok else "三次均答错",
            )
        return "inconclusive", "三次答题结果不一致"

    async def _probe_account_health_bundle(
        self,
        cpa: CPAClient,
        cred: dict[str, Any],
        *,
        pol: ProtectionPolicy,
        st: ProtectionState,
        effort: str,
        mode: str = "full",
        tag: str = "健康",
    ) -> HealthScreenSignals:
        name = str(cred["name"])
        hp = pol.health_probe
        now_iso = datetime.fromtimestamp(self._now(), tz=timezone.utc).isoformat()
        rec = self._ensure_record(st, name)
        audio_stat: str | None = None
        if mode in ("full", "audio_only") and hp.enable_audio_probe:
            res = await probe_credential_audio(cpa, cred, model=hp.model, probe_url=hp.audio_probe_url)
            rec.audio_status = res["status"]
            rec.audio_http_status = res.get("http_status")
            rec.audio_message = str(res.get("message") or "")[:240]
            rec.audio_checked_at = now_iso
            audio_stat = res["status"]
        candy_stat: str | None = None
        if mode in ("full", "candy_only") and hp.enable_candy_eval:
            candy_stat, candy_msg = await self._candy_eval_1_plus_2(
                cpa, cred, model=hp.model, effort=effort, policy=pol, recovery_delay_sec=0
            )
            rec.candy_status = candy_stat  # type: ignore[assignment]
            rec.candy_message = candy_msg
            rec.candy_checked_at = now_iso
        rec.health_last_probe_at = now_iso
        return HealthScreenSignals(audio_status=audio_stat, candy_status=candy_stat)

    async def _apply_health_protection_outcome(
        self,
        cpa: CPAClient,
        cred: dict[str, Any],
        rec: ProtectionAccountRecord,
        st: ProtectionState,
        pol: ProtectionPolicy,
        now_ts: float,
        outcome: str,
        *,
        reason: str,
        from_checkpoint: bool = False,
    ) -> str | None:
        """Apply confirmation/checkpoint outcome; returns routing reason override if any."""
        hp = pol.health_probe
        cont_h = true_idle_continuous_hours(rec, now_ts)
        if from_checkpoint and cont_h is not None:
            capped = checkpoint_outcome_to_action(
                outcome,  # type: ignore[arg-type]
                continuous_hours=cont_h,
                max_continuous_hours=hp.true_idle_max_continuous_hours,
            )
            if capped == "cap_to_low_priority":
                outcome = "cap_to_low_priority"

        if outcome == "true_idle" and self._529_low_priority_blocks_true_idle(rec):
            outcome = "low_priority"
            reason = f"{reason}（529 低优先不升级真静置）"

        if outcome == "true_idle" and account_health_managed_cap_reached(rec):
            outcome = "low_priority"
            reason = f"{reason}（健康真静置已达连续上限，维持低优先每日复核）"

        if _account_blocks_auto_protection(cred, rec, pol):
            return None

        rec.health_confirmation_pending = False

        if outcome == "false_positive_clear":
            if rec.cooldown_reason and "529" not in (rec.cooldown_reason or ""):
                rec.cooldown_started_at = None
                rec.cooldown_until = None
                rec.cooldown_reason = None
            rec.health_verdict = "healthy"
            rec.health_managed_cap_reached_at = None
            return reason + "（误判复核通过）"

        if outcome in ("inconclusive_low_priority", "low_priority"):
            rec.health_verdict = "degraded"
            if pol.cooldown.enabled and not rec.fast_drain:
                if not is_account_in_cooldown(rec, now_ts) or from_checkpoint:
                    rec.cooldown_started_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
                    rec.cooldown_until = datetime.fromtimestamp(
                        now_ts + float(pol.cooldown.hours) * 3600.0,
                        tz=timezone.utc,
                    ).isoformat()
                    rec.cooldown_reason = reason
                    self._append_event(
                        st,
                        ProtectionEvent(
                            cpa_name=rec.cpa_name,
                            category="cooldown",
                            kind="entered",
                            message=f"进入 {pol.cooldown.hours}h 低优先（{reason}）",
                        ),
                    )
            return reason

        if outcome == "cap_to_low_priority":
            try:
                await self._release_true_idle_account(
                    cpa,
                    cred,
                    rec,
                    pol,
                    now_ts,
                    st,
                    message=(
                        f"真静置连续 {hp.true_idle_max_continuous_hours:g}h 未恢复，"
                        "转为低优先并保留降智隔离，每日复核"
                    ),
                    restore_routing=True,
                )
            except TrueIdleReleaseError:
                return "release_failed"
            rec.health_verdict = "degraded"
            rec.health_managed_cap_reached_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
            if pol.cooldown.enabled:
                rec.cooldown_started_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
                rec.cooldown_until = datetime.fromtimestamp(
                    now_ts + float(pol.cooldown.hours) * 3600.0,
                    tz=timezone.utc,
                ).isoformat()
                rec.cooldown_reason = "真静置 96h 上限后转低优先"
                self._append_event(
                    st,
                    ProtectionEvent(
                        cpa_name=rec.cpa_name,
                        category="cooldown",
                        kind="entered",
                        message=f"进入 {pol.cooldown.hours}h 低优先（真静置 96h 上限后转低优先）",
                    ),
                )
            return "真静置上限后转低优先"

        if outcome == "true_idle":
            rec.health_verdict = "degraded"
            hours = float(hp.true_idle_initial_hours)
            name = rec.cpa_name
            if from_checkpoint and rec.true_idle_health_managed:
                cap_ts = health_managed_cap_timestamp(rec, hp.true_idle_max_continuous_hours)
                if cap_ts is not None:
                    rec.true_idle_until = datetime.fromtimestamp(cap_ts, tz=timezone.utc).isoformat()
            else:
                self._begin_health_managed_true_idle(
                    rec,
                    pol,
                    now_ts,
                    reason=reason,
                    is_new_series=True,
                )
            if not rec.true_idle_pre_disabled:
                try:
                    await cpa.patch_credential_routing(name, priority=0, weight=0)
                    cred["priority"] = 0
                    cred["weight"] = 0
                    if pol.routing.clear_affinity_on_degrade and not (from_checkpoint and rec.true_idle_health_managed):
                        try:
                            await cpa.clear_session_affinity(name)
                        except Exception:
                            pass
                    await cpa.patch_credential_disabled(name, True)
                    cred["disabled"] = True
                    rec.true_idle_disable_applied = True
                    rec.true_idle_disable_error = None
                except Exception as exc:
                    rec.true_idle_disable_applied = False
                    rec.true_idle_disable_error = str(exc)[:200]
            if not from_checkpoint:
                self._append_event(
                    st,
                    ProtectionEvent(
                        cpa_name=name,
                        category="true_idle",
                        kind="entered",
                        message=f"健康复核 → 真静置 {hours:g}h（{reason}）",
                    ),
                )
            return reason

        return None

    async def _ensure_true_idle_credential_disabled(
        self,
        cpa: CPAClient,
        cred: dict[str, Any],
        rec: ProtectionAccountRecord,
        pol: ProtectionPolicy,
    ) -> None:
        if rec.true_idle_pre_disabled:
            return
        name = rec.cpa_name
        try:
            await cpa.patch_credential_routing(name, priority=0, weight=0)
            cred["priority"] = 0
            cred["weight"] = 0
            await cpa.patch_credential_disabled(name, True)
            cred["disabled"] = True
            rec.true_idle_disable_applied = True
            rec.true_idle_disable_error = None
        except Exception as exc:
            rec.true_idle_disable_applied = False
            rec.true_idle_disable_error = str(exc)[:200]

    async def run_true_idle_checkpoints(self) -> int:
        """Temporarily re-enable true-idle accounts for scheduled recovery probes."""
        st = self.store.get_protection_state()
        pol = st.policy
        if not pol.health_probe.enabled:
            return 0
        hp = pol.health_probe
        now_ts = self._now()
        max_h = float(hp.true_idle_max_continuous_hours)
        due_names: list[str] = []
        for name, rec in st.accounts.items():
            if not rec.true_idle_disable_applied or rec.true_idle_pre_disabled:
                continue
            if not rec.true_idle_health_managed:
                continue
            cont_h = true_idle_continuous_hours(rec, now_ts)
            cap_due = cont_h is not None and cont_h >= max_h
            in_window = is_account_in_true_idle(rec, now_ts, max_continuous_hours=max_h)
            if not in_window and not cap_due:
                continue
            if is_checkpoint_due(rec, now_ts) or cap_due:
                due_names.append(name)
        if not due_names:
            return 0

        cpa = self._cpa_client_provider()
        try:
            creds = await cpa.list_codex_credentials(include_proxy_url=True)
        except Exception:
            return 0
        cred_map = {str(c.get("name")): c for c in creds if c.get("name")}
        handled = 0
        hp = pol.health_probe
        effort = hp.confirmation_effort

        for name in due_names:
            rec = st.accounts[name]
            cred = cred_map.get(name)
            if cred is None:
                continue
            if _account_blocks_auto_protection(cred, rec, pol):
                continue
            self._push_log(
                f"[真静置复核] {name}：临时启用凭证做定向探针（P0/W0 不能杜绝轮询命中，存在短暂承接风险）"
            )
            was_disabled = bool(cred.get("disabled"))
            try:
                if was_disabled and rec.true_idle_disable_applied:
                    await cpa.patch_credential_routing(name, priority=0, weight=0)
                    cred["priority"] = 0
                    cred["weight"] = 0
                    await cpa.patch_credential_disabled(name, False)
                    cred["disabled"] = False
                signals = await self._probe_account_health_bundle(
                    cpa, cred, pol=pol, st=st, effort=effort, mode="full", tag="真静置复核"
                )
                outcome = decide_post_confirmation(signals)
                if outcome == "inconclusive_low_priority":
                    outcome = "true_idle"
                reason = "真静置检查点复核"
                reason_override: str | None = None

                if outcome in ("false_positive_clear", "low_priority"):
                    try:
                        await self._release_true_idle_account(
                            cpa,
                            cred,
                            rec,
                            pol,
                            now_ts,
                            st,
                            message=(
                                "真静置检查点复核通过，已恢复调度"
                                if outcome == "false_positive_clear"
                                else "真静置检查点：仅音频异常，转为低优先"
                            ),
                            restore_routing=True,
                        )
                    except TrueIdleReleaseError as exc:
                        st.last_error = f"checkpoint {name}: {exc}"
                        await self._ensure_true_idle_credential_disabled(cpa, cred, rec, pol)
                        continue
                    reason_override = await self._apply_health_protection_outcome(
                        cpa,
                        cred,
                        rec,
                        st,
                        pol,
                        now_ts,
                        outcome,
                        reason=reason,
                        from_checkpoint=True,
                    )
                elif outcome == "cap_to_low_priority":
                    reason_override = await self._apply_health_protection_outcome(
                        cpa,
                        cred,
                        rec,
                        st,
                        pol,
                        now_ts,
                        outcome,
                        reason=reason,
                        from_checkpoint=True,
                    )
                    if reason_override == "release_failed":
                        await self._ensure_true_idle_credential_disabled(cpa, cred, rec, pol)
                        continue
                elif outcome == "true_idle":
                    rec.health_verdict = "degraded"
                    cont_h = true_idle_continuous_hours(rec, now_ts)
                    capped = checkpoint_outcome_to_action(
                        outcome,
                        continuous_hours=cont_h,
                        max_continuous_hours=hp.true_idle_max_continuous_hours,
                    )
                    if capped == "cap_to_low_priority":
                        reason_override = await self._apply_health_protection_outcome(
                            cpa,
                            cred,
                            rec,
                            st,
                            pol,
                            now_ts,
                            "cap_to_low_priority",
                            reason=reason,
                            from_checkpoint=True,
                        )
                        if reason_override == "release_failed":
                            await self._ensure_true_idle_credential_disabled(cpa, cred, rec, pol)
                            continue
                    else:
                        cap_ts = health_managed_cap_timestamp(rec, hp.true_idle_max_continuous_hours)
                        if cap_ts is not None:
                            rec.true_idle_until = datetime.fromtimestamp(
                                cap_ts, tz=timezone.utc
                            ).isoformat()
                        advance_checkpoint(rec)
                        await self._ensure_true_idle_credential_disabled(cpa, cred, rec, pol)
                await self._reconcile_routing(
                    cpa, cred, rec, pol, now_ts, st, reason_override=reason_override
                )
                handled += 1
            except Exception as exc:
                st.last_error = f"checkpoint {name}: {exc}"
                if was_disabled and rec.true_idle_disable_applied:
                    try:
                        await self._ensure_true_idle_credential_disabled(cpa, cred, rec, pol)
                    except Exception:
                        pass

        await self.store.save_protection_state(st)
        return handled

    def trigger_health_inspection(self, *, cpa_names: list[str] | None = None, mode: str = "full") -> bool:
        if self._health_running or self._lock_health.locked():
            return False

        async def _runner() -> None:
            try:
                await self.run_health_inspection(cpa_names=cpa_names, mode=mode)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass

        self._manual_health_task = asyncio.create_task(_runner(), name="protection-health-manual")
        return True

    async def test_notification(
        self,
        title: str,
        message: str,
        *,
        overrides: NotificationTestRequest | None = None,
    ) -> dict[str, Any]:
        st = self.store.get_protection_state()
        cfg: NotificationConfig = st.policy.notifications.model_copy()
        if overrides is not None:
            if overrides.ntfy_server is not None:
                cfg.ntfy_server = overrides.ntfy_server.strip() or "https://ntfy.sh"
            if overrides.ntfy_topic is not None:
                cfg.ntfy_topic = overrides.ntfy_topic.strip()
            if overrides.ntfy_username is not None:
                cfg.ntfy_username = overrides.ntfy_username.strip()
            if overrides.ntfy_password:
                cfg.ntfy_password = overrides.ntfy_password
            if overrides.bark_url and overrides.bark_url.strip():
                cfg.bark_url = overrides.bark_url.strip()
        if not is_notification_configured(cfg):
            return {"ok": False, "sent": [], "errors": ["未配置 ntfy_topic 或 bark_url"]}
        res = await send_notifications(cfg, title, message, transport=self._notify_transport)
        self._append_event(
            st,
            ProtectionEvent(
                category="notify" if res["ok"] else "error",
                kind="test_notification",
                message=f"测试通知: sent={res['sent']} errors={res['errors']}",
            ),
        )
        await self.store.save_protection_state(st)
        return res

    async def run_health_inspection(
        self,
        *,
        cpa_names: list[str] | None = None,
        mode: str = "full",
    ) -> dict[str, Any]:
        if self._lock_health.locked():
            return self.get_snapshot()

        async with self._lock_health:
            self._health_running = True
            self._current_phase = "loading_credentials"
            self._progress = {
                "total": 0,
                "done": 0,
                "phase_label": "读取 CPA 凭据",
                "current_account": "",
                "started_at": utc_now_iso(),
                "finished_at": None,
                "live_logs": [],
            }
            self._push_log(f"开始深度健康巡检（模式: {mode}）")
            st = self.store.get_protection_state()
            pol = st.policy
            hp = pol.health_probe
            cpa = self._cpa_client_provider()
            errors: list[str] = []
            degraded_notes: list[str] = []
            recovered_notes: list[str] = []
            target_set = set(cpa_names) if cpa_names else None

            try:
                creds = await cpa.list_codex_credentials(include_proxy_url=True)
            except Exception as exc:
                st.last_error = str(exc)
                st.last_health_run_at = utc_now_iso()
                self._append_event(st, ProtectionEvent(category="error", kind="health_error", message=f"读取 CPA 凭据失败: {exc}"))
                await self.store.save_protection_state(st)
                self._health_running = False
                self._current_phase = None
                return self.get_snapshot(state=st)

            try:
                now_ts = self._now()
                probe_clock_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
                scoped: list[dict[str, Any]] = []
                skipped_free = 0
                skipped_cooldown = 0
                skipped_quota = 0

                for c in creds:
                    name = str(c.get("name") or "")
                    email = c.get("email")
                    if not name:
                        continue
                    if target_set is not None and name not in target_set:
                        continue
                    if target_set is None:
                        if hp.include_patterns and not _matches_patterns(name, email, hp.include_patterns):
                            continue
                        if _matches_patterns(name, email, hp.exclude_patterns):
                            continue
                    if c.get("disabled") or c.get("unavailable"):
                        continue
                    if hp.skip_free and _is_free_plan(c.get("plan_type")):
                        self._ensure_record(st, name).health_verdict = "free_skipped"
                        skipped_free += 1
                        continue
                    existing = st.accounts.get(name)
                    if _account_blocks_auto_protection(c, existing, pol):
                        continue
                    if target_set is None and is_account_in_true_idle(existing, now_ts):
                        skipped_cooldown += 1
                        self._push_log(f"[真静置] {name} 中，跳过探针唤醒")
                        continue
                    low_pri_retest = False
                    if target_set is None and is_account_in_cooldown(existing, now_ts):
                        if is_low_priority_retest_due(
                            existing,
                            now_ts=now_ts,
                            interval_hours=hp.low_priority_retest_hours,
                        ):
                            low_pri_retest = True
                        elif pol.cooldown.skip_probes_in_cooldown:
                            skipped_cooldown += 1
                            self._push_log(f"[低优先] {name} 未到约 {hp.low_priority_retest_hours:g}h 复核周期，跳过")
                            continue
                    if target_set is None and is_account_quota_throttled(existing, now_ts):
                        skipped_quota += 1
                        self._push_log(f"[额度休眠] {name} 软刹车中，跳过探针")
                        continue
                    c["_health_confirm_only"] = low_pri_retest
                    scoped.append(c)

                screen_scoped = [c for c in scoped if not c.get("_health_confirm_only")]
                do_audio = mode in ("full", "audio_only") and hp.enable_audio_probe
                do_candy = mode in ("full", "candy_only") and hp.enable_candy_eval
                audio_results: dict[str, str] = {}
                candy_decisions: dict[str, str] = {}
                total_steps = len(scoped) * max(1, (1 if do_audio else 0) + (1 if do_candy else 0))
                self._progress["total"] = total_steps
                self._progress["done"] = 0
                self._push_log(
                    f"目标账号 {len(scoped)} 个（跳过 Free {skipped_free} / 低优先 {skipped_cooldown} / 额度休眠 {skipped_quota}）"
                )

                # Phase 1: Audio probe (low-effort screen)
                if do_audio and screen_scoped:
                    self._current_phase = "audio_probe"
                    self._progress["phase_label"] = "音频探针检测中"
                    sem = asyncio.Semaphore(max(1, hp.audio_probe_concurrency))

                    async def _probe_audio(cred_obj: dict[str, Any]) -> tuple[str, dict[str, Any]]:
                        n_s = str(cred_obj["name"])
                        async with sem:
                            self._progress["current_account"] = n_s
                            res = await probe_credential_audio(cpa, cred_obj, model=hp.model, probe_url=hp.audio_probe_url)
                            self._progress["done"] = int(self._progress["done"]) + 1
                            st_lbl = {"ok": "通过", "unavailable": "拒收无音频", "error": "异常"}.get(res.get("status", ""), res.get("status", ""))
                            self._push_log(f"[音频] {n_s} → {st_lbl}（{res.get('message', '')}）")
                            return n_s, res

                    a_pairs = await asyncio.gather(*(_probe_audio(c) for c in screen_scoped))
                    now_iso = utc_now_iso()
                    for name, res in a_pairs:
                        rec = self._ensure_record(st, name)
                        rec.audio_status = res["status"]
                        rec.audio_http_status = res.get("http_status")
                        rec.audio_message = str(res.get("message") or "")[:240]
                        rec.audio_checked_at = now_iso
                        audio_results[name] = res["status"]
                        if res["status"] == "unavailable":
                            self._append_event(
                                st,
                                ProtectionEvent(
                                    cpa_name=name,
                                    category="health",
                                    kind="audio_unavailable",
                                    message=f"音频探针拒收 ({hp.model}): {rec.audio_message}",
                                ),
                            )
                        elif res["status"] == "ok":
                            self._append_event(
                                st,
                                ProtectionEvent(
                                    cpa_name=name,
                                    category="health",
                                    kind="audio_ok",
                                    message=f"音频探针通过 ({hp.model})",
                                ),
                            )

                # Phase 2: Built-in candy 1+2 eval (low-effort screen)
                if do_candy and screen_scoped:
                    self._current_phase = "candy_eval"
                    self._progress["phase_label"] = "糖果首测 (1x)"
                    try:
                        sem_c = asyncio.Semaphore(max(1, hp.audio_probe_concurrency))

                        async def _run_candy(cred_obj: dict[str, Any], runs: int, *, count_step: bool = False, tag: str = "糖果") -> tuple[str, list[bool] | None]:
                            n_s = str(cred_obj["name"])
                            async with sem_c:
                                self._progress["current_account"] = n_s
                                recs = await self._native_eval.run_candy_sync(
                                    cpa,
                                    cred_obj,
                                    model=hp.model.strip(),
                                    effort=hp.effort.strip(),
                                    runs=runs,
                                    source="health",
                                )
                                if count_step:
                                    self._progress["done"] = int(self._progress["done"]) + 1
                                if len(recs) == runs and all(r.get("status") in ("correct", "wrong") for r in recs):
                                    ans_list = [r["status"] == "correct" for r in recs]
                                    self._push_log(f"[{tag}] {n_s} → {'/'.join('对' if x else '错' for x in ans_list)}")
                                    return n_s, ans_list
                                self._push_log(f"[{tag}] {n_s} → 无有效结论")
                                return n_s, None

                        first_map = dict(await asyncio.gather(*(_run_candy(c, 1, count_step=True, tag="糖果首测") for c in screen_scoped)))
                        groups: dict[int, list[dict[str, Any]]] = {pol.routing.degraded_priority: [], pol.routing.normal_priority: []}
                        now_iso = utc_now_iso()
                        for c in screen_scoped:
                            name = str(c["name"])
                            ans = first_map.get(name)
                            rec = self._ensure_record(st, name)
                            rec.candy_checked_at = probe_clock_iso
                            rec.health_last_probe_at = probe_clock_iso
                            if ans is None:
                                rec.candy_status = "inconclusive"
                                rec.candy_message = "首测无有效结论"
                                candy_decisions[name] = "inconclusive"
                                continue
                            cur_prio = c.get("priority") if c.get("priority") is not None else 0
                            if cur_prio == pol.routing.degraded_priority and ans[0]:
                                groups[pol.routing.normal_priority].append(c)
                            elif cur_prio == pol.routing.normal_priority and not ans[0]:
                                groups[pol.routing.degraded_priority].append(c)
                            else:
                                rec.candy_status = "pass" if ans[0] else "degraded"
                                rec.candy_message = "首测答对" if ans[0] else "首测答错"
                                candy_decisions[name] = rec.candy_status

                        for target_prio in (pol.routing.degraded_priority, pol.routing.normal_priority):
                            grp = groups[target_prio]
                            if not grp:
                                continue
                            want_ok = target_prio == pol.routing.normal_priority
                            if want_ok and hp.candy_recovery_delay_sec > 0:
                                self._current_phase = "candy_recovery_wait"
                                self._progress["phase_label"] = f"恢复复测等待 ({hp.candy_recovery_delay_sec}s)"
                                await self._sleep(float(hp.candy_recovery_delay_sec))
                            self._current_phase = "candy_retest"
                            self._progress["phase_label"] = "糖果复测 (2x)"
                            rep_map = dict(await asyncio.gather(*(_run_candy(c, 2, tag="糖果复测") for c in grp)))
                            now_iso = utc_now_iso()
                            for c in grp:
                                name = str(c["name"])
                                ans = rep_map.get(name)
                                rec = self._ensure_record(st, name)
                                rec.candy_checked_at = now_iso
                                if ans is None:
                                    rec.candy_status = "inconclusive"
                                    rec.candy_message = "复测无有效结论"
                                    candy_decisions[name] = "inconclusive"
                                elif ans == [want_ok, want_ok]:
                                    rec.candy_status = "pass" if want_ok else "degraded"
                                    rec.candy_message = "三次均答对" if want_ok else "三次均答错"
                                    candy_decisions[name] = rec.candy_status
                                    self._append_event(
                                        st,
                                        ProtectionEvent(
                                            cpa_name=name,
                                            category="health",
                                            kind="candy_pass" if want_ok else "candy_degraded",
                                            message=f"糖果 1+2 判定：{rec.candy_message}",
                                        ),
                                    )
                                else:
                                    rec.candy_status = "inconclusive"
                                    rec.candy_message = "三次答题结果不一致"
                                    candy_decisions[name] = "inconclusive"
                    except Exception as exc:
                        errors.append(f"candy: {exc}")

                confirm_queue: list[dict[str, Any]] = [c for c in scoped if c.get("_health_confirm_only")]
                for cred in screen_scoped:
                    name = str(cred["name"])
                    sig = HealthScreenSignals(
                        audio_status=audio_results.get(name),
                        candy_status=candy_decisions.get(name),
                    )
                    if screen_marked_degraded(sig):
                        confirm_queue.append(cred)
                        rec = self._ensure_record(st, name)
                        rec.health_confirmation_pending = True
                        rec.health_verdict = "degraded"

                # Phase 2b: Confirmation retest (medium/high effort + 1+2 candy)
                confirmation_outcomes: dict[str, tuple[str, str | None]] = {}
                if confirm_queue:
                    self._current_phase = "health_confirmation"
                    self._progress["phase_label"] = f"健康复核（{hp.confirmation_effort}）"
                    effort = hp.confirmation_effort
                    for cred in confirm_queue:
                        name = str(cred["name"])
                        self._progress["current_account"] = name
                        self._push_log(f"[复核] {name}：{effort} 档位糖果 1+2 + 音频")
                        try:
                            sig = await self._probe_account_health_bundle(
                                cpa, cred, pol=pol, st=st, effort=effort, mode=mode
                            )
                            outcome = decide_post_confirmation(sig)
                            rs: list[str] = []
                            if sig.audio_status == "unavailable":
                                rs.append("音频拒收")
                            if sig.candy_status == "degraded":
                                rs.append("糖果三次答错")
                            if sig.candy_status == "inconclusive":
                                rs.append("糖果无结论")
                            reason_text = " + ".join(rs) or "健康复核"
                            rec = self._ensure_record(st, name)
                            ro = await self._apply_health_protection_outcome(
                                cpa,
                                cred,
                                rec,
                                st,
                                pol,
                                self._now(),
                                outcome,
                                reason=reason_text,
                            )
                            confirmation_outcomes[name] = (outcome, ro or reason_text)
                        except Exception as exc:
                            errors.append(f"confirm {name}: {exc}")

                # Phase 3: Screen passes + routing reconcile
                self._current_phase = "reconciling_routing"
                self._progress["phase_label"] = "执行统一仲裁与路由同步"
                self._progress["current_account"] = ""
                reconcile_now = self._now()

                for cred in scoped:
                    name = str(cred["name"])
                    if name in confirmation_outcomes:
                        _, reason_text = confirmation_outcomes[name]
                        rec = self._ensure_record(st, name)
                    elif cred in screen_scoped:
                        rec = self._ensure_record(st, name)
                        a_stat = audio_results.get(name)
                        c_stat = candy_decisions.get(name)
                        reason_text: str | None = None
                        if a_stat == "unavailable" or c_stat == "degraded":
                            continue
                        positive_a = a_stat == "ok"
                        positive_c = c_stat == "pass"
                        if (positive_a or positive_c) and a_stat in (None, "ok") and c_stat in (None, "pass"):
                            rec.health_verdict = "healthy"
                            rec.health_managed_cap_reached_at = None
                            if not (rec.cooldown_reason and "529" in rec.cooldown_reason):
                                rec.cooldown_started_at = None
                                rec.cooldown_until = None
                                rec.cooldown_reason = None
                            rs = []
                            if positive_a:
                                rs.append("音频通过")
                            if positive_c:
                                rs.append("糖果通过")
                            reason_text = " + ".join(rs)
                        rec.health_confirmation_pending = False
                    else:
                        reason_text = None
                        rec = self._ensure_record(st, name)

                    try:
                        tr = await self._reconcile_routing(
                            cpa, cred, rec, pol, reconcile_now, st, reason_override=reason_text
                        )
                        if tr:
                            (degraded_notes if tr["is_degrade"] else recovered_notes).append(f"- {tr['line']}")
                            self._push_log(f"[路由] {tr['line']}")
                    except Exception as exc:
                        errors.append(f"patch {name}: {exc}")

                # Phase 4: Notifications
                if is_notification_configured(pol.notifications):
                    if degraded_notes:
                        body = f"健康巡检 · {hp.model}\n\n" + "\n".join(degraded_notes)
                        nres = await send_notifications(pol.notifications, "CPA 巡检：账号降智/音频异常", body, transport=self._notify_transport)
                        if not nres["ok"] and nres["errors"]:
                            errors.append("notify: " + "; ".join(nres["errors"]))
                    if recovered_notes:
                        body = f"健康巡检 · {hp.model}\n\n" + "\n".join(recovered_notes)
                        nres = await send_notifications(pol.notifications, "CPA 巡检：账号恢复正常", body, transport=self._notify_transport)
                        if not nres["ok"] and nres["errors"]:
                            errors.append("notify: " + "; ".join(nres["errors"]))

                st.last_health_run_at = utc_now_iso()
                st.last_health_summary = (
                    f"巡检 {len(scoped)} 号（跳过 Free {skipped_free} / 低优先 {skipped_cooldown} / 额度休眠 {skipped_quota}），"
                    f"降权 {len(degraded_notes)}，恢复 {len(recovered_notes)}"
                )
                st.last_error = "; ".join(errors) if errors else None
                self._append_event(st, ProtectionEvent(category="health", kind="run", message=st.last_health_summary))
                self._progress["phase_label"] = "已完成"
                self._progress["current_account"] = ""
                self._progress["finished_at"] = st.last_health_run_at
                self._progress["done"] = self._progress["total"]
                self._push_log(f"巡检完成：{st.last_health_summary}")
                await self.store.save_protection_state(st)
                if pol.model_routing.enabled:
                    try:
                        await self.reconcile_model_routing(creds=creds)
                        st = self.store.get_protection_state()
                    except Exception as exc:
                        self._push_log(f"[模型分流] 同步失败：{exc}")
                return self.get_snapshot(state=st)
            finally:
                self._health_running = False
                self._current_phase = None
