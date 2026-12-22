"""Pure, deterministic per-model routing, exposure cap, and policy simulation engine."""

from __future__ import annotations

from typing import Any

from .models import (
    ModelRoutingConfig,
    ModelRoutingRule,
    ProtectionAccountRecord,
    ProtectionPolicy,
)

LANE_ORDER = (
    "flagship",
    "standard",
    "fallback",
    "warning_5h",
    "overload_529",
    "quota_brake",
    "cooldown",
    "offline",
)

LANE_LABELS: dict[str, str] = {
    "flagship": "旗舰专池",
    "standard": "常规主力池",
    "fallback": "降级保底池",
    "warning_5h": "5h 预警低优",
    "overload_529": "529 降权",
    "quota_brake": "额度休眠",
    "cooldown": "静置隔离",
    "offline": "需续登 / 禁用",
}


def _dedup_preserve(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in items:
        s = str(raw or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _plan_rank(plan_type: Any) -> float:
    pt = str(plan_type or "").strip().lower()
    if pt == "pro":
        return 100.0
    if pt == "team":
        return 80.0
    if pt == "plus":
        return 50.0
    if pt == "free":
        return 10.0
    return 35.0


def _score_account(
    cred: dict[str, Any],
    rec: ProtectionAccountRecord | None,
    strategy: str,
    proxy_score: float,
    age_days: float | None,
    window_hits: int,
) -> float:
    wk_used = float(rec.weekly_used_pct) if (rec and rec.weekly_used_pct is not None) else 0.0
    fh_used = float(rec.five_hour_used_pct) if (rec and rec.five_hour_used_pct is not None) else 0.0
    wk_rem = max(0.0, 100.0 - wk_used)
    fh_rem = max(0.0, 100.0 - fh_used)
    quota_rem = wk_rem * 0.6 + fh_rem * 0.4
    age_val = float(age_days) if age_days is not None else 0.0
    audio_bonus = 20.0 if (rec and rec.audio_status == "ok") else 0.0
    candy_bonus = 15.0 if (rec and rec.candy_status == "pass") else 0.0
    hit_penalty = float(window_hits) * 18.0
    p_val = float(proxy_score)

    if strategy == "cleanest_proxy":
        return p_val * 1.5 + quota_rem * 0.35 + audio_bonus * 0.3 - hit_penalty
    if strategy == "oldest_first":
        return age_val * 2.0 + p_val * 0.4 + audio_bonus * 0.5 + quota_rem * 0.25 - hit_penalty
    if strategy == "most_quota":
        return quota_rem * 1.4 + p_val * 0.25 + audio_bonus * 0.3 - hit_penalty
    if strategy == "plan_tier":
        return _plan_rank(cred.get("plan_type")) * 1.5 + quota_rem * 0.4 + p_val * 0.3 - hit_penalty
    # default: balanced_health
    age_bonus = min(15.0, max(0.0, age_val * 0.5))
    return p_val + audio_bonus + candy_bonus + quota_rem * 0.3 + age_bonus - hit_penalty


def _format_exposure_label(rule: ModelRoutingRule) -> str:
    if rule.exposure_mode == "all":
        return "全量 100%"
    if rule.exposure_mode == "count":
        return f"前 {rule.exposure_count} 号"
    floor = f" (保底 {rule.min_accounts})" if rule.min_accounts > 0 else ""
    return f"Top {rule.exposure_percent}%{floor}"


def _passes_gates(
    rule: ModelRoutingRule,
    rec: ProtectionAccountRecord | None,
    age_days: float | None,
    proxy_score: float,
    health_blocked_models: set[str],
) -> tuple[bool, str]:
    if rule.model in health_blocked_models:
        return False, f"健康异常已隔离 {rule.model}"
    if rule.require_audio_ok:
        if rec is None or rec.audio_status != "ok":
            st = rec.audio_status if rec and rec.audio_status else "未测"
            return False, f"音频门禁未通过({st})"
    if rule.require_candy_ok:
        if rec is None or rec.candy_status != "pass":
            st = rec.candy_status if rec and rec.candy_status else "未测"
            return False, f"糖果门禁未通过({st})"
    if rule.min_account_age_days > 0:
        if age_days is None or age_days < rule.min_account_age_days:
            cur_age = f"{age_days:.0f}d" if age_days is not None else "未知"
            return False, f"账龄不足({cur_age} < {rule.min_account_age_days}d)"
    if rule.max_weekly_used_pct < 100 and rec is not None and rec.weekly_used_pct is not None:
        if float(rec.weekly_used_pct) >= float(rule.max_weekly_used_pct):
            return False, f"周额度 {float(rec.weekly_used_pct):.0f}% ≥ {rule.max_weekly_used_pct}%"
    if rule.max_five_hour_used_pct < 100 and rec is not None and rec.five_hour_used_pct is not None:
        if float(rec.five_hour_used_pct) >= float(rule.max_five_hour_used_pct):
            return False, f"5h 额度 {float(rec.five_hour_used_pct):.0f}% ≥ {rule.max_five_hour_used_pct}%"
    if rule.min_proxy_cleanliness > 0 and proxy_score < float(rule.min_proxy_cleanliness):
        return False, f"节点纯净度 {proxy_score:.0f} < {rule.min_proxy_cleanliness}"
    return True, ""


def _resolve_target_count(rule: ModelRoutingRule, eligible_count: int) -> int:
    if eligible_count <= 0:
        return 0
    if rule.exposure_mode == "all":
        return eligible_count
    if rule.exposure_mode == "count":
        return min(eligible_count, max(rule.min_accounts, rule.exposure_count))
    pct_target = int(round(eligible_count * (float(rule.exposure_percent) / 100.0)))
    return min(eligible_count, max(rule.min_accounts, pct_target))


def evaluate_pool_routing(
    creds: list[dict[str, Any]],
    records: dict[str, ProtectionAccountRecord],
    policy: ProtectionPolicy,
    now_ts: float,
    *,
    proxy_scores: dict[str, float] | None = None,
    local_created_map: dict[str, str | None] | None = None,
    previous_memberships: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Compute canonical routing lane, priority/weight, and managed excluded_models for every credential."""
    from .protection_engine import (
        compute_account_age_days,
        compute_account_verdict,
        is_account_five_hour_soft_yield,
    )

    p_scores = proxy_scores or {}
    created_map = local_created_map or {}
    prev_mem = previous_memberships or {}
    mr = policy.model_routing
    enabled_rules = [r for r in mr.rules if r.enabled] if mr.enabled else []

    base_decisions: dict[str, Any] = {}
    age_map: dict[str, float | None] = {}
    score_proxy_map: dict[str, float] = {}
    cred_by_name: dict[str, dict[str, Any]] = {}
    account_plans: dict[str, dict[str, Any]] = {}

    for cred in creds:
        name = str(cred.get("name") or "")
        if not name:
            continue
        cred_by_name[name] = cred
        rec = records.get(name)
        dec = compute_account_verdict(cred, rec, policy, now_ts)
        base_decisions[name] = dec
        age_map[name] = compute_account_age_days(cred, created_map.get(name), now_ts)
        # Look up proxy score by credential name, fallback to proxy_url or neutral 60
        raw_ps = p_scores.get(name)
        if raw_ps is None and cred.get("proxy_url"):
            raw_ps = p_scores.get(str(cred.get("proxy_url")))
        score_proxy_map[name] = float(raw_ps) if raw_ps is not None else 60.0

        fh_yield = is_account_five_hour_soft_yield(rec, policy, now_ts)
        if dec.state in ("disabled", "requires_sign_in"):
            lane = "offline"
        elif dec.state == "fast_drain":
            lane = "flagship"
        elif dec.state == "cooldown":
            lane = "cooldown"
        elif dec.state == "quota_brake":
            lane = "quota_brake"
        elif dec.state == "overload_529":
            lane = "overload_529"
        elif dec.state == "health_degraded":
            lane = "cooldown" if policy.health_probe.degrade_action == "full_isolate" else "fallback"
        elif dec.state == "locked":
            lane = "standard"
        elif fh_yield:
            lane = "warning_5h"
        else:
            lane = "flagship" if not enabled_rules else "standard"

        account_plans[name] = {
            "cpa_name": name,
            "email": cred.get("email") or name,
            "lane": lane,
            "lane_label": LANE_LABELS[lane],
            "base_state": dec.state,
            "controllable": dec.controllable,
            "reason": dec.reason,
            "target_priority": dec.target_priority,
            "target_weight": dec.target_weight,
            "managed_excluded_models": _dedup_preserve(list(dec.managed_excluded_models or [])),
            "selected_rules": [],
            "blocked_rules": [],
            "gate_reasons": [],
            "score": None,
            "is_sticky": False,
        }

    # Candidate pool for per-model rules: controllable accounts not offline/cooldown/quota_brake
    rule_summaries: list[dict[str, Any]] = []
    new_memberships: dict[str, list[str]] = {}
    first_rule_selected: set[str] = set()

    if enabled_rules:
        for rule_idx, rule in enumerate(enabled_rules):
            prev_cohort = set(prev_mem.get(rule.id, []))
            eligible_rows: list[tuple[float, bool, str]] = []
            rejected_names: list[tuple[str, str]] = []

            for name, plan in account_plans.items():
                if not plan["controllable"]:
                    continue
                if plan["base_state"] == "fast_drain":
                    continue
                if plan["lane"] in ("offline", "cooldown", "quota_brake"):
                    continue
                rec = records.get(name)
                dec = base_decisions[name]
                health_blocked = set(dec.managed_excluded_models or [])
                ok, fail_reason = _passes_gates(
                    rule, rec, age_map.get(name), score_proxy_map.get(name, 60.0), health_blocked
                )
                if not ok:
                    rejected_names.append((name, fail_reason))
                    continue

                base_score = _score_account(
                    cred_by_name[name],
                    rec,
                    rule.selection_strategy,
                    score_proxy_map.get(name, 60.0),
                    age_map.get(name),
                    dec.window_529_hits,
                )
                is_sticky = name in prev_cohort
                eff_score = base_score + (mr.sticky_hysteresis_bonus if is_sticky else 0.0)
                eligible_rows.append((eff_score, is_sticky, name))

            eligible_rows.sort(key=lambda item: (-item[0], item[2]))
            target_k = _resolve_target_count(rule, len(eligible_rows))
            selected_rows = eligible_rows[:target_k]
            overflow_rows = eligible_rows[target_k:]
            selected_names = [row[2] for row in selected_rows]
            selected_set = set(selected_names)
            new_memberships[rule.id] = selected_names

            # Apply selected effects
            for eff_score, is_sticky, name in selected_rows:
                plan = account_plans[name]
                plan["selected_rules"].append(rule.model)
                if rule_idx == 0:
                    plan["score"] = round(eff_score, 1)
                    plan["is_sticky"] = is_sticky
                    first_rule_selected.add(name)
                    if plan["lane"] == "standard":
                        plan["lane"] = "flagship"
                        plan["lane_label"] = LANE_LABELS["flagship"]
                        sticky_tag = " · 粘性保留" if is_sticky else ""
                        plan["reason"] = f"入选 {rule.model} {_format_exposure_label(rule)}{sticky_tag}"
                if rule.isolation_mode == "dedicated_exclusive":
                    blocks = [m for m in rule.exclusive_block_models if m != rule.model]
                    if blocks:
                        plan["managed_excluded_models"] = _dedup_preserve(
                            plan["managed_excluded_models"] + blocks
                        )
                        if rule_idx == 0:
                            plan["reason"] += f" · 专号屏蔽 {len(blocks)} 个轻量模型"
                if rule.tier_priority is not None and plan["target_priority"] is not None:
                    if plan["lane"] in ("warning_5h", "overload_529"):
                        plan["target_priority"] = min(plan["target_priority"], rule.tier_priority)
                    else:
                        plan["target_priority"] = rule.tier_priority
                if rule.tier_weight is not None and plan["target_weight"] is not None:
                    if plan["lane"] in ("warning_5h", "overload_529"):
                        plan["target_weight"] = min(plan["target_weight"], rule.tier_weight)
                    else:
                        plan["target_weight"] = rule.tier_weight

            # Apply overflow (eligible but outside Top X% / count cap)
            for eff_score, _is_sticky, name in overflow_rows:
                plan = account_plans[name]
                plan["blocked_rules"].append(rule.model)
                plan["managed_excluded_models"] = _dedup_preserve(
                    plan["managed_excluded_models"] + [rule.model]
                )
                if rule_idx == 0:
                    plan["score"] = round(eff_score, 1)
                    plan["gate_reasons"].append(f"超出 {rule.model} 配额({_format_exposure_label(rule)})")
                    if plan["lane"] == "standard":
                        plan["reason"] = f"超出 {rule.model} 名额，转常规主力池"

            # Apply gate-rejected accounts
            for name, fail_reason in rejected_names:
                plan = account_plans[name]
                plan["blocked_rules"].append(rule.model)
                plan["managed_excluded_models"] = _dedup_preserve(
                    plan["managed_excluded_models"] + [rule.model]
                )
                plan["gate_reasons"].append(f"{rule.model}: {fail_reason}")
                if rule_idx == 0 and plan["lane"] == "standard":
                    plan["lane"] = "fallback"
                    plan["lane_label"] = LANE_LABELS["fallback"]
                    plan["reason"] = f"{fail_reason} → 已屏蔽 {rule.model}，保底服务其余模型"

            rule_summaries.append(
                {
                    "id": rule.id,
                    "model": rule.model,
                    "enabled": rule.enabled,
                    "exposure_mode": rule.exposure_mode,
                    "exposure_label": _format_exposure_label(rule),
                    "isolation_mode": rule.isolation_mode,
                    "selection_strategy": rule.selection_strategy,
                    "eligible_count": len(eligible_rows),
                    "selected_count": len(selected_set),
                    "blocked_count": len(overflow_rows) + len(rejected_names),
                    "selected_accounts": selected_names,
                }
            )

    lane_counts: dict[str, int] = {lane: 0 for lane in LANE_ORDER}
    lane_accounts: dict[str, list[str]] = {lane: [] for lane in LANE_ORDER}
    for name, plan in account_plans.items():
        lane = plan["lane"]
        lane_counts[lane] = lane_counts.get(lane, 0) + 1
        lane_accounts.setdefault(lane, []).append(name)

    return {
        "accounts": account_plans,
        "lane_counts": {"total": len(account_plans), **lane_counts},
        "lane_accounts": lane_accounts,
        "rule_summaries": rule_summaries,
        "new_memberships": new_memberships,
        "model_routing_enabled": bool(enabled_rules),
        "primary_rule": rule_summaries[0] if rule_summaries else None,
        "lane_labels": LANE_LABELS,
    }


def simulate_policy_diff(
    creds: list[dict[str, Any]],
    records: dict[str, ProtectionAccountRecord],
    current_policy: ProtectionPolicy,
    draft_policy: ProtectionPolicy,
    now_ts: float,
    *,
    proxy_scores: dict[str, float] | None = None,
    local_created_map: dict[str, str | None] | None = None,
    previous_memberships: dict[str, list[str]] | None = None,
) -> dict[str, Any]:
    """Read-only comparison between current active policy and an unsaved draft policy."""
    before = evaluate_pool_routing(
        creds,
        records,
        current_policy,
        now_ts,
        proxy_scores=proxy_scores,
        local_created_map=local_created_map,
        previous_memberships=previous_memberships,
    )
    after = evaluate_pool_routing(
        creds,
        records,
        draft_policy,
        now_ts,
        proxy_scores=proxy_scores,
        local_created_map=local_created_map,
        previous_memberships=previous_memberships,
    )

    deltas: dict[str, dict[str, int]] = {}
    for lane in LANE_ORDER:
        b = int(before["lane_counts"].get(lane, 0))
        a = int(after["lane_counts"].get(lane, 0))
        deltas[lane] = {"before": b, "after": a, "delta": a - b}

    migrations: list[dict[str, Any]] = []
    for name, a_plan in after["accounts"].items():
        b_plan = before["accounts"].get(name)
        if not b_plan:
            continue
        lane_changed = b_plan["lane"] != a_plan["lane"]
        excl_changed = b_plan["managed_excluded_models"] != a_plan["managed_excluded_models"]
        prio_changed = b_plan["target_priority"] != a_plan["target_priority"]
        weight_changed = b_plan["target_weight"] != a_plan["target_weight"]
        if lane_changed or excl_changed or prio_changed or weight_changed:
            migrations.append(
                {
                    "cpa_name": name,
                    "email": a_plan["email"],
                    "from_lane": b_plan["lane"],
                    "from_lane_label": b_plan["lane_label"],
                    "to_lane": a_plan["lane"],
                    "to_lane_label": a_plan["lane_label"],
                    "from_priority": b_plan["target_priority"],
                    "to_priority": a_plan["target_priority"],
                    "from_weight": b_plan["target_weight"],
                    "to_weight": a_plan["target_weight"],
                    "from_excluded": b_plan["managed_excluded_models"],
                    "to_excluded": a_plan["managed_excluded_models"],
                    "reason": a_plan["reason"],
                }
            )

    migrations.sort(key=lambda m: (0 if m["from_lane"] != m["to_lane"] else 1, m["cpa_name"]))
    return {
        "before": before,
        "after": after,
        "deltas": deltas,
        "migrations": migrations,
        "changed_count": len(migrations),
        "lane_labels": LANE_LABELS,
    }


import re


def _is_model_6_1_plus(model_id: str) -> bool:
    """Return True for gpt-6.1+ models (or non-legacy gpt-4/gpt-5/o-series models)."""
    m = (model_id or "").strip().lower()
    if not m:
        return False
    match = re.match(r"^gpt-(\d+)(?:\.(\d+))?", m)
    if match:
        major = int(match.group(1))
        minor = int(match.group(2) or 0)
        return (major > 6) or (major == 6 and minor >= 1)
    if re.match(r"^o[134](?:-|$)", m):
        return False
    return True


def build_model_routing_template(
    template_name: str,
    available_models: list[str] | None = None,
) -> ModelRoutingConfig:
    """Return a ready-to-preview ModelRoutingConfig preset (6.1+ models only) without saving to disk."""
    defaults_61 = [
        "gpt-6.3-astra",
        "gpt-6.2",
        "gpt-6.1",
        "gpt-6.1-mini",
    ]
    raw_models = [str(m).strip() for m in (available_models or []) if str(m).strip()]
    eligible_61 = [m for m in raw_models if _is_model_6_1_plus(m)]
    models = eligible_61 if eligible_61 else defaults_61
    # Ensure curated 6.1+ fallback entries exist when runtime only reports 1 model
    for d in defaults_61:
        if d not in models:
            models.append(d)

    flagship = "gpt-6.3-astra" if "gpt-6.3-astra" in models else models[0]
    light_models = [m for m in ("gpt-6.2", "gpt-6.1", "gpt-6.1-mini") if m != flagship]
    if not light_models:
        light_models = [m for m in models if m != flagship][:3]

    key = (template_name or "").strip().lower()
    if key == "flagship_30_exclusive":
        return ModelRoutingConfig(
            enabled=True,
            sticky_hysteresis_bonus=15.0,
            rules=[
                ModelRoutingRule(
                    id="mr_flagship_30",
                    model=flagship,
                    enabled=True,
                    exposure_mode="percent",
                    exposure_percent=30,
                    min_accounts=2,
                    selection_strategy="balanced_health",
                    isolation_mode="dedicated_exclusive",
                    exclusive_block_models=light_models,
                    require_audio_ok=True,
                    require_candy_ok=False,
                    min_account_age_days=0,
                    max_weekly_used_pct=80,
                    max_five_hour_used_pct=70,
                    min_proxy_cleanliness=0,
                    tier_priority=100,
                    tier_weight=10,
                )
            ],
        )
    if key == "balanced_shared":
        return ModelRoutingConfig(
            enabled=True,
            sticky_hysteresis_bonus=12.0,
            rules=[
                ModelRoutingRule(
                    id="mr_balanced_all",
                    model=flagship,
                    enabled=True,
                    exposure_mode="all",
                    exposure_percent=100,
                    min_accounts=0,
                    selection_strategy="balanced_health",
                    isolation_mode="shared_spillover",
                    exclusive_block_models=[],
                    require_audio_ok=True,
                    require_candy_ok=False,
                    min_account_age_days=0,
                    max_weekly_used_pct=85,
                    max_five_hour_used_pct=75,
                    min_proxy_cleanliness=0,
                )
            ],
        )
    if key == "age_tiered":
        second = (
            "gpt-6.2"
            if "gpt-6.2" in models and "gpt-6.2" != flagship
            else ("gpt-6.1" if "gpt-6.1" in models and "gpt-6.1" != flagship else light_models[0])
        )
        return ModelRoutingConfig(
            enabled=True,
            sticky_hysteresis_bonus=18.0,
            rules=[
                ModelRoutingRule(
                    id="mr_age_flagship",
                    model=flagship,
                    enabled=True,
                    exposure_mode="percent",
                    exposure_percent=40,
                    min_accounts=2,
                    selection_strategy="oldest_first",
                    isolation_mode="dedicated_exclusive",
                    exclusive_block_models=light_models,
                    require_audio_ok=True,
                    require_candy_ok=False,
                    min_account_age_days=14,
                    max_weekly_used_pct=85,
                    max_five_hour_used_pct=75,
                    min_proxy_cleanliness=0,
                    tier_priority=100,
                    tier_weight=10,
                ),
                ModelRoutingRule(
                    id="mr_age_standard",
                    model=second,
                    enabled=True,
                    exposure_mode="all",
                    exposure_percent=100,
                    min_accounts=0,
                    selection_strategy="most_quota",
                    isolation_mode="shared_spillover",
                    exclusive_block_models=[],
                    require_audio_ok=False,
                    require_candy_ok=False,
                    min_account_age_days=7,
                    max_weekly_used_pct=92,
                    max_five_hour_used_pct=85,
                    min_proxy_cleanliness=0,
                ),
            ],
        )
    raise ValueError(f"Unknown model routing template: {template_name}")
