"""Merged account list projection for GET /api/accounts."""

from __future__ import annotations

import time
from typing import Any, Callable

from .identity import summarize_identity
from .protection_engine import (
    apply_account_display_overrides,
    is_account_in_cooldown,
    is_account_in_true_idle,
    is_account_quota_throttled,
)
from .proxies import normalize_proxy_url_key


def build_merged_accounts_payload(
    *,
    cfg: Any,
    proxies: list[Any],
    proxy_by_id: dict[str, Any],
    proxy_by_url_key: dict[str, Any],
    local_accounts: list[Any],
    local_by_cpa: dict[str, Any],
    vault_entries: list[Any],
    vault_emails: set[str],
    cpa_creds: list[dict[str, Any]],
    cpa_error: str | None,
    p_state: Any,
    verdict_map: dict[str, dict[str, Any]],
    live_work_map: dict[str, Any],
    live_work_summary: dict[str, Any],
    routing_flow: dict[str, Any],
    flow_accounts: dict[str, Any],
    protected_name: str | None,
    auto_pruned_count: int,
    tag_map: dict[str, list[str]] | None,
    pending_manual_by_cpa: dict[str, dict[str, Any]] | None,
    get_identity: Callable[[str], dict[str, Any] | None],
    redact_url: Callable[[str | None], str | None],
    now_ts: float | None = None,
) -> dict[str, Any]:
    now_ts = now_ts if now_ts is not None else time.time()
    tag_map = tag_map or {}
    pending_manual_by_cpa = pending_manual_by_cpa or {}
    merged: list[dict[str, Any]] = []
    seen_cpa_names: set[str] = set()

    for cred in cpa_creds:
        cpa_name = cred["name"]
        seen_cpa_names.add(cpa_name)
        rec = local_by_cpa.get(cpa_name)
        bound_proxy = proxy_by_id.get(rec.proxy_id) if (rec and rec.proxy_id) else None
        cpa_proxy_url = cred.get("proxy_url")
        cpa_proxy_key = normalize_proxy_url_key(cpa_proxy_url)

        drift = False
        matched_proxy = None
        if bound_proxy is not None:
            expected_key = normalize_proxy_url_key(bound_proxy.build_url(redact=False))
            drift = expected_key != cpa_proxy_key
        elif cpa_proxy_key and cpa_proxy_key in proxy_by_url_key:
            matched_proxy = proxy_by_url_key[cpa_proxy_key]

        identity_summary = None
        if rec is not None:
            identity_summary = summarize_identity(get_identity(rec.account_key))
        vm = verdict_map.get(cpa_name, {})
        email_val = cred.get("email") or (rec.email if rec else None)
        lw = live_work_map.get(cpa_name) or {
            "is_working": False,
            "active_sessions": 0,
            "recent_10m_requests": 0,
            "active_model": None,
            "last_seen_seconds_ago": None,
            "sessions": [],
        }
        rf_plan = flow_accounts.get(cpa_name) or {}
        cq = cred.get("cpa_quota") or {}
        cpa_quota_blocked = bool(cred.get("quota_blocked") or cq.get("quota_blocked"))
        eff_fh_used = vm.get("five_hour_used_pct")
        eff_fh_reset = vm.get("five_hour_reset_at")
        if cq.get("five_hour_used_pct") is not None and (
            eff_fh_used is None
            or cq.get("has_signal")
            or cpa_quota_blocked
            or float(cq["five_hour_used_pct"]) >= 100.0
        ):
            eff_fh_used = cq["five_hour_used_pct"]
            if cq.get("five_hour_reset_at"):
                eff_fh_reset = cq["five_hour_reset_at"]
        eff_wk_used = vm.get("weekly_used_pct")
        eff_wk_reset = vm.get("weekly_reset_at")
        if cq.get("weekly_used_pct") is not None and (
            eff_wk_used is None or cq.get("has_signal")
        ):
            eff_wk_used = cq["weekly_used_pct"]
            if cq.get("weekly_reset_at"):
                eff_wk_reset = cq["weekly_reset_at"]

        eff_prot_state = vm.get("protection_state", "healthy")
        eff_prot_label = vm.get("protection_label", "健康就绪")
        eff_prot_reason = vm.get("protection_reason", "")
        eff_quota_throttled = bool(vm.get("quota_throttled", False))
        if cpa_quota_blocked and eff_prot_state == "healthy":
            eff_prot_state = "quota_brake"
            eff_prot_label = "5h 耗尽"
            eff_prot_reason = "CPA 实时标记 quota_blocked / credential_quota"
            eff_quota_throttled = True

        row = {
                "cpa_name": cpa_name,
                "auth_index": cred.get("auth_index"),
                "email": email_val,
                "has_vault": bool(email_val and email_val.strip().lower() in vault_emails),
                "account_id": cred.get("account_id") or (rec.account_id if rec else None),
                "plan_type": cred.get("plan_type"),
                "created_at": cred.get("created_at") or (rec.created_at if rec else None),
                "age_days": vm.get("age_days"),
                "is_new_account": vm.get("is_new_account", True),
                "protection_state": eff_prot_state,
                "protection_label": eff_prot_label,
                "protection_reason": eff_prot_reason,
                "routing_lane": rf_plan.get("lane", "standard"),
                "routing_lane_label": rf_plan.get("lane_label", "常规主力池"),
                "routing_lane_reason": rf_plan.get("reason", ""),
                "live_work": lw,
                "cpa_status": cred.get("status"),
                "cpa_status_message": cred.get("status_message"),
                "cpa_priority": cred.get("priority") if cred.get("priority") is not None else 0,
                "cpa_weight": cred.get("weight") if cred.get("weight") is not None else 1,
                "cpa_websockets": cred.get("websockets"),
                "excluded_models": cred.get("excluded_models") or [],
                "isolated_models": vm.get("isolated_models") or [],
                "hits_529_window": vm.get("hits_529_window", 0),
                "hits_529_24h": vm.get("hits_529_24h", 0),
                "last_529_at": vm.get("last_529_at"),
                "routing_locked": vm.get("routing_locked", False),
                "fast_drain": bool(vm.get("fast_drain", False)),
                "dot_enabled": bool(vm.get("dot_enabled", False)),
                "audio_status": vm.get("audio_status"),
                "audio_http_status": vm.get("audio_http_status"),
                "audio_message": vm.get("audio_message"),
                "audio_checked_at": vm.get("audio_checked_at"),
                "candy_status": vm.get("candy_status"),
                "candy_message": vm.get("candy_message"),
                "candy_checked_at": vm.get("candy_checked_at"),
                "auth_status": vm.get("auth_status"),
                "auth_message": vm.get("auth_message"),
                "auth_checked_at": vm.get("auth_checked_at"),
                "in_cooldown": vm.get("in_cooldown", False),
                "cooldown_until": vm.get("cooldown_until"),
                "cooldown_reason": vm.get("cooldown_reason"),
                "in_true_idle": vm.get("in_true_idle", False),
                "true_idle_until": vm.get("true_idle_until"),
                "true_idle_reason": vm.get("true_idle_reason"),
                "true_idle_disable_applied": vm.get("true_idle_disable_applied", False),
                "true_idle_request_baseline": vm.get("true_idle_request_baseline"),
                "true_idle_health_managed": bool(vm.get("true_idle_health_managed", False)),
                "true_idle_next_checkpoint_at": vm.get("true_idle_next_checkpoint_at"),
                "last_seen_request_total": vm.get("last_seen_request_total"),
                "five_hour_used_pct": eff_fh_used,
                "five_hour_reset_at": eff_fh_reset,
                "weekly_used_pct": eff_wk_used,
                "weekly_reset_at": eff_wk_reset,
                "quota_updated_at": vm.get("quota_updated_at"),
                "quota_blocked": cpa_quota_blocked,
                "quota_throttled": eff_quota_throttled,
                "quota_throttle_reason": vm.get("quota_throttle_reason") or ("CPA 标记额度耗尽" if cpa_quota_blocked else None),
                "health_verdict": vm.get("health_verdict", "unknown"),
                "disabled": cred.get("disabled", False),
                "unavailable": cred.get("unavailable", False),
                "requires_sign_in": bool(
                    cred.get("requires_sign_in", False) or vm.get("auth_status") == "requires_sign_in"
                ),
                "access_token_expires_at": cred.get("access_token_expires_at"),
                "last_refresh": cred.get("last_refresh"),
                "siwc_bind_supported": cred.get("siwc_bind_supported"),
                "siwc_bound": cred.get("siwc_bound"),
                "siwc_status": cred.get("siwc_status"),
                "use_siwc": cred.get("use_siwc"),
                "cpa_proxy_url_redacted": redact_url(cpa_proxy_url),
                "isolated": rec is not None,
                "account_key": rec.account_key if rec else None,
                "proxy_id": rec.proxy_id if rec else None,
                "proxy_label": bound_proxy.label if bound_proxy else (matched_proxy.label if not rec and matched_proxy else None),
                "proxy_drift": drift,
                "identity": identity_summary,
                "last_login_at": rec.last_login_at if rec else None,
                "last_identity_check": rec.last_identity_check.model_dump(mode="json") if (rec and rec.last_identity_check) else None,
                "missing_in_cpa": False,
            }
        apply_account_display_overrides(row, lw)
        row["user_tags"] = tag_map.get(cpa_name, [])
        row["manual_eval_pending"] = pending_manual_by_cpa.get(cpa_name, {})
        merged.append(row)

    for rec in local_accounts:
        if rec.cpa_name in seen_cpa_names:
            continue
        bound_proxy = proxy_by_id.get(rec.proxy_id) if rec.proxy_id else None
        prec = p_state.accounts.get(rec.cpa_name)
        in_cd = is_account_in_cooldown(prec, now_ts)
        q_thr = is_account_quota_throttled(prec, now_ts)
        merged.append(
            {
                "cpa_name": rec.cpa_name,
                "auth_index": None,
                "email": rec.email,
                "has_vault": bool(rec.email and rec.email.strip().lower() in vault_emails),
                "account_id": rec.account_id,
                "plan_type": None,
                "protection_state": "cooldown" if in_cd else ("quota_brake" if q_thr else "disabled"),
                "protection_label": "低优先" if in_cd else ("额度休眠" if q_thr else "已移除"),
                "protection_reason": "CPA 中已移除凭证",
                "cpa_status": "missing_in_cpa" if not cpa_error else "unknown",
                "cpa_status_message": None,
                "cpa_priority": 0,
                "cpa_weight": 1,
                "cpa_websockets": None,
                "hits_529_window": 0,
                "hits_529_24h": 0,
                "last_529_at": prec.last_529_at if prec else None,
                "routing_locked": rec.cpa_name in set(p_state.policy.routing.locked_accounts),
                "fast_drain": bool(prec.fast_drain) if prec else False,
                "dot_enabled": bool(prec.dot_enabled) if prec else False,
                "audio_status": prec.audio_status if prec else None,
                "audio_http_status": prec.audio_http_status if prec else None,
                "audio_message": prec.audio_message if prec else None,
                "audio_checked_at": prec.audio_checked_at if prec else None,
                "candy_status": prec.candy_status if prec else None,
                "candy_message": prec.candy_message if prec else None,
                "candy_checked_at": prec.candy_checked_at if prec else None,
                "health_verdict": prec.health_verdict if prec else "unknown",
                "disabled": False,
                "unavailable": False,
                "requires_sign_in": False,
                "access_token_expires_at": None,
                "last_refresh": None,
                "cpa_proxy_url_redacted": None,
                "isolated": True,
                "account_key": rec.account_key,
                "proxy_id": rec.proxy_id,
                "proxy_label": bound_proxy.label if bound_proxy else None,
                "proxy_drift": False,
                "identity": summarize_identity(get_identity(rec.account_key)),
                "last_login_at": rec.last_login_at,
                "last_identity_check": rec.last_identity_check.model_dump(mode="json") if rec.last_identity_check else None,
                "missing_in_cpa": not bool(cpa_error),
                "created_at": rec.created_at,
                "age_days": None,
                "is_new_account": False,
                "in_cooldown": in_cd,
                "cooldown_until": prec.cooldown_until if (prec and in_cd) else None,
                "cooldown_reason": prec.cooldown_reason if (prec and in_cd) else None,
                "five_hour_used_pct": prec.five_hour_used_pct if prec else None,
                "five_hour_reset_at": prec.five_hour_reset_at if prec else None,
                "weekly_used_pct": prec.weekly_used_pct if prec else None,
                "weekly_reset_at": prec.weekly_reset_at if prec else None,
                "quota_updated_at": prec.quota_updated_at if prec else None,
                "quota_throttled": q_thr,
                "quota_throttle_reason": prec.quota_throttle_reason if (prec and q_thr) else None,
                "routing_lane": "cooldown" if in_cd else ("quota_brake" if q_thr else "offline"),
                "routing_lane_label": "低优先" if in_cd else ("额度休眠" if q_thr else "已移除"),
                "routing_lane_reason": "CPA 中已移除凭证",
                "live_work": {
                    "is_working": False,
                    "active_sessions": 0,
                    "recent_10m_requests": 0,
                    "active_model": None,
                    "last_seen_seconds_ago": None,
                    "sessions": [],
                },
            }
        )

    # Identify vault entries that have NOT yet been logged in / bound to CPA and pin them to the top
    known_emails_lower: set[str] = set()
    known_names_lower: list[str] = []
    for a in merged:
        if a.get("email"):
            known_emails_lower.add(str(a["email"]).strip().lower())
        if a.get("cpa_name"):
            known_names_lower.append(str(a["cpa_name"]).strip().lower())

    pending_vault_rows: list[dict[str, Any]] = []
    for ve in vault_entries:
        em_low = ve.email.strip().lower()
        if not em_low:
            continue
        if em_low in known_emails_lower or any(em_low in n for n in known_names_lower):
            continue
        pending_vault_rows.append(
            {
                "cpa_name": "",
                "auth_index": None,
                "email": ve.email,
                "has_vault": True,
                "vault_only": True,
                "account_id": None,
                "plan_type": None,
                "cpa_status": "pending_login",
                "cpa_status_message": None,
                "cpa_priority": 0,
                "cpa_weight": 0,
                "cpa_websockets": None,
                "hits_529_window": 0,
                "hits_529_24h": 0,
                "last_529_at": None,
                "routing_locked": False,
                "fast_drain": False,
                "dot_enabled": False,
                "audio_status": None,
                "audio_http_status": None,
                "audio_message": None,
                "audio_checked_at": None,
                "candy_status": None,
                "candy_message": None,
                "candy_checked_at": None,
                "health_verdict": "unknown",
                "disabled": False,
                "unavailable": False,
                "requires_sign_in": False,
                "access_token_expires_at": None,
                "last_refresh": None,
                "cpa_proxy_url_redacted": None,
                "isolated": False,
                "account_key": None,
                "proxy_id": None,
                "proxy_label": None,
                "proxy_drift": False,
                "identity": None,
                "last_login_at": None,
                "last_identity_check": None,
                "missing_in_cpa": False,
                "created_at": None,
                "age_days": None,
                "is_new_account": False,
                "in_cooldown": False,
                "cooldown_until": None,
                "cooldown_reason": None,
                "five_hour_used_pct": None,
                "five_hour_reset_at": None,
                "weekly_used_pct": None,
                "weekly_reset_at": None,
                "quota_updated_at": None,
                "quota_throttled": False,
                "quota_throttle_reason": None,
                "routing_lane": "offline",
                "routing_lane_label": "待首登",
                "routing_lane_reason": "",
                "live_work": {
                    "is_working": False,
                    "active_sessions": 0,
                    "recent_10m_requests": 0,
                    "active_model": None,
                    "last_seen_seconds_ago": None,
                    "sessions": [],
                },
            }
        )

    def _account_sort_tier(row: dict[str, Any]) -> int:
        if row.get("vault_only"):
            return 0
        if row.get("requires_sign_in"):
            return 1
        cpa_st = str(row.get("cpa_status") or "").strip().lower()
        id_info = row.get("identity") or {}
        chk = row.get("last_identity_check") or {}
        is_other_abnormal = bool(
            row.get("unavailable")
            or row.get("missing_in_cpa")
            or row.get("proxy_drift")
            or row.get("audio_status") == "unavailable"
            or row.get("candy_status") == "degraded"
            or row.get("health_verdict") == "degraded"
            or (row.get("hits_529_window") or 0) > 0
            or id_info.get("os_renderer_mismatch")
            or chk.get("status") in ("fail", "error")
            or (cpa_st and cpa_st not in ("active", "disabled", "pending_login"))
        )
        if is_other_abnormal:
            return 2
        if row.get("disabled"):
            return 4
        return 3

    all_rows = sorted(pending_vault_rows + merged, key=_account_sort_tier)


    return {
        "accounts": all_rows,
        "cpa_error": cpa_error,
        "live_work_summary": live_work_summary,
        "routing_flow": routing_flow,
        "stats": {
            "total": len(merged),
            "pending_vault": len(pending_vault_rows),
            "isolated": sum(1 for a in merged if a["isolated"]),
            "drift": sum(1 for a in merged if a["proxy_drift"]),
            "requires_sign_in": sum(1 for a in merged if a["requires_sign_in"]),
            "degraded_529": sum(1 for a in merged if a["hits_529_window"] > 0),
            "health_degraded": sum(1 for a in merged if a.get("health_verdict") == "degraded" or a.get("audio_status") == "unavailable"),
            "missing_in_cpa": sum(1 for a in merged if a["missing_in_cpa"]),
            "ws_missing": sum(1 for a in merged if not a["missing_in_cpa"] and a.get("cpa_websockets") is not True),
            "in_cooldown": sum(1 for a in merged if a.get("in_cooldown")),
            "in_true_idle": sum(1 for a in merged if a.get("in_true_idle")),
            "quota_throttled": sum(1 for a in merged if a.get("quota_throttled")),
            "fast_drain": sum(1 for a in merged if a.get("fast_drain")),
            "dot_enabled": sum(1 for a in merged if a.get("dot_enabled")),
            "working": live_work_summary["working_accounts"],
            "auto_pruned": auto_pruned_count,
        },
    }
