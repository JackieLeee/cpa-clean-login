"""5-dimension clean node scoring engine and permanent per-proxy account ledger.

Scoring weights (100 pts total before penalties):
  - Degradation / risk rate: 30 pts (recent 7d degrade incurs extra -6)
  - IP purity check:         25 pts (unscored -> 14 pts neutral)
  - Historical account cnt:  20 pts (0->20, 1->17, 2->13, 3->9, 4->5, 5->2, >=6->0)
  - Continuous online days:  15 pts (blended 60% avg + 40% max healthy tenure)
  - Latency & reachability:  10 pts (<=300ms->10, linear decay to 1.0 >1500ms)

Hard gates / penalties:
  - Unreachable / OpenAI failed -> capped at 20.0, recommended=False
  - Same exit_ip already occupied by an active account -> -25.0 penalty
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any, Literal

from .models import (
    AccountRecord,
    ProtectionState,
    ProxyAccountHistoryEntry,
    ProxyCleanlinessBreakdown,
    ProxyCleanlinessScore,
    ProxyEntry,
)
from .protection_engine import parse_iso_ts

_SEVEN_DAYS_SEC = 7.0 * 86400.0
_HISTORY_COUNT_POINTS = {0: 20.0, 1: 17.0, 2: 13.0, 3: 9.0, 4: 5.0, 5: 2.0}


def _to_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _grade_for_score(total: float) -> Literal["S", "A", "B", "C", "D"]:
    if total >= 88.0:
        return "S"
    if total >= 75.0:
        return "A"
    if total >= 60.0:
        return "B"
    if total >= 45.0:
        return "C"
    return "D"


def _compute_latency_score(proxy: ProxyEntry) -> tuple[float, bool]:
    """Return (score_0_to_10, reachable)."""
    probe = proxy.last_probe
    if probe is None:
        return 5.0, True
    if not probe.ok or probe.openai_ok is False:
        return 0.0, False
    ms = probe.latency_ms
    if ms is None:
        return 5.0, True
    if ms <= 300:
        return 10.0, True
    if ms <= 600:
        return 10.0 - ((ms - 300.0) / 300.0) * 2.0, True
    if ms <= 1000:
        return 8.0 - ((ms - 600.0) / 400.0) * 2.0, True
    if ms <= 1500:
        return 6.0 - ((ms - 1000.0) / 500.0) * 2.5, True
    return 1.0, True


def _compute_stability_score(entries: list[ProxyAccountHistoryEntry], degraded_count: int) -> tuple[float, float | None, float | None]:
    if not entries:
        return 9.0, None, None
    days_list = [max(0.0, float(e.max_continuous_days)) for e in entries]
    avg_days = sum(days_list) / len(days_list)
    max_days = max(days_list)
    eff = 0.6 * avg_days + 0.4 * max_days
    has_short_inactive = any((not e.active) and e.max_continuous_days < 2.0 for e in entries)
    if eff < 2.0 and (degraded_count > 0 or has_short_inactive):
        return 2.0, round(avg_days, 1), round(max_days, 1)
    if eff < 2.0:
        return 6.0, round(avg_days, 1), round(max_days, 1)
    if eff < 7.0:
        return 8.0 + ((eff - 2.0) / 5.0) * 3.0, round(avg_days, 1), round(max_days, 1)
    if eff < 14.0:
        return 11.0 + ((eff - 7.0) / 7.0) * 2.0, round(avg_days, 1), round(max_days, 1)
    return min(15.0, 13.0 + (min(16.0, eff - 14.0) / 16.0) * 2.0), round(avg_days, 1), round(max_days, 1)


def sync_proxy_account_ledger(
    proxies: list[ProxyEntry],
    occupancy: dict[str, list[dict[str, Any]]],
    accounts: list[AccountRecord],
    cpa_creds: list[dict[str, Any]],
    protection_state: ProtectionState,
    *,
    now_ts: float | None = None,
) -> tuple[list[ProxyEntry], bool]:
    """Backfill and synchronize permanent account_ledger + bound_history across all proxies."""
    ref_now = now_ts if now_ts is not None else time.time()
    now_iso = _to_iso(ref_now)
    acct_by_cpa = {a.cpa_name: a for a in accounts if a.cpa_name}
    cred_by_cpa = {str(c.get("name")): c for c in cpa_creds if c.get("name")}
    prot_accounts = protection_state.accounts or {}

    updated: list[ProxyEntry] = []
    any_changed = False

    for proxy in proxies:
        history = list(proxy.bound_history)
        hist_lower = {h.lower() for h in history}
        ledger: dict[str, ProxyAccountHistoryEntry] = {
            k: v.model_copy(deep=True) for k, v in (proxy.account_ledger or {}).items()
        }
        changed = False

        # Seed legacy bound_history entries into account_ledger (inactive until matched below)
        for h_ident in history:
            key = h_ident.strip().lower()
            if key and key not in ledger:
                ledger[key] = ProxyAccountHistoryEntry(
                    identifier=h_ident.strip(),
                    first_bound_at=proxy.created_at or now_iso,
                    last_seen_at=proxy.updated_at or now_iso,
                    unbound_at=proxy.updated_at or now_iso,
                    active=False,
                    max_continuous_days=0.0,
                )
                changed = True

        occ_items = occupancy.get(proxy.id) or []
        active_keys: set[str] = set()

        for item in occ_items:
            cpa_name = str(item.get("cpa_name") or "").strip()
            email = str(item.get("email") or "").strip()
            ident = email or cpa_name
            if not ident:
                continue
            key = ident.lower()
            active_keys.add(key)

            if key not in hist_lower:
                history.append(ident)
                hist_lower.add(key)
                changed = True

            local_rec = acct_by_cpa.get(cpa_name)
            cred = cred_by_cpa.get(cpa_name) or {}
            prec = prot_accounts.get(cpa_name)

            # Determine earliest known start timestamp for realistic day-1 tenure
            existing = ledger.get(key)
            candidates = [
                parse_iso_ts(existing.first_bound_at) if existing else None,
                parse_iso_ts(local_rec.created_at) if local_rec else None,
                parse_iso_ts(cred.get("created_at")),
                parse_iso_ts(cred.get("adopted_at")),
            ]
            valid_starts = [t for t in candidates if t is not None]
            first_ts = min(valid_starts) if valid_starts else ref_now
            first_iso = _to_iso(first_ts)

            entry = existing or ProxyAccountHistoryEntry(
                identifier=ident,
                cpa_name=cpa_name or None,
                first_bound_at=first_iso,
                last_seen_at=now_iso,
                active=True,
            )
            if existing is None:
                changed = True

            if entry.first_bound_at != first_iso:
                entry.first_bound_at = first_iso
                changed = True
            if cpa_name and entry.cpa_name != cpa_name:
                entry.cpa_name = cpa_name
                changed = True
            if not entry.active or entry.unbound_at is not None:
                entry.active = True
                entry.unbound_at = None
                changed = True

            # Sync risk outcomes from protection state
            audio_bad = bool(prec and prec.audio_status == "unavailable")
            candy_bad = bool(prec and prec.candy_status == "degraded")
            health_bad = bool(prec and prec.health_verdict == "degraded")
            cd_529 = bool(
                prec
                and prec.cooldown_reason
                and ("529" in prec.cooldown_reason)
                and prec.cooldown_until is not None
            )
            is_degraded_now = audio_bad or candy_bad or health_bad or cd_529
            if audio_bad and not entry.ever_audio_bad:
                entry.ever_audio_bad = True
                changed = True
            if cd_529 and not entry.ever_529_cooldown:
                entry.ever_529_cooldown = True
                changed = True
            if is_degraded_now:
                if not entry.ever_degraded:
                    entry.ever_degraded = True
                    changed = True
                if not entry.degraded_at:
                    deg_candidates = [
                        parse_iso_ts(prec.cooldown_started_at) if prec else None,
                        parse_iso_ts(prec.audio_checked_at) if (prec and audio_bad) else None,
                        parse_iso_ts(prec.candy_checked_at) if (prec and candy_bad) else None,
                        parse_iso_ts(prec.last_transition_at) if prec else None,
                    ]
                    valid_deg = [t for t in deg_candidates if t is not None]
                    entry.degraded_at = _to_iso(min(valid_deg)) if valid_deg else now_iso
                    changed = True

            # Compute continuous healthy duration in days
            requires_sign_in = bool(
                cred.get("requires_sign_in") or (prec is not None and prec.auth_status == "requires_sign_in")
            )
            if is_degraded_now and entry.degraded_at:
                deg_ts = parse_iso_ts(entry.degraded_at) or ref_now
                cur_days = max(0.0, (deg_ts - first_ts) / 86400.0)
            elif not requires_sign_in:
                cur_days = max(0.0, (ref_now - first_ts) / 86400.0)
            else:
                cur_days = entry.max_continuous_days

            new_max_days = round(max(float(entry.max_continuous_days), cur_days), 2)
            # Avoid churning disk on tiny sub-minute float jitter
            if abs(new_max_days - float(entry.max_continuous_days)) >= 0.05 or (
                new_max_days > 0 and float(entry.max_continuous_days) == 0.0
            ):
                entry.max_continuous_days = new_max_days
                entry.last_seen_at = now_iso
                changed = True

            ledger[key] = entry

        # Mark detached accounts inactive while keeping their permanent history intact
        for key, entry in ledger.items():
            if key not in active_keys and entry.active:
                entry.active = False
                entry.unbound_at = now_iso
                entry.last_seen_at = now_iso
                changed = True

        if changed:
            any_changed = True
            updated.append(proxy.model_copy(update={"bound_history": history, "account_ledger": ledger}))
        else:
            updated.append(proxy)

    return updated, any_changed


def score_proxy_cleanliness(
    proxy: ProxyEntry,
    bound_accounts: list[dict[str, Any]],
    active_exit_ips: dict[str, list[tuple[str, str]]],
    *,
    now_ts: float | None = None,
) -> ProxyCleanlinessScore:
    """Compute the 5-dimension cleanliness score (0..100) for a single proxy node."""
    ref_now = now_ts if now_ts is not None else time.time()
    entries = list((proxy.account_ledger or {}).values())
    history_count = max(len(entries), len(proxy.bound_history or []))
    degraded_count = sum(
        1 for e in entries if e.ever_degraded or e.ever_audio_bad or e.ever_529_cooldown
    )
    degrade_rate: float | None = None
    recent_degrade_7d = False
    flags: list[str] = []

    # 1. Degradation / risk rate (30 pts)
    if history_count == 0:
        degrade_score = 24.0
        flags.append("全新未用")
    else:
        degrade_rate = degraded_count / history_count
        degrade_score = 30.0 * max(0.0, 1.0 - degrade_rate * 1.4)
        for e in entries:
            if e.degraded_at:
                dt = parse_iso_ts(e.degraded_at)
                if dt is not None and (ref_now - dt) <= _SEVEN_DAYS_SEC:
                    recent_degrade_7d = True
                    break
        if recent_degrade_7d:
            degrade_score = max(0.0, degrade_score - 6.0)
            flags.append("近7天有降智")
        elif degraded_count == 0:
            flags.append("实战0降智")

    # 2. IP purity (25 pts)
    if proxy.last_score and proxy.last_score.status == "done" and proxy.last_score.score is not None:
        clamped_purity = max(0.0, min(100.0, float(proxy.last_score.score)))
        purity_score = (clamped_purity / 100.0) * 25.0
    else:
        purity_score = 14.0
        flags.append("未测纯净度")

    # 3. History account count (20 pts)
    history_score = _HISTORY_COUNT_POINTS.get(history_count, 0.0)
    if history_count >= 4:
        flags.append(f"高频轮换({history_count}号)")

    # 4. Continuous online duration (15 pts)
    stability_score, avg_days, max_days = _compute_stability_score(entries, degraded_count)

    # 5. Latency & reachability (10 pts)
    latency_score, reachable = _compute_latency_score(proxy)
    if not reachable:
        flags.append("不可达")

    # Hard gates & IP collision penalty
    penalties = 0.0
    ip_collision = False
    collision_with: list[str] = []
    exit_ip = (proxy.last_probe.exit_ip or "").strip() if (proxy.last_probe and proxy.last_probe.ok) else ""
    if len(bound_accounts) == 0 and exit_ip and exit_ip in active_exit_ips:
        others = [lbl for pid, lbl in active_exit_ips[exit_ip] if pid != proxy.id]
        if others:
            ip_collision = True
            collision_with = others
            penalties -= 25.0
            flags.append("同IP已占用")

    raw_total = degrade_score + purity_score + history_score + stability_score + latency_score + penalties
    if not reachable:
        raw_total = min(raw_total, 20.0)
    total = round(max(0.0, min(100.0, raw_total)), 1)
    grade = _grade_for_score(total)
    recommended = len(bound_accounts) == 0 and reachable and (not ip_collision) and total >= 60.0

    return ProxyCleanlinessScore(
        total=total,
        grade=grade,
        recommended=recommended,
        reachable=reachable,
        ip_collision=ip_collision,
        ip_collision_with=collision_with,
        history_count=history_count,
        degraded_count=degraded_count,
        degrade_rate=round(degrade_rate, 3) if degrade_rate is not None else None,
        avg_continuous_days=avg_days,
        max_continuous_days=max_days,
        recent_degrade_7d=recent_degrade_7d,
        flags=flags,
        breakdown=ProxyCleanlinessBreakdown(
            degrade_score=round(degrade_score, 1),
            purity_score=round(purity_score, 1),
            history_score=round(history_score, 1),
            stability_score=round(stability_score, 1),
            latency_score=round(latency_score, 1),
            penalties=round(penalties, 1),
        ),
    )


def score_all_proxies(
    proxies: list[ProxyEntry],
    occupancy: dict[str, list[dict[str, Any]]],
    *,
    now_ts: float | None = None,
) -> tuple[dict[str, ProxyCleanlinessScore], str | None]:
    """Score every proxy and return (scores_by_id, recommended_proxy_id)."""
    active_exit_ips: dict[str, list[tuple[str, str]]] = {}
    for p in proxies:
        if len(occupancy.get(p.id) or []) > 0 and p.last_probe and p.last_probe.ok and p.last_probe.exit_ip:
            ip = p.last_probe.exit_ip.strip()
            if ip:
                active_exit_ips.setdefault(ip, []).append((p.id, p.label))

    scores: dict[str, ProxyCleanlinessScore] = {}
    free_candidates: list[tuple[tuple[int, int, float, float, float], str]] = []

    for p in proxies:
        bound = occupancy.get(p.id) or []
        sc = score_proxy_cleanliness(p, bound, active_exit_ips, now_ts=now_ts)
        scores[p.id] = sc
        if len(bound) == 0 and sc.reachable:
            purity_val = float(p.last_score.score) if (p.last_score and p.last_score.status == "done" and p.last_score.score is not None) else -1.0
            lat_val = float(p.last_probe.latency_ms) if (p.last_probe and p.last_probe.latency_ms is not None) else 999999.0
            sort_key = (
                1 if not sc.ip_collision else 0,
                1 if sc.total >= 60.0 else 0,
                sc.total,
                purity_val,
                -lat_val,
            )
            free_candidates.append((sort_key, p.id))

    recommended_id: str | None = None
    if free_candidates:
        free_candidates.sort(key=lambda item: item[0], reverse=True)
        recommended_id = free_candidates[0][1]

    return scores, recommended_id
