"""Automatic 529 / capacity overload detector and CPA v8 priority/weight tuner."""

from __future__ import annotations

import asyncio
import json
import re
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable

from .cpa_client import CPAClient
from .inspection_engine import is_account_in_cooldown, is_account_quota_throttled
from .models import (
    Account529Record,
    AccountHealthRecord,
    AccountRoutingUpdateRequest,
    PriorityGuardEvent,
    PriorityGuardPolicyUpdate,
    PriorityGuardState,
    PriorityTier,
    utc_now_iso,
)
from .storage import StateStore

MAX_RECENT_EVENTS = 50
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

    # 1. Exact cpa_name substring (longest first)
    by_name = sorted(
        (str(c.get("name") or "") for c in creds if c.get("name")),
        key=len,
        reverse=True,
    )
    for name in by_name:
        if name.lower() in line_lower:
            return name

    # 2. cpa_name stem without .json (length >= 6)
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

    # 3. Email token match
    email_pairs = [
        (str(c.get("email") or "").strip(), str(c.get("name") or ""))
        for c in creds
        if c.get("email") and c.get("name")
    ]
    for email, name in sorted(email_pairs, key=lambda p: len(p[0]), reverse=True):
        pat = re.compile(rf"(?<![A-Za-z0-9._%+-]){re.escape(email)}(?![A-Za-z0-9._%+-])", re.IGNORECASE)
        if pat.search(line):
            return name

    # 4. auth_index / id token match (length >= 4)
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
    """Resolve the matching PriorityTier for a given window hit count."""
    selected = tiers[0]
    for tier in tiers:
        if hits >= tier.min_hits:
            selected = tier
        else:
            break
    return selected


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


class PriorityGuardService:
    """Polls CPA observability/credentials and tunes Codex priority/weight on 529 hits."""

    def __init__(
        self,
        store: StateStore,
        cpa_client_provider: Callable[[], CPAClient],
        *,
        now_fn: Callable[[], float] | None = None,
    ) -> None:
        self.store = store
        self._cpa_client_provider = cpa_client_provider
        self._now = now_fn or time.time
        self._run_lock = asyncio.Lock()
        self._seen_lines: deque[str] = deque(maxlen=1000)
        self._seen_lines_set: set[str] = set()
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._loop(), name="priority-guard-loop")

    async def stop(self) -> None:
        self._stop_event.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            interval = 2.0
            try:
                state = self.store.get_priority_guard_state()
                if state.policy.enabled:
                    await self.poll_once(apply_changes=True)
                    interval = float(state.policy.poll_interval_sec)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                raise

    def _mark_line_seen(self, line: str) -> bool:
        if line in self._seen_lines_set:
            return False
        if len(self._seen_lines) == self._seen_lines.maxlen:
            oldest = self._seen_lines.popleft()
            self._seen_lines_set.discard(oldest)
        self._seen_lines.append(line)
        self._seen_lines_set.add(line)
        return True

    @staticmethod
    def _append_event(state: PriorityGuardState, event: PriorityGuardEvent) -> None:
        state.recent_events.append(event)
        if len(state.recent_events) > MAX_RECENT_EVENTS:
            state.recent_events = state.recent_events[-MAX_RECENT_EVENTS:]

    @staticmethod
    def _ensure_account(state: PriorityGuardState, cpa_name: str) -> Account529Record:
        acct = state.accounts.get(cpa_name)
        if acct is None:
            acct = Account529Record(cpa_name=cpa_name)
            state.accounts[cpa_name] = acct
        return acct

    def _record_hit(
        self,
        state: PriorityGuardState,
        cpa_name: str,
        *,
        now: float,
        source: str,
        excerpt: str,
    ) -> bool:
        acct = self._ensure_account(state, cpa_name)
        if acct.hit_timestamps and (now - acct.hit_timestamps[-1]) < float(state.policy.dedup_seconds):
            return False
        acct.hit_timestamps.append(now)
        acct.total_hits += 1
        acct.last_hit_at = utc_now_iso()
        acct.last_hit_source = source  # type: ignore[assignment]
        acct.last_hit_excerpt = excerpt[:160]
        self._append_event(
            state,
            PriorityGuardEvent(
                cpa_name=cpa_name,
                kind="hit_529",
                message=f"检测到 529/过载 ({source}): {excerpt[:120]}",
            ),
        )
        return True

    async def poll_once(self, *, apply_changes: bool | None = None) -> dict[str, Any]:
        """Inspect CPA logs & credentials, update sliding 529 counts, and sync routing."""
        async with self._run_lock:
            state = self.store.get_priority_guard_state()
            cpa = self._cpa_client_provider()
            now = float(self._now())
            effective_apply = state.policy.enabled if apply_changes is None else apply_changes

            try:
                creds = await cpa.list_codex_credentials(include_proxy_url=True)
            except Exception as exc:
                state.last_error = str(exc)
                state.last_poll_at = utc_now_iso()
                await self.store.save_priority_guard_state(state)
                return self.get_snapshot(state=state)

            errors: list[str] = []

            # Source 1: CPA observability/logs
            lookback = min(state.policy.window_minutes * 60, 300)
            after_ts = (
                state.last_log_timestamp
                if state.last_log_timestamp is not None
                else max(0, int(now - lookback))
            )
            try:
                log_res = await cpa.fetch_observability_logs(after=after_ts)
                state.logs_disabled = bool(log_res.get("disabled"))
                latest_ts = log_res.get("latest_timestamp")
                if isinstance(latest_ts, int):
                    if state.last_log_timestamp is None or latest_ts > state.last_log_timestamp:
                        state.last_log_timestamp = latest_ts
                for line in log_res.get("lines") or []:
                    if not self._mark_line_seen(line):
                        continue
                    if not is_529_capacity_text(line):
                        continue
                    matched_name = match_credential_in_line(line, creds)
                    if matched_name:
                        self._record_hit(
                            state,
                            matched_name,
                            now=now,
                            source="log",
                            excerpt=line.strip(),
                        )
            except Exception as exc:
                errors.append(f"logs: {exc}")

            # Source 2: CPA credential runtime status / last_error / model_states
            for cred in creds:
                cpa_name = cred.get("name") or ""
                if not cpa_name:
                    continue
                err_text = _extract_cred_error_text(cred)
                if is_529_capacity_text(err_text):
                    acct = self._ensure_account(state, cpa_name)
                    sig = f"{bool(cred.get('unavailable'))}|{err_text[:200]}"
                    if sig != acct.last_seen_cred_error_sig:
                        acct.last_seen_cred_error_sig = sig
                        self._record_hit(
                            state,
                            cpa_name,
                            now=now,
                            source="credential_status",
                            excerpt=err_text,
                        )
                else:
                    acct = state.accounts.get(cpa_name)
                    if acct is not None:
                        acct.last_seen_cred_error_sig = None

            # Prune timestamps beyond 24h retention
            cutoff_24h = now - RETENTION_SECONDS
            for acct in state.accounts.values():
                if acct.hit_timestamps:
                    acct.hit_timestamps = [ts for ts in acct.hit_timestamps if ts >= cutoff_24h]

            # Reconcile priority & weight on CPA
            if effective_apply:
                window_cutoff = now - (state.policy.window_minutes * 60.0)
                locked_set = set(state.policy.locked_accounts)
                health_state = self.store.get_health_engine_state()
                health_dirty = False
                cooldown_hit_threshold = (
                    health_state.policy.cooldown_on_529_hits if health_state.policy.cooldown_enabled else 0
                )
                health_degraded_set = {
                    hname
                    for hname, hrec in health_state.accounts.items()
                    if (
                        health_state.policy.adjust_priority
                        and (
                            hrec.health_verdict == "degraded"
                            or hrec.audio_status == "unavailable"
                            or hrec.candy_status == "degraded"
                        )
                    )
                    or is_account_in_cooldown(hrec, now)
                    or is_account_quota_throttled(hrec, now)
                }
                for cred in creds:
                    cpa_name = cred.get("name") or ""
                    if not cpa_name or cpa_name in locked_set:
                        continue
                    acct = state.accounts.get(cpa_name)
                    window_hits = (
                        sum(1 for ts in acct.hit_timestamps if ts >= window_cutoff)
                        if acct is not None
                        else 0
                    )
                    tier = resolve_tier(window_hits, state.policy.tiers)
                    if cooldown_hit_threshold > 0 and window_hits >= cooldown_hit_threshold:
                        hrec = health_state.accounts.get(cpa_name) or AccountHealthRecord(cpa_name=cpa_name)
                        if not is_account_in_cooldown(hrec, now):
                            hrec.cooldown_started_at = datetime.fromtimestamp(now, tz=timezone.utc).isoformat()
                            hrec.cooldown_until = datetime.fromtimestamp(
                                now + float(health_state.policy.cooldown_hours) * 3600.0,
                                tz=timezone.utc,
                            ).isoformat()
                            hrec.cooldown_reason = f"529 窗口命中 {window_hits} 次"
                            health_state.accounts[cpa_name] = hrec
                            health_dirty = True
                            health_degraded_set.add(cpa_name)
                            self._append_event(
                                state,
                                PriorityGuardEvent(
                                    cpa_name=cpa_name,
                                    kind="cooldown",
                                    message=(
                                        f"窗口内 529={window_hits} 次 ≥ {cooldown_hit_threshold}"
                                        f" → 进入 {health_state.policy.cooldown_hours}h 静置隔离"
                                    ),
                                    priority=health_state.policy.degraded_priority,
                                ),
                            )
                        tier = PriorityTier(
                            min_hits=window_hits,
                            priority=health_state.policy.degraded_priority,
                            weight=health_state.policy.degraded_weight,
                        )
                    cur_prio = cred.get("priority") if cred.get("priority") is not None else 0
                    cur_weight = cred.get("weight") if cred.get("weight") is not None else 1
                    degraded = tier.priority < cur_prio or (
                        tier.priority == cur_prio and state.policy.sync_weight and tier.weight < cur_weight
                    )
                    # Do NOT let 529 guard (529=0) clobber degraded, cooldown, or quota-throttled accounts
                    if cpa_name in health_degraded_set and not degraded:
                        continue
                    need_prio = cur_prio != tier.priority
                    need_weight = state.policy.sync_weight and cur_weight != tier.weight
                    if not (need_prio or need_weight):
                        continue
                    try:
                        await cpa.patch_credential_routing(
                            cpa_name,
                            priority=tier.priority,
                            weight=tier.weight if state.policy.sync_weight else None,
                        )
                        cred["priority"] = tier.priority
                        if state.policy.sync_weight:
                            cred["weight"] = tier.weight
                        acct = self._ensure_account(state, cpa_name)
                        acct.managed_priority = tier.priority
                        acct.managed_weight = tier.weight if state.policy.sync_weight else cur_weight
                        acct.last_applied_at = utc_now_iso()
                        affinity_note = ""
                        if degraded and state.policy.clear_affinity_on_degrade:
                            try:
                                aff = await cpa.clear_session_affinity(cpa_name)
                                affinity_note = f", 已清粘性 {aff.get('removed', 0)} 条"
                            except Exception as aff_exc:
                                affinity_note = f", 清粘性失败({aff_exc})"
                        kind = "adjusted" if degraded else "recovered"
                        action_label = "降权" if degraded else "恢复优先级"
                        w_msg = f", W={tier.weight}" if state.policy.sync_weight else ""
                        self._append_event(
                            state,
                            PriorityGuardEvent(
                                cpa_name=cpa_name,
                                kind=kind,
                                message=f"窗口内 529={window_hits} 次 → {action_label} P={tier.priority}{w_msg}{affinity_note}",
                                priority=tier.priority,
                                weight=tier.weight if state.policy.sync_weight else None,
                            ),
                        )
                    except Exception as exc:
                        errors.append(f"patch {cpa_name}: {exc}")
                if health_dirty:
                    await self.store.save_health_engine_state(health_state)

            state.last_poll_at = utc_now_iso()
            state.last_error = "; ".join(errors) if errors else None
            await self.store.save_priority_guard_state(state)
            return self.get_snapshot(live_creds=creds, state=state)

    async def update_policy(self, patch: PriorityGuardPolicyUpdate) -> dict[str, Any]:
        """Update PriorityGuardPolicy and trigger an immediate poll if enabled."""
        async with self._run_lock:
            state = self.store.get_priority_guard_state()
            updates = patch.model_dump(exclude_none=True)
            state.policy = state.policy.model_copy(update=updates)
            await self.store.save_priority_guard_state(state)

        if state.policy.enabled:
            return await self.poll_once(apply_changes=True)
        return self.get_snapshot(state=state)

    async def reset(self, cpa_name: str | None = None) -> dict[str, Any]:
        """Reset 529 counters and restore tier-0 routing on CPA for target or all unlocked accounts."""
        async with self._run_lock:
            state = self.store.get_priority_guard_state()
            cpa = self._cpa_client_provider()
            tier0 = state.policy.tiers[0]
            locked_set = set(state.policy.locked_accounts)

            live_creds: list[dict[str, Any]] = []
            try:
                live_creds = await cpa.list_codex_credentials(include_proxy_url=True)
            except Exception as exc:
                state.last_error = str(exc)

            if cpa_name:
                targets = [cpa_name]
            else:
                names = {c["name"] for c in live_creds if c.get("name")} | set(state.accounts.keys())
                targets = sorted(names)

            errors: list[str] = []
            live_names = {c.get("name") for c in live_creds}
            for name in targets:
                acct = state.accounts.get(name)
                if acct is not None:
                    acct.hit_timestamps = []
                    acct.last_seen_cred_error_sig = None
                if name in live_names and name not in locked_set:
                    try:
                        await cpa.patch_credential_routing(
                            name,
                            priority=tier0.priority,
                            weight=tier0.weight if state.policy.sync_weight else None,
                        )
                        acct = self._ensure_account(state, name)
                        acct.managed_priority = tier0.priority
                        acct.managed_weight = tier0.weight if state.policy.sync_weight else None
                        acct.last_applied_at = utc_now_iso()
                        self._append_event(
                            state,
                            PriorityGuardEvent(
                                cpa_name=name,
                                kind="reset",
                                message=f"重置 529 计数并恢复 P={tier0.priority}"
                                + (f", W={tier0.weight}" if state.policy.sync_weight else ""),
                                priority=tier0.priority,
                                weight=tier0.weight if state.policy.sync_weight else None,
                            ),
                        )
                    except Exception as exc:
                        errors.append(f"reset {name}: {exc}")

            if errors:
                state.last_error = "; ".join(errors)
            elif live_creds:
                state.last_error = None
            await self.store.save_priority_guard_state(state)
            # Re-fetch creds so snapshot reflects updated priority/weight
            try:
                if live_creds:
                    live_creds = await cpa.list_codex_credentials(include_proxy_url=True)
            except Exception:
                pass
            return self.get_snapshot(live_creds=live_creds or None, state=state)

    async def set_account_routing(self, cpa_name: str, req: AccountRoutingUpdateRequest) -> dict[str, Any]:
        """Manually adjust priority/weight and/or lock auto-tuning for a single CPA credential."""
        async with self._run_lock:
            state = self.store.get_priority_guard_state()
            if req.locked is not None:
                locked = list(state.policy.locked_accounts)
                if req.locked and cpa_name not in locked:
                    locked.append(cpa_name)
                elif not req.locked and cpa_name in locked:
                    locked.remove(cpa_name)
                state.policy = state.policy.model_copy(update={"locked_accounts": locked})

            if req.priority is not None or req.weight is not None:
                cpa = self._cpa_client_provider()
                await cpa.patch_credential_routing(
                    cpa_name,
                    priority=req.priority,
                    weight=req.weight,
                )
                acct = self._ensure_account(state, cpa_name)
                if req.priority is not None:
                    acct.managed_priority = req.priority
                if req.weight is not None:
                    acct.managed_weight = req.weight
                acct.last_applied_at = utc_now_iso()
                self._append_event(
                    state,
                    PriorityGuardEvent(
                        cpa_name=cpa_name,
                        kind="manual",
                        message=(
                            f"手动调权"
                            + (f" P={req.priority}" if req.priority is not None else "")
                            + (f" W={req.weight}" if req.weight is not None else "")
                            + (" (已锁定)" if cpa_name in state.policy.locked_accounts else "")
                        ),
                        priority=req.priority,
                        weight=req.weight,
                    ),
                )

            await self.store.save_priority_guard_state(state)
            return self.get_snapshot(state=state)

    def get_account_metrics_map(self, state: PriorityGuardState | None = None) -> dict[str, dict[str, Any]]:
        """Return per-account 529 window metrics for merging into /api/accounts."""
        st = state or self.store.get_priority_guard_state()
        now = float(self._now())
        window_cutoff = now - (st.policy.window_minutes * 60.0)
        cutoff_24h = now - RETENTION_SECONDS
        locked_set = set(st.policy.locked_accounts)

        metrics: dict[str, dict[str, Any]] = {}
        names = set(st.accounts.keys()) | locked_set
        for name in names:
            acct = st.accounts.get(name)
            ts_list = acct.hit_timestamps if acct else []
            hits_window = sum(1 for ts in ts_list if ts >= window_cutoff)
            hits_24h = sum(1 for ts in ts_list if ts >= cutoff_24h)
            tier = resolve_tier(hits_window, st.policy.tiers)
            metrics[name] = {
                "hits_window": hits_window,
                "hits_24h": hits_24h,
                "total_hits": acct.total_hits if acct else 0,
                "last_hit_at": acct.last_hit_at if acct else None,
                "last_hit_source": acct.last_hit_source if acct else None,
                "last_hit_excerpt": acct.last_hit_excerpt if acct else None,
                "locked": name in locked_set,
                "target_priority": tier.priority,
                "target_weight": tier.weight,
            }
        return metrics

    def get_snapshot(
        self,
        *,
        live_creds: list[dict[str, Any]] | None = None,
        state: PriorityGuardState | None = None,
    ) -> dict[str, Any]:
        """Build JSON-serializable guard status snapshot for API and Web UI."""
        st = state or self.store.get_priority_guard_state()
        metrics_map = self.get_account_metrics_map(st)
        tier0 = st.policy.tiers[0]

        cred_by_name = {c.get("name"): c for c in (live_creds or []) if c.get("name")}
        all_names = sorted(set(metrics_map.keys()) | set(cred_by_name.keys()))

        accounts_out: dict[str, dict[str, Any]] = {}
        total_hits_window = 0
        degraded_accounts = 0

        for name in all_names:
            m = metrics_map.get(
                name,
                {
                    "hits_window": 0,
                    "hits_24h": 0,
                    "total_hits": 0,
                    "last_hit_at": None,
                    "last_hit_source": None,
                    "last_hit_excerpt": None,
                    "locked": name in st.policy.locked_accounts,
                    "target_priority": tier0.priority,
                    "target_weight": tier0.weight,
                },
            )
            cred = cred_by_name.get(name)
            cur_prio = cred.get("priority") if (cred and cred.get("priority") is not None) else None
            cur_weight = cred.get("weight") if (cred and cred.get("weight") is not None) else None
            total_hits_window += m["hits_window"]
            if m["hits_window"] > 0:
                degraded_accounts += 1
            accounts_out[name] = {
                **m,
                "cpa_priority": cur_prio,
                "cpa_weight": cur_weight,
            }

        return {
            "policy": st.policy.model_dump(mode="json"),
            "last_log_timestamp": st.last_log_timestamp,
            "last_poll_at": st.last_poll_at,
            "last_error": st.last_error,
            "logs_disabled": st.logs_disabled,
            "total_hits_window": total_hits_window,
            "degraded_accounts": degraded_accounts,
            "accounts": accounts_out,
            "recent_events": [ev.model_dump(mode="json") for ev in reversed(st.recent_events)],
        }
