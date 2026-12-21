"""Unified Health & Routing Engine: input_audio probe + candy eval (1+2) + ntfy/Bark alerts."""

from __future__ import annotations

import asyncio
import fnmatch
import time
from datetime import datetime, timezone
from typing import Any, Callable

from .audio_probe import probe_credential_audio
from .cpa_client import CPAClient
from .models import (
    AccountHealthRecord,
    HealthEngineEvent,
    HealthEnginePolicy,
    HealthEnginePolicyUpdate,
    HealthEngineState,
    NotificationConfig,
    utc_now_iso,
)
from .native_eval import NativeEvalService
from .notifications import is_notification_configured, redact_notification_config, send_notifications
from .storage import StateStore

MAX_HEALTH_EVENTS = 80


def _is_free_plan(plan_type: str | None) -> bool:
    return (plan_type or "").strip().lower() == "free"


def _matches_patterns(name: str, email: str | None, patterns: list[str]) -> bool:
    if not patterns:
        return False
    return any(
        fnmatch.fnmatchcase(val or "", pat)
        for val in (name, email or "")
        for pat in patterns
        if pat.strip()
    )


def _normalize_patterns(raw: list[str] | None) -> list[str]:
    if not raw:
        return []
    return [p.strip() for p in raw if p and p.strip()]


def parse_iso_ts(val: str | None) -> float | None:
    """Safely parse an ISO-8601 timestamp into a UTC epoch float."""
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


def _get_field(rec: AccountHealthRecord | dict[str, Any] | None, key: str) -> Any:
    if rec is None:
        return None
    if isinstance(rec, dict):
        return rec.get(key)
    return getattr(rec, key, None)


def is_account_in_cooldown(rec: AccountHealthRecord | dict[str, Any] | None, now_ts: float) -> bool:
    """Return True iff cooldown_until is in the future relative to now_ts."""
    ts = parse_iso_ts(_get_field(rec, "cooldown_until"))
    return ts is not None and ts > now_ts


def is_account_quota_throttled(rec: AccountHealthRecord | dict[str, Any] | None, now_ts: float) -> bool:
    """Return True iff quota_throttled is active and not yet past quota_throttled_until."""
    if not bool(_get_field(rec, "quota_throttled")):
        return False
    until_raw = _get_field(rec, "quota_throttled_until")
    if until_raw is None:
        return True
    ts = parse_iso_ts(until_raw)
    return ts is None or ts > now_ts


def compute_account_age_days(
    cred: dict[str, Any],
    local_created_at: str | None,
    now_ts: float,
) -> float | None:
    """Return account age in days from the earliest known creation/adoption timestamp."""
    candidates = [
        parse_iso_ts(local_created_at),
        parse_iso_ts(cred.get("created_at")),
        parse_iso_ts(cred.get("adopted_at")),
    ]
    valid = [t for t in candidates if t is not None]
    if not valid:
        return None
    return max(0.0, (now_ts - min(valid)) / 86400.0)


class HealthEngineService:
    """Schedules and executes audio probes + candy evals and updates CPA routing."""

    def __init__(
        self,
        store: StateStore,
        cpa_client_provider: Callable[[], CPAClient],
        *,
        native_eval: NativeEvalService | None = None,
        candy_poll_interval_sec: float = 15.0,
        sleep_fn: Callable[[float], Any] | None = None,
        now_fn: Callable[[], float] | None = None,
        notify_transport: Any = None,
    ) -> None:
        self.store = store
        self._cpa_client_provider = cpa_client_provider
        self._native_eval = native_eval or NativeEvalService(store, cpa_client_provider)
        self._candy_poll_interval_sec = candy_poll_interval_sec
        self._sleep = sleep_fn or asyncio.sleep
        self._now = now_fn or time.time
        self._notify_transport = notify_transport
        self._run_lock = asyncio.Lock()
        self._running = False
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
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._manual_task: asyncio.Task[Any] | None = None

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        self._stop_event = asyncio.Event()
        self._task = asyncio.create_task(self._loop(), name="health-engine-loop")

    async def stop(self) -> None:
        self._stop_event.set()
        for t in (self._task, self._manual_task):
            if t is not None and not t.done():
                t.cancel()
                try:
                    await t
                except asyncio.CancelledError:
                    pass
        self._task = None
        self._manual_task = None

    async def _loop(self) -> None:
        while not self._stop_event.is_set():
            wait_sec = 30.0
            try:
                st = self.store.get_health_engine_state()
                if st.policy.enabled:
                    interval_sec = float(st.policy.interval_minutes) * 60.0
                    # Check if enough time has elapsed since last run
                    elapsed = interval_sec
                    if st.last_run_at:
                        try:
                            from datetime import datetime, timezone

                            last_dt = datetime.fromisoformat(st.last_run_at.replace("Z", "+00:00"))
                            elapsed = max(0.0, self._now() - last_dt.astimezone(timezone.utc).timestamp())
                        except Exception:
                            elapsed = interval_sec
                    if elapsed >= interval_sec:
                        await self.run_once(mode="full")
                        wait_sec = interval_sec
                    else:
                        wait_sec = max(10.0, interval_sec - elapsed)
            except asyncio.CancelledError:
                raise
            except Exception:
                wait_sec = 60.0
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=wait_sec)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                raise

    @staticmethod
    def _append_event(state: HealthEngineState, event: HealthEngineEvent) -> None:
        state.recent_events.append(event)
        if len(state.recent_events) > MAX_HEALTH_EVENTS:
            state.recent_events = state.recent_events[-MAX_HEALTH_EVENTS:]

    @staticmethod
    def _ensure_record(state: HealthEngineState, cpa_name: str) -> AccountHealthRecord:
        rec = state.accounts.get(cpa_name)
        if rec is None:
            rec = AccountHealthRecord(cpa_name=cpa_name)
            state.accounts[cpa_name] = rec
        return rec

    def _get_locked_accounts(self) -> set[str]:
        return set(self.store.get_priority_guard_state().policy.locked_accounts)

    def _public_policy(self, policy: HealthEnginePolicy) -> dict[str, Any]:
        raw = policy.model_dump(mode="json")
        raw["notifications"] = redact_notification_config(policy.notifications)
        return raw

    def _compute_next_run_at(self, st: HealthEngineState) -> str | None:
        if not st.policy.enabled:
            return None
        from datetime import datetime, timezone

        interval_sec = max(60.0, float(st.policy.interval_minutes) * 60.0)
        if st.last_run_at:
            try:
                last_dt = datetime.fromisoformat(st.last_run_at.replace("Z", "+00:00"))
                target_ts = last_dt.astimezone(timezone.utc).timestamp() + interval_sec
                return datetime.fromtimestamp(target_ts, tz=timezone.utc).isoformat()
            except Exception:
                pass
        return datetime.fromtimestamp(self._now() + interval_sec, tz=timezone.utc).isoformat()

    def _push_log(self, msg: str) -> None:
        stamp = time.strftime("%H:%M:%S")
        logs: list[str] = self._progress.setdefault("live_logs", [])
        logs.append(f"[{stamp}] {msg}")
        if len(logs) > 120:
            self._progress["live_logs"] = logs[-120:]

    def get_snapshot(self, *, state: HealthEngineState | None = None) -> dict[str, Any]:
        st = state or self.store.get_health_engine_state()
        now_ts = self._now()
        healthy = sum(1 for a in st.accounts.values() if a.health_verdict == "healthy")
        degraded = sum(1 for a in st.accounts.values() if a.health_verdict == "degraded")
        audio_bad = sum(1 for a in st.accounts.values() if a.audio_status == "unavailable")
        in_cooldown = sum(1 for a in st.accounts.values() if is_account_in_cooldown(a, now_ts))
        quota_throttled = sum(1 for a in st.accounts.values() if is_account_quota_throttled(a, now_ts))
        return {
            "policy": self._public_policy(st.policy),
            "running": self._running,
            "current_phase": self._current_phase,
            "progress": {
                **self._progress,
                "live_logs": list(self._progress.get("live_logs") or []),
            },
            "last_run_at": st.last_run_at,
            "next_run_at": self._compute_next_run_at(st),
            "last_run_summary": st.last_run_summary,
            "last_error": st.last_error,
            "candy_plugin_available": True,
            "notifications_configured": is_notification_configured(st.policy.notifications),
            "counts": {
                "tracked": len(st.accounts),
                "healthy": healthy,
                "degraded": degraded,
                "audio_unavailable": audio_bad,
                "in_cooldown": in_cooldown,
                "quota_throttled": quota_throttled,
            },
            "accounts": {k: v.model_dump(mode="json") for k, v in st.accounts.items()},
            "recent_events": [e.model_dump(mode="json") for e in reversed(st.recent_events)],
        }

    def get_account_health_map(self, state: HealthEngineState | None = None) -> dict[str, dict[str, Any]]:
        st = state or self.store.get_health_engine_state()
        return {k: v.model_dump(mode="json") for k, v in st.accounts.items()}

    async def set_account_auth_status(self, cpa_name: str, status: str, message: str = "") -> None:
        if not cpa_name:
            return
        st = self.store.get_health_engine_state()
        rec = self._ensure_record(st, cpa_name)
        rec.auth_status = status  # type: ignore[assignment]
        rec.auth_message = message
        rec.auth_checked_at = utc_now_iso()
        await self.store.save_health_engine_state(st)

    async def set_account_cooldown(
        self,
        cpa_name: str,
        *,
        hours: float,
        reason: str = "手动静置",
        restore_routing: bool = True,
    ) -> dict[str, Any]:
        """Place an account into cooldown quarantine (hours > 0) or release it (hours <= 0)."""
        st = self.store.get_health_engine_state()
        rec = self._ensure_record(st, cpa_name)
        now_ts = self._now()
        policy = st.policy
        locked = cpa_name in self._get_locked_accounts()
        cpa = self._cpa_client_provider()

        if hours > 0:
            rec.cooldown_started_at = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
            rec.cooldown_until = datetime.fromtimestamp(now_ts + float(hours) * 3600.0, tz=timezone.utc).isoformat()
            rec.cooldown_reason = (reason or "手动静置").strip()[:160]
            msg = f"进入静置隔离 {hours:g}h（{rec.cooldown_reason}）"
            self._append_event(st, HealthEngineEvent(cpa_name=cpa_name, kind="cooldown", message=msg))
            await self.store.save_health_engine_state(st)
            if not locked:
                try:
                    await cpa.patch_credential_routing(
                        cpa_name,
                        priority=policy.degraded_priority,
                        weight=policy.degraded_weight if policy.sync_weight else None,
                    )
                except Exception as exc:
                    st.last_error = f"cooldown patch {cpa_name}: {exc}"
                    await self.store.save_health_engine_state(st)
        else:
            rec.cooldown_started_at = None
            rec.cooldown_until = None
            rec.cooldown_reason = None
            self._append_event(
                st,
                HealthEngineEvent(cpa_name=cpa_name, kind="cooldown", message="已手动解除静置隔离"),
            )
            await self.store.save_health_engine_state(st)
            if not locked and restore_routing and not is_account_quota_throttled(rec, now_ts):
                try:
                    await cpa.patch_credential_routing(
                        cpa_name,
                        priority=policy.normal_priority,
                        weight=policy.normal_weight if policy.sync_weight else None,
                    )
                except Exception as exc:
                    st.last_error = f"release cooldown patch {cpa_name}: {exc}"
                    await self.store.save_health_engine_state(st)
        return self.get_snapshot(state=st)

    def _evaluate_quota_brake(
        self,
        quota: dict[str, Any],
        policy: HealthEnginePolicy,
        cred: dict[str, Any],
        local_created_at: str | None,
        now_ts: float,
    ) -> tuple[bool, str | None, str | None]:
        age_days = compute_account_age_days(cred, local_created_at, now_ts)
        is_new = (age_days is None) or (age_days < policy.new_account_days)
        w_cap = policy.new_account_weekly_limit_pct if is_new else policy.old_account_weekly_limit_pct
        wk_pct = quota.get("weekly_used_pct")
        fh_pct = quota.get("five_hour_used_pct")
        wk_rst = quota.get("weekly_reset_at")
        fh_rst = quota.get("five_hour_reset_at")
        tag = "新号" if is_new else "老号"
        if quota.get("limit_reached"):
            return True, f"{tag}已触发上游限额", wk_rst or fh_rst
        if wk_pct is not None and float(wk_pct) >= w_cap:
            return True, f"{tag}周额度 {float(wk_pct):.0f}% ≥ {w_cap}%", wk_rst or fh_rst
        if fh_pct is not None and float(fh_pct) >= policy.five_hour_limit_pct:
            return True, f"5h 额度 {float(fh_pct):.0f}% ≥ {policy.five_hour_limit_pct}%", fh_rst or wk_rst
        return False, None, None

    async def refresh_quotas_and_apply_brake(
        self,
        *,
        cpa_names: list[str] | None = None,
        local_created_map: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Probe auth validity + wham/usage quotas and apply soft-brake priority demotion."""
        from .audio_probe import probe_credential_auth

        cpa = self._cpa_client_provider()
        creds = await cpa.list_codex_credentials(include_proxy_url=False)
        if cpa_names:
            wanted = set(cpa_names)
            creds = [c for c in creds if c.get("name") in wanted]
        if local_created_map is None:
            local_created_map = {a.cpa_name: a.created_at for a in self.store.list_accounts()}

        sem = asyncio.Semaphore(6)
        results: dict[str, dict[str, Any]] = {}

        async def _probe_one(cred: dict[str, Any]) -> None:
            name = str(cred.get("name") or "")
            if not name:
                return
            async with sem:
                results[name] = await probe_credential_auth(cpa, cred)

        await asyncio.gather(*(_probe_one(c) for c in creds))

        now_ts = self._now()
        now_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
        st = self.store.get_health_engine_state()
        policy = st.policy
        locked_set = self._get_locked_accounts()
        guard_state = self.store.get_priority_guard_state()
        guard_cutoff = now_ts - (guard_state.policy.window_minutes * 60.0)
        cred_by_name = {str(c.get("name")): c for c in creds if c.get("name")}
        counts = {"ok": 0, "requires_sign_in": 0, "error": 0, "unknown": 0}
        throttled_count = 0

        for name, res in results.items():
            rec = self._ensure_record(st, name)
            status = str(res.get("status") or "unknown")
            if status not in counts:
                status = "unknown"
            counts[status] += 1
            rec.auth_status = status  # type: ignore[assignment]
            rec.auth_message = str(res.get("message") or "")
            rec.auth_checked_at = now_iso

            quota = res.get("quota")
            if not isinstance(quota, dict):
                if is_account_quota_throttled(rec, now_ts):
                    throttled_count += 1
                continue

            rec.five_hour_used_pct = quota.get("five_hour_used_pct")
            rec.five_hour_reset_at = quota.get("five_hour_reset_at")
            rec.weekly_used_pct = quota.get("weekly_used_pct")
            rec.weekly_reset_at = quota.get("weekly_reset_at")
            rec.quota_updated_at = now_iso

            cred = cred_by_name.get(name, {})
            if not policy.quota_brake_enabled:
                if is_account_quota_throttled(rec, now_ts):
                    throttled_count += 1
                continue

            should_brake, reason, until_iso = self._evaluate_quota_brake(
                quota, policy, cred, local_created_map.get(name), now_ts
            )
            if should_brake:
                was_throttled = rec.quota_throttled
                rec.quota_throttled = True
                rec.quota_throttle_reason = reason
                rec.quota_throttled_until = until_iso
                throttled_count += 1
                if not was_throttled:
                    self._append_event(
                        st,
                        HealthEngineEvent(
                            cpa_name=name,
                            kind="quota_brake",
                            message=f"额度软刹车：{reason}，已休眠降权",
                        ),
                    )
                if policy.adjust_priority and name not in locked_set and not cred.get("disabled"):
                    cur_prio = cred.get("priority") if cred.get("priority") is not None else 0
                    cur_weight = cred.get("weight") if cred.get("weight") is not None else 1
                    need_prio = cur_prio != policy.degraded_priority
                    need_weight = policy.sync_weight and cur_weight != policy.degraded_weight
                    if need_prio or need_weight:
                        try:
                            await cpa.patch_credential_routing(
                                name,
                                priority=policy.degraded_priority,
                                weight=policy.degraded_weight if policy.sync_weight else None,
                            )
                        except Exception as exc:
                            st.last_error = f"quota brake patch {name}: {exc}"
            elif rec.quota_throttled:
                rec.quota_throttled = False
                rec.quota_throttle_reason = None
                rec.quota_throttled_until = None
                g_acct = guard_state.accounts.get(name)
                g_hits = sum(1 for ts in g_acct.hit_timestamps if ts >= guard_cutoff) if g_acct else 0
                if (
                    policy.adjust_priority
                    and name not in locked_set
                    and not cred.get("disabled")
                    and rec.health_verdict != "degraded"
                    and not is_account_in_cooldown(rec, now_ts)
                    and g_hits == 0
                ):
                    try:
                        await cpa.patch_credential_routing(
                            name,
                            priority=policy.normal_priority,
                            weight=policy.normal_weight if policy.sync_weight else None,
                        )
                        self._append_event(
                            st,
                            HealthEngineEvent(
                                cpa_name=name,
                                kind="recovered",
                                message=f"额度窗口已重置，解除软刹车并恢复 P={policy.normal_priority}",
                            ),
                        )
                    except Exception as exc:
                        st.last_error = f"quota recover patch {name}: {exc}"

        await self.store.save_health_engine_state(st)
        return {
            "checked": len(results),
            "counts": counts,
            "throttled_count": throttled_count,
            "results": results,
        }

    async def check_auth_batch(
        self,
        *,
        cpa_names: list[str] | None = None,
        local_created_map: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Actively probe Codex credential auth validity and quotas via wham/usage."""
        return await self.refresh_quotas_and_apply_brake(
            cpa_names=cpa_names,
            local_created_map=local_created_map,
        )

    async def update_policy(self, patch: HealthEnginePolicyUpdate) -> dict[str, Any]:
        async with self._run_lock:
            st = self.store.get_health_engine_state()
            updates = patch.model_dump(exclude_none=True, exclude={"notifications"})
            if "include_patterns" in updates:
                updates["include_patterns"] = _normalize_patterns(updates["include_patterns"])
            if "exclude_patterns" in updates:
                updates["exclude_patterns"] = _normalize_patterns(updates["exclude_patterns"])
            if "model" in updates and isinstance(updates["model"], str):
                updates["model"] = updates["model"].strip() or st.policy.model

            notif_cfg = st.policy.notifications
            if patch.notifications is not None:
                np = patch.notifications
                n_updates: dict[str, Any] = {}
                if np.ntfy_server is not None:
                    n_updates["ntfy_server"] = np.ntfy_server.strip()
                if np.ntfy_topic is not None:
                    n_updates["ntfy_topic"] = np.ntfy_topic.strip()
                if np.ntfy_username is not None:
                    n_updates["ntfy_username"] = np.ntfy_username.strip()
                if np.clear_ntfy_password:
                    n_updates["ntfy_password"] = ""
                elif np.ntfy_password is not None and np.ntfy_password != "":
                    n_updates["ntfy_password"] = np.ntfy_password
                if np.clear_bark_url:
                    n_updates["bark_url"] = ""
                elif np.bark_url is not None and np.bark_url.strip() != "":
                    n_updates["bark_url"] = np.bark_url.strip()
                notif_cfg = notif_cfg.model_copy(update=n_updates)

            st.policy = st.policy.model_copy(update={**updates, "notifications": notif_cfg})
            await self.store.save_health_engine_state(st)
            return self.get_snapshot(state=st)

    async def test_notification(self, title: str, message: str) -> dict[str, Any]:
        st = self.store.get_health_engine_state()
        cfg: NotificationConfig = st.policy.notifications
        if not is_notification_configured(cfg):
            return {"ok": False, "sent": [], "errors": ["未配置 ntfy_topic 或 bark_url"]}
        res = await send_notifications(cfg, title, message, transport=self._notify_transport)
        self._append_event(
            st,
            HealthEngineEvent(
                kind="notify" if res["ok"] else "error",
                message=f"测试通知: sent={res['sent']} errors={res['errors']}",
            ),
        )
        await self.store.save_health_engine_state(st)
        return res

    def trigger_background_run(self, *, cpa_names: list[str] | None = None, mode: str = "full") -> bool:
        """Start an async inspection cycle in the background if none is currently running."""
        if self._running or self._run_lock.locked():
            return False

        async def _runner() -> None:
            try:
                await self.run_once(cpa_names=cpa_names, mode=mode)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass

        self._manual_task = asyncio.create_task(_runner(), name="health-engine-manual")
        return True

    async def _run_candy_batch(
        self,
        cpa: CPAClient,
        policy: HealthEnginePolicy,
        eligible_items: list[dict[str, Any]],
        runs: int,
    ) -> dict[str, list[bool] | None]:
        """Run cpa-codex-candy-eval for eligible items and return per-id pass/fail lists."""
        answers: dict[str, list[bool] | None] = {str(c["id"]): None for c in eligible_items}
        if not eligible_items:
            return answers
        before_raw = await cpa.get_candy_eval_state()
        before_map = {str(c["id"]): c for c in (before_raw.get("credentials") or []) if c.get("id") is not None}
        active = [
            c
            for c in eligible_items
            if (bc := before_map.get(str(c["id"]))) is not None
            and not bc.get("disabled")
            and not bc.get("unavailable")
            and not bc.get("running")
        ]
        if not active:
            return answers

        known = {
            str(c["id"]): {r.get("id") for r in (before_map[str(c["id"])].get("candies") or [])}
            for c in active
        }
        await cpa.run_candy_eval(
            model=policy.model.strip(),
            effort=policy.effort.strip(),
            runs=runs,
            credential_ids=[str(c["id"]) for c in active],
        )

        deadline = self._now() + float(policy.candy_max_wait_minutes) * 60.0
        while True:
            await self._sleep(self._candy_poll_interval_sec)
            after_raw = await cpa.get_candy_eval_state()
            after_map = {str(c["id"]): c for c in (after_raw.get("credentials") or []) if c.get("id") is not None}
            still_running = any(
                (after_map.get(str(c["id"]), {}).get("running") or {}).get("test") == "candy"
                for c in active
            )
            if not still_running:
                break
            if self._now() > deadline:
                raise TimeoutError(f"Candy eval ({runs}x) timed out")

        for c in active:
            cid = str(c["id"])
            records = [
                r
                for r in (after_map.get(cid, {}).get("candies") or [])
                if r.get("id") not in known[cid]
                and r.get("model") == policy.model.strip()
                and r.get("effort") == policy.effort.strip()
            ]
            if len(records) == runs and all(r.get("status") in ("correct", "wrong") for r in records):
                answers[cid] = [r.get("status") == "correct" for r in records]
        return answers

    async def run_once(
        self,
        *,
        cpa_names: list[str] | None = None,
        mode: str = "full",
    ) -> dict[str, Any]:
        """Execute a unified health inspection (audio probe + candy 1+2) and sync CPA routing."""
        if self._run_lock.locked():
            return self.get_snapshot()

        async with self._run_lock:
            self._running = True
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
            self._push_log(f"开始巡检（模式: {mode}）")
            st = self.store.get_health_engine_state()
            policy = st.policy
            cpa = self._cpa_client_provider()
            errors: list[str] = []
            degraded_notes: list[str] = []
            recovered_notes: list[str] = []
            target_set = set(cpa_names) if cpa_names else None
            locked_set = self._get_locked_accounts()

            try:
                creds = await cpa.list_codex_credentials(include_proxy_url=True)
            except Exception as exc:
                st.last_error = str(exc)
                st.last_run_at = utc_now_iso()
                self._append_event(st, HealthEngineEvent(kind="error", message=f"读取 CPA 凭据失败: {exc}"))
                await self.store.save_health_engine_state(st)
                self._running = False
                self._current_phase = None
                return self.get_snapshot(state=st)

            try:
                now_ts = self._now()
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
                        if policy.include_patterns and not _matches_patterns(name, email, policy.include_patterns):
                            continue
                        if _matches_patterns(name, email, policy.exclude_patterns):
                            continue
                    if c.get("disabled") or c.get("unavailable"):
                        continue
                    if policy.skip_free and _is_free_plan(c.get("plan_type")):
                        rec = self._ensure_record(st, name)
                        rec.health_verdict = "free_skipped"
                        skipped_free += 1
                        continue
                    existing_rec = st.accounts.get(name)
                    if target_set is None and is_account_in_cooldown(existing_rec, now_ts):
                        skipped_cooldown += 1
                        self._push_log(
                            f"[静置保护] {name} 静置冷却中（原因: {existing_rec.cooldown_reason or '降智'}），跳过探针唤醒"
                        )
                        continue
                    scoped.append(c)

                # Pre-probe quota check & soft-brake on full inspection
                if mode == "full" and policy.refresh_quota_on_inspect and scoped:
                    from .audio_probe import probe_credential_auth

                    self._current_phase = "quota_check"
                    self._progress["phase_label"] = "检查账号额度水位"
                    local_created_map = {a.cpa_name: a.created_at for a in self.store.list_accounts()}
                    q_sem = asyncio.Semaphore(6)

                    async def _q_probe(cred_obj: dict[str, Any]) -> tuple[str, dict[str, Any]]:
                        n_s = str(cred_obj["name"])
                        async with q_sem:
                            return n_s, await probe_credential_auth(cpa, cred_obj)

                    q_pairs = await asyncio.gather(*(_q_probe(c) for c in scoped))
                    q_now_iso = datetime.fromtimestamp(now_ts, tz=timezone.utc).isoformat()
                    next_scoped: list[dict[str, Any]] = []
                    q_cred_map = {str(c.get("name")): c for c in scoped if c.get("name")}
                    for qname, qres in q_pairs:
                        qrec = self._ensure_record(st, qname)
                        qstatus = str(qres.get("status") or "unknown")
                        if qstatus in ("ok", "requires_sign_in", "error", "unknown"):
                            qrec.auth_status = qstatus  # type: ignore[assignment]
                            qrec.auth_message = str(qres.get("message") or "")
                            qrec.auth_checked_at = q_now_iso
                        quota = qres.get("quota")
                        if not isinstance(quota, dict):
                            next_scoped.append(q_cred_map[qname])
                            continue
                        qrec.five_hour_used_pct = quota.get("five_hour_used_pct")
                        qrec.five_hour_reset_at = quota.get("five_hour_reset_at")
                        qrec.weekly_used_pct = quota.get("weekly_used_pct")
                        qrec.weekly_reset_at = quota.get("weekly_reset_at")
                        qrec.quota_updated_at = q_now_iso
                        if policy.quota_brake_enabled:
                            should_brake, reason, until_iso = self._evaluate_quota_brake(
                                quota, policy, q_cred_map[qname], local_created_map.get(qname), now_ts
                            )
                            if should_brake:
                                was_thr = qrec.quota_throttled
                                qrec.quota_throttled = True
                                qrec.quota_throttle_reason = reason
                                qrec.quota_throttled_until = until_iso
                                skipped_quota += 1
                                self._push_log(f"[额度刹车] {qname}：{reason}，跳过探针并休眠降权")
                                if not was_thr:
                                    self._append_event(
                                        st,
                                        HealthEngineEvent(
                                            cpa_name=qname,
                                            kind="quota_brake",
                                            message=f"额度软刹车：{reason}，已休眠降权",
                                        ),
                                    )
                                if policy.adjust_priority and qname not in locked_set:
                                    try:
                                        await cpa.patch_credential_routing(
                                            qname,
                                            priority=policy.degraded_priority,
                                            weight=policy.degraded_weight if policy.sync_weight else None,
                                        )
                                    except Exception as exc:
                                        errors.append(f"quota patch {qname}: {exc}")
                                continue
                            elif qrec.quota_throttled:
                                qrec.quota_throttled = False
                                qrec.quota_throttle_reason = None
                                qrec.quota_throttled_until = None
                        next_scoped.append(q_cred_map[qname])
                    scoped = next_scoped

                do_audio = mode in ("full", "audio_only") and policy.enable_audio_probe
                do_candy = mode in ("full", "candy_only") and policy.enable_candy_eval
                audio_results: dict[str, str] = {}
                candy_decisions: dict[str, str] = {}
                total_steps = len(scoped) * ((1 if do_audio else 0) + (1 if do_candy else 0))
                self._progress["total"] = total_steps
                self._progress["done"] = 0
                self._push_log(
                    f"目标账号 {len(scoped)} 个（跳过 Free {skipped_free} / 静置 {skipped_cooldown} / 额度刹车 {skipped_quota}），共 {total_steps} 个检测步骤"
                )

                # Phase 1: codex-pool-style input_audio probe
                if do_audio and scoped:
                    self._current_phase = "audio_probe"
                    self._progress["phase_label"] = "音频探针检测中"
                    sem = asyncio.Semaphore(max(1, policy.audio_probe_concurrency))

                    async def _probe_one(cred: dict[str, Any]) -> tuple[str, dict[str, Any]]:
                        name_s = str(cred["name"])
                        async with sem:
                            self._progress["current_account"] = name_s
                            res = await probe_credential_audio(
                                cpa,
                                cred,
                                model=policy.model,
                                probe_url=policy.audio_probe_url,
                            )
                            self._progress["done"] = int(self._progress["done"]) + 1
                            st_lbl = {"ok": "通过", "unavailable": "拒收无音频", "error": "异常"}.get(
                                res.get("status", ""), res.get("status", "")
                            )
                            self._push_log(f"[音频] {name_s} → {st_lbl}（{res.get('message', '')}）")
                            return name_s, res

                    results = await asyncio.gather(*(_probe_one(c) for c in scoped))
                    now_iso = utc_now_iso()
                    for name, res in results:
                        rec = self._ensure_record(st, name)
                        status_val = res["status"]
                        rec.audio_status = status_val
                        rec.audio_http_status = res.get("http_status")
                        rec.audio_message = str(res.get("message") or "")[:240]
                        rec.audio_checked_at = now_iso
                        audio_results[name] = status_val
                        if status_val == "unavailable":
                            self._append_event(
                                st,
                                HealthEngineEvent(
                                    cpa_name=name,
                                    kind="audio_unavailable",
                                    message=f"音频探针拒收 ({policy.model}): {rec.audio_message}",
                                ),
                            )
                        elif status_val == "ok":
                            self._append_event(
                                st,
                                HealthEngineEvent(
                                    cpa_name=name,
                                    kind="audio_ok",
                                    message=f"音频探针通过 ({policy.model})",
                                ),
                            )

                # Phase 2: Built-in native candy eval 1+2 confirmation (zero external plugin dependency)
                if do_candy and scoped:
                    self._current_phase = "candy_eval"
                    self._progress["phase_label"] = "糖果首测 (1x)"
                    st.candy_plugin_available = True
                    try:
                        sem_c = asyncio.Semaphore(max(1, policy.audio_probe_concurrency))

                        async def _run_candy_n(
                            cred_obj: dict[str, Any],
                            runs: int,
                            *,
                            count_step: bool = False,
                            tag: str = "糖果",
                        ) -> tuple[str, list[bool] | None]:
                            name_s = str(cred_obj["name"])
                            async with sem_c:
                                self._progress["current_account"] = name_s
                                recs = await self._native_eval.run_candy_sync(
                                    cpa,
                                    cred_obj,
                                    model=policy.model.strip(),
                                    effort=policy.effort.strip(),
                                    runs=runs,
                                )
                                if count_step:
                                    self._progress["done"] = int(self._progress["done"]) + 1
                                if len(recs) == runs and all(r.get("status") in ("correct", "wrong") for r in recs):
                                    ans_list = [r["status"] == "correct" for r in recs]
                                    lbl = "/".join("对" if x else "错" for x in ans_list)
                                    self._push_log(f"[{tag}] {name_s} → {lbl}")
                                    return name_s, ans_list
                                err_hint = ""
                                if recs and recs[-1].get("error"):
                                    err_hint = f"（{str(recs[-1]['error'])[:80]}）"
                                self._push_log(f"[{tag}] {name_s} → 无有效结论{err_hint}")
                                return name_s, None

                        first_pairs = await asyncio.gather(
                            *(_run_candy_n(c, 1, count_step=True, tag="糖果首测") for c in scoped)
                        )
                        first_map = dict(first_pairs)
                        groups: dict[int, list[dict[str, Any]]] = {
                            policy.degraded_priority: [],
                            policy.normal_priority: [],
                        }
                        now_iso = utc_now_iso()
                        for c in scoped:
                            name = str(c["name"])
                            ans = first_map.get(name)
                            rec = self._ensure_record(st, name)
                            rec.candy_checked_at = now_iso
                            if ans is None:
                                rec.candy_status = "inconclusive"
                                rec.candy_message = "首测无有效结论"
                                candy_decisions[name] = "inconclusive"
                                continue
                            cur_prio = c.get("priority") if c.get("priority") is not None else 0
                            if cur_prio == policy.degraded_priority and ans[0]:
                                groups[policy.normal_priority].append(c)
                            elif cur_prio == policy.normal_priority and not ans[0]:
                                groups[policy.degraded_priority].append(c)
                            else:
                                rec.candy_status = "pass" if ans[0] else "degraded"
                                rec.candy_message = "首测答对" if ans[0] else "首测答错"
                                candy_decisions[name] = rec.candy_status

                        for target_prio in (policy.degraded_priority, policy.normal_priority):
                            grp = groups[target_prio]
                            if not grp:
                                continue
                            want_correct = target_prio == policy.normal_priority
                            if want_correct and policy.candy_recovery_delay_sec > 0:
                                self._current_phase = "candy_recovery_wait"
                                self._progress["phase_label"] = f"恢复复测等待 ({policy.candy_recovery_delay_sec}s)"
                                self._push_log(f"等待 {policy.candy_recovery_delay_sec}s 后复测 {len(grp)} 个拟恢复账号…")
                                await self._sleep(float(policy.candy_recovery_delay_sec))
                            self._current_phase = "candy_retest"
                            self._progress["phase_label"] = "糖果复测 (2x)"
                            rep_pairs = await asyncio.gather(*(_run_candy_n(c, 2, tag="糖果复测") for c in grp))
                            rep_map = dict(rep_pairs)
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
                                elif ans == [want_correct, want_correct]:
                                    rec.candy_status = "pass" if want_correct else "degraded"
                                    rec.candy_message = "三次均答对" if want_correct else "三次均答错"
                                    candy_decisions[name] = rec.candy_status
                                    self._append_event(
                                        st,
                                        HealthEngineEvent(
                                            cpa_name=name,
                                            kind="candy_pass" if want_correct else "candy_degraded",
                                            message=f"内置糖果 1+2 判定：{rec.candy_message}",
                                        ),
                                    )
                                else:
                                    rec.candy_status = "inconclusive"
                                    rec.candy_message = "三次答题结果不一致"
                                    candy_decisions[name] = "inconclusive"
                    except Exception as exc:
                        errors.append(f"candy: {exc}")

                # Phase 3: Combined verdict + routing sync
                self._current_phase = "reconciling_routing"
                self._progress["phase_label"] = "同步 CPA 路由优先级"
                self._progress["current_account"] = ""
                guard_state = self.store.get_priority_guard_state()
                guard_now = self._now()
                guard_cutoff = guard_now - (guard_state.policy.window_minutes * 60.0)
                cred_by_name = {str(c.get("name")): c for c in scoped if c.get("name")}
                for name, cred in cred_by_name.items():
                    rec = self._ensure_record(st, name)
                    a_stat = audio_results.get(name)
                    c_stat = candy_decisions.get(name)

                    target_prio: int | None = None
                    target_weight: int | None = None
                    reasons: list[str] = []

                    if a_stat == "unavailable" or c_stat == "degraded":
                        rec.health_verdict = "degraded"
                        target_prio = policy.degraded_priority
                        target_weight = policy.degraded_weight if policy.sync_weight else None
                        if a_stat == "unavailable":
                            reasons.append("音频拒收")
                        if c_stat == "degraded":
                            reasons.append("糖果三次答错")
                        if policy.cooldown_enabled and not is_account_in_cooldown(rec, guard_now):
                            rec.cooldown_started_at = datetime.fromtimestamp(guard_now, tz=timezone.utc).isoformat()
                            rec.cooldown_until = datetime.fromtimestamp(
                                guard_now + float(policy.cooldown_hours) * 3600.0,
                                tz=timezone.utc,
                            ).isoformat()
                            rec.cooldown_reason = " + ".join(reasons) or "健康巡检异常"
                            self._append_event(
                                st,
                                HealthEngineEvent(
                                    cpa_name=name,
                                    kind="cooldown",
                                    message=f"进入 {policy.cooldown_hours}h 静置冷却（{rec.cooldown_reason}）",
                                ),
                            )
                            self._push_log(f"[静置隔离] {name} 进入 {policy.cooldown_hours}h 静置冷却")
                    else:
                        # Healthy only when at least one probe succeeded and none failed/inconclusive
                        positive_audio = a_stat == "ok"
                        positive_candy = c_stat == "pass"
                        no_bad_audio = a_stat in (None, "ok")
                        no_bad_candy = c_stat in (None, "pass")
                        if (positive_audio or positive_candy) and no_bad_audio and no_bad_candy:
                            rec.health_verdict = "healthy"
                            rec.cooldown_started_at = None
                            rec.cooldown_until = None
                            rec.cooldown_reason = None
                            if mode == "full" or (mode == "audio_only" and positive_audio) or (mode == "candy_only" and positive_candy):
                                if is_account_quota_throttled(rec, guard_now):
                                    target_prio = policy.degraded_priority
                                    target_weight = policy.degraded_weight if policy.sync_weight else None
                                    reasons.append("额度软刹车保持休眠")
                                else:
                                    target_prio = policy.normal_priority
                                    target_weight = policy.normal_weight if policy.sync_weight else None
                                    if positive_audio:
                                        reasons.append("音频通过")
                                    if positive_candy:
                                        reasons.append("糖果通过")

                    if target_prio is None or not policy.adjust_priority:
                        if target_prio is not None and not policy.adjust_priority:
                            self._push_log(f"[路由] {name} 未调整：策略未开启自动调权")
                        continue
                    if name in locked_set:
                        self._push_log(f"[路由] {name} 跳过调权：账号已锁定")
                        continue

                    cur_prio = cred.get("priority") if cred.get("priority") is not None else 0
                    cur_weight = cred.get("weight") if cred.get("weight") is not None else 1
                    # Respect active 529-guard ceiling so health pass does not override 529 demotion
                    if guard_state.policy.enabled and target_prio > cur_prio:
                        g_acct = guard_state.accounts.get(name)
                        if g_acct is not None and g_acct.hit_timestamps:
                            w_hits = sum(1 for ts in g_acct.hit_timestamps if ts >= guard_cutoff)
                            if w_hits > 0:
                                from .priority_guard import resolve_tier

                                g_tier = resolve_tier(w_hits, guard_state.policy.tiers)
                                if g_tier.priority < target_prio:
                                    self._push_log(
                                        f"[路由] {name} 暂缓恢复至 P={target_prio}：529 窗口内仍有 {w_hits} 次命中（保持上限 P={g_tier.priority}）"
                                    )
                                    target_prio = g_tier.priority
                                    if policy.sync_weight and guard_state.policy.sync_weight:
                                        target_weight = min(target_weight, g_tier.weight) if target_weight is not None else g_tier.weight
                    need_prio = cur_prio != target_prio
                    need_weight = target_weight is not None and cur_weight != target_weight
                    if not (need_prio or need_weight):
                        continue

                    try:
                        await cpa.patch_credential_routing(name, priority=target_prio, weight=target_weight)
                        is_degrade = target_prio < cur_prio or (
                            target_prio == cur_prio and target_weight is not None and target_weight < cur_weight
                        )
                        aff_note = ""
                        if is_degrade and policy.clear_affinity_on_degrade:
                            try:
                                aff = await cpa.clear_session_affinity(name)
                                aff_note = f"，已清粘性 {aff.get('removed', 0)} 条"
                            except Exception as aff_exc:
                                aff_note = f"，清粘性失败({aff_exc})"
                        rec.last_transition_at = utc_now_iso()
                        reason_text = " + ".join(reasons)
                        w_note = f", W {cur_weight}→{target_weight}" if target_weight is not None else ""
                        line = f"{name}：P {cur_prio}→{target_prio}{w_note}（{reason_text}）{aff_note}"
                        self._push_log(f"[路由] {line}")
                        self._append_event(
                            st,
                            HealthEngineEvent(
                                cpa_name=name,
                                kind="adjusted" if is_degrade else "recovered",
                                message=line,
                            ),
                        )
                        if is_degrade:
                            degraded_notes.append(f"- {line}")
                        else:
                            recovered_notes.append(f"- {line}")
                    except Exception as exc:
                        self._push_log(f"[路由错误] {name}: {exc}")
                        errors.append(f"patch {name}: {exc}")

                # Phase 4: Notifications on actual transitions
                if is_notification_configured(policy.notifications):
                    if degraded_notes:
                        body = f"健康巡检 · {policy.model}\n\n" + "\n".join(degraded_notes) + "\n\n已降低使用优先级并清理粘性。"
                        nres = await send_notifications(policy.notifications, "CPA 巡检：账号降智/音频异常", body, transport=self._notify_transport)
                        if not nres["ok"] and nres["errors"]:
                            errors.append("notify: " + "; ".join(nres["errors"]))
                    if recovered_notes:
                        body = f"健康巡检 · {policy.model}\n\n" + "\n".join(recovered_notes) + "\n\n已恢复使用优先级。"
                        nres = await send_notifications(policy.notifications, "CPA 巡检：账号恢复正常", body, transport=self._notify_transport)
                        if not nres["ok"] and nres["errors"]:
                            errors.append("notify: " + "; ".join(nres["errors"]))

                st.last_run_at = utc_now_iso()
                cd_note = f" / 静置 {skipped_cooldown}" if skipped_cooldown > 0 else ""
                qb_note = f" / 额度刹车 {skipped_quota}" if skipped_quota > 0 else ""
                st.last_run_summary = (
                    f"巡检 {len(scoped)} 号（跳过 Free {skipped_free}{cd_note}{qb_note}），"
                    f"降权 {len(degraded_notes)}，恢复 {len(recovered_notes)}"
                )
                st.last_error = "; ".join(errors) if errors else None
                self._append_event(st, HealthEngineEvent(kind="run", message=st.last_run_summary))
                self._progress["phase_label"] = "已完成"
                self._progress["current_account"] = ""
                self._progress["finished_at"] = st.last_run_at
                self._progress["done"] = self._progress["total"]
                self._push_log(f"巡检完成：{st.last_run_summary}")
                await self.store.save_health_engine_state(st)
                return self.get_snapshot(state=st)
            finally:
                self._running = False
                self._current_phase = None
