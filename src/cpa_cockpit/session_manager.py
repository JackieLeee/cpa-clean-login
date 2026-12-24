"""Lifecycle orchestration for isolated login sessions, background checks, and CPA sync."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import signal
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .browser_adapter import check_environment
from .cpa_client import (
    CPAClient,
    CPAClientError,
    diff_new_credential,
    extract_live_work_by_account,
    hydrate_matched_credential,
    slim_credentials_for_reconcile,
)
from .cpa_config_editor import (
    RECOMMENDED_CPA_YAML,
    apply_cpa_routing_hardening,
    read_local_cpa_routing,
    resolve_cpa_config_path,
)
from .dot_bridge import DotBridgeClient, DotBridgeError, mask_api_key, pick_best_dot_account
from .identity import generate_pinned_identity, is_firefox_fingerprint, summarize_identity
from .model_routing import evaluate_pool_routing
from .native_eval import NativeEvalService
from .oauth_callback import normalize_codex_oauth_redirect_url
from .models import (
    AccountBindRequest,
    AccountRecord,
    BackgroundJobState,
    CooldownUpdate,
    IdentityCheckResult,
    LoginMode,
    LoginSessionState,
    OsFamily,
    ProtectionPolicyUpdate,
    ProxyScoreResult,
    QuotaGuardUpdate,
    RoutingPolicyUpdate,
    SafetyApplyRequest,
    redact_proxy_secrets,
    utc_now_iso,
)
from .protection_engine import (
    ProtectionEngine,
    apply_account_display_overrides,
    is_account_in_cooldown,
    is_account_in_true_idle,
    is_account_quota_throttled,
)
from .proxies import compute_proxy_occupancy, normalize_proxy_url_key, probe_proxies_batch
from .proxy_scoring import score_all_proxies
from .storage import StateStore, make_account_key
from .token_importer import (
    build_cpa_credential_json,
    parse_token_import_payload,
    to_public_preview,
)


class SessionError(Exception):
    """Domain error with explicit HTTP status code."""

    def __init__(self, message: str, status_code: int = 400, code: str = "bad_request") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


@dataclass
class ActiveLoginRuntime:
    state: LoginSessionState
    process: asyncio.subprocess.Process | None = None
    vnc_port: int | None = None
    proxy_url: str = ""
    before_snapshot: list[dict[str, Any]] = field(default_factory=list)
    os_family: OsFamily = "macos"
    reader_task: asyncio.Task[None] | None = None
    timeout_task: asyncio.Task[None] | None = None
    ready_event: asyncio.Event = field(default_factory=asyncio.Event)
    callback_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    generation: int = 0
    pending_new_record: AccountRecord | None = None
    pending_worker_responses: dict[str, asyncio.Future[Any]] = field(default_factory=dict)


_INTERACTIVE_LOGIN_ACTIVE_STATUSES = frozenset(
    {
        "starting",
        "awaiting_login",
        "callback_captured",
        "exchanging",
        "reconciling",
        "conflict",
    }
)

_TERMINAL_LOGIN_STATUSES = frozenset({"done", "error", "cancelled"})

_WORKER_READY_TIMEOUT_SEC = 45.0
_WORKER_READY_TIMEOUT_MESSAGE = (
    "登录浏览器在 45 秒内未进入可远程操控状态。"
    "常见原因：办公网出口加载 auth.openai.com 过慢，或主机内存不足触发 swap。"
    "可稍后重试、更换出口，或暂时关闭 standby 预热以降低内存争用。"
)


class SessionManager:
    """Coordinates CPA v8, proxy occupancy, isolated browser workers, and VNC sessions."""

    def __init__(
        self,
        store: StateStore,
        *,
        cpa_client_factory: Callable[[str, str], CPAClient] | None = None,
        identity_generator: Callable[..., dict[str, Any]] | None = None,
        worker_command: list[str] | None = None,
        priority_guard: Any | None = None,
        health_engine: Any | None = None,
        protection: ProtectionEngine | None = None,
        native_eval: NativeEvalService | None = None,
        enable_prewarm: bool | None = None,
        auto_probe_enabled: bool = True,
        dot_bridge_transport: Any = None,
    ) -> None:
        self.store = store
        self._cpa_client_factory = cpa_client_factory or (
            lambda base_url, key: CPAClient(base_url, key)
        )
        self._identity_generator = identity_generator or generate_pinned_identity
        self._worker_command = worker_command or [sys.executable, "-m", "cpa_cockpit.worker"]
        self._enable_prewarm = (worker_command is None) if enable_prewarm is None else enable_prewarm
        self._auto_probe_enabled = auto_probe_enabled
        self._login_lock = asyncio.Lock()
        self._bg_lock = asyncio.Lock()
        self._bg_active = False
        self._sessions: dict[str, ActiveLoginRuntime] = {}
        self._active_session_id: str | None = None
        self._jobs: dict[str, BackgroundJobState] = {}
        self._cancelled_jobs: set[str] = set()
        self._bg_processes: set[asyncio.subprocess.Process] = set()
        self._auto_probe_tasks: set[asyncio.Task[Any]] = set()
        self._standby_proc: asyncio.subprocess.Process | None = None
        self._standby_ready: bool = False
        self._standby_task: asyncio.Task[None] | None = None
        self._shutting_down: bool = False
        self._cpa_creds_cache: tuple[float, bool, list[dict[str, Any]]] | None = None
        self._cpa_creds_inflight: dict[bool, asyncio.Task[list[dict[str, Any]]]] = {}
        self._usage_cache: tuple[float, dict[str, Any] | None] | None = None
        self._usage_inflight: asyncio.Task[dict[str, Any] | None] | None = None
        self._live_activity_state: dict[str, dict[str, Any]] = {}
        self._dot_bridge_transport = dot_bridge_transport
        self.native_eval = native_eval or NativeEvalService(store, self.get_cpa_client)
        self.protection = protection or ProtectionEngine(
            store,
            self.get_cpa_client,
            native_eval=self.native_eval,
        )

    def get_cpa_client(self) -> CPAClient:
        cfg = self.store.get_config()
        return self._cpa_client_factory(cfg.cpa_base_url, cfg.cpa_management_key)

    def invalidate_cpa_cache(self) -> None:
        self._cpa_creds_cache = None
        self._usage_cache = None

    async def get_cached_observability_usage(
        self,
        *,
        force: bool = False,
        ttl_sec: float = 3.0,
    ) -> dict[str, Any] | None:
        """Best-effort 3s TTL + singleflight cache for CPA v8 /observability/usage."""
        now_m = time.monotonic()
        if not force and self._usage_cache is not None:
            cached_ts, cached_val = self._usage_cache
            if (now_m - cached_ts) < ttl_sec:
                return cached_val
        if self._usage_inflight is not None and not self._usage_inflight.done():
            return await self._usage_inflight

        async def _fetch_usage() -> dict[str, Any] | None:
            try:
                val = await self.get_cpa_client().get_observability_usage()
            except Exception:
                val = None
            self._usage_cache = (time.monotonic(), val)
            return val

        task = asyncio.create_task(_fetch_usage())
        self._usage_inflight = task
        try:
            return await task
        finally:
            if self._usage_inflight is task:
                self._usage_inflight = None

    def build_proxy_score_map(
        self,
        cpa_creds: list[dict[str, Any]],
        *,
        proxies: list[Any] | None = None,
        local_accounts: list[AccountRecord] | None = None,
    ) -> dict[str, float]:
        """Map both cpa_name and proxy_url to each node's 5-dimension cleanliness score."""
        p_list = proxies if proxies is not None else self.store.list_proxies()
        acc_list = local_accounts if local_accounts is not None else self.store.list_accounts()
        occ = compute_proxy_occupancy(p_list, acc_list, cpa_creds)
        scores, _ = score_all_proxies(p_list, occ)
        proxy_by_id = {p.id: p for p in p_list}
        local_by_cpa = {a.cpa_name: a for a in acc_list}
        proxy_by_url_key = {normalize_proxy_url_key(p.build_url(redact=False)): p for p in p_list}

        out: dict[str, float] = {}
        for p in p_list:
            sc = scores.get(p.id)
            if sc is not None:
                out[p.build_url(redact=False)] = float(sc.total)
        for cred in cpa_creds:
            name = str(cred.get("name") or "")
            if not name:
                continue
            rec = local_by_cpa.get(name)
            matched = proxy_by_id.get(rec.proxy_id) if (rec and rec.proxy_id) else None
            if matched is None:
                ck = normalize_proxy_url_key(cred.get("proxy_url"))
                if ck and ck in proxy_by_url_key:
                    matched = proxy_by_url_key[ck]
            if matched is not None and matched.id in scores:
                out[name] = float(scores[matched.id].total)
        return out

    async def get_cached_codex_credentials(
        self,
        *,
        include_proxy_url: bool = True,
        force: bool = False,
        ttl_sec: float = 3.0,
    ) -> list[dict[str, Any]]:
        """3s TTL + singleflight coalescing cache to avoid redundant CPA credential hydrations."""
        now_m = time.monotonic()
        if not force and self._cpa_creds_cache is not None:
            cached_ts, cached_with_proxy, cached_list = self._cpa_creds_cache
            if (now_m - cached_ts) < ttl_sec and (cached_with_proxy or not include_proxy_url):
                return [dict(c) for c in cached_list]

        existing_task = self._cpa_creds_inflight.get(include_proxy_url)
        if existing_task is not None and not existing_task.done():
            res = await existing_task
            return [dict(c) for c in res]

        async def _fetch() -> list[dict[str, Any]]:
            creds = await self.get_cpa_client().list_codex_credentials(include_proxy_url=include_proxy_url)
            self._cpa_creds_cache = (time.monotonic(), include_proxy_url, [dict(c) for c in creds])
            return creds

        task = asyncio.create_task(_fetch())
        self._cpa_creds_inflight[include_proxy_url] = task
        try:
            res = await task
            return [dict(c) for c in res]
        finally:
            if self._cpa_creds_inflight.get(include_proxy_url) is task:
                self._cpa_creds_inflight.pop(include_proxy_url, None)

    async def _kill_process_group(self, proc: asyncio.subprocess.Process | None) -> None:
        if proc is None or proc.returncode is not None:
            return
        try:
            if proc.stdin and not proc.stdin.is_closing():
                try:
                    proc.stdin.write((json.dumps({"cmd": "close"}) + "\n").encode("utf-8"))
                    await proc.stdin.drain()
                except Exception:
                    pass
                try:
                    proc.stdin.close()
                except Exception:
                    pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=5.0)
                return
            except asyncio.TimeoutError:
                pass

            if os.name == "posix":
                try:
                    os.killpg(proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    return
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.5)
                    return
                except asyncio.TimeoutError:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        return
            else:
                proc.kill()
            await proc.wait()
        except Exception:
            pass

    def _interactive_login_active(self) -> bool:
        active = self.get_active_login_state()
        return active is not None and active.status in _INTERACTIVE_LOGIN_ACTIVE_STATUSES

    def _trim_finished_login_runtimes(self) -> None:
        """Drop heavy in-memory login payloads once a session is no longer interactive."""
        if self._active_session_id:
            active_rt = self._sessions.get(self._active_session_id)
            if active_rt and active_rt.state.status in _TERMINAL_LOGIN_STATUSES:
                self._active_session_id = None
        for rt in self._sessions.values():
            if rt.state.status not in _TERMINAL_LOGIN_STATUSES:
                continue
            rt.before_snapshot.clear()
            if rt.proxy_url:
                rt.proxy_url = ""
            if rt.vnc_port is not None:
                rt.vnc_port = None
            if rt.state.pages:
                rt.state.pages = []

    def _schedule_prewarm_if_idle(self) -> None:
        """Start standby prewarm only when no interactive login holds the login slot."""
        self._trim_finished_login_runtimes()
        if self._interactive_login_active():
            return
        self.start_prewarm()

    def start_prewarm(self) -> None:
        """Kick off a background standby worker so login browsers open faster."""
        if self._shutting_down or not self._enable_prewarm:
            return
        if not self.store.get_config().prewarm_browser_worker:
            return
        if self._standby_proc is not None and self._standby_proc.returncode is None:
            return
        if self._standby_task is not None and not self._standby_task.done():
            return
        self._standby_task = asyncio.create_task(self._prewarm_worker_task())

    async def _prewarm_worker_task(self) -> None:
        cfg = self.store.get_config()
        if self._shutting_down or not cfg.prewarm_browser_worker:
            return
        proc: asyncio.subprocess.Process | None = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *self._worker_command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
            )
            assert proc.stdin is not None and proc.stdout is not None
            self._standby_proc = proc
            self._standby_ready = False
            standby_payload = {
                "mode": "standby",
                "display_width": cfg.display_width,
                "display_height": cfg.display_height,
            }
            proc.stdin.write((json.dumps(standby_payload) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            deadline = asyncio.get_running_loop().time() + 30.0
            while not self._shutting_down:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise TimeoutError("Standby worker prewarm timed out")
                line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=remaining)
                if not line_bytes:
                    break
                text = line_bytes.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    ev = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if ev.get("event") == "standby_ready":
                    self._standby_ready = True
                    return
                if ev.get("event") == "error":
                    break
            await self._kill_process_group(proc)
            if self._standby_proc is proc:
                self._standby_proc = None
                self._standby_ready = False
        except asyncio.CancelledError:
            if proc is not None:
                await self._kill_process_group(proc)
            if self._standby_proc is proc:
                self._standby_proc = None
                self._standby_ready = False
            raise
        except Exception:
            if proc is not None:
                await self._kill_process_group(proc)
            if self._standby_proc is proc:
                self._standby_proc = None
                self._standby_ready = False

    async def _spawn_login_worker(self, launch_payload: dict[str, Any]) -> asyncio.subprocess.Process:
        """Reuse a pre-warmed standby worker if ready; otherwise spawn cold."""
        if self._standby_ready and self._standby_proc is not None and self._standby_proc.returncode is None:
            proc = self._standby_proc
            self._standby_proc = None
            self._standby_ready = False
            try:
                assert proc.stdin is not None
                cmd = {"cmd": "launch_login", **launch_payload}
                proc.stdin.write((json.dumps(cmd) + "\n").encode("utf-8"))
                await proc.stdin.drain()
                return proc
            except Exception:
                await self._kill_process_group(proc)

        proc = await asyncio.create_subprocess_exec(
            *self._worker_command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        assert proc.stdin is not None
        proc.stdin.write((json.dumps(launch_payload) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        return proc

    def get_prewarm_status(self) -> dict[str, Any]:
        return {
            "enabled": bool(self._enable_prewarm and self.store.get_config().prewarm_browser_worker),
            "ready": bool(self._standby_ready and self._standby_proc is not None and self._standby_proc.returncode is None),
            "warming": bool(self._standby_task is not None and not self._standby_task.done()),
        }

    def schedule_auto_probe(self, proxy_ids: list[str]) -> bool:
        """Schedule background HTTP probing for newly added/imported proxies."""
        if self._shutting_down or not self._auto_probe_enabled or not proxy_ids:
            return False
        if not self.store.get_config().auto_probe_on_add:
            return False

        async def _runner() -> None:
            try:
                await probe_proxies_batch(self.store, proxy_ids=proxy_ids)
            except asyncio.CancelledError:
                raise
            except Exception:
                pass

        task = asyncio.create_task(_runner())
        self._auto_probe_tasks.add(task)
        task.add_done_callback(self._auto_probe_tasks.discard)
        return True

    async def shutdown(self) -> None:
        """Terminate all active worker processes and cancel pending OAuth sessions."""
        self._shutting_down = True
        if self._standby_task is not None:
            self._standby_task.cancel()
            try:
                await self._standby_task
            except (asyncio.CancelledError, Exception):
                pass
            self._standby_task = None
        if self._standby_proc is not None:
            await self._kill_process_group(self._standby_proc)
            self._standby_proc = None
            self._standby_ready = False
        for task in list(self._auto_probe_tasks):
            task.cancel()
        for sid in list(self._sessions.keys()):
            rt = self._sessions[sid]
            if rt.timeout_task:
                rt.timeout_task.cancel()
            if rt.reader_task:
                rt.reader_task.cancel()
            await self._kill_process_group(rt.process)
            if rt.state.oauth_state and rt.state.status in ("starting", "awaiting_login"):
                try:
                    await self.get_cpa_client().cancel_oauth_session(rt.state.oauth_state)
                except Exception:
                    pass
            await self.store.cleanup_staging(sid)
        for proc in list(self._bg_processes):
            await self._kill_process_group(proc)
        await self.native_eval.shutdown()

    # ---- Accounts & CPA Sync ----

    def _active_login_target_cpa_name(self) -> str | None:
        active = self.get_active_login_state()
        if active and active.status in (
            "starting",
            "awaiting_login",
            "callback_captured",
            "exchanging",
            "reconciling",
            "conflict",
        ):
            return active.target_cpa_name
        return None

    async def prune_missing_accounts(self) -> dict[str, Any]:
        """Delete local isolation records whose cpa_name no longer exists in live CPA."""
        cpa_creds = await self.get_cpa_client().list_codex_credentials(include_proxy_url=False)
        live_names = {c["name"] for c in cpa_creds if c.get("name")}
        protected = self._active_login_target_cpa_name()
        deleted_keys: list[str] = []
        deleted_names: list[str] = []
        for rec in self.store.list_accounts():
            if rec.cpa_name in live_names:
                continue
            if protected and rec.cpa_name == protected:
                continue
            if await self.store.delete_account(rec.account_key):
                deleted_keys.append(rec.account_key)
                deleted_names.append(rec.cpa_name)
        return {
            "deleted_count": len(deleted_keys),
            "deleted_keys": deleted_keys,
            "deleted_cpa_names": deleted_names,
        }

    def _get_dot_bridge_client(self, bridge_url: str | None = None) -> DotBridgeClient:
        url = bridge_url or self.protection.get_dot_bridge_config().bridge_url
        return DotBridgeClient(url, transport=self._dot_bridge_transport)

    async def get_dot_bridge_status(self) -> dict[str, Any]:
        p_st = self.store.get_protection_state()
        cfg = p_st.dot_bridge
        enabled_accounts = sorted(
            name for name, rec in p_st.accounts.items() if rec.dot_enabled
        )
        accounts_eval: dict[str, dict[str, Any]] = {}
        for name, rec in p_st.accounts.items():
            if (
                rec.dot_enabled
                or rec.dot_candy_status != "unknown"
                or rec.dot_pelican_status != "unknown"
                or rec.dot_last_test_at is not None
            ):
                accounts_eval[name] = {
                    "dot_enabled": bool(rec.dot_enabled),
                    "dot_candy_status": rec.dot_candy_status,
                    "dot_candy_answer": rec.dot_candy_answer,
                    "dot_candy_model": rec.dot_candy_model,
                    "dot_candy_latency_ms": rec.dot_candy_latency_ms,
                    "dot_candy_checked_at": rec.dot_candy_checked_at,
                    "dot_candy_snippet": rec.dot_candy_snippet,
                    "dot_pelican_status": rec.dot_pelican_status,
                    "dot_pelican_model": rec.dot_pelican_model,
                    "dot_pelican_checked_at": rec.dot_pelican_checked_at,
                    "has_pelican_markup": bool(rec.dot_pelican_markup),
                    "dot_last_test_ok": rec.dot_last_test_ok,
                    "dot_last_test_at": rec.dot_last_test_at,
                    "dot_last_test_error": rec.dot_last_test_error,
                }
        live: dict[str, Any] = {
            "reachable": False,
            "connected": False,
            "upstream": None,
            "models": [],
            "rate_limits": None,
            "has_api_key": False,
            "api_key_masked": "",
            "usage_history": [],
            "error": None,
        }
        client = self._get_dot_bridge_client(cfg.bridge_url)
        try:
            st = await client.get_state()
            up = st.get("upstream") or {}
            key = st.get("api_key") or ""
            usage_history: list[dict[str, Any]] = []
            try:
                usage_history = await client.get_usage_history()
            except DotBridgeError:
                usage_history = []
            live.update(
                {
                    "reachable": True,
                    "connected": bool(up.get("connected")),
                    "upstream": {
                        "connected": bool(up.get("connected")),
                        "email": up.get("email"),
                        "plan": up.get("plan"),
                        "verified": up.get("verified"),
                        "error": up.get("error"),
                    },
                    "models": st.get("models") or [],
                    "rate_limits": st.get("rate_limits"),
                    "has_api_key": bool(key),
                    "api_key_masked": mask_api_key(key),
                    "usage_history": usage_history,
                }
            )
        except DotBridgeError as exc:
            live["error"] = str(exc)
        return {
            "config": cfg.model_dump(mode="json"),
            "enabled_accounts": enabled_accounts,
            "accounts_eval": accounts_eval,
            "live": live,
        }

    async def run_dot_bridge_eval(self, req: Any) -> dict[str, Any]:
        """Run ping / candy / pelican degradation tests against one or more opted-in Dot accounts."""
        from .native_eval import (
            CANDY_EXPECTED_ANSWER,
            CANDY_PROMPT,
            PELICAN_PROMPTS,
            extract_pelican_markup,
            parse_candy_answer,
        )

        st = self.store.get_protection_state()
        raw_names = [str(n).strip() for n in (req.cpa_names or []) if str(n).strip()]
        if raw_names:
            targets = list(dict.fromkeys(raw_names))
        elif st.dot_bridge.active_cpa_name:
            targets = [st.dot_bridge.active_cpa_name]
        else:
            creds = await self.get_cached_codex_credentials(include_proxy_url=False)
            picked = pick_best_dot_account(creds, st.accounts, st.policy, time.time())
            if not picked:
                raise SessionError(
                    "当前没有已手动开启 ChatGPT Dot 授权的账号",
                    status_code=400,
                    code="dot_no_eligible_account",
                )
            targets = [picked]

        original_active = st.dot_bridge.active_cpa_name
        current_active = original_active
        model = str(req.model or "gpt-6.3-astra").strip() or "gpt-6.3-astra"
        effort = str(req.effort or "low").strip() or "low"
        test_type = str(req.test_type or "candy")
        pelican_variant = str(getattr(req, "pelican_variant", "original") or "original")
        if test_type == "ping":
            prompt = "Reply with exactly: PONG"
        elif test_type == "pelican":
            prompt = PELICAN_PROMPTS.get(pelican_variant, PELICAN_PROMPTS["original"])[1]
        else:
            prompt = CANDY_PROMPT

        results: list[dict[str, Any]] = []
        for target in targets:
            st = self.store.get_protection_state()
            rec = st.accounts.get(target)
            if rec is None or not rec.dot_enabled:
                results.append(
                    {
                        "cpa_name": target,
                        "ok": False,
                        "test_type": test_type,
                        "status": "skipped",
                        "error": "账号尚未手动开启 ChatGPT Dot 授权",
                    }
                )
                continue

            if target != current_active:
                try:
                    await self.sync_dot_bridge_account(target)
                    current_active = target
                except (SessionError, DotBridgeError) as exc:
                    st = self.store.get_protection_state()
                    rec = st.accounts.get(target)
                    if rec is not None:
                        rec.dot_last_test_ok = False
                        rec.dot_last_test_at = utc_now_iso()
                        rec.dot_last_test_error = str(exc)
                        await self.store.save_protection_state(st)
                    results.append(
                        {
                            "cpa_name": target,
                            "ok": False,
                            "test_type": test_type,
                            "status": "error",
                            "error": str(exc),
                        }
                    )
                    continue

            try:
                res = await self._get_dot_bridge_client().run_test_prompt(
                    model=model,
                    effort=effort,
                    prompt=prompt,
                )
            except DotBridgeError as exc:
                res = {
                    "ok": False,
                    "requested_model": model,
                    "effective_model": model,
                    "effort": effort,
                    "text": "",
                    "error": str(exc),
                }

            st = self.store.get_protection_state()
            rec = st.accounts.get(target)
            now_iso = utc_now_iso()
            eff_model = str(res.get("effective_model") or model)
            lat_ms = int(res["latency_ms"]) if res.get("latency_ms") is not None else None
            text_out = str(res.get("text") or "")
            err_out = res.get("error")

            item_status = "ok" if res.get("ok") else "error"
            answer: int | None = None
            has_pelican = False

            if rec is not None:
                rec.dot_last_test_ok = bool(res.get("ok"))
                rec.dot_last_test_at = now_iso
                rec.dot_last_test_error = str(err_out) if err_out else None

                if test_type == "candy":
                    if res.get("ok"):
                        item_status, answer = parse_candy_answer(text_out, expected=CANDY_EXPECTED_ANSWER)
                    else:
                        item_status, answer = "error", None
                    rec.dot_candy_status = item_status  # type: ignore[assignment]
                    rec.dot_candy_answer = answer
                    rec.dot_candy_model = eff_model
                    rec.dot_candy_latency_ms = lat_ms
                    rec.dot_candy_checked_at = now_iso
                    rec.dot_candy_snippet = (text_out or str(err_out or ""))[:300]
                elif test_type == "pelican":
                    markup = extract_pelican_markup(text_out) if res.get("ok") else ""
                    if markup:
                        item_status = "completed"
                        has_pelican = True
                        rec.dot_pelican_status = "completed"
                        rec.dot_pelican_markup = markup[:48000]
                    else:
                        item_status = "error"
                        rec.dot_pelican_status = "error"
                        rec.dot_pelican_markup = None
                    rec.dot_pelican_model = eff_model
                    rec.dot_pelican_checked_at = now_iso

                await self.store.save_protection_state(st)

            results.append(
                {
                    "cpa_name": target,
                    "ok": bool(res.get("ok")) and item_status not in ("error", "wrong"),
                    "test_type": test_type,
                    "status": item_status,
                    "answer": answer,
                    "effective_model": eff_model,
                    "latency_ms": lat_ms,
                    "ttft_ms": res.get("ttft_ms"),
                    "tokens_per_sec": res.get("tokens_per_sec"),
                    "text_snippet": text_out[:240],
                    "has_pelican_markup": has_pelican,
                    "error": err_out,
                }
            )

        if len(targets) > 1 and original_active and original_active != current_active:
            st_after = self.store.get_protection_state()
            orig_rec = st_after.accounts.get(original_active)
            if orig_rec is not None and orig_rec.dot_enabled:
                try:
                    await self.sync_dot_bridge_account(original_active)
                except Exception:
                    pass

        return {
            "ok": True,
            "test_type": test_type,
            "results": results,
            "status": await self.get_dot_bridge_status(),
        }

    async def test_dot_bridge(
        self,
        *,
        model: str | None = None,
        effort: str = "low",
        prompt: str | None = None,
    ) -> dict[str, Any]:
        """Run a live connectivity test against chatgpt-dot-bridge and return result + refreshed status."""
        client = self._get_dot_bridge_client()
        target_model = str(model or "").strip()
        if not target_model:
            try:
                st = await client.get_state()
                models = st.get("models") or []
                if models:
                    target_model = str(models[0]).strip()
            except DotBridgeError:
                pass
        if not target_model:
            target_model = "gpt-6.3-astra"
        result = await client.run_test_prompt(
            model=target_model,
            effort=str(effort or "low").strip() or "low",
            prompt=str(prompt or "Reply with exactly: PONG").strip() or "Reply with exactly: PONG",
        )
        status = await self.get_dot_bridge_status()
        return {"result": result, "status": status}

    async def sync_dot_bridge_account(self, cpa_name: str | None = None) -> dict[str, Any]:
        """Push an explicitly dot_enabled account's in-memory OAuth token to chatgpt-dot-bridge."""
        st = self.store.get_protection_state()
        cfg = st.dot_bridge
        cpa = self.get_cpa_client()
        creds = await self.get_cached_codex_credentials(include_proxy_url=False)
        target_name = (cpa_name or "").strip() or None
        if target_name is not None:
            rec = st.accounts.get(target_name)
            if rec is None or not rec.dot_enabled:
                raise SessionError(
                    f"账号 {target_name} 尚未手动开启 ChatGPT Dot 授权",
                    status_code=400,
                    code="dot_not_enabled",
                )
        else:
            target_name = pick_best_dot_account(
                creds,
                st.accounts,
                st.policy,
                time.time(),
                preferred_name=cfg.active_cpa_name,
            )
            if not target_name:
                raise SessionError(
                    "当前没有可用且已手动开启 ChatGPT Dot 授权的账号",
                    status_code=400,
                    code="dot_no_eligible_account",
                )

        raw = await cpa.download_credential_raw(target_name)
        access_tok = str(raw.get("access_token") or "").strip()
        if not access_tok:
            raise SessionError(f"账号 {target_name} 缺少 access_token", status_code=400, code="dot_missing_token")
        refresh_tok = str(raw.get("refresh_token") or "").strip()
        account_id = str(raw.get("account_id") or "").strip()

        client = self._get_dot_bridge_client(cfg.bridge_url)
        try:
            await client.set_manual_credential(
                access_token=access_tok,
                refresh_token=refresh_tok,
                account_id=account_id,
            )
        except DotBridgeError as exc:
            st.dot_bridge = st.dot_bridge.model_copy(update={"last_error": str(exc)})
            await self.store.save_protection_state(st)
            raise SessionError(str(exc), status_code=502, code="dot_bridge_error") from exc

        st.dot_bridge = st.dot_bridge.model_copy(
            update={
                "active_cpa_name": target_name,
                "last_synced_at": utc_now_iso(),
                "last_error": None,
            }
        )
        await self.store.save_protection_state(st)
        return await self.get_dot_bridge_status()

    async def disconnect_dot_bridge(self) -> None:
        st = self.store.get_protection_state()
        client = self._get_dot_bridge_client(st.dot_bridge.bridge_url)
        try:
            await client.set_manual_credential(access_token="")
        except Exception:
            pass
        st.dot_bridge = st.dot_bridge.model_copy(update={"active_cpa_name": None})
        await self.store.save_protection_state(st)

    async def preview_token_import(self, req: Any) -> dict[str, Any]:
        """Parse Sub2API / CPA / raw token payloads into a safe preview (never returns raw tokens)."""
        raw_files = [{"filename": f.filename, "content": f.content} for f in (req.files or [])]
        parsed = parse_token_import_payload(text=req.text, files=raw_files)
        items = parsed["items"]

        existing_names: set[str] = set()
        account_id_to_name: dict[str, str] = {}
        try:
            creds = await self.get_cached_codex_credentials(include_proxy_url=False)
            for c in creds:
                cname = str(c.get("name") or "").strip()
                if cname:
                    existing_names.add(cname)
                aid = str(c.get("account_id") or "").strip()
                if aid and cname:
                    account_id_to_name[aid] = cname
        except Exception:
            pass

        previews = []
        for item in items:
            matched_name = (
                account_id_to_name.get(item.account_id)
                if item.account_id
                else None
            ) or (item.suggested_name if item.suggested_name in existing_names else None)
            previews.append(
                to_public_preview(
                    item,
                    exists=bool(matched_name),
                    existing_cpa_name=matched_name,
                )
            )
        return {
            "items": previews,
            "skipped": parsed["skipped"],
            "total": len(previews),
        }

    async def execute_token_import(self, req: Any) -> dict[str, Any]:
        """Upload parsed Sub2API / CPA / raw token accounts into CPA and register local bindings."""
        raw_files = [{"filename": f.filename, "content": f.content} for f in (req.files or [])]
        parsed = parse_token_import_payload(text=req.text, files=raw_files)
        items = parsed["items"]
        if not items:
            return {
                "ok": True,
                "imported": 0,
                "skipped": len(parsed["skipped"]),
                "failed": 0,
                "results": [],
                "parse_skipped": parsed["skipped"],
            }

        cpa = self.get_cpa_client()
        existing_creds: list[dict[str, Any]] = []
        existing_names: set[str] = set()
        account_id_to_name: dict[str, str] = {}
        try:
            existing_creds = await self.get_cached_codex_credentials(include_proxy_url=True)
            for c in existing_creds:
                cname = str(c.get("name") or "").strip()
                if cname:
                    existing_names.add(cname)
                aid = str(c.get("account_id") or "").strip()
                if aid and cname:
                    account_id_to_name[aid] = cname
        except Exception:
            existing_creds = []

        proxies = self.store.list_proxies()
        proxy_by_id = {p.id: p for p in proxies}
        url_to_proxy = {
            normalize_proxy_url_key(p.build_url(redact=False)): p
            for p in proxies
        }
        auto_queue: list[Any] = []
        if req.proxy_mode == "auto_clean" and proxies:
            occupancy = compute_proxy_occupancy(proxies, self.store.list_accounts(), existing_creds)
            scores, _ = score_all_proxies(proxies, occupancy)
            enabled_proxies = [p for p in proxies if getattr(p, "enabled", True)]
            free = [p for p in enabled_proxies if len(occupancy.get(p.id) or []) == 0]
            pool = free if free else enabled_proxies
            pool.sort(
                key=lambda p: (
                    1 if (scores.get(p.id) and scores[p.id].reachable) else 0,
                    -(len(occupancy.get(p.id) or [])),
                    float(scores[p.id].total) if scores.get(p.id) else 0.0,
                ),
                reverse=True,
            )
            auto_queue = list(pool)

        fixed_proxy = proxy_by_id.get(req.fixed_proxy_id) if (req.proxy_mode == "fixed" and req.fixed_proxy_id) else None
        default_os = self.store.get_config().default_os
        results: list[dict[str, Any]] = []
        imported_count = 0
        skipped_count = 0
        failed_count = 0

        for item in items:
            matched_name = (
                account_id_to_name.get(item.account_id)
                if item.account_id
                else None
            ) or (item.suggested_name if item.suggested_name in existing_names else None)

            if matched_name and req.skip_existing:
                skipped_count += 1
                results.append(
                    {
                        "suggested_name": item.suggested_name,
                        "label": item.label,
                        "email": item.email,
                        "status": "skipped",
                        "reason": f"已存在相同账号 ({matched_name})",
                    }
                )
                continue

            assigned_proxy = None
            proxy_url: str | None = None
            if req.proxy_mode == "auto_clean":
                if auto_queue:
                    assigned_proxy = auto_queue.pop(0)
                    proxy_url = assigned_proxy.build_url(redact=False)
            elif req.proxy_mode == "fixed":
                if fixed_proxy is not None:
                    assigned_proxy = fixed_proxy
                    proxy_url = fixed_proxy.build_url(redact=False)
            elif req.proxy_mode == "keep_json":
                proxy_url = item.proxy_url
                if proxy_url:
                    assigned_proxy = url_to_proxy.get(normalize_proxy_url_key(proxy_url))

            prio = 500 if req.fast_drain else item.priority
            wt = 100 if req.fast_drain else item.weight
            cpa_json = build_cpa_credential_json(
                item,
                proxy_url=proxy_url,
                websockets=bool(req.enable_websockets),
                priority=prio,
                weight=wt,
            )

            try:
                await cpa.upload_codex_credential(item.suggested_name, cpa_json)
            except Exception as exc:
                failed_count += 1
                results.append(
                    {
                        "suggested_name": item.suggested_name,
                        "label": item.label,
                        "email": item.email,
                        "status": "failed",
                        "error": str(exc),
                    }
                )
                continue

            existing_names.add(item.suggested_name)
            if item.account_id:
                account_id_to_name[item.account_id] = item.suggested_name

            rec = AccountRecord(
                account_key=make_account_key("codex", item.suggested_name),
                provider="codex",
                cpa_name=item.suggested_name,
                email=item.email,
                account_id=item.account_id,
                proxy_id=assigned_proxy.id if assigned_proxy else None,
                os_family=default_os,
            )
            await self.store.save_account(rec)

            if req.fast_drain:
                try:
                    await self.protection.set_fast_drain([item.suggested_name], True)
                except Exception:
                    pass
            if req.dot_enabled:
                try:
                    await self.protection.set_account_dot_enabled([item.suggested_name], True)
                except Exception:
                    pass

            imported_count += 1
            results.append(
                {
                    "suggested_name": item.suggested_name,
                    "label": item.label,
                    "email": item.email,
                    "account_id": item.account_id,
                    "plan_type": item.plan_type,
                    "proxy_label": assigned_proxy.label if assigned_proxy else (redact_proxy_secrets(proxy_url) if proxy_url else None),
                    "fast_drain": bool(req.fast_drain),
                    "dot_enabled": bool(req.dot_enabled),
                    "status": "imported",
                }
            )

        self.invalidate_cpa_cache()
        return {
            "ok": True,
            "imported": imported_count,
            "skipped": skipped_count,
            "failed": failed_count,
            "results": results,
            "parse_skipped": parsed["skipped"],
        }

    async def list_merged_accounts(self) -> dict[str, Any]:
        """Merge live CPA Codex credentials with local CPA Cockpit bindings."""
        cfg = self.store.get_config()
        proxies = self.store.list_proxies()
        proxy_by_id = {p.id: p for p in proxies}
        proxy_by_url_key = {normalize_proxy_url_key(p.build_url(redact=False)): p for p in proxies}
        local_accounts = self.store.list_accounts()
        local_by_cpa = {a.cpa_name: a for a in local_accounts}
        vault_entries = self.store.list_vault_entries()
        vault_emails = {e.email.strip().lower() for e in vault_entries}

        cpa_error: str | None = None
        cpa_creds: list[dict[str, Any]] = []
        usage_payload: dict[str, Any] | None = None
        try:
            cpa_creds, usage_payload = await asyncio.gather(
                self.get_cached_codex_credentials(include_proxy_url=True),
                self.get_cached_observability_usage(),
            )
        except Exception as exc:
            cpa_error = str(exc)

        await self.protection.expire_due_true_idle()
        p_state = self.store.get_protection_state()
        local_created_map = {a.cpa_name: a.created_at for a in local_accounts}
        verdict_map = self.protection.get_account_verdict_map(cpa_creds, local_created_map, state=p_state)
        now_ts = time.time()
        live_work_map, live_work_summary = extract_live_work_by_account(
            cpa_creds,
            usage_payload,
            self._live_activity_state,
            now_ts,
        )
        proxy_score_map = self.build_proxy_score_map(
            cpa_creds, proxies=proxies, local_accounts=local_accounts
        )
        routing_flow = evaluate_pool_routing(
            cpa_creds,
            p_state.accounts,
            p_state.policy,
            now_ts,
            proxy_scores=proxy_score_map,
            local_created_map=local_created_map,
            previous_memberships=p_state.model_rule_memberships,
        )
        flow_accounts = routing_flow["accounts"]
        merged: list[dict[str, Any]] = []
        seen_cpa_names: set[str] = set()
        protected_name = self._active_login_target_cpa_name()
        auto_pruned_count = 0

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
                identity_summary = summarize_identity(self.store.get_identity(rec.account_key))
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
                    "cpa_proxy_url_redacted": self._redact_url(cpa_proxy_url),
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
            merged.append(row)

        for rec in local_accounts:
            if rec.cpa_name in seen_cpa_names:
                continue
            if not cpa_error and cfg.auto_prune_missing_accounts and rec.cpa_name != protected_name:
                if await self.store.delete_account(rec.account_key):
                    auto_pruned_count += 1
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
                    "identity": summarize_identity(self.store.get_identity(rec.account_key)),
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

    async def enable_websockets_batch(self, *, cpa_names: list[str] | None = None) -> dict[str, Any]:
        """Batch-enable websockets: true on existing Codex credentials."""
        cpa = self.get_cpa_client()
        creds = await cpa.list_codex_credentials(include_proxy_url=True)
        if cpa_names:
            wanted = set(cpa_names)
            creds = [c for c in creds if c.get("name") in wanted]
        already_enabled = 0
        targets: list[str] = []
        for cred in creds:
            name = str(cred.get("name") or "")
            if not name:
                continue
            if cred.get("websockets") is True:
                already_enabled += 1
            else:
                targets.append(name)

        sem = asyncio.Semaphore(12)
        updated_names: list[str] = []
        errors: list[str] = []

        async def _patch_one(name: str) -> None:
            async with sem:
                try:
                    await cpa.patch_credential_fields(name, {"websockets": True})
                    updated_names.append(name)
                except Exception as exc:
                    errors.append(f"{name}: {exc}")

        await asyncio.gather(*(_patch_one(n) for n in targets))
        if updated_names:
            self.invalidate_cpa_cache()
        return {
            "total": len(creds),
            "already_enabled": already_enabled,
            "updated": len(updated_names),
            "updated_names": sorted(updated_names),
            "errors": errors,
        }

    async def get_safety_audit(self) -> dict[str, Any]:
        """Audit local Cockpit & CPA routing settings across the 4 anti-ban defenses."""
        cfg = self.store.get_config()
        pol = self.store.get_protection_state().policy
        cpa = self.get_cpa_client()
        cpa_config_file = resolve_cpa_config_path(cfg.cpa_config_path)
        cpa_routing = await cpa.get_routing_safety_config()
        if not cpa_routing.get("available") and cpa_config_file.get("exists") and cpa_config_file.get("resolved_path"):
            cpa_routing = read_local_cpa_routing(Path(cpa_config_file["resolved_path"]))

        ws_missing_count = 0
        try:
            creds = await self.get_cached_codex_credentials(include_proxy_url=True)
            ws_missing_count = sum(1 for c in creds if c.get("websockets") is not True)
        except Exception:
            ws_missing_count = 0

        issues: list[dict[str, Any]] = []
        if pol.routing.clear_affinity_on_degrade:
            issues.append(
                {
                    "code": "clear_affinity_enabled",
                    "severity": "high",
                    "auto_fixable": True,
                    "title": "降权清理粘性会话已开启（易致跨号连续对话连坐）",
                    "detail": "建议关闭 clear_affinity_on_degrade，降权仅拦截新会话，不强拆进行中的老对话。",
                }
            )
        if ws_missing_count > 0:
            issues.append(
                {
                    "code": "ws_missing",
                    "severity": "warn",
                    "auto_fixable": True,
                    "title": f"有 {ws_missing_count} 个存量账号未开启 WebSockets",
                    "detail": "原生 Codex 客户端走持久化 Responses WebSocket，建议一键全池补齐 websockets: true。",
                }
            )
        if not pol.quota_guard.enabled:
            issues.append(
                {
                    "code": "quota_guard_off",
                    "severity": "warn",
                    "auto_fixable": True,
                    "title": "轻量额度软刹车守护未开启",
                    "detail": "建议开启独立额度轮询（如每 15 分钟），新号 80% / 老号 95% 自动软刹车。",
                }
            )
        if not pol.cooldown.enabled:
            issues.append(
                {
                    "code": "cooldown_off",
                    "severity": "warn",
                    "auto_fixable": True,
                    "title": "529 低优先池未开启",
                    "detail": "建议开启低优先降级并跳过冷却号探测，避免反复唤醒已限流账号。",
                }
            )

        rebind_on = str(cpa_routing.get("session_affinity_rebind_on") or "").strip().lower()
        strategy = str(cpa_routing.get("strategy") or "").strip().lower()
        affinity_on = cpa_routing.get("session_affinity")
        if cpa_routing.get("available"):
            if rebind_on and rebind_on not in ("quota", "never"):
                issues.append(
                    {
                        "code": "cpa_rebind_not_never",
                        "severity": "high",
                        "auto_fixable": bool(cpa_config_file.get("exists") and cpa_config_file.get("writable")),
                        "title": f"CPA session-affinity-rebind-on 当前为 {rebind_on}",
                        "detail": "建议改为 \"quota\"（TTL 6h）：瞬时 408/5xx/529 保持原号粘性，遇真实 429/401/403 自动换号防死锁。",
                    }
                )
            elif rebind_on == "never":
                issues.append(
                    {
                        "code": "cpa_rebind_not_never",
                        "severity": "warn",
                        "auto_fixable": bool(cpa_config_file.get("exists") and cpa_config_file.get("writable")),
                        "title": "CPA session-affinity-rebind-on 为 never（遇 429 会死锁打断会话）",
                        "detail": "建议改为 \"quota\"（TTL 6h），瞬时故障不换号，但遇到真实 429 限流/失效时自动平滑切号。",
                    }
                )
            if affinity_on is False:
                issues.append(
                    {
                        "code": "cpa_affinity_off",
                        "severity": "high",
                        "auto_fixable": bool(cpa_config_file.get("exists") and cpa_config_file.get("writable")),
                        "title": "CPA session-affinity 未开启",
                        "detail": "建议开启 session-affinity: true 与 session-affinity-subagents: true。",
                    }
                )
            if strategy == "fill-first":
                issues.append(
                    {
                        "code": "cpa_fill_first",
                        "severity": "warn",
                        "auto_fixable": bool(cpa_config_file.get("exists") and cpa_config_file.get("writable")),
                        "title": "CPA 路由策略为 fill-first（易把单号短时间刷爆）",
                        "detail": "建议改为 round-robin 均匀分散流量。",
                    }
                )

        # Build structured 4-defense cards
        d1_status = "ok" if (pol.quota_guard.enabled and strategy != "fill-first") else ("warn" if strategy != "fill-first" else "warn")
        d1_summary = (
            f"新号 {pol.quota_guard.new_account_weekly_limit_pct}% / 老号 {pol.quota_guard.old_account_weekly_limit_pct}%"
            if pol.quota_guard.enabled
            else "额度软刹车未启用"
        )
        d2_status = "ok" if (pol.cooldown.enabled and pol.cooldown.skip_probes_in_cooldown) else "warn"
        d2_summary = (
            f"降智或 {pol.overload_529.cooldown_on_hits} 次 529 → 低优先 {pol.cooldown.hours}h"
            if pol.cooldown.enabled
            else "低优先池未启用"
        )
        d3_status = "ok" if ws_missing_count == 0 else "warn"
        d3_summary = "全池已开启 websockets: true" if ws_missing_count == 0 else f"{ws_missing_count} 个账号未开启 WebSockets"
        linkage_bad = pol.routing.clear_affinity_on_degrade or (cpa_routing.get("available") and (rebind_on and rebind_on != "never" or affinity_on is False))
        d4_status = "danger" if linkage_bad else ("ok" if cpa_routing.get("available") else "warn")
        if pol.routing.clear_affinity_on_degrade:
            d4_summary = "降权会强清粘性会话"
        elif cpa_routing.get("available") and rebind_on and rebind_on != "never":
            d4_summary = f"CPA rebind-on={rebind_on}"
        elif cpa_routing.get("available"):
            d4_summary = f"rebind-on={rebind_on or '未显式设置'} · TTL={cpa_routing.get('session_affinity_ttl') or '-'}"
        else:
            d4_summary = "本机安全，未读取到 CPA config"

        defenses = [
            {
                "id": "anti_burst",
                "title": "防刷量限额",
                "status": d1_status,
                "summary": d1_summary,
                "detail": "独立 wham/usage 水位软刹车 + 均匀轮询，防止单号短时间打满触发降智。",
            },
            {
                "id": "anti_wakeup",
                "title": "防低优先唤醒",
                "status": d2_status,
                "summary": d2_summary,
                "detail": "低优先期内自动跳过定时巡检与 529 误恢复，让限流号彻底降温。",
            },
            {
                "id": "anti_tls",
                "title": "防指纹暴露",
                "status": d3_status,
                "summary": d3_summary,
                "detail": "全池统一开启持久化 WebSockets，与原生 Codex 客户端传输特征对齐。",
            },
            {
                "id": "anti_linkage",
                "title": "防跨号连坐",
                "status": d4_status,
                "summary": d4_summary,
                "detail": "禁止半截对话跨号接力（clear_affinity=off + rebind-on=\"never\" + TTL 24h）。",
            },
        ]

        return {
            "ok": len(issues) == 0,
            "auto_fixable_count": sum(1 for i in issues if i.get("auto_fixable")),
            "ws_missing_count": ws_missing_count,
            "cpa_routing": cpa_routing,
            "cpa_config_file": cpa_config_file,
            "defenses": defenses,
            "issues": issues,
            "recommended_cpa_yaml": RECOMMENDED_CPA_YAML,
        }

    async def apply_safety_hardening(self, req: SafetyApplyRequest) -> dict[str, Any]:
        """Harden local Cockpit policies, batch-enable websockets, and optionally write CPA config.yaml."""
        if req.harden_cockpit:
            await self.protection.update_policy(
                ProtectionPolicyUpdate(
                    routing=RoutingPolicyUpdate(clear_affinity_on_degrade=False),
                    cooldown=CooldownUpdate(enabled=True, skip_probes_in_cooldown=True),
                    quota_guard=QuotaGuardUpdate(enabled=True),
                )
            )
        ws_res: dict[str, Any] = {"total": 0, "already_enabled": 0, "updated": 0, "updated_names": [], "errors": []}
        if req.enable_websockets:
            try:
                ws_res = await self.enable_websockets_batch()
            except Exception as exc:
                ws_res["errors"] = [str(exc)]
        self.invalidate_cpa_cache()

        cpa_write_res: dict[str, Any] | None = None
        if req.write_cpa_config:
            cfg = self.store.get_config()
            target_info = resolve_cpa_config_path(req.cpa_config_path or cfg.cpa_config_path)
            path_to_write = target_info.get("resolved_path") or (req.cpa_config_path or cfg.cpa_config_path or "")
            cpa_write_res = apply_cpa_routing_hardening(str(path_to_write))
            await self.protection.save_audit_event(
                f"已备份并加固 CPA 配置：{cpa_write_res['path']}（变更键: {', '.join(cpa_write_res['changed_keys']) or '无'}）",
                kind="cpa_config_write",
            )
            if req.cpa_config_path and req.cpa_config_path.strip():
                await self.store.save_config(cfg.model_copy(update={"cpa_config_path": req.cpa_config_path.strip()}))

        return {
            "applied": True,
            "websockets": ws_res,
            "cpa_config_write": cpa_write_res,
            "audit": await self.get_safety_audit(),
        }

    @staticmethod
    def _redact_url(raw_url: str | None) -> str | None:
        if not raw_url:
            return None
        from urllib.parse import urlparse

        parsed = urlparse(raw_url)
        if not parsed.scheme or not parsed.hostname or not parsed.port:
            return raw_url
        if parsed.username:
            return f"{parsed.scheme}://{parsed.username}:***@{parsed.hostname}:{parsed.port}"
        return f"{parsed.scheme}://{parsed.hostname}:{parsed.port}"

    async def bind_account_proxy(self, cpa_name: str, req: AccountBindRequest) -> AccountRecord:
        """Bind or rebind an existing CPA Codex account to a Clash proxy and sync proxy_url to CPA."""
        proxy = self.store.get_proxy(req.proxy_id)
        if not proxy:
            raise SessionError(f"Proxy {req.proxy_id} not found", status_code=404, code="proxy_not_found")

        cpa = self.get_cpa_client()
        creds = await cpa.list_codex_credentials(include_proxy_url=True)
        cred = next((c for c in creds if c["name"] == cpa_name), None)
        if not cred:
            raise SessionError(f"CPA Codex credential {cpa_name!r} not found", status_code=404, code="cpa_account_not_found")

        local_accounts = self.store.list_accounts()
        occupancy = compute_proxy_occupancy(self.store.list_proxies(), local_accounts, creds)
        occupants = [o for o in occupancy.get(proxy.id, []) if o["cpa_name"] != cpa_name]
        if occupants and not req.force_shared_proxy:
            raise SessionError(
                f"Proxy {proxy.label} is already bound to {', '.join(o['cpa_name'] for o in occupants)}",
                status_code=409,
                code="proxy_occupied",
            )

        existing = self.store.find_account_by_cpa_name(cpa_name)
        cfg = self.store.get_config()
        os_family: OsFamily = req.os_family or (existing.os_family if existing else cfg.default_os)

        if existing is None:
            identifier = cred.get("email") or cred.get("account_id") or cpa_name
            account_key = make_account_key("codex", identifier)
            # Disambiguate if hash collides with a different cpa_name
            if self.store.get_account(account_key) is not None:
                account_key = make_account_key("codex", f"{identifier}:{cpa_name}")
            identity = self._identity_generator(
                os_family=os_family,
                window=(cfg.display_width, cfg.display_height),
            )
            await self.store.save_identity(account_key, identity)
            now = utc_now_iso()
            record = AccountRecord(
                account_key=account_key,
                provider="codex",
                cpa_name=cpa_name,
                email=cred.get("email"),
                account_id=cred.get("account_id"),
                proxy_id=proxy.id,
                os_family=os_family,
                created_at=now,
                updated_at=now,
            )
        else:
            if self.store.get_identity(existing.account_key) is None:
                identity = self._identity_generator(
                    os_family=os_family,
                    window=(cfg.display_width, cfg.display_height),
                )
                await self.store.save_identity(existing.account_key, identity)
            record = existing.model_copy(
                update={
                    "proxy_id": proxy.id,
                    "email": cred.get("email") or existing.email,
                    "account_id": cred.get("account_id") or existing.account_id,
                    "updated_at": utc_now_iso(),
                }
            )

        # Push proxy_url to CPA first (or fail before persisting inconsistent binding)
        await cpa.patch_credential_proxy(cpa_name, proxy.build_url(redact=False))
        saved = await self.store.save_account(record)
        await self.store.record_proxy_binding(proxy.id, saved.email or saved.cpa_name)
        self.invalidate_cpa_cache()
        return saved

    async def sync_proxy_to_bound_accounts(self, proxy_id: str) -> dict[str, Any]:
        """Propagate updated proxy_url to all CPA credentials bound to proxy_id."""
        proxy = self.store.get_proxy(proxy_id)
        if not proxy:
            raise SessionError(f"Proxy {proxy_id} not found", status_code=404, code="proxy_not_found")
        bound = [a for a in self.store.list_accounts() if a.proxy_id == proxy_id]
        if not bound:
            return {"synced": [], "failed": []}

        cpa = self.get_cpa_client()
        raw_url = proxy.build_url(redact=False)
        synced: list[str] = []
        failed: list[dict[str, str]] = []
        for acct in bound:
            try:
                await cpa.patch_credential_proxy(acct.cpa_name, raw_url)
                synced.append(acct.cpa_name)
            except Exception as exc:
                failed.append({"cpa_name": acct.cpa_name, "error": redact_proxy_secrets(str(exc), [proxy])})
        if synced:
            self.invalidate_cpa_cache()
        return {"synced": synced, "failed": failed}

    async def rotate_fingerprint(
        self,
        account_key: str,
        *,
        os_family: OsFamily | None = None,
        confirm: bool = False,
    ) -> dict[str, Any]:
        """Safely rotate pinned fingerprint & wipe profile only after preflight checks pass."""
        if not confirm:
            raise SessionError("Explicit confirmation required to rotate fingerprint", status_code=400, code="confirm_required")
        rec = self.store.get_account(account_key)
        if not rec:
            raise SessionError(f"Account {account_key} not found", status_code=404, code="account_not_found")

        active = self.get_active_login_state()
        if active and active.status in ("starting", "awaiting_login", "callback_captured", "exchanging", "reconciling"):
            if active.target_cpa_name == rec.cpa_name:
                raise SessionError("Cannot rotate fingerprint while login is active for this account", status_code=409, code="login_active")

        cfg = self.store.get_config()
        target_os: OsFamily = os_family or rec.os_family or cfg.default_os
        # Generate new identity BEFORE deleting old profile so failures never damage existing identity
        new_identity = self._identity_generator(
            os_family=target_os,
            window=(cfg.display_width, cfg.display_height),
        )
        await self.store.rotate_identity_and_wipe_profile(account_key, new_identity)
        updated = rec.model_copy(
            update={
                "os_family": target_os,
                "last_identity_check": None,
                "updated_at": utc_now_iso(),
            }
        )
        await self.store.save_account(updated)
        return {"account": updated.model_dump(mode="json"), "identity": summarize_identity(new_identity)}

    # ---- Interactive Login Sessions ----

    def get_active_login_state(self) -> LoginSessionState | None:
        if not self._active_session_id:
            return None
        rt = self._sessions.get(self._active_session_id)
        return rt.state if rt else None

    def get_session_state(self, session_id: str) -> LoginSessionState | None:
        rt = self._sessions.get(session_id)
        return rt.state if rt else None

    def get_session_runtime(self, session_id: str) -> ActiveLoginRuntime | None:
        return self._sessions.get(session_id)

    async def start_login(
        self,
        *,
        mode: LoginMode,
        proxy_id: str | None = None,
        cpa_name: str | None = None,
        os_family: OsFamily | None = None,
        force_shared_proxy: bool = False,
        replace_active: bool = False,
        fast_drain: bool = False,
    ) -> LoginSessionState:
        """Start an isolated interactive Camoucat login session with 3-leg proxy consistency."""
        async with self._login_lock:
            existing_active = self.get_active_login_state()
            if existing_active and existing_active.status in (
                "starting",
                "awaiting_login",
                "callback_captured",
                "exchanging",
                "reconciling",
                "conflict",
            ):
                existing_rt = self._sessions.get(existing_active.session_id)
                is_dead_worker = bool(
                    existing_rt
                    and existing_active.status in ("starting", "awaiting_login")
                    and existing_rt.process is not None
                    and existing_rt.process.returncode is not None
                )
                if replace_active or is_dead_worker:
                    await self.cancel_login(existing_active.session_id)
                else:
                    raise SessionError(
                        f"Login session {existing_active.session_id} is already active",
                        status_code=409,
                        code="login_busy",
                    )

            cfg = self.store.get_config()
            cpa = self.get_cpa_client()
            cpa_creds = await cpa.list_codex_credentials(include_proxy_url=True)

            target_rec: AccountRecord | None = None
            resolved_proxy_id = proxy_id
            if mode in ("relogin", "siwc_bind"):
                if not cpa_name:
                    label = "SIWC bind" if mode == "siwc_bind" else "targeted re-login"
                    raise SessionError(f"cpa_name is required for {label}", status_code=400)
                cred = next((c for c in cpa_creds if c["name"] == cpa_name), None)
                if not cred:
                    raise SessionError(f"CPA credential {cpa_name!r} not found", status_code=404, code="cpa_account_not_found")
                target_rec = self.store.find_account_by_cpa_name(cpa_name)
                if resolved_proxy_id is None and target_rec:
                    resolved_proxy_id = target_rec.proxy_id
                if resolved_proxy_id is None and cred.get("proxy_url"):
                    cpa_key = normalize_proxy_url_key(cred["proxy_url"])
                    for p in self.store.list_proxies():
                        if normalize_proxy_url_key(p.build_url(redact=False)) == cpa_key:
                            resolved_proxy_id = p.id
                            break

            if not resolved_proxy_id:
                raise SessionError("A Clash proxy_id must be selected for clean login", status_code=400, code="proxy_required")

            proxy = self.store.get_proxy(resolved_proxy_id)
            if not proxy:
                raise SessionError(f"Proxy {resolved_proxy_id} not found", status_code=404, code="proxy_not_found")

            occupancy = compute_proxy_occupancy(self.store.list_proxies(), self.store.list_accounts(), cpa_creds)
            occupants = [
                o for o in occupancy.get(proxy.id, []) if not (mode in ("relogin", "siwc_bind") and o["cpa_name"] == cpa_name)
            ]
            if occupants and not force_shared_proxy:
                raise SessionError(
                    f"Proxy {proxy.label} is already used by {', '.join(o['cpa_name'] for o in occupants)}",
                    status_code=409,
                    code="proxy_occupied",
                )

            session_id = f"sess_{secrets.token_hex(8)}"
            target_os: OsFamily = os_family or (target_rec.os_family if target_rec else cfg.default_os)

            # Prepare identity + profile dir BEFORE starting OAuth / worker
            if mode in ("relogin", "siwc_bind") and target_rec is not None:
                identity = self.store.get_identity(target_rec.account_key)
                if identity is None or not is_firefox_fingerprint(identity):
                    identity = self._identity_generator(
                        os_family=target_os,
                        window=(cfg.display_width, cfg.display_height),
                    )
                    await self.store.save_identity(target_rec.account_key, identity)
                user_data_dir = self.store.profile_dir(target_rec.account_key)
            else:
                identity = self._identity_generator(
                    os_family=target_os,
                    window=(cfg.display_width, cfg.display_height),
                )
                sdir = await self.store.prepare_staging(session_id, identity)
                user_data_dir = sdir / "profile"

            raw_proxy_url = proxy.build_url(redact=False)

            try:
                if mode == "siwc_bind":
                    assert cpa_name is not None
                    oauth_res = await cpa.start_siwc_bind(name=cpa_name)
                else:
                    oauth_res = await cpa.start_codex_oauth(
                        proxy_url=raw_proxy_url,
                        target_name=cpa_name if mode == "relogin" else None,
                    )
            except CPAClientError as exc:
                if mode == "new" or target_rec is None:
                    await self.store.cleanup_staging(session_id)
                raise SessionError(redact_proxy_secrets(str(exc), [proxy]), status_code=502, code="cpa_oauth_failed") from exc

            ws_token = secrets.token_urlsafe(32)
            state = LoginSessionState(
                session_id=session_id,
                mode=mode,
                status="starting",
                provider="codex",
                proxy_id=proxy.id,
                target_cpa_name=cpa_name if mode in ("relogin", "siwc_bind") else None,
                oauth_state=oauth_res["state"],
                vnc_ws_token=ws_token,
                os_family=target_os,
                identity_summary=summarize_identity(identity),
                fast_drain=bool(fast_drain),
            )
            rt = ActiveLoginRuntime(
                state=state,
                proxy_url=raw_proxy_url,
                before_snapshot=slim_credentials_for_reconcile(cpa_creds),
                os_family=target_os,
            )
            self._sessions[session_id] = rt
            self._active_session_id = session_id

            launch_payload = {
                "mode": "login",
                "auth_url": oauth_res["url"],
                "proxy_url": raw_proxy_url,
                "user_data_dir": str(user_data_dir),
                "identity": identity,
                "display_width": cfg.display_width,
                "display_height": cfg.display_height,
            }

            try:
                proc = await self._spawn_login_worker(launch_payload)
                rt.process = proc
                rt.generation += 1
                gen = rt.generation
                rt.reader_task = asyncio.create_task(self._read_login_worker_events(session_id, proc, gen))
                await asyncio.wait_for(rt.ready_event.wait(), timeout=_WORKER_READY_TIMEOUT_SEC)
                if rt.state.status == "error":
                    raise SessionError(rt.state.error or "Browser worker failed to start", status_code=502, code="worker_failed")

                rt.timeout_task = asyncio.create_task(self._session_timeout_watchdog(session_id, cfg.login_timeout_sec))
                return rt.state
            except Exception as exc:
                await self._cleanup_failed_session(session_id)
                if isinstance(exc, SessionError):
                    raise
                if isinstance(exc, asyncio.TimeoutError):
                    raise SessionError(
                        _WORKER_READY_TIMEOUT_MESSAGE,
                        status_code=502,
                        code="worker_ready_timeout",
                    ) from exc
                detail = str(exc).strip() or type(exc).__name__
                raise SessionError(
                    redact_proxy_secrets(detail, [proxy]),
                    status_code=502,
                    code="worker_launch_failed",
                ) from exc

    async def rotate_active_login_fingerprint(
        self,
        session_id: str,
        *,
        os_family: OsFamily | None = None,
    ) -> LoginSessionState:
        """Rotate fingerprint directly inside an active login workspace and restart browser."""
        async with self._login_lock:
            rt = self._sessions.get(session_id)
            if not rt:
                raise SessionError(f"Session {session_id} not found", status_code=404)
            if rt.state.status not in ("starting", "awaiting_login", "error"):
                raise SessionError(
                    f"Cannot rotate fingerprint in session state {rt.state.status!r}",
                    status_code=409,
                    code="invalid_session_state",
                )

            cfg = self.store.get_config()
            proxy = self.store.get_proxy(rt.state.proxy_id)
            if not proxy:
                raise SessionError(f"Proxy {rt.state.proxy_id} not found", status_code=404, code="proxy_not_found")

            # Bump generation BEFORE teardown so the old reader_task never marks restart as crash
            rt.generation += 1
            rt.state.status = "starting"
            rt.state.error = None
            rt.state.updated_at = utc_now_iso()

            # Tear down old browser & pending OAuth state
            if rt.timeout_task:
                rt.timeout_task.cancel()
                rt.timeout_task = None
            old_reader = rt.reader_task
            rt.reader_task = None
            if old_reader:
                old_reader.cancel()
            old_proc = rt.process
            rt.process = None
            await self._kill_process_group(old_proc)
            if old_reader:
                try:
                    await asyncio.wait_for(old_reader, timeout=2.0)
                except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                    pass

            cpa = self.get_cpa_client()
            if rt.state.oauth_state:
                try:
                    await cpa.cancel_oauth_session(rt.state.oauth_state)
                except Exception:
                    pass

            target_os: OsFamily = os_family or rt.os_family or cfg.default_os
            new_identity = self._identity_generator(
                os_family=target_os,
                window=(cfg.display_width, cfg.display_height),
            )

            if rt.state.mode == "siwc_bind" and rt.pending_new_record is not None:
                await self._finalize_pending_new_record(session_id, rt)
                rt.state.siwc_chained = False

            if rt.state.mode in ("relogin", "siwc_bind") and rt.state.target_cpa_name:
                target_rec = self.store.find_account_by_cpa_name(rt.state.target_cpa_name)
                if target_rec is not None:
                    await self.store.rotate_identity_and_wipe_profile(target_rec.account_key, new_identity)
                    await self.store.save_account(
                        target_rec.model_copy(
                            update={
                                "os_family": target_os,
                                "last_identity_check": None,
                                "updated_at": utc_now_iso(),
                            }
                        )
                    )
                    user_data_dir = self.store.profile_dir(target_rec.account_key)
                else:
                    sdir = await self.store.prepare_staging(session_id, new_identity)
                    user_data_dir = sdir / "profile"
            else:
                sdir = await self.store.prepare_staging(session_id, new_identity)
                user_data_dir = sdir / "profile"

            try:
                if rt.state.mode == "siwc_bind" and rt.state.target_cpa_name:
                    oauth_res = await cpa.start_siwc_bind(name=rt.state.target_cpa_name)
                else:
                    oauth_res = await cpa.start_codex_oauth(
                        proxy_url=rt.proxy_url,
                        target_name=rt.state.target_cpa_name if rt.state.mode == "relogin" else None,
                    )
            except CPAClientError as exc:
                rt.state.status = "error"
                rt.state.error = redact_proxy_secrets(str(exc), [proxy])
                rt.state.updated_at = utc_now_iso()
                self._schedule_prewarm_if_idle()
                return rt.state

            rt.os_family = target_os
            rt.vnc_port = None
            rt.ready_event = asyncio.Event()
            rt.state.status = "starting"
            rt.state.oauth_state = oauth_res["state"]
            rt.state.vnc_ws_token = secrets.token_urlsafe(32)
            rt.state.os_family = target_os
            rt.state.identity_summary = summarize_identity(new_identity)
            rt.state.pages = []
            rt.state.error = None
            rt.state.updated_at = utc_now_iso()

            launch_payload = {
                "mode": "login",
                "auth_url": oauth_res["url"],
                "proxy_url": rt.proxy_url,
                "user_data_dir": str(user_data_dir),
                "identity": new_identity,
                "display_width": cfg.display_width,
                "display_height": cfg.display_height,
            }
            try:
                proc = await self._spawn_login_worker(launch_payload)
                rt.process = proc
                gen = rt.generation
                rt.reader_task = asyncio.create_task(self._read_login_worker_events(session_id, proc, gen))
                await asyncio.wait_for(rt.ready_event.wait(), timeout=_WORKER_READY_TIMEOUT_SEC)
                if rt.state.status == "error":
                    self._schedule_prewarm_if_idle()
                    return rt.state
                rt.timeout_task = asyncio.create_task(self._session_timeout_watchdog(session_id, cfg.login_timeout_sec))
                return rt.state
            except Exception as exc:
                await self._kill_process_group(rt.process)
                rt.process = None
                rt.state.status = "error"
                if isinstance(exc, asyncio.TimeoutError):
                    rt.state.error = _WORKER_READY_TIMEOUT_MESSAGE
                else:
                    detail = str(exc).strip() or type(exc).__name__
                    rt.state.error = redact_proxy_secrets(detail, [proxy])
                rt.state.updated_at = utc_now_iso()
                self._schedule_prewarm_if_idle()
                return rt.state

    async def _cleanup_failed_session(self, session_id: str) -> None:
        rt = self._sessions.get(session_id)
        if not rt:
            return
        if rt.timeout_task:
            rt.timeout_task.cancel()
        if rt.reader_task:
            rt.reader_task.cancel()
        await self._kill_process_group(rt.process)
        if rt.state.oauth_state:
            try:
                await self.get_cpa_client().cancel_oauth_session(rt.state.oauth_state)
            except Exception:
                pass
        if rt.state.mode == "new" or self.store.staging_dir(session_id).exists():
            await self.store.cleanup_staging(session_id)
        if rt.state.status not in ("done", "conflict", "cancelled"):
            rt.state.status = "error"
            rt.state.updated_at = utc_now_iso()
        self._schedule_prewarm_if_idle()

    async def _session_timeout_watchdog(self, session_id: str, timeout_sec: int) -> None:
        try:
            await asyncio.sleep(timeout_sec)
            rt = self._sessions.get(session_id)
            if rt and rt.state.status in ("starting", "awaiting_login"):
                rt.state.status = "error"
                rt.state.error = f"Login session timed out after {timeout_sec}s"
                rt.state.updated_at = utc_now_iso()
                await self._kill_process_group(rt.process)
                if rt.state.oauth_state:
                    try:
                        await self.get_cpa_client().cancel_oauth_session(rt.state.oauth_state)
                    except Exception:
                        pass
                await self.store.cleanup_staging(session_id)
                self._schedule_prewarm_if_idle()
        except asyncio.CancelledError:
            return

    async def _read_login_worker_events(
        self,
        session_id: str,
        proc: asyncio.subprocess.Process | None = None,
        generation: int | None = None,
    ) -> None:
        rt = self._sessions.get(session_id)
        if not rt:
            return
        target_proc = proc or rt.process
        target_gen = rt.generation if generation is None else generation
        if not target_proc or not target_proc.stdout:
            return
        try:
            while True:
                line_bytes = await target_proc.stdout.readline()
                if not line_bytes:
                    break
                if rt.generation != target_gen or rt.process is not target_proc:
                    return
                line = line_bytes.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue

                ev_name = ev.get("event")
                if ev_name == "ready":
                    rt.vnc_port = int(ev["vnc_port"])
                    rt.state.status = "awaiting_login"
                    rt.state.updated_at = utc_now_iso()
                    rt.ready_event.set()
                elif ev_name == "pages_updated":
                    new_pages = ev.get("pages") or []
                    if new_pages != rt.state.pages:
                        rt.state.pages = list(new_pages)
                        rt.state.updated_at = utc_now_iso()
                elif ev_name == "callback_captured":
                    redirect_url = str(ev.get("redirect_url") or "")
                    asyncio.create_task(self.complete_oauth_callback(session_id, redirect_url))
                elif ev_name == "totp_extract_result":
                    req_id = str(ev.get("request_id") or "")
                    fut = rt.pending_worker_responses.pop(req_id, None)
                    if fut and not fut.done():
                        fut.set_result(list(ev.get("candidates") or []))
                elif ev_name == "error":
                    rt.state.status = "error"
                    rt.state.error = str(ev.get("message") or "Browser worker error")
                    rt.state.updated_at = utc_now_iso()
                    rt.ready_event.set()
        except asyncio.CancelledError:
            return
        finally:
            # Ignore exits from stale/rotated worker processes
            if rt.generation != target_gen or rt.process is not target_proc:
                return
            rt.ready_event.set()
            # If worker died unexpectedly while awaiting login
            if rt.state.status in ("starting", "awaiting_login"):
                rt.state.status = "error"
                if not rt.state.error:
                    stderr_tail = ""
                    if target_proc and target_proc.stderr:
                        try:
                            raw_err = await asyncio.wait_for(target_proc.stderr.read(2000), timeout=0.5)
                            stderr_tail = raw_err.decode("utf-8", errors="replace").strip()
                        except Exception:
                            pass
                    rt.state.error = stderr_tail or "Browser worker exited unexpectedly"
                rt.state.updated_at = utc_now_iso()
                if rt.state.oauth_state:
                    try:
                        await self.get_cpa_client().cancel_oauth_session(rt.state.oauth_state)
                    except Exception:
                        pass
                if rt.pending_new_record is not None:
                    rec = await self._finalize_pending_new_record(session_id, rt)
                    rt.state.siwc_chained = False
                    rt.state.siwc_status = "skipped"
                    rt.state.error = None
                    rt.state.status = "done"
                    rt.state.updated_at = utc_now_iso()
                    self.invalidate_cpa_cache()
                    if rec is not None:
                        rt.state.auto_check_job_id = await self._maybe_trigger_auto_identity_check(rec.account_key)
                else:
                    await self.store.cleanup_staging(session_id)
            self._schedule_prewarm_if_idle()

    async def _finalize_pending_new_record(
        self,
        session_id: str,
        rt: ActiveLoginRuntime,
    ) -> AccountRecord | None:
        """Promote a deferred new-account staging directory (caller must close browser first)."""
        rec = rt.pending_new_record
        rt.pending_new_record = None
        if rec is None:
            return None
        await self.store.promote_staging(session_id, rec, overwrite=False)
        rt.state.result_account_key = rec.account_key
        rt.state.result_cpa_name = rec.cpa_name
        return rec

    async def complete_oauth_callback(self, session_id: str, redirect_url: str) -> LoginSessionState:
        """Submit captured OAuth redirect_url to CPA, poll until ok, and reconcile account storage."""
        rt = self._sessions.get(session_id)
        if not rt:
            raise SessionError(f"Session {session_id} not found", status_code=404)

        async with rt.callback_lock:
            try:
                if rt.state.status in ("done", "conflict", "cancelled"):
                    return rt.state
                if not rt.state.oauth_state:
                    raise SessionError("Missing OAuth state on session", status_code=400)

                rt.state.status = "callback_captured"
                rt.state.updated_at = utc_now_iso()
                cpa = self.get_cpa_client()

                siwc_flow = rt.state.mode == "siwc_bind"
                normalized = normalize_codex_oauth_redirect_url(redirect_url, siwc=siwc_flow)
                if not normalized:
                    raise SessionError("Invalid OAuth callback URL", status_code=400)
                redirect_url = normalized

                try:
                    await cpa.submit_oauth_callback(redirect_url=redirect_url, provider="codex")
                    rt.state.status = "exchanging"
                    rt.state.updated_at = utc_now_iso()

                    deadline = asyncio.get_running_loop().time() + 60.0
                    while True:
                        st = await cpa.get_oauth_status(rt.state.oauth_state)
                        status_val = str(st.get("status") or "").lower()
                        if status_val == "ok":
                            break
                        if status_val == "error":
                            raise CPAClientError(str(st.get("error") or st.get("message") or "OAuth exchange failed"))
                        if asyncio.get_running_loop().time() >= deadline:
                            raise CPAClientError("Timed out polling CPA OAuth status")
                        await asyncio.sleep(1.0)

                    rt.state.status = "reconciling"
                    rt.state.updated_at = utc_now_iso()
                    after_creds = await cpa.list_codex_credentials(include_proxy_url=True)

                    if rt.state.mode == "siwc_bind":
                        target_name = rt.state.target_cpa_name
                        assert target_name is not None
                        existing_rec = self.store.find_account_by_cpa_name(target_name)
                        try:
                            siwc_info = await cpa.get_siwc_status(target_name)
                            rt.state.siwc_status = str(siwc_info.get("status") or siwc_info.get("siwc_status") or "valid")
                        except Exception:
                            rt.state.siwc_status = "unknown"

                        if rt.timeout_task:
                            rt.timeout_task.cancel()
                            rt.timeout_task = None
                        old_proc = rt.process
                        rt.process = None
                        await self._kill_process_group(old_proc)

                        if rt.pending_new_record is not None:
                            rec = await self._finalize_pending_new_record(session_id, rt)
                            rt.state.siwc_chained = False
                            rt.state.status = "done"
                            rt.state.updated_at = utc_now_iso()
                            self.invalidate_cpa_cache()
                            if rec is not None:
                                rt.state.auto_check_job_id = await self._maybe_trigger_auto_identity_check(rec.account_key)
                            return rt.state

                        if existing_rec is None:
                            await self.store.cleanup_staging(session_id)
                        rt.state.result_account_key = existing_rec.account_key if existing_rec else None
                        rt.state.result_cpa_name = target_name
                        rt.state.status = "done"
                        rt.state.updated_at = utc_now_iso()
                        self.invalidate_cpa_cache()
                        return rt.state

                    if rt.state.mode == "relogin":
                        target_name = rt.state.target_cpa_name
                        assert target_name is not None
                        cred = next((c for c in after_creds if c["name"] == target_name), None)
                        existing_rec = self.store.find_account_by_cpa_name(target_name)
                        now = utc_now_iso()
                        if rt.timeout_task:
                            rt.timeout_task.cancel()
                            rt.timeout_task = None
                        old_proc = rt.process
                        rt.process = None
                        await self._kill_process_group(old_proc)

                        if existing_rec is not None:
                            updated = existing_rec.model_copy(
                                update={
                                    "proxy_id": rt.state.proxy_id,
                                    "email": (cred or {}).get("email") or existing_rec.email,
                                    "account_id": (cred or {}).get("account_id") or existing_rec.account_id,
                                    "last_login_at": now,
                                    "updated_at": now,
                                }
                            )
                            await self.store.save_account(updated)
                            final_key = updated.account_key
                        else:
                            # Relogin for an existing CPA credential that previously lacked local isolation
                            identifier = (cred or {}).get("email") or (cred or {}).get("account_id") or target_name
                            final_key = make_account_key("codex", identifier)
                            if self.store.get_account(final_key) is not None:
                                final_key = make_account_key("codex", f"{identifier}:{target_name}")
                            rec = AccountRecord(
                                account_key=final_key,
                                provider="codex",
                                cpa_name=target_name,
                                email=(cred or {}).get("email"),
                                account_id=(cred or {}).get("account_id"),
                                proxy_id=rt.state.proxy_id,
                                os_family=rt.os_family,
                                created_at=now,
                                updated_at=now,
                                last_login_at=now,
                            )
                            await self.store.promote_staging(session_id, rec, overwrite=False)

                        # Guarantee CPA credential has exact proxy_url persisted
                        await cpa.patch_credential_proxy(target_name, rt.proxy_url)
                        await self.store.record_proxy_binding(
                            rt.state.proxy_id,
                            (cred or {}).get("email") or (existing_rec.email if existing_rec else None) or target_name,
                        )
                        await self.protection.set_account_auth_status(target_name, "ok", "定向续登完成")
                        rt.state.result_account_key = final_key
                        rt.state.result_cpa_name = target_name
                        rt.state.status = "done"
                        rt.state.updated_at = utc_now_iso()
                        self.invalidate_cpa_cache()
                        return rt.state

                    matched = hydrate_matched_credential(
                        diff_new_credential(
                            rt.before_snapshot,
                            slim_credentials_for_reconcile(after_creds),
                            expected_proxy_url=rt.proxy_url,
                        ),
                        after_creds,
                    )
                    rt.before_snapshot.clear()
                    if not matched:
                        raise SessionError(
                            "OAuth succeeded in CPA, but could not identify the new Codex credential automatically",
                            status_code=500,
                            code="reconcile_failed",
                        )

                    cpa_name = matched["name"]
                    identifier = matched.get("email") or matched.get("account_id") or cpa_name
                    account_key = make_account_key("codex", identifier)
                    existing_rec = self.store.get_account(account_key) or self.store.find_account_by_cpa_name(cpa_name)
                    now = utc_now_iso()
                    if existing_rec is not None:
                        # Do not silently overwrite an existing pinned profile!
                        if rt.timeout_task:
                            rt.timeout_task.cancel()
                            rt.timeout_task = None
                        old_proc = rt.process
                        rt.process = None
                        await self._kill_process_group(old_proc)
                        rt.state.status = "conflict"
                        rt.state.conflict_existing_key = existing_rec.account_key
                        rt.state.result_cpa_name = cpa_name
                        rt.state.updated_at = utc_now_iso()
                        return rt.state

                    rec = AccountRecord(
                        account_key=account_key,
                        provider="codex",
                        cpa_name=cpa_name,
                        email=matched.get("email"),
                        account_id=matched.get("account_id"),
                        proxy_id=rt.state.proxy_id,
                        os_family=rt.os_family,
                        created_at=now,
                        updated_at=now,
                        last_login_at=now,
                    )
                    await self.store.record_proxy_binding(rt.state.proxy_id, rec.email or cpa_name)
                    # Belt-and-suspenders proxy sync + auto-enable websockets on new account
                    cfg = self.store.get_config()
                    patch_fields: dict[str, Any] = {}
                    if normalize_proxy_url_key(matched.get("proxy_url")) != normalize_proxy_url_key(rt.proxy_url):
                        patch_fields["proxy_url"] = rt.proxy_url
                    if cfg.enable_websockets_on_new:
                        patch_fields["websockets"] = True
                    if patch_fields:
                        try:
                            await cpa.patch_credential_fields(cpa_name, patch_fields)
                        except Exception:
                            # Keep proxy consistency strict if proxy_url needed patching
                            if "proxy_url" in patch_fields:
                                await cpa.patch_credential_proxy(cpa_name, rt.proxy_url)

                    if rt.state.fast_drain:
                        try:
                            await self.protection.set_fast_drain([cpa_name], True)
                        except Exception:
                            pass

                    # In-window chained SIWC: reuse the already-authenticated, Cloudflare-cleared browser
                    if cfg.auto_siwc_on_new and rt.process is not None and rt.process.returncode is None:
                        try:
                            siwc_res = await cpa.start_siwc_bind(name=cpa_name)
                            await self.send_worker_command(
                                session_id,
                                {"cmd": "continue_oauth", "url": siwc_res["url"]},
                            )
                            rt.pending_new_record = rec
                            rt.state.mode = "siwc_bind"
                            rt.state.target_cpa_name = cpa_name
                            rt.state.result_cpa_name = cpa_name
                            rt.state.result_account_key = account_key
                            rt.state.oauth_state = siwc_res["state"]
                            rt.state.status = "awaiting_login"
                            rt.state.siwc_chained = True
                            rt.state.updated_at = utc_now_iso()
                            if rt.timeout_task:
                                rt.timeout_task.cancel()
                            rt.timeout_task = asyncio.create_task(
                                self._session_timeout_watchdog(session_id, cfg.login_timeout_sec)
                            )
                            self.invalidate_cpa_cache()
                            return rt.state
                        except Exception:
                            rt.state.siwc_status = "skipped_error"

                    # Close browser gracefully BEFORE promoting staging so Firefox flushes cookies.sqlite / cf_clearance
                    if rt.timeout_task:
                        rt.timeout_task.cancel()
                        rt.timeout_task = None
                    old_proc = rt.process
                    rt.process = None
                    await self._kill_process_group(old_proc)
                    await self.store.promote_staging(session_id, rec, overwrite=False)

                    rt.state.result_account_key = account_key
                    rt.state.result_cpa_name = cpa_name
                    rt.state.status = "done"
                    rt.state.updated_at = utc_now_iso()
                    self.invalidate_cpa_cache()
                    rt.state.auto_check_job_id = await self._maybe_trigger_auto_identity_check(account_key)
                    return rt.state
                except Exception as exc:
                    if rt.timeout_task:
                        rt.timeout_task.cancel()
                        rt.timeout_task = None
                    old_proc = rt.process
                    rt.process = None
                    await self._kill_process_group(old_proc)
                    if rt.pending_new_record is not None:
                        rec = await self._finalize_pending_new_record(session_id, rt)
                        rt.state.siwc_chained = False
                        rt.state.siwc_status = "error"
                        rt.state.error = redact_proxy_secrets(str(exc))
                        rt.state.status = "done"
                        rt.state.updated_at = utc_now_iso()
                        self.invalidate_cpa_cache()
                        if rec is not None:
                            rt.state.auto_check_job_id = await self._maybe_trigger_auto_identity_check(rec.account_key)
                        return rt.state
                    rt.state.status = "error"
                    rt.state.error = redact_proxy_secrets(str(exc))
                    rt.state.updated_at = utc_now_iso()
                    if rt.state.mode == "new":
                        await self.store.cleanup_staging(session_id)
                    return rt.state

            finally:
                self._schedule_prewarm_if_idle()
    async def resolve_conflict(self, session_id: str, resolution: str) -> LoginSessionState:
        """Resolve an account conflict when a 'new' login matched an already-tracked account."""
        rt = self._sessions.get(session_id)
        if not rt or rt.state.status != "conflict" or not rt.state.conflict_existing_key:
            raise SessionError("Session is not in conflict state", status_code=400)

        existing = self.store.get_account(rt.state.conflict_existing_key)
        if not existing:
            raise SessionError("Existing account record missing", status_code=404)

        cpa = self.get_cpa_client()
        now = utc_now_iso()
        if resolution == "keep_existing":
            await self.store.cleanup_staging(session_id)
            updated = existing.model_copy(
                update={
                    "proxy_id": rt.state.proxy_id,
                    "last_login_at": now,
                    "updated_at": now,
                }
            )
            await self.store.save_account(updated)
            await self.store.record_proxy_binding(rt.state.proxy_id, updated.email or updated.cpa_name)
            await self.protection.set_account_auth_status(updated.cpa_name, "ok", "重新登录完成")
            await cpa.patch_credential_proxy(updated.cpa_name, rt.proxy_url)
            rt.state.result_account_key = updated.account_key
            rt.state.result_cpa_name = updated.cpa_name
            rt.state.status = "done"
            rt.state.updated_at = now
            self._schedule_prewarm_if_idle()
            return rt.state

        if resolution == "replace_profile":
            updated = existing.model_copy(
                update={
                    "proxy_id": rt.state.proxy_id,
                    "os_family": rt.os_family,
                    "last_login_at": now,
                    "last_identity_check": None,
                    "updated_at": now,
                }
            )
            await self.store.promote_staging(session_id, updated, overwrite=True)
            await self.store.record_proxy_binding(rt.state.proxy_id, updated.email or updated.cpa_name)
            await self.protection.set_account_auth_status(updated.cpa_name, "ok", "重新登录完成")
            await cpa.patch_credential_proxy(updated.cpa_name, rt.proxy_url)
            rt.state.result_account_key = updated.account_key
            rt.state.result_cpa_name = updated.cpa_name
            rt.state.status = "done"
            rt.state.updated_at = now
            rt.state.auto_check_job_id = await self._maybe_trigger_auto_identity_check(updated.account_key)
            self._schedule_prewarm_if_idle()
            return rt.state

        raise SessionError(f"Unsupported resolution: {resolution}", status_code=400)

    async def send_worker_command(self, session_id: str, cmd: dict[str, Any]) -> None:
        rt = self._sessions.get(session_id)
        if not rt or not rt.process or rt.process.returncode is not None or not rt.process.stdin:
            raise SessionError("Login browser is not running", status_code=409)
        rt.process.stdin.write((json.dumps(cmd) + "\n").encode("utf-8"))
        await rt.process.stdin.drain()

    async def extract_totp_candidates_from_session(
        self,
        session_id: str,
        *,
        timeout_sec: float = 8.0,
    ) -> list[str]:
        import secrets as _secrets

        rt = self._sessions.get(session_id)
        if not rt or not rt.process or rt.process.returncode is not None:
            raise SessionError("Login browser is not running", status_code=409)
        request_id = _secrets.token_hex(8)
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        rt.pending_worker_responses[request_id] = fut
        try:
            await self.send_worker_command(
                session_id,
                {"cmd": "extract_totp_secrets", "request_id": request_id},
            )
            return await asyncio.wait_for(fut, timeout=timeout_sec)
        except asyncio.TimeoutError as exc:
            rt.pending_worker_responses.pop(request_id, None)
            raise SessionError("读取浏览器页面超时", status_code=504) from exc
        finally:
            rt.pending_worker_responses.pop(request_id, None)

    async def cancel_login(self, session_id: str) -> LoginSessionState:
        rt = self._sessions.get(session_id)
        if not rt:
            raise SessionError(f"Session {session_id} not found", status_code=404)
        rt.generation += 1
        if rt.timeout_task:
            rt.timeout_task.cancel()
            rt.timeout_task = None
        old_reader = rt.reader_task
        rt.reader_task = None
        if old_reader:
            old_reader.cancel()
        if rt.state.oauth_state and rt.state.status in ("starting", "awaiting_login"):
            try:
                await self.get_cpa_client().cancel_oauth_session(rt.state.oauth_state)
            except Exception:
                pass
        old_proc = rt.process
        rt.process = None
        await self._kill_process_group(old_proc)
        if old_reader:
            try:
                await asyncio.wait_for(old_reader, timeout=2.0)
            except (asyncio.CancelledError, asyncio.TimeoutError, Exception):
                pass
        if rt.pending_new_record is not None:
            rec = await self._finalize_pending_new_record(session_id, rt)
            rt.state.siwc_chained = False
            rt.state.siwc_status = "skipped"
            rt.state.status = "done"
            rt.state.updated_at = utc_now_iso()
            self.invalidate_cpa_cache()
            if rec is not None:
                rt.state.auto_check_job_id = await self._maybe_trigger_auto_identity_check(rec.account_key)
            self._schedule_prewarm_if_idle()
            return rt.state
        await self.store.cleanup_staging(session_id)
        rt.state.status = "cancelled"
        rt.state.updated_at = utc_now_iso()
        self._schedule_prewarm_if_idle()
        return rt.state

    # ---- Headless Background Browser Jobs (Score & Identity Check) ----

    async def _maybe_trigger_auto_identity_check(self, account_key: str) -> str | None:
        if not self.store.get_config().auto_identity_check_on_new:
            return None
        if self._bg_active or self._bg_lock.locked():
            return None
        try:
            job = await self.start_identity_check_job(account_key)
            return job.job_id
        except Exception:
            return None

    def get_job(self, job_id: str) -> BackgroundJobState | None:
        return self._jobs.get(job_id)

    async def cancel_job(self, job_id: str) -> BackgroundJobState:
        job = self._jobs.get(job_id)
        if not job:
            raise SessionError(f"Job {job_id} not found", status_code=404, code="job_not_found")
        self._cancelled_jobs.add(job_id)
        if job.status == "running":
            job.status = "cancelled"
            job.updated_at = utc_now_iso()
            for proc in list(self._bg_processes):
                await self._kill_process_group(proc)
        return job

    async def _score_single_proxy(self, proxy_id: str) -> ProxyScoreResult:
        proxy = self.store.get_proxy(proxy_id)
        if not proxy:
            return ProxyScoreResult(status="error", error_code="proxy_deleted", error_message="Proxy deleted")
        cfg = self.store.get_config()
        try:
            identity = self._identity_generator(
                os_family=cfg.default_os,
                window=(cfg.display_width, cfg.display_height),
            )
            payload = {
                "mode": "score",
                "proxy_url": proxy.build_url(redact=False),
                "identity": identity,
                "score_url": cfg.score_url,
                "timeout_sec": cfg.score_timeout_sec,
            }
            ev = await self._run_oneshot_worker(payload, timeout=float(cfg.score_timeout_sec + 30))
            score_res = ProxyScoreResult(
                status=ev.get("status") if ev.get("status") in ("done", "timeout", "error") else "error",
                score=ev.get("score"),
                label=ev.get("label"),
                exit_ip=ev.get("exit_ip"),
                claude_ip=ev.get("claude_ip"),
                raw_summary=ev.get("raw_summary"),
                error_code=ev.get("error_code"),
                error_message=ev.get("error_message"),
            )
        except Exception as exc:
            err_msg = redact_proxy_secrets(str(exc), [proxy])
            score_res = ProxyScoreResult(status="error", error_code="worker_error", error_message=err_msg)
        latest_proxy = self.store.get_proxy(proxy_id)
        if latest_proxy:
            await self.store.upsert_proxy(latest_proxy.model_copy(update={"last_score": score_res}))
        return score_res

    async def start_proxy_score_job(self, proxy_id: str) -> BackgroundJobState:
        proxy = self.store.get_proxy(proxy_id)
        if not proxy:
            raise SessionError(f"Proxy {proxy_id} not found", status_code=404, code="proxy_not_found")
        if self._bg_active or self._bg_lock.locked():
            raise SessionError("Another background browser check is already running", status_code=409, code="bg_busy")

        self._bg_active = True
        job_id = f"job_{secrets.token_hex(6)}"
        job = BackgroundJobState(job_id=job_id, kind="score", target_id=proxy_id, status="running")
        self._jobs[job_id] = job
        asyncio.create_task(self._run_proxy_score_task(job_id, proxy_id))
        return job

    async def _run_proxy_score_task(self, job_id: str, proxy_id: str) -> None:
        job = self._jobs[job_id]
        try:
            async with self._bg_lock:
                score_res = await self._score_single_proxy(proxy_id)
                if job_id in self._cancelled_jobs:
                    job.status = "cancelled"
                elif score_res.error_code == "worker_error":
                    job.status = "error"
                    job.error = score_res.error_message
                else:
                    job.status = "done"
                    job.result = score_res.model_dump(mode="json")
                job.updated_at = utc_now_iso()
        finally:
            self._cancelled_jobs.discard(job_id)
            self._bg_active = False

    async def start_batch_proxy_score_job(
        self,
        *,
        proxy_ids: list[str] | None = None,
        only_unscored: bool = False,
    ) -> BackgroundJobState:
        all_proxies = self.store.list_proxies()
        target_set = set(proxy_ids) if proxy_ids else None
        targets = [p for p in all_proxies if target_set is None or p.id in target_set]
        if only_unscored:
            targets = [
                p
                for p in targets
                if not (p.last_score and p.last_score.status == "done" and p.last_score.score is not None)
            ]
        if not targets:
            raise SessionError("没有需要测纯净度的代理端口", status_code=400, code="no_proxies_to_score")
        if self._bg_active or self._bg_lock.locked():
            raise SessionError("Another background browser check is already running", status_code=409, code="bg_busy")

        self._bg_active = True
        job_id = f"job_{secrets.token_hex(6)}"
        job = BackgroundJobState(
            job_id=job_id,
            kind="score_batch",
            target_id="batch",
            status="running",
            progress={
                "total": len(targets),
                "completed": 0,
                "succeeded": 0,
                "failed": 0,
                "current_proxy_id": targets[0].id,
                "current_label": targets[0].label,
            },
        )
        self._jobs[job_id] = job
        asyncio.create_task(self._run_batch_proxy_score_task(job_id, [p.id for p in targets]))
        return job

    async def _run_batch_proxy_score_task(self, job_id: str, proxy_ids: list[str]) -> None:
        job = self._jobs[job_id]
        items: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        total = len(proxy_ids)
        try:
            async with self._bg_lock:
                for idx, pid in enumerate(proxy_ids):
                    if job_id in self._cancelled_jobs:
                        job.status = "cancelled"
                        break
                    p_obj = self.store.get_proxy(pid)
                    label = p_obj.label if p_obj else pid
                    job.progress = {
                        "total": total,
                        "completed": idx,
                        "succeeded": succeeded,
                        "failed": failed,
                        "current_proxy_id": pid,
                        "current_label": label,
                    }
                    job.updated_at = utc_now_iso()
                    res = await self._score_single_proxy(pid)
                    if job_id in self._cancelled_jobs:
                        job.status = "cancelled"
                        break
                    if res.status == "done" and res.score is not None:
                        succeeded += 1
                    else:
                        failed += 1
                    items.append(
                        {
                            "proxy_id": pid,
                            "label": label,
                            "status": res.status,
                            "score": res.score,
                            "error_message": res.error_message,
                        }
                    )
                    job.progress = {
                        "total": total,
                        "completed": idx + 1,
                        "succeeded": succeeded,
                        "failed": failed,
                        "current_proxy_id": pid if idx + 1 < total else None,
                        "current_label": label if idx + 1 < total else None,
                    }
                    job.updated_at = utc_now_iso()
                else:
                    job.status = "done"

                job.result = {
                    "total": total,
                    "completed": succeeded + failed,
                    "succeeded": succeeded,
                    "failed": failed,
                    "items": items,
                }
                job.updated_at = utc_now_iso()
        finally:
            self._cancelled_jobs.discard(job_id)
            self._bg_active = False

    async def start_identity_check_job(self, account_key: str) -> BackgroundJobState:
        rec = self.store.get_account(account_key)
        if not rec:
            raise SessionError(f"Account {account_key} not found", status_code=404, code="account_not_found")
        if not rec.proxy_id:
            raise SessionError("Account has no bound proxy", status_code=400, code="proxy_required")
        proxy = self.store.get_proxy(rec.proxy_id)
        if not proxy:
            raise SessionError("Bound proxy not found", status_code=404, code="proxy_not_found")
        identity = self.store.get_identity(account_key)
        if identity is None:
            raise SessionError("Account has no pinned identity.json", status_code=400, code="identity_missing")
        if not is_firefox_fingerprint(identity):
            cfg = self.store.get_config()
            identity = self._identity_generator(
                os_family=rec.os_family,
                window=(cfg.display_width, cfg.display_height),
            )
            await self.store.save_identity(account_key, identity)
        if self._bg_active or self._bg_lock.locked():
            raise SessionError("Another background browser check is already running", status_code=409, code="bg_busy")

        self._bg_active = True
        job_id = f"job_{secrets.token_hex(6)}"
        job = BackgroundJobState(job_id=job_id, kind="identity_check", target_id=account_key, status="running")
        self._jobs[job_id] = job
        asyncio.create_task(self._run_identity_check_task(job_id, account_key))
        return job

    async def _run_identity_check_task(self, job_id: str, account_key: str) -> None:
        job = self._jobs[job_id]
        try:
            async with self._bg_lock:
                rec = self.store.get_account(account_key)
                proxy = self.store.get_proxy(rec.proxy_id) if (rec and rec.proxy_id) else None
                identity = self.store.get_identity(account_key) if rec else None
                if not rec or not proxy or not identity:
                    job.status = "error"
                    job.error = "Account, proxy, or identity missing"
                    job.updated_at = utc_now_iso()
                    return

                cfg = self.store.get_config()
                try:
                    payload = {
                        "mode": "identity_check",
                        "proxy_url": proxy.build_url(redact=False),
                        "identity": identity,
                        "identity_check_url": cfg.identity_check_url,
                        "timeout_sec": cfg.identity_check_timeout_sec,
                    }
                    ev = await self._run_oneshot_worker(payload, timeout=float(cfg.identity_check_timeout_sec + 30))
                    check_res = IdentityCheckResult(
                        status=ev.get("status") if ev.get("status") in ("pass", "warn", "fail", "error") else "error",
                        verdict_text=ev.get("verdict_text"),
                        webdriver_clean=ev.get("webdriver_clean"),
                        webgl_match=ev.get("webgl_match"),
                        webrtc_leak=ev.get("webrtc_leak"),
                        timezone=ev.get("timezone"),
                        exit_ip=ev.get("exit_ip"),
                        details=ev.get("details") or {},
                    )
                    latest_rec = self.store.get_account(account_key)
                    if latest_rec:
                        await self.store.save_account(
                            latest_rec.model_copy(
                                update={"last_identity_check": check_res, "updated_at": utc_now_iso()}
                            )
                        )
                    job.status = "done"
                    job.result = check_res.model_dump(mode="json")
                except Exception as exc:
                    err_msg = redact_proxy_secrets(str(exc), [proxy])
                    check_res = IdentityCheckResult(status="error", details={"error": err_msg})
                    latest_rec = self.store.get_account(account_key)
                    if latest_rec:
                        await self.store.save_account(
                            latest_rec.model_copy(
                                update={"last_identity_check": check_res, "updated_at": utc_now_iso()}
                            )
                        )
                    job.status = "error"
                    job.error = err_msg
                job.updated_at = utc_now_iso()
        finally:
            self._bg_active = False

    async def _run_oneshot_worker(self, payload: dict[str, Any], *, timeout: float) -> dict[str, Any]:
        proc = await asyncio.create_subprocess_exec(
            *self._worker_command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        self._bg_processes.add(proc)
        try:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write((json.dumps(payload) + "\n").encode("utf-8"))
            await proc.stdin.drain()

            deadline = asyncio.get_running_loop().time() + timeout
            result_ev: dict[str, Any] | None = None
            while True:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    raise TimeoutError(f"Worker exceeded {timeout}s timeout")
                line_bytes = await asyncio.wait_for(proc.stdout.readline(), timeout=remaining)
                if not line_bytes:
                    break
                text = line_bytes.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    ev = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if ev.get("event") in ("score_result", "identity_result"):
                    result_ev = ev
                    break
                if ev.get("event") == "error":
                    raise RuntimeError(str(ev.get("message") or "Worker error"))

            if result_ev is None:
                err_raw = await proc.stderr.read(2000) if proc.stderr else b""
                raise RuntimeError(err_raw.decode("utf-8", errors="replace").strip() or "Worker exited without result")
            return result_ev
        finally:
            self._bg_processes.discard(proc)
            await self._kill_process_group(proc)

    def environment_health(self) -> dict[str, Any]:
        return check_environment()
