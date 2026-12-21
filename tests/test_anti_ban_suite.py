"""Tests for the anti-ban protection suite:
- Anti-linkage defaults (clear_affinity_on_degrade=False) & safety audit/apply
- wham/usage parser & age-aware weekly/5h quota soft-brake + auto-recovery
- 48h cooldown quarantine (health degrade, repeated 529 hits, manual API, skip probes, expiry)
- Batch enable websockets: true
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.audio_probe import parse_wham_usage
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.inspection_engine import HealthEngineService
from cpa_cockpit.models import (
    HealthEnginePolicy,
    HealthEnginePolicyUpdate,
    PriorityGuardPolicy,
    PriorityGuardPolicyUpdate,
)
from cpa_cockpit.priority_guard import PriorityGuardService
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from test_app_and_vnc import _headers


class MockClock:
    def __init__(self, start: float = 1_750_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class MockAntiBanCPA:
    """In-memory mock CPA v8 supporting credentials, routing config, logs, and /api-call."""

    def __init__(self, start_ts: float = 1_750_000_000.0) -> None:
        new_iso = datetime.fromtimestamp(start_ts - 2 * 86400, tz=timezone.utc).isoformat()
        old_iso = datetime.fromtimestamp(start_ts - 30 * 86400, tz=timezone.utc).isoformat()
        self.credentials: list[dict[str, Any]] = [
            {
                "name": "codex-new@example.com-plus.json",
                "provider": "codex",
                "auth_index": "idx-new",
                "email": "new@example.com",
                "account_id": "acc-new",
                "plan_type": "plus",
                "status": "active",
                "priority": 100,
                "weight": 10,
                "websockets": False,
                "created_at": new_iso,
                "proxy_url": "http://127.0.0.1:10001",
            },
            {
                "name": "codex-old@example.com-plus.json",
                "provider": "codex",
                "auth_index": "idx-old",
                "email": "old@example.com",
                "account_id": "acc-old",
                "plan_type": "plus",
                "status": "active",
                "priority": 100,
                "weight": 10,
                "websockets": True,
                "created_at": old_iso,
                "proxy_url": "http://127.0.0.1:10002",
            },
        ]
        self.routing_config: dict[str, Any] = {
            "strategy": "fill-first",
            "session-affinity": True,
            "session-affinity-ttl": "1h",
            "session-affinity-subagents": True,
            "session-affinity-rebind-on": "error",
        }
        self.usage_by_idx: dict[str, dict[str, Any]] = {
            "idx-new": {
                "rate_limit": {
                    "primary_window": {"used_percent": 20, "reset_after_seconds": 3600},
                    "secondary_window": {"used_percent": 82, "reset_after_seconds": 86400},
                }
            },
            "idx-old": {
                "rate_limit": {
                    "primary_window": {"used_percent": 15, "reset_after_seconds": 3600},
                    "secondary_window": {"used_percent": 82, "reset_after_seconds": 86400},
                }
            },
        }
        self.audio_fail_by_idx: set[str] = set()
        self.log_entries: list[tuple[int, str]] = []
        self.patch_calls: list[dict[str, Any]] = []
        self.api_calls: list[dict[str, Any]] = []
        self.cleared_affinity: list[tuple[str, str]] = []

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/v8/management/config":
                return httpx.Response(200, json={"routing": self.routing_config})
            if path == "/v8/management/credentials":
                return httpx.Response(200, json={"files": self.credentials})
            if path == "/v8/management/credentials/download":
                name = request.url.params.get("name", "")
                for c in self.credentials:
                    if c["name"] == name:
                        return httpx.Response(200, json=c)
                return httpx.Response(404)
            if path == "/v8/management/credentials/fields" and request.method == "PATCH":
                body = json.loads(request.content.decode("utf-8"))
                self.patch_calls.append(body)
                for c in self.credentials:
                    if c["name"] == body["name"]:
                        for k in ("priority", "weight", "proxy_url", "websockets"):
                            if k in body:
                                c[k] = body[k]
                return httpx.Response(200, json={"status": "ok"})
            if path == "/v8/management/observability/logs":
                after = int(request.url.params.get("after", "0"))
                lines = [line for ts, line in self.log_entries if ts >= after]
                latest = max((ts for ts, _ in self.log_entries), default=after)
                return httpx.Response(
                    200,
                    json={"lines": lines, "latest-timestamp": latest, "line-count": len(lines)},
                )
            if path == "/v8/management/routing/session-affinity" and request.method == "DELETE":
                raw_q = request.url.query.decode("utf-8") if isinstance(request.url.query, bytes) else str(request.url.query)
                self.cleared_affinity.append((request.url.params.get("name", ""), raw_q))
                return httpx.Response(200, json={"removed": 1})
            if path == "/v8/management/api-call" and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                self.api_calls.append(body)
                idx = str(body.get("auth_index") or "")
                url = str(body.get("url") or "")
                req_data = str(body.get("data") or "")
                if "wham/usage" in url:
                    payload = self.usage_by_idx.get(idx)
                    if payload is None:
                        return httpx.Response(200, json={"status_code": 200, "body": "{}"})
                    return httpx.Response(200, json={"status_code": 200, "body": json.dumps(payload)})
                if '"input_audio"' in req_data:
                    if idx in self.audio_fail_by_idx:
                        return httpx.Response(
                            200,
                            json={"status_code": 400, "body": '{"error":{"code":"audio_input_unavailable"}}'},
                        )
                    return httpx.Response(200, json={"status_code": 200, "body": "data: [DONE]\n"})
                return httpx.Response(200, json={"status_code": 200, "body": "data: [DONE]\n"})
            return httpx.Response(404)

        return httpx.MockTransport(handler)


def test_anti_linkage_defaults() -> None:
    assert PriorityGuardPolicy().clear_affinity_on_degrade is False
    assert HealthEnginePolicy().clear_affinity_on_degrade is False
    assert HealthEnginePolicy().cooldown_on_529_hits == 4


def test_parse_wham_usage_windows_and_non_usage_payloads() -> None:
    ref = 1_750_000_000.0
    parsed = parse_wham_usage(
        json.dumps(
            {
                "rate_limit": {
                    "limit_reached": False,
                    "primary_window": {"used_percent": 37.4, "reset_after_seconds": 7200},
                    "secondary_window": {"used_percent": 82.6, "reset_at": ref + 86400},
                }
            }
        ),
        now_ts=ref,
    )
    assert parsed is not None
    assert parsed["five_hour_used_pct"] == 37.4
    assert parsed["weekly_used_pct"] == 82.6
    assert parsed["five_hour_reset_at"] == datetime.fromtimestamp(ref + 7200, tz=timezone.utc).isoformat()
    assert parsed["weekly_reset_at"] == datetime.fromtimestamp(ref + 86400, tz=timezone.utc).isoformat()

    assert parse_wham_usage("data: [DONE]\n") is None
    assert parse_wham_usage(json.dumps({"ok": True})) is None
    assert parse_wham_usage("") is None


@pytest.mark.asyncio
async def test_quota_soft_brake_age_thresholds_guard_isolation_and_recovery(tmp_store: StateStore) -> None:
    clock = MockClock()
    cpa_mock = MockAntiBanCPA(start_ts=clock.now)
    cpa_provider = lambda: CPAClient("http://cpa.test", "k", transport=cpa_mock.transport())
    engine = HealthEngineService(tmp_store, cpa_provider, now_fn=clock)
    guard = PriorityGuardService(tmp_store, cpa_provider, now_fn=clock)

    # New account (2d old) at 82% weekly -> throttled to P=0, W=0; old account (30d old) at 82% -> stays P=100
    res = await engine.refresh_quotas_and_apply_brake()
    assert res["throttled_count"] == 1
    by_name = {c["name"]: c for c in cpa_mock.credentials}
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 0
    assert by_name["codex-new@example.com-plus.json"]["weight"] == 0
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 100

    # Old account hits 96% weekly -> throttled too
    cpa_mock.usage_by_idx["idx-old"]["rate_limit"]["secondary_window"]["used_percent"] = 96
    res2 = await engine.refresh_quotas_and_apply_brake()
    assert res2["throttled_count"] == 2
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0

    # 529 guard poll with 0 hits must NOT reset quota-throttled accounts back to P=100
    await guard.update_policy(PriorityGuardPolicyUpdate(enabled=True))
    await guard.poll_once()
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 0
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0

    # After weekly reset drops usage to 10%, routing recovers automatically to P=100
    cpa_mock.usage_by_idx["idx-new"]["rate_limit"]["secondary_window"]["used_percent"] = 10
    res3 = await engine.refresh_quotas_and_apply_brake()
    assert res3["throttled_count"] == 1
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 100
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0


@pytest.mark.asyncio
async def test_cooldown_quarantine_from_health_degrade_and_529_hits(tmp_store: StateStore) -> None:
    clock = MockClock()
    cpa_mock = MockAntiBanCPA(start_ts=clock.now)
    # Keep weekly usage low so only cooldown logic is exercised
    cpa_mock.usage_by_idx["idx-new"]["rate_limit"]["secondary_window"]["used_percent"] = 10
    cpa_mock.usage_by_idx["idx-old"]["rate_limit"]["secondary_window"]["used_percent"] = 10
    cpa_mock.audio_fail_by_idx.add("idx-new")

    cpa_provider = lambda: CPAClient("http://cpa.test", "k", transport=cpa_mock.transport())
    engine = HealthEngineService(tmp_store, cpa_provider, now_fn=clock)
    guard = PriorityGuardService(tmp_store, cpa_provider, now_fn=clock)

    await engine.update_policy(
        HealthEnginePolicyUpdate(
            enabled=True,
            adjust_priority=True,
            enable_candy_eval=False,
            cooldown_enabled=True,
            cooldown_hours=48,
            cooldown_on_529_hits=3,
        )
    )
    await guard.update_policy(PriorityGuardPolicyUpdate(enabled=True, dedup_seconds=1, window_minutes=60))

    # 1. Degraded audio probe puts new account into 48h cooldown
    await engine.run_once(mode="audio_only")
    snap = engine.get_snapshot()
    assert snap["counts"]["in_cooldown"] == 1
    assert snap["accounts"]["codex-new@example.com-plus.json"]["cooldown_until"] is not None
    by_name = {c["name"]: c for c in cpa_mock.credentials}
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 0

    # 2. Subsequent full run skips probing the cooldown account completely
    cpa_mock.api_calls.clear()
    await engine.run_once(mode="full")
    probed_indices = {call.get("auth_index") for call in cpa_mock.api_calls}
    assert "idx-new" not in probed_indices
    assert "idx-old" in probed_indices

    # 3. 529 guard poll with 0 hits keeps cooldown account at P=0
    await guard.poll_once()
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 0

    # 4. Repeated 529 hits (>= 3) on old account also trigger 48h cooldown
    for i in range(1, 4):
        clock.now += 5.0
        cpa_mock.log_entries.append(
            (int(clock.now), f"2026-12-21T00:00:{i:02d}Z auth=codex-old@example.com-plus.json HTTP 529 overloaded #{i}")
        )
        await guard.poll_once()
    snap_after_529 = engine.get_snapshot()
    assert snap_after_529["accounts"]["codex-old@example.com-plus.json"]["cooldown_until"] is not None
    assert "529" in str(snap_after_529["accounts"]["codex-old@example.com-plus.json"]["cooldown_reason"])
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0

    # 5. Advancing clock past +48h lets next run re-probe, clear cooldown, and restore P=100 on pass
    cpa_mock.audio_fail_by_idx.discard("idx-new")
    cpa_mock.log_entries.clear()
    clock.now += 48 * 3600 + 60
    await engine.run_once(mode="audio_only")
    snap_recovered = engine.get_snapshot()
    assert snap_recovered["accounts"]["codex-new@example.com-plus.json"]["cooldown_until"] is None
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 100
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 100


def test_api_cooldown_batch_websockets_and_safety_audit_apply(tmp_store: StateStore) -> None:
    cpa_mock = MockAntiBanCPA()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=cpa_mock.transport()),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    client = TestClient(app)
    hdrs = _headers()

    # Set and release cooldown via API
    r_set = client.post(
        "/api/accounts/codex-old@example.com-plus.json/cooldown",
        headers=hdrs,
        json={"hours": 48, "reason": "人工静置测试"},
    )
    assert r_set.status_code == 200
    assert r_set.json()["counts"]["in_cooldown"] == 1
    assert {c["name"]: c for c in cpa_mock.credentials}["codex-old@example.com-plus.json"]["priority"] == 0

    r_rel = client.post(
        "/api/accounts/codex-old@example.com-plus.json/cooldown",
        headers=hdrs,
        json={"hours": 0, "restore_routing": True},
    )
    assert r_rel.status_code == 200
    assert r_rel.json()["counts"]["in_cooldown"] == 0
    assert {c["name"]: c for c in cpa_mock.credentials}["codex-old@example.com-plus.json"]["priority"] == 100

    # Batch enable websockets only patches missing/False credentials
    cpa_mock.patch_calls.clear()
    r_ws = client.post("/api/accounts/enable-websockets", headers=hdrs, json={})
    assert r_ws.status_code == 200
    ws_data = r_ws.json()
    assert ws_data["updated"] == 1
    assert ws_data["updated_names"] == ["codex-new@example.com-plus.json"]
    assert len(cpa_mock.patch_calls) == 1
    assert cpa_mock.patch_calls[0]["websockets"] is True

    # Reset websockets and intentionally enable clear_affinity to test audit + one-click apply
    cpa_mock.credentials[0]["websockets"] = False
    r_pg = client.put(
        "/api/priority-guard/policy",
        headers=hdrs,
        json={"clear_affinity_on_degrade": True},
    )
    assert r_pg.status_code == 200

    r_audit = client.get("/api/safety/audit", headers=hdrs)
    assert r_audit.status_code == 200
    audit = r_audit.json()
    codes = {item["code"] for item in audit["issues"]}
    assert "clear_affinity_enabled" in codes
    assert "ws_missing" in codes
    assert "cpa_rebind_not_never" in codes
    assert "cpa_fill_first" in codes

    r_apply = client.post("/api/safety/apply", headers=hdrs)
    assert r_apply.status_code == 200
    applied = r_apply.json()
    assert applied["applied"] is True
    assert applied["websockets"]["updated"] == 1
    remaining_codes = {item["code"] for item in applied["audit"]["issues"]}
    assert "clear_affinity_enabled" not in remaining_codes
    assert "ws_missing" not in remaining_codes
    assert "cpa_rebind_not_never" in remaining_codes
