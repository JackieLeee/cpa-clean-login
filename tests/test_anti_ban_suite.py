"""End-to-end tests for Protection v2 anti-ban features:
- Anti-linkage defaults & safety audit + optional CPA config.yaml write-to-disk
- wham/usage parser & age-aware weekly/5h quota soft-brake + auto-recovery
- 48h cooldown quarantine & batch cooldown API
- Batch enable websockets: true
- /api/accounts regression check (no overwritten duplicate keys)
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.audio_probe import parse_wham_usage
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.cpa_config_editor import RECOMMENDED_ROUTING
from cpa_cockpit.models import (
    CooldownUpdate,
    HealthProbeUpdate,
    Overload529Update,
    ProtectionPolicy,
    ProtectionPolicyUpdate,
    QuotaGuardUpdate,
)
from cpa_cockpit.protection_engine import ProtectionEngine
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from test_app_and_vnc import _headers


class MockClock:
    def __init__(self, start: float = 1_750_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class MockAntiBanCPA:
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
    pol = ProtectionPolicy()
    assert pol.routing.clear_affinity_on_degrade is False
    assert pol.overload_529.cooldown_on_hits == 4
    assert pol.cooldown.enabled is True
    assert pol.cooldown.hours == 48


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
    assert parse_wham_usage("data: [DONE]\n") is None
    assert parse_wham_usage(json.dumps({"ok": True})) is None
    assert parse_wham_usage("") is None


@pytest.mark.asyncio
async def test_quota_soft_brake_age_thresholds_arbiter_and_recovery(tmp_store: StateStore) -> None:
    clock = MockClock()
    cpa_mock = MockAntiBanCPA(start_ts=clock.now)
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=cpa_mock.transport()),
        now_fn=clock,
    )
    await engine.update_policy(ProtectionPolicyUpdate(quota_guard=QuotaGuardUpdate(enabled=True)))

    res = await engine.sync_quotas()
    assert res["throttled_count"] == 1
    by_name = {c["name"]: c for c in cpa_mock.credentials}
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 0
    assert by_name["codex-new@example.com-plus.json"]["weight"] == 0
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 100

    # Old account hits 96% weekly -> throttled too
    cpa_mock.usage_by_idx["idx-old"]["rate_limit"]["secondary_window"]["used_percent"] = 96
    res2 = await engine.sync_quotas()
    assert res2["throttled_count"] == 2
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0

    # 529 scan with 0 hits MUST NOT reset quota-throttled accounts back to P=100
    await engine.update_policy(ProtectionPolicyUpdate(overload_529=Overload529Update(enabled=True)))
    await engine.scan_529_once()
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 0
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0

    # After reset drops usage to 10%, routing recovers to P=100
    cpa_mock.usage_by_idx["idx-new"]["rate_limit"]["secondary_window"]["used_percent"] = 10
    res3 = await engine.sync_quotas()
    assert res3["throttled_count"] == 1
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 100
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0


@pytest.mark.asyncio
async def test_cooldown_quarantine_skips_probes_and_recovers_after_48h(tmp_store: StateStore) -> None:
    clock = MockClock()
    cpa_mock = MockAntiBanCPA(start_ts=clock.now)
    cpa_mock.usage_by_idx["idx-new"]["rate_limit"]["secondary_window"]["used_percent"] = 10
    cpa_mock.usage_by_idx["idx-old"]["rate_limit"]["secondary_window"]["used_percent"] = 10
    cpa_mock.audio_fail_by_idx.add("idx-new")

    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=cpa_mock.transport()),
        now_fn=clock,
    )
    await engine.update_policy(
        ProtectionPolicyUpdate(
            overload_529=Overload529Update(enabled=True, dedup_seconds=1, window_minutes=60, cooldown_on_hits=3),
            cooldown=CooldownUpdate(enabled=True, hours=48, skip_probes_in_cooldown=True),
            health_probe=HealthProbeUpdate(enabled=True, enable_candy_eval=False),
        )
    )

    await engine.run_health_inspection(mode="audio_only")
    snap = engine.get_snapshot()
    assert snap["counts"]["cooldown"] == 1
    assert len(snap["quarantine_queue"]) == 1
    by_name = {c["name"]: c for c in cpa_mock.credentials}
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 0

    # Subsequent full inspection skips cooldown account
    cpa_mock.api_calls.clear()
    await engine.run_health_inspection(mode="full")
    probed = {call.get("auth_index") for call in cpa_mock.api_calls}
    assert "idx-new" not in probed
    assert "idx-old" in probed

    # 3 repeated 529 hits put old account into cooldown
    for i in range(1, 4):
        clock.now += 5.0
        cpa_mock.log_entries.append((int(clock.now), f"auth=codex-old@example.com-plus.json HTTP 529 #{i}"))
        await engine.scan_529_once()
    assert engine.get_snapshot()["accounts"]["codex-old@example.com-plus.json"]["in_cooldown"] is True
    assert by_name["codex-old@example.com-plus.json"]["priority"] == 0

    # Advance past 48h -> next run re-probes and recovers new account
    cpa_mock.audio_fail_by_idx.discard("idx-new")
    cpa_mock.log_entries.clear()
    clock.now += 48 * 3600 + 60
    await engine.run_health_inspection(mode="audio_only")
    assert engine.get_snapshot()["accounts"]["codex-new@example.com-plus.json"]["in_cooldown"] is False
    assert by_name["codex-new@example.com-plus.json"]["priority"] == 100


def test_protection_v2_api_presets_accounts_and_cpa_config_write(tmp_store: StateStore, tmp_path: Path) -> None:
    cpa_mock = MockAntiBanCPA(start_ts=time.time())
    cpa_cfg = tmp_path / "config.yaml"
    cpa_cfg.write_text(
        "routing:\n"
        '  strategy: "fill-first"\n'
        '  session-affinity-rebind-on: "error"\n',
        encoding="utf-8",
    )
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=cpa_mock.transport()),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        hdrs = _headers()

        # Presets
        r_pre = client.post("/api/protection/preset/conservative", headers=hdrs)
        assert r_pre.status_code == 200
        assert r_pre.json()["policy"]["preset"] == "conservative"
        assert r_pre.json()["policy"]["quota_guard"]["new_account_weekly_limit_pct"] == 75

        # Sync quotas -> verify /api/accounts returns real non-null values (duplicate-key regression!)
        r_q = client.post("/api/protection/sync-quotas", headers=hdrs, json={})
        assert r_q.status_code == 200
        assert r_q.json()["throttled_count"] == 1

        accts = client.get("/api/accounts", headers=hdrs).json()["accounts"]
        new_row = next(a for a in accts if a["cpa_name"] == "codex-new@example.com-plus.json")
        assert new_row["weekly_used_pct"] == 82.0
        assert new_row["quota_throttled"] is True
        assert new_row["protection_state"] == "quota_brake"
        assert new_row["age_days"] is not None

        # Batch cooldown set & release
        r_cd = client.post(
            "/api/protection/cooldown",
            headers=hdrs,
            json={"cpa_names": ["codex-old@example.com-plus.json"], "hours": 48, "reason": "人工静置"},
        )
        assert r_cd.status_code == 200
        assert r_cd.json()["counts"]["cooldown"] == 1

        accts2 = client.get("/api/accounts", headers=hdrs).json()["accounts"]
        old_row = next(a for a in accts2 if a["cpa_name"] == "codex-old@example.com-plus.json")
        assert old_row["in_cooldown"] is True
        assert old_row["protection_state"] == "cooldown"

        r_rel = client.post(
            "/api/protection/cooldown",
            headers=hdrs,
            json={"cpa_names": ["codex-old@example.com-plus.json"], "hours": 0, "restore_routing": True},
        )
        assert r_rel.status_code == 200
        assert r_rel.json()["counts"]["cooldown"] == 0

        # Safety audit exposes 4 defense cards + optional CPA config write
        r_aud = client.get("/api/protection/safety-audit", headers=hdrs)
        assert r_aud.status_code == 200
        assert len(r_aud.json()["defenses"]) == 4

        r_apply = client.post(
            "/api/protection/safety-apply",
            headers=hdrs,
            json={
                "harden_cockpit": True,
                "enable_websockets": True,
                "write_cpa_config": True,
                "cpa_config_path": str(cpa_cfg),
            },
        )
        assert r_apply.status_code == 200
        data = r_apply.json()
        assert data["websockets"]["updated"] == 1
        assert data["cpa_config_write"]["ok"] is True
        assert Path(data["cpa_config_write"]["backup_path"]).is_file()
        assert yaml.safe_load(cpa_cfg.read_text(encoding="utf-8"))["routing"] == RECOMMENDED_ROUTING
