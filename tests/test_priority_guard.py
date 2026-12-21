"""Tests for 529 detection, attribution, deduplication, tiered adjustment, recovery, and reset."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from cpa_clean_login.cpa_client import CPAClient
from cpa_clean_login.models import AccountRoutingUpdateRequest, PriorityGuardPolicyUpdate
from cpa_clean_login.priority_guard import (
    PriorityGuardService,
    is_529_capacity_text,
    match_credential_in_line,
)
from cpa_clean_login.storage import StateStore


class MockClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class MockGuardCPA:
    def __init__(self) -> None:
        self.credentials: list[dict[str, Any]] = [
            {
                "name": "codex-alpha@example.com-plus.json",
                "provider": "codex",
                "auth_index": "auth-alpha-111",
                "email": "alpha@example.com",
                "status": "active",
                "status_message": "",
                "priority": 100,
                "weight": 10,
                "proxy_url": "http://127.0.0.1:10001",
            },
            {
                "name": "codex-beta@example.com-plus.json",
                "provider": "codex",
                "auth_index": "auth-beta-222",
                "email": "beta@example.com",
                "status": "active",
                "status_message": "",
                "priority": 100,
                "weight": 10,
                "proxy_url": "http://127.0.0.1:10002",
            },
        ]
        self.logs_disabled = False
        self.log_entries: list[tuple[int, str]] = []
        self.patch_calls: list[dict[str, Any]] = []
        self.cleared_affinity: list[tuple[str, str]] = []

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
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
                        if "priority" in body:
                            c["priority"] = body["priority"]
                        if "weight" in body:
                            c["weight"] = body["weight"]
                return httpx.Response(200, json={"status": "ok"})
            if path == "/v8/management/observability/logs":
                if self.logs_disabled:
                    return httpx.Response(400, json={"error": "logging to file disabled"})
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
                return httpx.Response(200, json={"removed": 3})
            return httpx.Response(404)

        return httpx.MockTransport(handler)


def test_is_529_capacity_text_detection() -> None:
    assert is_529_capacity_text("codex: Selected model is at capacity. Please try a different model.")
    assert is_529_capacity_text("upstream SSE error: server_is_overloaded")
    assert is_529_capacity_text('{"error":{"type":"overloaded_error","code":"model_is_at_capacity"}}')
    assert is_529_capacity_text("upstream HTTP 529 overloaded for codex")
    assert is_529_capacity_text("codex request failed status=529")

    # Non-capacity ports, timestamps, and benign lines must NOT trigger
    assert not is_529_capacity_text("Listening on http://127.0.0.1:5290")
    assert not is_529_capacity_text("request completed in 529ms status=200")
    assert not is_529_capacity_text("port 5290 connected cleanly")
    assert not is_529_capacity_text("")


def test_match_credential_in_line_specificity() -> None:
    creds = [
        {
            "name": "codex-alpha@example.com-plus.json",
            "email": "alpha@example.com",
            "auth_index": "auth-alpha-111",
            "id": "id-alpha",
        },
        {
            "name": "codex-beta@example.com-plus.json",
            "email": "beta@example.com",
            "auth_index": "auth-beta-222",
            "id": "id-beta",
        },
    ]
    assert (
        match_credential_in_line(
            "[WARN] auth=codex-alpha@example.com-plus.json status=529", creds
        )
        == "codex-alpha@example.com-plus.json"
    )
    assert (
        match_credential_in_line("529 overloaded account beta@example.com", creds)
        == "codex-beta@example.com-plus.json"
    )
    assert (
        match_credential_in_line("auth_index=auth-alpha-111 selected model is at capacity", creds)
        == "codex-alpha@example.com-plus.json"
    )
    assert match_credential_in_line("529 overloaded unknown@example.com", creds) is None


@pytest.mark.asyncio
async def test_guard_log_dedup_tiering_recovery_lock_and_reset(tmp_store: StateStore) -> None:
    clock = MockClock(1_700_000_000.0)
    mock_cpa = MockGuardCPA()
    guard = PriorityGuardService(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock_cpa.transport()),
        now_fn=clock,
    )

    # Enable guard
    snap = await guard.update_policy(PriorityGuardPolicyUpdate(enabled=True, dedup_seconds=10, window_minutes=60))
    assert snap["policy"]["enabled"] is True

    # 1. Inject first 529 log line for alpha -> P:80, W:5
    ts0 = int(clock.now)
    mock_cpa.log_entries.append(
        (ts0, "2026-12-19T01:00:00Z [WARN] auth=codex-alpha@example.com-plus.json Selected model is at capacity (529)")
    )
    snap = await guard.poll_once()
    alpha = snap["accounts"]["codex-alpha@example.com-plus.json"]
    assert alpha["hits_window"] == 1
    assert alpha["cpa_priority"] == 80
    assert alpha["cpa_weight"] == 5
    patch_count_after_1 = len(mock_cpa.patch_calls)

    # 2. Poll again with inclusive ?after= returning same line AND a duplicate burst within dedup_seconds -> idempotent
    clock.now += 5.0
    mock_cpa.log_entries.append(
        (int(clock.now), "2026-12-19T01:00:05Z [WARN] auth=codex-alpha@example.com-plus.json server_is_overloaded")
    )
    snap = await guard.poll_once()
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["hits_window"] == 1
    assert len(mock_cpa.patch_calls) == patch_count_after_1

    # 3. After dedup window, 2nd & 3rd hits push alpha to tier 2 (50/2) and tier 3 (10/1)
    clock.now += 15.0
    mock_cpa.log_entries.append(
        (int(clock.now), "2026-12-19T01:00:20Z [WARN] email=alpha@example.com status=529 overloaded")
    )
    snap = await guard.poll_once()
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["hits_window"] == 2
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["cpa_priority"] == 50
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["cpa_weight"] == 2

    clock.now += 15.0
    mock_cpa.log_entries.append(
        (int(clock.now), "2026-12-19T01:00:35Z [WARN] auth_index=auth-alpha-111 model_is_at_capacity")
    )
    snap = await guard.poll_once()
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["hits_window"] == 3
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["cpa_priority"] == 10
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["cpa_weight"] == 1

    # 4. Lock beta manually at P:200, W:20 -> subsequent 529 for beta does NOT overwrite its routing
    await guard.set_account_routing(
        "codex-beta@example.com-plus.json",
        AccountRoutingUpdateRequest(priority=200, weight=20, locked=True),
    )
    clock.now += 20.0
    mock_cpa.log_entries.append(
        (int(clock.now), "2026-12-19T01:00:55Z [WARN] beta@example.com Selected model is at capacity")
    )
    snap = await guard.poll_once()
    beta = snap["accounts"]["codex-beta@example.com-plus.json"]
    assert beta["hits_window"] == 1
    assert beta["locked"] is True
    assert beta["cpa_priority"] == 200
    assert beta["cpa_weight"] == 20

    # 5. Advance past 60m window without new 529s -> alpha automatically recovers to tier 0 (100/10)
    clock.now += 3700.0
    snap = await guard.poll_once()
    alpha = snap["accounts"]["codex-alpha@example.com-plus.json"]
    assert alpha["hits_window"] == 0
    assert alpha["cpa_priority"] == 100
    assert alpha["cpa_weight"] == 10

    # 6. Manual reset restores unlocked account and clears timestamps
    clock.now += 20.0
    mock_cpa.log_entries.append(
        (int(clock.now), "2026-12-19T02:02:15Z [WARN] alpha@example.com status=529 capacity")
    )
    snap = await guard.poll_once()
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["cpa_priority"] == 80

    snap = await guard.reset(cpa_name="codex-alpha@example.com-plus.json")
    alpha = snap["accounts"]["codex-alpha@example.com-plus.json"]
    assert alpha["hits_window"] == 0
    assert alpha["cpa_priority"] == 100
    assert alpha["cpa_weight"] == 10


@pytest.mark.asyncio
async def test_guard_credential_status_fallback_when_logs_disabled(tmp_store: StateStore) -> None:
    clock = MockClock(1_700_000_000.0)
    mock_cpa = MockGuardCPA()
    mock_cpa.logs_disabled = True
    mock_cpa.credentials[0]["status_message"] = "Selected model is at capacity"
    mock_cpa.credentials[0]["unavailable"] = True

    guard = PriorityGuardService(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock_cpa.transport()),
        now_fn=clock,
    )
    await guard.update_policy(PriorityGuardPolicyUpdate(enabled=True, dedup_seconds=5))
    snap = await guard.poll_once()
    assert snap["logs_disabled"] is True
    alpha = snap["accounts"]["codex-alpha@example.com-plus.json"]
    assert alpha["hits_window"] == 1
    assert alpha["cpa_priority"] == 80

    # Identical status_message across polls does NOT double count
    clock.now += 20.0
    snap = await guard.poll_once()
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["hits_window"] == 1

    # Clearing then re-occurring after dedup window increments count to 2
    mock_cpa.credentials[0]["status_message"] = ""
    mock_cpa.credentials[0]["unavailable"] = False
    clock.now += 10.0
    await guard.poll_once()

    mock_cpa.credentials[0]["status_message"] = "server_is_overloaded (529)"
    mock_cpa.credentials[0]["unavailable"] = True
    clock.now += 10.0
    snap = await guard.poll_once()
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["hits_window"] == 2
    assert snap["accounts"]["codex-alpha@example.com-plus.json"]["cpa_priority"] == 50


@pytest.mark.asyncio
async def test_guard_clears_affinity_on_degrade_and_encodes_plus(tmp_store: StateStore) -> None:
    clock = MockClock(1_700_000_000.0)
    mock_cpa = MockGuardCPA()
    plus_name = "codex-000f8eec-13upland.torch+46pivw@icloud.com-plus.json"
    mock_cpa.credentials.append(
        {
            "name": plus_name,
            "provider": "codex",
            "auth_index": "auth-plus-333",
            "email": "13upland.torch+46pivw@icloud.com",
            "status": "active",
            "status_message": "",
            "priority": 100,
            "weight": 10,
            "proxy_url": "http://127.0.0.1:10003",
        }
    )
    guard = PriorityGuardService(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock_cpa.transport()),
        now_fn=clock,
    )
    await guard.update_policy(
        PriorityGuardPolicyUpdate(enabled=True, clear_affinity_on_degrade=True, dedup_seconds=5)
    )
    mock_cpa.log_entries.append((int(clock.now), f"[WARN] auth={plus_name} status=529 overloaded"))
    snap = await guard.poll_once()
    assert snap["accounts"][plus_name]["cpa_priority"] == 80
    assert len(mock_cpa.cleared_affinity) == 1
    decoded_name, raw_query = mock_cpa.cleared_affinity[0]
    assert decoded_name == plus_name
    assert "%2B" in raw_query
    assert any("已清粘性 3 条" in ev["message"] for ev in snap["recent_events"])

    # When clear_affinity_on_degrade=False, degrading does NOT call clear_session_affinity
    mock_cpa.cleared_affinity.clear()
    await guard.update_policy(PriorityGuardPolicyUpdate(clear_affinity_on_degrade=False))
    clock.now += 15.0
    mock_cpa.log_entries.append((int(clock.now), f"[WARN] auth={plus_name} model_is_at_capacity"))
    snap2 = await guard.poll_once()
    assert snap2["accounts"][plus_name]["cpa_priority"] == 50
    assert mock_cpa.cleared_affinity == []


def test_check_os_renderer_mismatch() -> None:
    from cpa_clean_login.identity import check_os_renderer_mismatch, summarize_identity

    assert check_os_renderer_mismatch("macos", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1050 Direct3D11 vs_5_0)") is True
    assert check_os_renderer_mismatch("macos", "ANGLE (Apple, ANGLE Metal Renderer: Apple M4 Max)") is False
    assert check_os_renderer_mismatch("windows", "ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro)") is True
    assert check_os_renderer_mismatch("windows", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11)") is False
    assert check_os_renderer_mismatch("macos", "") is False

    summary = summarize_identity(
        {"os": "macos", "fingerprint": {"gpu": {"renderer": "NVIDIA GeForce GTX 1050 Direct3D11"}}}
    )
    assert summary is not None
    assert summary["os_renderer_mismatch"] is True
