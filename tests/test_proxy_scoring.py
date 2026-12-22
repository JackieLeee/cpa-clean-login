"""Tests for 5-dimension clean node scoring, permanent account ledger, and singleflight CPA cache."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.models import (
    AccountRecord,
    ProtectionAccountRecord,
    ProtectionState,
    ProxyAccountHistoryEntry,
    ProxyEntry,
    ProxyProbeResult,
    ProxyScoreResult,
)
from cpa_cockpit.proxy_scoring import (
    score_all_proxies,
    score_proxy_cleanliness,
    sync_proxy_account_ledger,
)
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def _headers(token: str = "test-admin-token-123") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_five_dimension_scoring_profiles() -> None:
    now = 1_800_000_000.0

    # 1. Veteran clean free node -> S (>= 88)
    veteran = ProxyEntry(
        id="p-vet",
        label="us-veteran",
        protocol="http",
        host="127.0.0.1",
        port=10001,
        bound_history=["vet@example.com"],
        account_ledger={
            "vet@example.com": ProxyAccountHistoryEntry(
                identifier="vet@example.com",
                first_bound_at=_iso(now - 20 * 86400),
                last_seen_at=_iso(now - 1 * 86400),
                unbound_at=_iso(now - 1 * 86400),
                active=False,
                ever_degraded=False,
                max_continuous_days=20.0,
            )
        },
        last_probe=ProxyProbeResult(ok=True, exit_ip="1.1.1.1", country="US", latency_ms=180, openai_ok=True),
        last_score=ProxyScoreResult(status="done", score=95.0),
    )

    # 2. Untouched virgin node with high purity -> A (75..87.9)
    virgin = ProxyEntry(
        id="p-vir",
        label="us-virgin",
        protocol="http",
        host="127.0.0.1",
        port=10002,
        last_probe=ProxyProbeResult(ok=True, exit_ip="2.2.2.2", country="US", latency_ms=200, openai_ok=True),
        last_score=ProxyScoreResult(status="done", score=95.0),
    )

    # 3. Unscored & unprobed untouched node -> B (60..74.9), flagged 未测纯净度
    unscored = ProxyEntry(
        id="p-unsc",
        label="us-unscored",
        protocol="http",
        host="127.0.0.1",
        port=10003,
    )

    # 4. Polluted node with recent 7d degrade -> D (< 45)
    polluted = ProxyEntry(
        id="p-bad",
        label="us-polluted",
        protocol="http",
        host="127.0.0.1",
        port=10004,
        bound_history=["a@x.com", "b@x.com", "c@x.com", "d@x.com"],
        account_ledger={
            k: ProxyAccountHistoryEntry(
                identifier=k,
                first_bound_at=_iso(now - 10 * 86400),
                last_seen_at=_iso(now - 2 * 86400),
                unbound_at=_iso(now - 2 * 86400),
                active=False,
                ever_degraded=(k != "d@x.com"),
                degraded_at=_iso(now - 2 * 86400) if k == "a@x.com" else None,
                max_continuous_days=1.0,
            )
            for k in ("a@x.com", "b@x.com", "c@x.com", "d@x.com")
        },
        last_probe=ProxyProbeResult(ok=True, exit_ip="4.4.4.4", country="US", latency_ms=1600, openai_ok=True),
        last_score=ProxyScoreResult(status="done", score=35.0),
    )

    # 5. Unreachable / OpenAI failed node -> capped <= 20.0, reachable=False, recommended=False
    unreachable = ProxyEntry(
        id="p-down",
        label="us-down",
        protocol="http",
        host="127.0.0.1",
        port=10005,
        last_probe=ProxyProbeResult(ok=True, exit_ip="5.5.5.5", country="US", latency_ms=120, openai_ok=False),
        last_score=ProxyScoreResult(status="done", score=98.0),
    )

    # 6. Same exit_ip as an active bound node -> -25 penalty & ip_collision=True
    active_holder = ProxyEntry(
        id="p-active",
        label="us-holder",
        protocol="http",
        host="127.0.0.1",
        port=10006,
        last_probe=ProxyProbeResult(ok=True, exit_ip="6.6.6.6", country="US", latency_ms=150, openai_ok=True),
        last_score=ProxyScoreResult(status="done", score=95.0),
    )
    collider = ProxyEntry(
        id="p-col",
        label="us-collider",
        protocol="http",
        host="127.0.0.1",
        port=10007,
        last_probe=ProxyProbeResult(ok=True, exit_ip="6.6.6.6", country="US", latency_ms=150, openai_ok=True),
        last_score=ProxyScoreResult(status="done", score=95.0),
    )

    occupancy: dict[str, list[dict[str, Any]]] = {
        "p-active": [{"cpa_name": "codex-holder.json", "email": "holder@example.com"}],
    }
    scores, rec_id = score_all_proxies(
        [veteran, virgin, unscored, polluted, unreachable, active_holder, collider],
        occupancy,
        now_ts=now,
    )

    assert scores["p-vet"].grade == "S"
    assert scores["p-vet"].total >= 88.0
    assert scores["p-vet"].recommended is True
    assert "实战0降智" in scores["p-vet"].flags

    assert scores["p-vir"].grade == "A"
    assert 75.0 <= scores["p-vir"].total < 88.0
    assert "全新未用" in scores["p-vir"].flags

    assert scores["p-unsc"].grade == "B"
    assert 60.0 <= scores["p-unsc"].total < 75.0
    assert "未测纯净度" in scores["p-unsc"].flags

    assert scores["p-bad"].grade == "D"
    assert scores["p-bad"].total < 45.0
    assert scores["p-bad"].recent_degrade_7d is True
    assert "近7天有降智" in scores["p-bad"].flags

    assert scores["p-down"].reachable is False
    assert scores["p-down"].recommended is False
    assert scores["p-down"].total <= 20.0
    assert "不可达" in scores["p-down"].flags

    assert scores["p-col"].ip_collision is True
    assert scores["p-col"].recommended is False
    assert scores["p-col"].breakdown.penalties == -25.0
    assert "同IP已占用" in scores["p-col"].flags
    assert "us-holder" in scores["p-col"].ip_collision_with

    assert rec_id == "p-vet"


def test_sync_proxy_account_ledger_backfill_and_preserve_after_unbind() -> None:
    now = 1_800_000_000.0
    proxy = ProxyEntry(id="px-1", label="node-1", protocol="http", host="127.0.0.1", port=10010)
    accts = [
        AccountRecord(
            account_key="acct-1",
            cpa_name="codex-alpha.json",
            email="alpha@example.com",
            created_at=_iso(now - 10 * 86400),
        )
    ]
    creds = [
        {
            "name": "codex-alpha.json",
            "email": "alpha@example.com",
            "created_at": _iso(now - 12 * 86400),
            "adopted_at": _iso(now - 11 * 86400),
        }
    ]
    prot = ProtectionState(
        accounts={
            "codex-alpha.json": ProtectionAccountRecord(
                cpa_name="codex-alpha.json",
                audio_status="unavailable",
                audio_checked_at=_iso(now - 3 * 86400),
            )
        }
    )

    occ = {"px-1": [{"cpa_name": "codex-alpha.json", "email": "alpha@example.com"}]}
    updated, changed = sync_proxy_account_ledger([proxy], occ, accts, creds, prot, now_ts=now)
    assert changed is True
    entry = updated[0].account_ledger["alpha@example.com"]
    assert entry.active is True
    assert entry.ever_degraded is True
    assert entry.ever_audio_bad is True
    # Earliest start is cred.created_at (now - 12d), degraded at now - 3d -> 9.0 healthy days
    assert entry.first_bound_at == _iso(now - 12 * 86400)
    assert abs(entry.max_continuous_days - 9.0) < 0.05

    # After account is unbound/deleted, ledger record stays intact with active=False
    updated2, changed2 = sync_proxy_account_ledger(updated, {}, [], [], ProtectionState(), now_ts=now + 3600)
    assert changed2 is True
    kept = updated2[0].account_ledger["alpha@example.com"]
    assert kept.active is False
    assert kept.unbound_at is not None
    assert kept.ever_degraded is True
    assert "alpha@example.com" in updated2[0].bound_history


def test_singleflight_cpa_cache_and_invalidation(tmp_store: StateStore) -> None:
    fetch_count = 0

    async def handler(request: httpx.Request) -> httpx.Response:
        nonlocal fetch_count
        if request.url.path == "/v8/management/credentials":
            fetch_count += 1
            await asyncio.sleep(0.05)
            return httpx.Response(
                200,
                json={
                    "files": [
                        {
                            "name": "codex-one.json",
                            "provider": "codex",
                            "email": "one@example.com",
                            "priority": 100,
                        }
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=transport),
        auto_probe_enabled=False,
    )

    async def _run() -> None:
        r1, r2, r3 = await asyncio.gather(
            manager.get_cached_codex_credentials(include_proxy_url=False),
            manager.get_cached_codex_credentials(include_proxy_url=False),
            manager.get_cached_codex_credentials(include_proxy_url=False),
        )
        assert len(r1) == len(r2) == len(r3) == 1
        assert fetch_count == 1

        # Shallow copy isolation: mutating returned dict must not poison cache
        r1[0]["priority"] = 999
        cached_again = await manager.get_cached_codex_credentials(include_proxy_url=False)
        assert fetch_count == 1
        assert cached_again[0]["priority"] == 100

        # Invalidating cache forces fresh upstream fetch
        manager.invalidate_cpa_cache()
        await manager.get_cached_codex_credentials(include_proxy_url=False)
        assert fetch_count == 2

    asyncio.run(_run())


def test_get_proxies_returns_cleanliness_and_recommendation(tmp_store: StateStore) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v8/management/credentials":
            return httpx.Response(200, json={"files": []})
        return httpx.Response(404)

    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=httpx.MockTransport(handler)),
        auto_probe_enabled=False,
    )
    p_low = ProxyEntry(
        id="p-low",
        label="low-node",
        protocol="http",
        host="127.0.0.1",
        port=10020,
        last_probe=ProxyProbeResult(ok=True, exit_ip="9.9.9.1", country="US", latency_ms=1400, openai_ok=True),
        last_score=ProxyScoreResult(status="done", score=40.0),
    )
    p_best = ProxyEntry(
        id="p-best",
        label="best-node",
        protocol="http",
        host="127.0.0.1",
        port=10021,
        last_probe=ProxyProbeResult(ok=True, exit_ip="9.9.9.2", country="US", latency_ms=180, openai_ok=True),
        last_score=ProxyScoreResult(status="done", score=98.0),
    )
    asyncio.run(tmp_store.save_proxies([p_low, p_best]))

    app = create_app(store=tmp_store, session_manager=manager)
    with TestClient(app) as client:
        resp = client.get("/api/proxies", headers=_headers())
        assert resp.status_code == 200
        data = resp.json()
        assert data["recommended_proxy_id"] == "p-best"
        by_id = {p["id"]: p for p in data["proxies"]}
        assert by_id["p-best"]["cleanliness"]["grade"] == "A"
        assert by_id["p-best"]["cleanliness"]["recommended"] is True
        assert by_id["p-best"]["cleanliness"]["breakdown"]["purity_score"] == 24.5
        assert by_id["p-low"]["cleanliness"]["total"] < by_id["p-best"]["cleanliness"]["total"]
