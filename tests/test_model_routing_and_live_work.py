"""Tests for per-model routing, live working accounts/sessions, policy simulation, and 429 rebind fix."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import extract_live_work_by_account
from cpa_cockpit.cpa_config_editor import RECOMMENDED_ROUTING, apply_cpa_routing_hardening
from cpa_cockpit.model_routing import (
    build_model_routing_template,
    evaluate_pool_routing,
    simulate_policy_diff,
)
from cpa_cockpit.models import (
    ModelRoutingConfig,
    ModelRoutingRule,
    ProtectionAccountRecord,
    ProtectionPolicy,
    ProtectionPolicyUpdate,
)
from cpa_cockpit.storage import StateStore


def _make_cred(name: str, *, email: str | None = None, auth_index: str = "idx1", age_days_ago: int = 30, now_ts: float = 1_800_000_000.0, **extra: Any) -> dict[str, Any]:
    created_iso = datetime.fromtimestamp(now_ts - age_days_ago * 86400.0, tz=timezone.utc).isoformat()
    base: dict[str, Any] = {
        "name": name,
        "email": email or name,
        "auth_index": auth_index,
        "provider": "codex",
        "disabled": False,
        "unavailable": False,
        "requires_sign_in": False,
        "priority": 100,
        "weight": 10,
        "excluded_models": [],
        "created_at": created_iso,
        "plan_type": "plus",
    }
    base.update(extra)
    return base


def test_cpa_recommended_routing_prevents_429_deadlock(tmp_path: Path) -> None:
    assert RECOMMENDED_ROUTING["session-affinity"] is True
    assert RECOMMENDED_ROUTING["session-affinity-rebind-on"] == "quota"
    assert RECOMMENDED_ROUTING["session-affinity-ttl"] == "6h"

    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(
        "routing:\n"
        '  strategy: "fill-first"\n'
        "  session-affinity: true\n"
        '  session-affinity-ttl: "24h"\n'
        '  session-affinity-rebind-on: "never"\n',
        encoding="utf-8",
    )
    res = apply_cpa_routing_hardening(str(cfg_path))
    assert "session-affinity-rebind-on" in res["changed_keys"]
    text = cfg_path.read_text(encoding="utf-8")
    assert 'session-affinity-rebind-on: "quota"' in text
    assert 'session-affinity-ttl: "6h"' in text


def test_model_routing_percent_exclusive_and_manual_isolation() -> None:
    now_ts = 1_800_000_000.0
    creds = [
        _make_cred(f"a{i}.json", auth_index=str(i), excluded_models=["manual-keep"] if i == 1 else [])
        for i in range(10)
    ]
    records = {
        f"a{i}.json": ProtectionAccountRecord(cpa_name=f"a{i}.json", audio_status="ok", candy_status="pass")
        for i in range(10)
    }
    # Give a0..a2 higher cleanliness proxy scores
    proxy_scores = {f"a{i}.json": (95.0 if i < 3 else 50.0) for i in range(10)}
    policy = ProtectionPolicy(
        model_routing=ModelRoutingConfig(
            enabled=True,
            rules=[
                ModelRoutingRule(
                    id="r_flag",
                    model="gpt-6.3-astra",
                    enabled=True,
                    exposure_mode="percent",
                    exposure_percent=30,
                    min_accounts=2,
                    selection_strategy="cleanest_proxy",
                    isolation_mode="dedicated_exclusive",
                    exclusive_block_models=["gpt-5.4", "gpt-5.1-codex-mini"],
                    require_audio_ok=True,
                )
            ],
        )
    )
    plan = evaluate_pool_routing(creds, records, policy, now_ts, proxy_scores=proxy_scores)
    assert plan["lane_counts"]["flagship"] == 3
    assert plan["lane_counts"]["standard"] == 7
    assert set(plan["lane_accounts"]["flagship"]) == {"a0.json", "a1.json", "a2.json"}
    # Selected accounts block lightweight models (bidirectional exclusive)
    for name in ("a0.json", "a1.json", "a2.json"):
        excl = plan["accounts"][name]["managed_excluded_models"]
        assert "gpt-5.4" in excl
        assert "gpt-5.1-codex-mini" in excl
        assert "gpt-6.3-astra" not in excl
    # Non-selected accounts block flagship model
    for i in range(3, 10):
        assert plan["accounts"][f"a{i}.json"]["managed_excluded_models"] == ["gpt-6.3-astra"]


def test_model_routing_gates_and_sticky_hysteresis() -> None:
    now_ts = 1_800_000_000.0
    creds = [
        _make_cred("old_ok.json", age_days_ago=30, now_ts=now_ts),
        _make_cred("new_ok.json", age_days_ago=3, now_ts=now_ts),
        _make_cred("old_no_audio.json", age_days_ago=40, now_ts=now_ts),
        _make_cred("old_high_wk.json", age_days_ago=40, now_ts=now_ts),
        _make_cred("old_ok_2.json", age_days_ago=25, now_ts=now_ts),
    ]
    records = {
        "old_ok.json": ProtectionAccountRecord(cpa_name="old_ok.json", audio_status="ok"),
        "new_ok.json": ProtectionAccountRecord(cpa_name="new_ok.json", audio_status="ok"),
        "old_no_audio.json": ProtectionAccountRecord(cpa_name="old_no_audio.json", audio_status="unavailable"),
        "old_high_wk.json": ProtectionAccountRecord(cpa_name="old_high_wk.json", audio_status="ok", weekly_used_pct=88.0),
        "old_ok_2.json": ProtectionAccountRecord(cpa_name="old_ok_2.json", audio_status="ok"),
    }
    policy = ProtectionPolicy(
        model_routing=ModelRoutingConfig(
            enabled=True,
            sticky_hysteresis_bonus=20.0,
            rules=[
                ModelRoutingRule(
                    id="r_gated",
                    model="gpt-6.3-astra",
                    exposure_mode="count",
                    exposure_count=1,
                    min_accounts=1,
                    selection_strategy="cleanest_proxy",
                    isolation_mode="shared_spillover",
                    require_audio_ok=True,
                    min_account_age_days=14,
                    max_weekly_used_pct=80,
                )
            ],
        )
    )
    # Without stickiness, old_ok_2 (score 85) beats old_ok (score 75)
    proxy_scores = {"old_ok.json": 75.0, "old_ok_2.json": 85.0}
    plan_no_sticky = evaluate_pool_routing(creds, records, policy, now_ts, proxy_scores=proxy_scores)
    assert plan_no_sticky["lane_accounts"]["flagship"] == ["old_ok_2.json"]
    assert "new_ok.json" in plan_no_sticky["lane_accounts"]["fallback"]
    assert "old_no_audio.json" in plan_no_sticky["lane_accounts"]["fallback"]
    assert "old_high_wk.json" in plan_no_sticky["lane_accounts"]["fallback"]

    # With stickiness on old_ok (+20 => 95 > 85), old_ok stays selected to avoid flapping
    plan_sticky = evaluate_pool_routing(
        creds,
        records,
        policy,
        now_ts,
        proxy_scores=proxy_scores,
        previous_memberships={"r_gated": ["old_ok.json"]},
    )
    assert plan_sticky["lane_accounts"]["flagship"] == ["old_ok.json"]
    assert plan_sticky["accounts"]["old_ok.json"]["is_sticky"] is True


def test_simulate_policy_diff_is_pure_read_only() -> None:
    now_ts = 1_800_000_000.0
    creds = [_make_cred(f"a{i}.json", auth_index=str(i)) for i in range(4)]
    records = {
        f"a{i}.json": ProtectionAccountRecord(cpa_name=f"a{i}.json", audio_status="ok")
        for i in range(4)
    }
    cur_pol = ProtectionPolicy(model_routing=ModelRoutingConfig(enabled=False))
    draft_pol = ProtectionPolicy(model_routing=build_model_routing_template("flagship_30_exclusive"))
    diff = simulate_policy_diff(creds, records, cur_pol, draft_pol, now_ts)
    assert diff["deltas"]["flagship"]["before"] == 4
    assert diff["deltas"]["flagship"]["after"] == 2
    assert diff["deltas"]["flagship"]["delta"] == -2
    assert diff["deltas"]["standard"]["delta"] == 2
    assert diff["changed_count"] == 4
    assert cur_pol.model_routing.enabled is False


def test_extract_live_work_by_account_usage_and_fallback() -> None:
    now_ts = 1_800_000_000.0
    creds = [
        _make_cred(
            "busy.json",
            auth_index="ai-busy",
            request_success=10,
            request_failed=0,
            recent_requests=[{"time": "15:20-15:30", "success": 4, "failed": 1}],
        ),
        _make_cred(
            "idle.json",
            auth_index="ai-idle",
            request_success=5,
            request_failed=0,
            recent_requests=[{"time": "15:20-15:30", "success": 0, "failed": 0}],
        ),
        _make_cred(
            "delta_only.json",
            auth_index="ai-delta",
            request_success=12,
            request_failed=0,
        ),
    ]
    usage_payload = {
        "usage": {
            "apis": {
                "codex": {
                    "models": {
                        "gpt-6.3-astra": {
                            "details": [
                                {
                                    "auth_index": "ai-busy",
                                    "timestamp": datetime.fromtimestamp(now_ts - 45, tz=timezone.utc).isoformat(),
                                    "session_id": "sess_alpha_1234567890",
                                    "tokens": {"total_tokens": 1200},
                                    "failed": False,
                                },
                                {
                                    "auth_index": "ai-busy",
                                    "timestamp": datetime.fromtimestamp(now_ts - 15, tz=timezone.utc).isoformat(),
                                    "session_id": "sess_alpha_1234567890",
                                    "tokens": {"total_tokens": 800},
                                    "failed": False,
                                },
                            ]
                        }
                    }
                }
            }
        }
    }
    act_state: dict[str, dict[str, Any]] = {
        "delta_only.json": {"last_total": 10, "last_delta_ts": 0.0}
    }
    per_acct, summary = extract_live_work_by_account(creds, usage_payload, act_state, now_ts)
    assert per_acct["busy.json"]["is_working"] is True
    assert per_acct["busy.json"]["active_sessions"] == 1
    assert per_acct["busy.json"]["recent_10m_requests"] == 5
    sess = per_acct["busy.json"]["sessions"][0]
    assert sess["has_explicit_session_id"] is True
    assert sess["requests"] == 2
    assert sess["tokens"] == 2000
    assert per_acct["idle.json"]["is_working"] is False
    assert per_acct["delta_only.json"]["is_working"] is True
    assert summary["working_accounts"] == 2
    assert summary["active_sessions"] == 1
    assert summary["usage_api_available"] is True


def test_model_routing_templates_use_6_1_plus_only() -> None:
    tpl_data = build_model_routing_template(
        "flagship_30_exclusive",
        available_models=["gpt-6.3-astra", "gpt-5.4", "gpt-5.1-codex-mini"],
    )
    assert tpl_data.rules[0].model == "gpt-6.3-astra"
    assert all(not m.startswith("gpt-5.") for m in tpl_data.rules[0].exclusive_block_models)
    assert "gpt-6.2" in tpl_data.rules[0].exclusive_block_models
    assert "gpt-6.1" in tpl_data.rules[0].exclusive_block_models

    age_tpl = build_model_routing_template("age_tiered", available_models=["gpt-6.3-astra", "gpt-5.4"])
    assert all(not r.model.startswith("gpt-5.") for r in age_tpl.rules)


def test_extract_live_work_by_account_recent_requests_without_usage_api() -> None:
    now_ts = 1_800_000_000.0
    creds = [
        _make_cred(
            "recent_only.json",
            auth_index="ai-rec",
            request_success=8,
            request_failed=0,
            recent_requests=[{"time": "15:40-15:50", "success": 3, "failed": 0}],
        ),
        _make_cred(
            "quiet.json",
            auth_index="ai-quiet",
            request_success=2,
            request_failed=0,
            recent_requests=[{"time": "15:40-15:50", "success": 0, "failed": 0}],
        ),
    ]
    per_acct, summary = extract_live_work_by_account(creds, None, {}, now_ts)
    assert per_acct["recent_only.json"]["is_working"] is True
    assert per_acct["recent_only.json"]["work_state"] == "recent"
    assert per_acct["quiet.json"]["is_working"] is False
    assert per_acct["quiet.json"]["work_state"] == "idle"
    assert summary["working_accounts"] == 1
    assert summary["usage_api_available"] is False


def test_offline_flowchart_playground_exists() -> None:
    playground = Path(__file__).resolve().parent.parent / "examples" / "flowchart-playground.html"
    assert playground.is_file()
    content = playground.read_text(encoding="utf-8")
    assert "fcDashFlow" in content
    assert "gpt-6.3-astra" in content
    assert "gpt-6.2" in content


def test_fast_drain_mode_priority_and_mark_only(tmp_store: StateStore) -> None:
    import asyncio
    from cpa_cockpit.cpa_client import CPAClient
    from cpa_cockpit.protection_engine import compute_account_verdict
    from cpa_cockpit.session_manager import SessionManager

    now_ts = 1_800_000_000.0
    policy = ProtectionPolicy(
        model_routing=build_model_routing_template("flagship_30_exclusive"),
    )
    fd_cred = _make_cred("team-burn.json", auth_index="fd1", plan_type="team")
    norm_creds = [_make_cred(f"n{i}.json", auth_index=f"n{i}") for i in range(4)]
    records = {
        "team-burn.json": ProtectionAccountRecord(
            cpa_name="team-burn.json",
            fast_drain=True,
            audio_status="unavailable",
            candy_status="degraded",
            hit_timestamps=[now_ts - 60, now_ts - 30],
            five_hour_used_pct=92.0,
            weekly_used_pct=95.0,
        ),
        **{
            f"n{i}.json": ProtectionAccountRecord(cpa_name=f"n{i}.json", audio_status="ok")
            for i in range(4)
        },
    }

    dec = compute_account_verdict(fd_cred, records["team-burn.json"], policy, now_ts)
    assert dec.state == "fast_drain"
    assert dec.target_priority is not None and dec.target_priority >= 500
    assert dec.target_weight is not None and dec.target_weight >= 100
    assert dec.managed_excluded_models == []
    assert "529×2" in dec.reason
    assert "音频拒收" in dec.reason
    assert "糖果降智" in dec.reason
    assert "仅标记不拦截" in dec.reason

    plan = evaluate_pool_routing([fd_cred, *norm_creds], records, policy, now_ts)
    fd_plan = plan["accounts"]["team-burn.json"]
    assert fd_plan["lane"] == "flagship"
    assert fd_plan["managed_excluded_models"] == []
    assert fd_plan["target_priority"] >= 500
    # Fast-drain does not steal normal accounts' Top 30% flagship slots (min_accounts=2)
    normal_flagship = [n for n in plan["lane_accounts"]["flagship"] if n != "team-burn.json"]
    assert len(normal_flagship) == 2

    # API toggle test
    patched: list[tuple[str, dict[str, Any]]] = []
    cfg = tmp_store.get_config()
    cfg.cpa_base_url = "http://cpa.test"
    cfg.cpa_management_key = "k"
    asyncio.run(tmp_store.save_config(cfg))

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v8/management/credentials":
            return httpx.Response(200, json={"files": [_make_cred("team-burn.json", auth_index="fd1")]})
        if req.url.path == "/v8/management/credentials/fields":
            import json as _json
            body = _json.loads(req.content.decode("utf-8"))
            patched.append((str(body.get("name")), body))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(200, json={})

    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base, key: CPAClient(base, key, transport=httpx.MockTransport(handler)),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    from test_app_and_vnc import _headers
    app = create_app(store=tmp_store, session_manager=manager)
    hdrs = _headers()
    with TestClient(app) as client:
        r_on = client.post("/api/accounts/team-burn.json/fast-drain", headers=hdrs, json={"enabled": True})
        assert r_on.status_code == 200
        assert patched[-1][1]["priority"] == 500
        assert patched[-1][1]["weight"] == 100
        r_off = client.post("/api/accounts/team-burn.json/fast-drain", headers=hdrs, json={"enabled": False})
        assert r_off.status_code == 200
        assert tmp_store.get_protection_state().accounts["team-burn.json"].fast_drain is False


def test_cpa_quota_overlay_overrides_stale_five_hour_cache(tmp_store: StateStore) -> None:
    import asyncio
    from cpa_cockpit.cpa_client import CPAClient, _normalize_credential_item
    from cpa_cockpit.session_manager import SessionManager

    norm = _normalize_credential_item(
        {
            "name": "exhausted.json",
            "provider": "codex",
            "status": "error",
            "status_message": "credential_quota",
            "unavailable": True,
            "quota_blocked": True,
        }
    )
    assert norm["quota_blocked"] is True
    assert norm["cpa_quota"]["five_hour_used_pct"] == 100.0

    # Seed stale cached 5h=0% in protection state
    p_st = tmp_store.get_protection_state()
    p_st.accounts["exhausted.json"] = ProtectionAccountRecord(
        cpa_name="exhausted.json",
        five_hour_used_pct=0.0,
        weekly_used_pct=18.0,
    )
    asyncio.run(tmp_store.save_protection_state(p_st))

    cfg = tmp_store.get_config()
    cfg.cpa_base_url = "http://cpa.test"
    cfg.cpa_management_key = "k"
    asyncio.run(tmp_store.save_config(cfg))

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v8/management/credentials":
            return httpx.Response(
                200,
                json={
                    "files": [
                        {
                            "name": "exhausted.json",
                            "email": "exhausted@example.com",
                            "provider": "codex",
                            "status": "error",
                            "status_message": "credential_quota",
                            "unavailable": True,
                            "quota_blocked": True,
                            "quota": {"signals": {"weekly": {"used_percent": 54.0}}},
                        }
                    ]
                },
            )
        return httpx.Response(404)

    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base, key: CPAClient(base, key, transport=httpx.MockTransport(handler)),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    merged = asyncio.run(manager.list_merged_accounts())
    row = next(a for a in merged["accounts"] if a["cpa_name"] == "exhausted.json")
    assert row["five_hour_used_pct"] == 100.0
    assert row["weekly_used_pct"] == 54.0
    assert row["quota_blocked"] is True
    assert row["quota_throttled"] is True
    assert row["protection_state"] == "quota_brake"


def test_simulate_and_template_endpoints_do_not_persist(tmp_store: StateStore) -> None:
    import asyncio
    from cpa_cockpit.cpa_client import CPAClient
    from cpa_cockpit.session_manager import SessionManager

    cfg = tmp_store.get_config()
    cfg.admin_token = "test-admin-token"
    cfg.cpa_base_url = "http://cpa.test"
    cfg.cpa_management_key = "k"
    asyncio.run(tmp_store.save_config(cfg))

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v8/management/credentials":
            return httpx.Response(
                200,
                json={
                    "files": [
                        _make_cred(f"acc-{i}.json", auth_index=str(i))
                        for i in range(4)
                    ]
                },
            )
        if req.url.path in ("/v8/management/observability/usage", "/v0/management/usage"):
            return httpx.Response(404)
        return httpx.Response(200, json={})

    transport = httpx.MockTransport(handler)
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base, key: CPAClient(base, key, transport=transport),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    from test_app_and_vnc import _headers

    app = create_app(store=tmp_store, session_manager=manager)
    hdrs = _headers()
    with TestClient(app) as client:
        tpl = client.get("/api/protection/model-routing/template/flagship_30_exclusive", headers=hdrs)
        assert tpl.status_code == 200
        tpl_data = tpl.json()
        assert tpl_data["enabled"] is True

        sim = client.post(
            "/api/protection/simulate",
            headers=hdrs,
            json=ProtectionPolicyUpdate(model_routing=tpl_data).model_dump(mode="json", exclude_none=True),
        )
        assert sim.status_code == 200
        diff = sim.json()
        assert diff["changed_count"] >= 1
        # Must NOT have saved the draft policy
        assert tmp_store.get_protection_state().policy.model_routing.enabled is False

        accts = client.get("/api/accounts", headers=hdrs)
        assert accts.status_code == 200
        payload = accts.json()
        assert "routing_flow" in payload
        assert "live_work_summary" in payload
        assert "working" in payload["stats"]
