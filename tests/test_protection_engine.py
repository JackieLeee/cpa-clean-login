"""Unit tests for ProtectionEngine v2 single arbiter, 529 scanner, and CPA config.yaml writer."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.cpa_config_editor import (
    RECOMMENDED_ROUTING,
    apply_cpa_routing_hardening,
    read_local_cpa_routing,
    resolve_cpa_config_path,
)
from cpa_cockpit.identity import check_os_renderer_mismatch
from cpa_cockpit.models import (
    AccountRoutingUpdateRequest,
    CooldownUpdate,
    Overload529Update,
    ProtectionAccountRecord,
    ProtectionPolicy,
    ProtectionPolicyUpdate,
    RoutingPolicyUpdate,
)
from cpa_cockpit.protection_engine import (
    ProtectionEngine,
    compute_account_verdict,
    is_529_capacity_text,
    match_credential_in_line,
)
from cpa_cockpit.storage import StateStore


class MockClock:
    def __init__(self, start: float = 1_750_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


class MockProtCPA:
    def __init__(self) -> None:
        self.credentials: list[dict[str, Any]] = [
            {
                "name": "codex-alpha+1@example.com-plus.json",
                "provider": "codex",
                "auth_index": "auth-alpha-111",
                "email": "alpha+1@example.com",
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
                        for k in ("priority", "weight", "websockets"):
                            if k in body:
                                c[k] = body[k]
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


def test_529_text_matching_and_os_renderer() -> None:
    assert is_529_capacity_text("codex: Selected model is at capacity. Please try a different model.")
    assert is_529_capacity_text("upstream SSE error: server_is_overloaded")
    assert is_529_capacity_text("upstream HTTP 529 overloaded for codex")
    assert not is_529_capacity_text("Listening on http://127.0.0.1:5290")
    assert not is_529_capacity_text("request completed in 529ms status=200")

    creds = [
        {"name": "codex-alpha@example.com-plus.json", "email": "alpha@example.com", "auth_index": "auth-a1"},
        {"name": "codex-beta@example.com-plus.json", "email": "beta@example.com", "auth_index": "auth-b2"},
    ]
    assert match_credential_in_line("[WARN] auth=codex-alpha@example.com-plus.json status=529", creds) == "codex-alpha@example.com-plus.json"
    assert match_credential_in_line("auth_index=auth-b2 overloaded", creds) == "codex-beta@example.com-plus.json"
    assert match_credential_in_line("unknown account 529", creds) is None
    assert check_os_renderer_mismatch("macos", "ANGLE (NVIDIA, Direct3D11 vs_5_0)") is True
    assert check_os_renderer_mismatch("macos", "ANGLE (Apple, Apple M2, Metal)") is False


def test_single_arbiter_strict_precedence() -> None:
    now = 1_750_000_000.0
    pol = ProtectionPolicy()
    pol.routing.locked_accounts = ["c.json"]

    base = {"name": "a.json", "disabled": False, "requires_sign_in": False}
    rec = ProtectionAccountRecord(cpa_name="a.json", hit_timestamps=[now - 5])

    assert compute_account_verdict({**base, "disabled": True}, rec, pol, now).state == "disabled"
    assert compute_account_verdict({**base, "requires_sign_in": True}, rec, pol, now).state == "requires_sign_in"
    assert compute_account_verdict({"name": "c.json"}, rec, pol, now).state == "locked"

    # Cooldown beats quota_brake, health_degraded, and 529
    rec_cd = ProtectionAccountRecord(
        cpa_name="a.json",
        cooldown_until="2099-01-01T00:00:00+00:00",
        quota_throttled=True,
        health_verdict="degraded",
        hit_timestamps=[now - 5],
    )
    dec_cd = compute_account_verdict(base, rec_cd, pol, now)
    assert dec_cd.state == "cooldown"
    assert dec_cd.target_priority == 0

    # Quota brake beats health_degraded and 529
    rec_q = ProtectionAccountRecord(cpa_name="a.json", quota_throttled=True, health_verdict="degraded", hit_timestamps=[now - 5])
    assert compute_account_verdict(base, rec_q, pol, now).state == "quota_brake"

    # Health degraded beats 529
    rec_h = ProtectionAccountRecord(cpa_name="a.json", health_verdict="degraded", hit_timestamps=[now - 5])
    assert compute_account_verdict(base, rec_h, pol, now).state == "health_degraded"

    # 529 tiering when otherwise healthy
    assert compute_account_verdict(base, rec, pol, now).state == "overload_529"
    assert compute_account_verdict(base, rec, pol, now).target_priority == 80

    # Clean healthy account
    assert compute_account_verdict(base, None, pol, now).state == "healthy"
    assert compute_account_verdict(base, None, pol, now).target_priority == 100


@pytest.mark.asyncio
async def test_529_dedup_tiering_cooldown_affinity_plus_encoding_and_reset(tmp_store: StateStore) -> None:
    clock = MockClock()
    mock_cpa = MockProtCPA()
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock_cpa.transport()),
        now_fn=clock,
    )
    await engine.update_policy(
        ProtectionPolicyUpdate(
            overload_529=Overload529Update(enabled=True, dedup_seconds=10, window_minutes=60, cooldown_on_hits=4),
            cooldown=CooldownUpdate(enabled=True, hours=48),
            routing=RoutingPolicyUpdate(clear_affinity_on_degrade=True),
        )
    )
    alpha = "codex-alpha+1@example.com-plus.json"
    beta = "codex-beta@example.com-plus.json"

    # Hit 1 -> P=80, W=5 + affinity cleared with %2B encoding
    mock_cpa.log_entries.append((int(clock.now), f"auth={alpha} Selected model is at capacity (529)"))
    snap = await engine.scan_529_once()
    assert snap["accounts"][alpha]["hits_529_window"] == 1
    assert mock_cpa.credentials[0]["priority"] == 80
    assert mock_cpa.credentials[0]["weight"] == 5
    assert mock_cpa.cleared_affinity and "%2B" in mock_cpa.cleared_affinity[0][1]

    # Duplicate within dedup_seconds -> ignored
    clock.now += 5.0
    mock_cpa.log_entries.append((int(clock.now), f"auth={alpha} server_is_overloaded"))
    snap = await engine.scan_529_once()
    assert snap["accounts"][alpha]["hits_529_window"] == 1

    # Hit 2 -> P=50, W=2
    clock.now += 15.0
    mock_cpa.log_entries.append((int(clock.now), f"auth={alpha} status=529 overloaded #2"))
    await engine.scan_529_once()
    assert mock_cpa.credentials[0]["priority"] == 50

    # Hit 3 -> P=10, W=1 (tier 3 still reachable before 4th-hit cooldown!)
    clock.now += 15.0
    mock_cpa.log_entries.append((int(clock.now), f"auth={alpha} status=529 overloaded #3"))
    await engine.scan_529_once()
    assert mock_cpa.credentials[0]["priority"] == 10
    assert mock_cpa.credentials[0]["weight"] == 1

    # Hit 4 -> triggers 48h cooldown (P=0, W=0)
    clock.now += 15.0
    mock_cpa.log_entries.append((int(clock.now), f"auth={alpha} status=529 overloaded #4"))
    snap = await engine.scan_529_once()
    assert snap["accounts"][alpha]["in_cooldown"] is True
    assert mock_cpa.credentials[0]["priority"] == 0

    # Lock beta at P=200, W=20 -> 529 does not override
    await engine.set_account_routing(beta, AccountRoutingUpdateRequest(priority=200, weight=20, locked=True))
    clock.now += 15.0
    mock_cpa.log_entries.append((int(clock.now), f"auth={beta} status=529 overloaded"))
    await engine.scan_529_once()
    assert mock_cpa.credentials[1]["priority"] == 200

    # reset_529 on cooldown alpha must NOT bypass active cooldown!
    await engine.reset_529(cpa_name=alpha)
    assert mock_cpa.credentials[0]["priority"] == 0


@pytest.mark.asyncio
async def test_529_credential_status_fallback_when_logs_disabled(tmp_store: StateStore) -> None:
    clock = MockClock()
    mock_cpa = MockProtCPA()
    mock_cpa.logs_disabled = True
    mock_cpa.credentials[0]["status_message"] = "Selected model is at capacity"
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock_cpa.transport()),
        now_fn=clock,
    )
    await engine.update_policy(ProtectionPolicyUpdate(overload_529=Overload529Update(enabled=True, dedup_seconds=5)))
    snap = await engine.scan_529_once()
    assert snap["logs_disabled"] is True
    assert mock_cpa.credentials[0]["priority"] == 80


def test_cpa_config_editor_preserves_comments_creates_backup_and_validates(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "# Top-level CPA config comment\n"
        "server:\n"
        "  port: 8317\n"
        "  secret-key: \"keep-me-secret\"\n"
        "routing:\n"
        "  strategy: \"fill-first\"  # inline comment\n"
        "  session-affinity: false\n"
        "  # Keep this routing comment\n"
        "  custom-keep: 42\n"
        "api-keys:\n"
        "  - \"sk-test-123\"\n",
        encoding="utf-8",
    )
    os.chmod(cfg_file, 0o600)

    resolved = resolve_cpa_config_path(str(cfg_file))
    assert resolved["exists"] is True
    assert resolved["writable"] is True

    before = read_local_cpa_routing(cfg_file)
    assert before["strategy"] == "fill-first"
    assert "secret-key" not in before

    res = apply_cpa_routing_hardening(str(cfg_file))
    assert res["ok"] is True
    assert Path(res["backup_path"]).is_file()
    assert stat.S_IMODE(os.stat(cfg_file).st_mode) == 0o600

    new_text = cfg_file.read_text(encoding="utf-8")
    assert "# Top-level CPA config comment" in new_text
    assert "# Keep this routing comment" in new_text
    assert "# inline comment" in new_text
    assert "custom-keep: 42" in new_text
    assert 'secret-key: "keep-me-secret"' in new_text

    parsed = yaml.safe_load(new_text)
    for k, expected in RECOMMENDED_ROUTING.items():
        assert parsed["routing"][k] == expected

    # Appending routing section when absent
    no_routing = tmp_path / "plain.yaml"
    no_routing.write_text("server:\n  port: 8317\n", encoding="utf-8")
    res2 = apply_cpa_routing_hardening(str(no_routing))
    assert res2["ok"] is True
    assert yaml.safe_load(no_routing.read_text(encoding="utf-8"))["routing"] == RECOMMENDED_ROUTING

    # Non-YAML / missing rejected
    bad = tmp_path / "bad.txt"
    bad.write_text("hello", encoding="utf-8")
    with pytest.raises(ValueError):
        apply_cpa_routing_hardening(str(bad))
    with pytest.raises(FileNotFoundError):
        apply_cpa_routing_hardening(str(tmp_path / "missing.yaml"))


def test_notification_test_uses_unsaved_overrides_without_persisting(tmp_store: StateStore) -> None:
    import asyncio
    import httpx
    from cpa_cockpit.models import NotificationTestRequest
    from cpa_cockpit.protection_engine import ProtectionEngine

    sent_urls: list[str] = []
    sent_auth: list[str | None] = []

    def notify_handler(request: httpx.Request) -> httpx.Response:
        sent_urls.append(str(request.url))
        sent_auth.append(request.headers.get("Authorization"))
        return httpx.Response(200, json={"id": "ok"})

    engine = ProtectionEngine(
        tmp_store,
        lambda: None,  # type: ignore[arg-type, return-value]
        notify_transport=httpx.MockTransport(notify_handler),
    )

    # Saved notification config is empty
    assert tmp_store.get_protection_state().policy.notifications.ntfy_topic == ""

    res = asyncio.run(
        engine.test_notification(
            "Test Title",
            "Test Body",
            overrides=NotificationTestRequest(
                ntfy_server="https://ntfy.sh",
                ntfy_topic="cpa_risk_control",
                ntfy_password="tk_secret_value",
            ),
        )
    )
    assert res["ok"] is True
    assert "ntfy" in res["sent"]
    assert any("cpa_risk_control" in u for u in sent_urls)
    assert sent_auth[0] and sent_auth[0].startswith("Basic ")

    # Unsaved override must not overwrite stored policy
    assert tmp_store.get_protection_state().policy.notifications.ntfy_topic == ""


def test_five_hour_two_stage_soft_yield_and_brake(tmp_store: StateStore) -> None:
    from datetime import datetime, timezone
    from cpa_cockpit.models import QuotaGuardConfig

    now = 1_800_000_000.0
    future_iso = datetime.fromtimestamp(now + 3600, tz=timezone.utc).isoformat()
    past_iso = datetime.fromtimestamp(now - 60, tz=timezone.utc).isoformat()

    # Faster 1m polling is accepted
    qg = QuotaGuardConfig(interval_minutes=1)
    assert qg.interval_minutes == 1
    assert qg.five_hour_warn_pct == 65
    assert qg.five_hour_limit_pct == 80

    pol = ProtectionPolicy()
    cred = {"name": "codex-a.json", "disabled": False, "requires_sign_in": False}

    # 1. Under warn threshold (40%) -> normal full routing
    rec_low = ProtectionAccountRecord(cpa_name="codex-a.json", five_hour_used_pct=40.0, five_hour_reset_at=future_iso)
    d_low = compute_account_verdict(cred, rec_low, pol, now)
    assert d_low.state == "healthy"
    assert d_low.target_priority == 100
    assert d_low.target_weight == 10

    # 2. Between warn (65%) and brake (80%) -> Stage-1 soft-yield
    rec_warn = ProtectionAccountRecord(cpa_name="codex-a.json", five_hour_used_pct=70.0, five_hour_reset_at=future_iso)
    d_warn = compute_account_verdict(cred, rec_warn, pol, now)
    assert d_warn.state == "healthy"
    assert d_warn.label == "5h 预警分流"
    assert d_warn.quota_throttled is False
    assert d_warn.target_priority == 50
    assert d_warn.target_weight == 3

    # 3. After 5h reset timestamp passes -> auto-recovers to full routing
    rec_rst = ProtectionAccountRecord(cpa_name="codex-a.json", five_hour_used_pct=70.0, five_hour_reset_at=past_iso)
    d_rst = compute_account_verdict(cred, rec_rst, pol, now)
    assert d_rst.target_priority == 100
    assert d_rst.target_weight == 10

    # 4. At or above brake threshold (82% >= 80%) -> Stage-2 hard brake evaluation triggers
    engine = ProtectionEngine(tmp_store, lambda: None)  # type: ignore[arg-type, return-value]
    braked, reason, reset_at = engine._evaluate_quota_brake(
        {"five_hour_used_pct": 82.0, "five_hour_reset_at": future_iso},
        pol,
        cred,
        None,
        now,
    )
    assert braked is True
    assert reason and "5h" in reason
    assert reset_at == future_iso


def test_active_only_background_quota_sync_skips_idle_and_cooldown(tmp_store: StateStore) -> None:
    import asyncio
    import json
    from datetime import datetime, timezone
    import httpx

    now = 1_800_000_000.0
    future_iso = datetime.fromtimestamp(now + 3600, tz=timezone.utc).isoformat()
    past_iso = datetime.fromtimestamp(now - 60, tz=timezone.utc).isoformat()

    creds = [
        {"name": "codex-idle.json", "provider": "codex", "auth_index": "idx-idle", "success": 5, "failed": 1, "disabled": False},
        {"name": "codex-zero.json", "provider": "codex", "auth_index": "idx-zero", "success": 0, "failed": 0, "disabled": False},
        {"name": "codex-disabled.json", "provider": "codex", "auth_index": "idx-dis", "success": 10, "failed": 0, "disabled": True},
        {"name": "codex-cool.json", "provider": "codex", "auth_index": "idx-cool", "success": 12, "failed": 0, "disabled": False},
        {"name": "codex-active.json", "provider": "codex", "auth_index": "idx-act", "success": 8, "failed": 0, "disabled": False},
        {"name": "codex-reset.json", "provider": "codex", "auth_index": "idx-rst", "success": 4, "failed": 0, "disabled": False},
    ]
    probed_indexes: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v8/management/credentials":
            return httpx.Response(200, json={"files": creds})
        if request.url.path == "/v8/management/api-call":
            body = json.loads(request.content.decode("utf-8"))
            probed_indexes.append(body["auth_index"])
            return httpx.Response(
                200,
                json={
                    "status_code": 200,
                    "body": json.dumps(
                        {
                            "rate_limit": {
                                "primary_window": {"used_percent": 30, "reset_at": int(now + 3600)},
                                "secondary_window": {"used_percent": 20, "reset_at": int(now + 86400)},
                            }
                        }
                    ),
                },
            )
        if request.url.path == "/v8/management/credentials/fields":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404)

    async def _run() -> None:
        st = tmp_store.get_protection_state()
        st.policy.quota_guard.enabled = True
        st.policy.quota_guard.active_only_background = True
        st.accounts["codex-idle.json"] = ProtectionAccountRecord(cpa_name="codex-idle.json", last_seen_request_total=6)
        st.accounts["codex-cool.json"] = ProtectionAccountRecord(cpa_name="codex-cool.json", cooldown_until=future_iso, last_seen_request_total=1)
        st.accounts["codex-active.json"] = ProtectionAccountRecord(cpa_name="codex-active.json", last_seen_request_total=5)
        st.accounts["codex-reset.json"] = ProtectionAccountRecord(
            cpa_name="codex-reset.json",
            quota_throttled=True,
            quota_throttled_until=past_iso,
            last_seen_request_total=4,
        )
        await tmp_store.save_protection_state(st)

        engine = ProtectionEngine(
            tmp_store,
            lambda: CPAClient("http://cpa.test", "k", transport=httpx.MockTransport(handler)),
            now_fn=lambda: now,
            sleep_fn=lambda _s: asyncio.sleep(0),
        )

        # Background active-only sync: probes ONLY idx-act and idx-rst
        res_bg = await engine.sync_quotas(active_only=True, stagger=True)
        assert res_bg["probed"] == 2
        assert res_bg["skipped"] == 4
        assert sorted(probed_indexes) == ["idx-act", "idx-rst"]
        after = tmp_store.get_protection_state()
        assert after.accounts["codex-active.json"].last_seen_request_total == 8
        assert after.accounts["codex-zero.json"].last_seen_request_total == 0

        # Manual full sync probes all 6 accounts
        probed_indexes.clear()
        res_manual = await engine.sync_quotas(active_only=False, stagger=False)
        assert res_manual["probed"] == 6
        assert res_manual["skipped"] == 0
        assert len(probed_indexes) == 6

    asyncio.run(_run())


def test_model_isolate_degrade_action_excludes_only_probe_model_and_restores(tmp_store: StateStore) -> None:
    import asyncio
    import json
    import httpx

    now = 1_800_000_000.0
    patched_payloads: list[dict[str, object]] = []
    cred: dict[str, object] = {
        "name": "codex-m.json",
        "provider": "codex",
        "priority": 100,
        "weight": 10,
        "disabled": False,
        "requires_sign_in": False,
        "excluded_models": ["o3"],  # manual user exclusion must be preserved
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v8/management/credentials/fields" and request.method == "PATCH":
            body = json.loads(request.content.decode("utf-8"))
            patched_payloads.append(body)
            for k in ("priority", "weight", "excluded_models"):
                if k in body:
                    cred[k] = body[k]
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404)

    async def _run() -> None:
        engine = ProtectionEngine(
            tmp_store,
            lambda: CPAClient("http://cpa.test", "k", transport=httpx.MockTransport(handler)),
            now_fn=lambda: now,
        )
        cpa = engine._cpa_client_provider()
        st = tmp_store.get_protection_state()
        pol = ProtectionPolicy()
        assert pol.health_probe.degrade_action == "model_isolate"

        # 1. Audio rejected under model_isolate -> exclude ONLY probe model, preserve manual "o3", keep P=80 W=6
        rec = ProtectionAccountRecord(cpa_name="codex-m.json", audio_status="unavailable")
        d1 = compute_account_verdict(cred, rec, pol, now)
        assert d1.state == "health_degraded"
        assert d1.target_priority == 80
        assert d1.target_weight == 6
        assert d1.managed_excluded_models == ["gpt-6.3-astra"]
        await engine._reconcile_routing(cpa, cred, rec, pol, now, st)
        assert cred["priority"] == 80
        assert cred["weight"] == 6
        assert cred["excluded_models"] == ["o3", "gpt-6.3-astra"]
        assert rec.isolated_models == ["gpt-6.3-astra"]

        # 2. Recover to healthy -> remove managed "gpt-6.3-astra", keep manual "o3", restore P=100 W=10
        rec.audio_status = "available"
        await engine._reconcile_routing(cpa, cred, rec, pol, now, st)
        assert cred["priority"] == 100
        assert cred["weight"] == 10
        assert cred["excluded_models"] == ["o3"]
        assert rec.isolated_models == []

        # 3. full_isolate mode drops whole account to P=0 W=0
        pol_full = pol.model_copy(update={"health_probe": pol.health_probe.model_copy(update={"degrade_action": "full_isolate"})})
        rec.audio_status = "unavailable"
        d_full = compute_account_verdict(cred, rec, pol_full, now)
        assert d_full.target_priority == 0
        assert d_full.target_weight == 0
        assert d_full.managed_excluded_models == []

    asyncio.run(_run())

