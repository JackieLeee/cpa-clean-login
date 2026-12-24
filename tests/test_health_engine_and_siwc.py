"""Tests for unified Health Engine (audio probe + candy 1+2 + ntfy/Bark) and SIWC bind flow."""

from __future__ import annotations

import base64
import json
import os
import stat
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.audio_probe import build_tiny_silent_wav_base64, classify_audio_probe_response
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.models import (
    AccountRoutingUpdateRequest,
    HealthProbeUpdate,
    NotificationConfig,
    NotificationConfigUpdate,
    ProtectionPolicyUpdate,
    RoutingPolicyUpdate,
)
from cpa_cockpit.notifications import send_notifications
from cpa_cockpit.protection_engine import ProtectionEngine
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from test_app_and_vnc import _headers


class MockHealthCPA:
    """In-memory mock supporting /api-call, candy-eval v8 plugin, routing, affinity, and SIWC bind."""

    def __init__(self) -> None:
        self.credentials: list[dict[str, Any]] = [
            {
                "name": "codex-audio-bad+1@icloud.com-plus.json",
                "provider": "codex",
                "auth_index": "idx-bad",
                "email": "audio-bad+1@icloud.com",
                "account_id": "acc-bad",
                "plan_type": "plus",
                "status": "active",
                "priority": 100,
                "weight": 10,
                "proxy_url": "http://127.0.0.1:10001",
            },
            {
                "name": "codex-recover@icloud.com-plus.json",
                "provider": "codex",
                "auth_index": "idx-rec",
                "email": "recover@icloud.com",
                "account_id": "acc-rec",
                "plan_type": "plus",
                "status": "active",
                "priority": 0,
                "weight": 0,
                "proxy_url": "http://127.0.0.1:10002",
            },
            {
                "name": "codex-locked@icloud.com-plus.json",
                "provider": "codex",
                "auth_index": "idx-lock",
                "email": "locked@icloud.com",
                "account_id": "acc-lock",
                "plan_type": "plus",
                "status": "active",
                "priority": 100,
                "weight": 10,
                "proxy_url": "http://127.0.0.1:10003",
            },
            {
                "name": "codex-free@icloud.com-free.json",
                "provider": "codex",
                "auth_index": "idx-free",
                "email": "free@icloud.com",
                "account_id": "acc-free",
                "plan_type": "free",
                "status": "active",
                "priority": 100,
                "weight": 10,
                "proxy_url": "http://127.0.0.1:10004",
            },
        ]
        self.candy_plugin_installed = True
        self._candy_seq = 0
        self.candy_records: dict[str, list[dict[str, Any]]] = {c["auth_index"]: [] for c in self.credentials}
        self.patch_calls: list[dict[str, Any]] = []
        self.cleared_affinity: list[tuple[str, str]] = []
        self.api_calls: list[dict[str, Any]] = []
        self.siwc_bind_calls: list[dict[str, Any]] = []
        self.oauth_sessions: dict[str, dict[str, Any]] = {}
        self.oauth_callback_urls: list[str] = []
        self.siwc_status_by_name: dict[str, str] = {}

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
                        for k in ("priority", "weight", "proxy_url", "websockets", "disabled", "excluded_models"):
                            if k in body:
                                c[k] = body[k]
                return httpx.Response(200, json={"status": "ok"})
            if path == "/v8/management/routing/session-affinity" and request.method == "DELETE":
                raw_q = request.url.query.decode("utf-8") if isinstance(request.url.query, bytes) else str(request.url.query)
                self.cleared_affinity.append((request.url.params.get("name", ""), raw_q))
                return httpx.Response(200, json={"removed": 4})
            if path == "/v8/management/api-call" and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                self.api_calls.append(body)
                idx = body.get("auth_index")
                req_data = body.get("data") or ""
                if '"input_audio"' in req_data:
                    parsed_audio = json.loads(req_data)
                    first_part = parsed_audio["input"][0]["content"][0]
                    assert first_part["type"] == "input_audio"
                    assert first_part["audio_url"].startswith("data:audio/wav;base64,")
                    if idx == "idx-bad":
                        return httpx.Response(
                            200,
                            json={
                                "status_code": 400,
                                "body": json.dumps(
                                    {
                                        "error": {
                                            "code": "audio_input_unavailable",
                                            "message": "Audio input is not available.",
                                            "param": "input",
                                            "type": "invalid_request_error",
                                        }
                                    }
                                ),
                            },
                        )
                    if idx == "idx-lock":
                        return httpx.Response(
                            200,
                            json={"status_code": 400, "body": '{"error":{"code":"audio_input_unavailable"}}'},
                        )
                    return httpx.Response(200, json={"status_code": 200, "body": "data: [DONE]\n"})

                # Text prompts (candy eval / pelican SVG/HTML)
                prompt_text = ""
                try:
                    prompt_text = json.loads(req_data)["input"][0]["content"][0]["text"]
                except Exception:
                    prompt_text = req_data
                if "鹈鹕" in prompt_text:
                    svg_sse = (
                        'data: {"type":"response.output_text.delta","delta":"```html\\n<!doctype html><html><body><svg></svg></body></html>\\n```"}\n'
                        "data: [DONE]\n"
                    )
                    return httpx.Response(200, json={"status_code": 200, "body": svg_sse})

                # Candy prompt: idx-bad & idx-lock answer 19 (wrong), others answer 21 (correct)
                ans = "19" if idx in ("idx-bad", "idx-lock") else "21"
                candy_sse = (
                    f'data: {{"type":"response.output_text.delta","delta":"推理完成。\\n{ans}"}}\n'
                    "data: [DONE]\n"
                )
                return httpx.Response(200, json={"status_code": 200, "body": candy_sse})
            if path == "/v8/management/plugins/cpa-codex-candy-eval/state":
                if not self.candy_plugin_installed:
                    return httpx.Response(404, json={"error": "plugin not found"})
                items = []
                for c in self.credentials:
                    cid = c["auth_index"]
                    items.append(
                        {
                            "id": cid,
                            "name": c["name"],
                            "email": c["email"],
                            "plan_type": c["plan_type"],
                            "source": "auth_files",
                            "priority": c["priority"],
                            "disabled": False,
                            "unavailable": False,
                            "running": None,
                            "candies": list(self.candy_records.get(cid, [])),
                        }
                    )
                return httpx.Response(200, json={"credentials": items})
            if path == "/v8/management/plugins/cpa-codex-candy-eval/candy/run" and request.method == "POST":
                if not self.candy_plugin_installed:
                    return httpx.Response(404, json={"error": "plugin not found"})
                body = json.loads(request.content.decode("utf-8"))
                runs = int(body.get("runs", 1))
                for cid in body.get("credential_ids", []):
                    for _ in range(runs):
                        self._candy_seq += 1
                        status = "wrong" if cid in ("idx-bad", "idx-lock") else "correct"
                        self.candy_records.setdefault(cid, []).append(
                            {
                                "id": f"candy-{self._candy_seq}",
                                "model": body["model"],
                                "effort": body["effort"],
                                "status": status,
                            }
                        )
                return httpx.Response(200, json={"started": len(body.get("credential_ids", []))})
            if path == "/v8/management/oauth/siwc/bind" and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                self.siwc_bind_calls.append(body)
                st = f"siwc-st-{len(self.siwc_bind_calls)}"
                self.oauth_sessions[st] = {"name": body["name"], "status": "wait", "siwc": True}
                return httpx.Response(
                    200,
                    json={"state": st, "url": f"https://auth.openai.com/siwc?state={st}"},
                )
            if path == "/v8/management/oauth/callback" and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                redirect_url = str(body.get("redirect_url") or "")
                self.oauth_callback_urls.append(redirect_url)
                for st, info in self.oauth_sessions.items():
                    if st in redirect_url:
                        if info.get("siwc") and redirect_url.startswith("http://localhost:1455/"):
                            return httpx.Response(
                                400,
                                json={"status": "error", "error": "unexpected SIWC callback URL"},
                            )
                        info["status"] = "ok"
                        self.siwc_status_by_name[info["name"]] = "valid"
                return httpx.Response(200, json={"status": "ok"})
            if path == "/v8/management/oauth/status":
                st = request.url.params.get("state", "")
                return httpx.Response(200, json={"status": self.oauth_sessions.get(st, {}).get("status", "error")})
            if path == "/v8/management/credentials/siwc/status":
                name = request.url.params.get("name", "")
                return httpx.Response(
                    200,
                    json={"name": name, "status": self.siwc_status_by_name.get(name, "off")},
                )
            if path == "/v8/management/oauth/session" and request.method == "DELETE":
                self.oauth_sessions.pop(request.url.params.get("state", ""), None)
                return httpx.Response(200, json={"cancelled": True})
            return httpx.Response(404)

        return httpx.MockTransport(handler)


def test_silent_wav_and_audio_classifier() -> None:
    b64 = build_tiny_silent_wav_base64()
    raw = base64.b64decode(b64)
    assert raw[:4] == b"RIFF"
    assert raw[8:12] == b"WAVE"

    assert classify_audio_probe_response(200, "data: [DONE]")[0] == "ok"
    assert classify_audio_probe_response(400, '{"error":{"code":"audio_input_unavailable","message":"Audio input is not available."}}')[0] == "unavailable"
    assert classify_audio_probe_response(400, "Audio input is not supported by this account")[0] == "unavailable"
    # Transient errors must be inconclusive ("error"), never downgraded!
    assert classify_audio_probe_response(429, "rate limit exceeded")[0] == "error"
    assert classify_audio_probe_response(529, "model at capacity")[0] == "error"
    assert classify_audio_probe_response(500, "internal server error")[0] == "error"


@pytest.mark.asyncio
async def test_notifications_ntfy_and_bark() -> None:
    seen: list[httpx.Request] = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, text="ok")

    cfg = NotificationConfig(
        ntfy_server="https://ntfy.example.com",
        ntfy_topic="cpa-alerts",
        ntfy_username="u",
        ntfy_password="secret-token-value",
        bark_url="https://api.day.app/my-bark-key",
    )
    res = await send_notifications(cfg, "测试标题", "测试内容", transport=httpx.MockTransport(handler))
    assert res["ok"] is True
    assert res["sent"] == ["ntfy", "bark"]
    assert len(seen) == 2
    assert "cpa-alerts" in str(seen[0].url)
    assert seen[0].headers.get("authorization", "").startswith("Basic ")
    assert str(seen[1].url) == "https://api.day.app/my-bark-key"


@pytest.mark.asyncio
async def test_health_engine_audio_candy_lock_free_affinity_and_notify(tmp_store: StateStore) -> None:
    mock_cpa = MockHealthCPA()
    notified: list[str] = []

    def notif_handler(req: httpx.Request) -> httpx.Response:
        notified.append(f"{req.url.host}:{req.content.decode('utf-8', errors='replace')}")
        return httpx.Response(200, text="ok")

    async def noop_sleep(_sec: float) -> None:
        return None

    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock_cpa.transport()),
        sleep_fn=noop_sleep,
        notify_transport=httpx.MockTransport(notif_handler),
    )
    await engine.set_account_routing(
        "codex-locked@icloud.com-plus.json",
        AccountRoutingUpdateRequest(locked=True),
    )
    snap = await engine.update_policy(
        ProtectionPolicyUpdate(
            routing=RoutingPolicyUpdate(
                normal_priority=100,
                normal_weight=10,
                degraded_priority=0,
                degraded_weight=0,
                clear_affinity_on_degrade=True,
            ),
            health_probe=HealthProbeUpdate(
                model="gpt-6.3-astra",
                candy_recovery_delay_sec=0,
            ),
            notifications=NotificationConfigUpdate(
                ntfy_server="https://ntfy.example.com",
                ntfy_topic="alerts",
                ntfy_password="top-secret-password",
                bark_url="https://api.day.app/secret-bark",
            ),
        )
    )
    # Secrets MUST be redacted in snapshot and stored with 0600 permissions
    dumped = json.dumps(snap)
    assert "top-secret-password" not in dumped
    assert "secret-bark" not in dumped
    assert stat.S_IMODE(os.stat(tmp_store.protection_path).st_mode) == 0o600

    res = await engine.run_health_inspection(mode="full")
    accts = res["accounts"]

    assert accts["codex-free@icloud.com-free.json"]["health_verdict"] == "free_skipped"

    bad_cred = next(c for c in mock_cpa.credentials if c["name"] == "codex-audio-bad+1@icloud.com-plus.json")
    assert bad_cred["priority"] == 0
    assert bad_cred["weight"] == 0
    assert accts["codex-audio-bad+1@icloud.com-plus.json"]["audio_status"] == "unavailable"
    assert accts["codex-audio-bad+1@icloud.com-plus.json"]["candy_status"] == "degraded"
    assert accts["codex-audio-bad+1@icloud.com-plus.json"]["protection_state"] == "true_idle"
    assert len(mock_cpa.cleared_affinity) == 1
    assert mock_cpa.cleared_affinity[0][0] == "codex-audio-bad+1@icloud.com-plus.json"
    assert "%2B" in mock_cpa.cleared_affinity[0][1]

    rec_cred = next(c for c in mock_cpa.credentials if c["name"] == "codex-recover@icloud.com-plus.json")
    assert rec_cred["priority"] == 100
    assert rec_cred["weight"] == 10
    assert accts["codex-recover@icloud.com-plus.json"]["audio_status"] == "ok"
    assert accts["codex-recover@icloud.com-plus.json"]["candy_status"] == "pass"

    lock_cred = next(c for c in mock_cpa.credentials if c["name"] == "codex-locked@icloud.com-plus.json")
    assert lock_cred["priority"] == 100
    assert lock_cred["weight"] == 10

    assert len(notified) >= 2


@pytest.mark.asyncio
async def test_health_engine_works_without_external_candy_plugin(tmp_store: StateStore) -> None:
    mock_cpa = MockHealthCPA()
    mock_cpa.candy_plugin_installed = False
    engine = ProtectionEngine(
        tmp_store,
        lambda: CPAClient("http://cpa.test", "k", transport=mock_cpa.transport()),
        sleep_fn=lambda _s: __import__("asyncio").sleep(0),
    )
    res = await engine.run_health_inspection(mode="full")
    assert res["last_error"] is None
    assert res["accounts"]["codex-audio-bad+1@icloud.com-plus.json"]["audio_status"] == "unavailable"
    assert res["accounts"]["codex-audio-bad+1@icloud.com-plus.json"]["candy_status"] == "degraded"
    assert res["accounts"]["codex-recover@icloud.com-plus.json"]["candy_status"] == "pass"


def test_native_eval_parsers() -> None:
    from cpa_cockpit.native_eval import (
        extract_pelican_markup,
        extract_responses_text,
        parse_candy_answer,
    )

    sse = (
        'data: {"type":"response.output_text.delta","delta":"因此最少取出 "}\n'
        'data: {"type":"response.output_text.delta","delta":"21"}\n'
        "data: [DONE]\n"
    )
    txt = extract_responses_text(sse)
    assert txt == "因此最少取出 21"
    assert parse_candy_answer(txt) == ("correct", 21)
    assert parse_candy_answer("最终答案：19") == ("wrong", 19)
    assert parse_candy_answer("无法计算") == ("error", None)

    pel = extract_pelican_markup("好的！\n```svg\n<svg><circle r='5'/></svg>\n```\n")
    assert pel == "<svg><circle r='5'/></svg>"


def test_siwc_bind_isolated_flow_and_health_endpoints(
    tmp_store: StateStore,
    fake_worker_script: Path,
    python_exe: str,
    identity_generator: Any,
) -> None:
    mock_cpa = MockHealthCPA()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=mock_cpa.transport()),
        identity_generator=identity_generator,
        worker_command=[python_exe, str(fake_worker_script)],
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)

    with TestClient(app) as client:
        # HTML markers for Protection Control Center v2 UI
        idx = client.get("/").text
        assert 'id="protHealthToggle"' in idx
        assert 'id="protQuotaToggle"' in idx
        assert 'id="prot529Toggle"' in idx
        assert 'id="fcHealthBad"' in idx

        # Create proxy and bind to existing credential
        px = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "clash-10001", "protocol": "http", "host": "127.0.0.1", "port": 10001},
        ).json()["proxy"]
        target = "codex-audio-bad+1@icloud.com-plus.json"
        b = client.post(
            f"/api/accounts/{target}/bind",
            headers=_headers(),
            json={"proxy_id": px["id"]},
        )
        assert b.status_code == 200
        acct_key = b.json()["account"]["account_key"]
        orig_identity = tmp_store.get_identity(acct_key)

        # Start SIWC bind session in isolated browser
        start = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "siwc_bind", "cpa_name": target, "proxy_id": px["id"]},
        )
        assert start.status_code == 200
        sess = start.json()["session"]
        assert sess["mode"] == "siwc_bind"
        assert mock_cpa.siwc_bind_calls[-1] == {"name": target}

        # Complete callback -> checks siwc/status -> does NOT wipe pinned identity
        cb = client.post(
            f"/api/login/{sess['session_id']}/callback",
            headers=_headers(),
            json={"redirect_url": f"http://localhost:1455/auth/callback?code=c1&state={sess['oauth_state']}"},
        )
        assert cb.status_code == 200
        assert mock_cpa.oauth_callback_urls[-1].startswith("http://127.0.0.1:1455/auth/callback?")
        done = cb.json()["session"]
        assert done["status"] == "done"
        assert done["siwc_status"] == "valid"
        assert done["auto_check_job_id"] is None
        assert tmp_store.get_identity(acct_key) == orig_identity

        # Protection Center REST endpoints (sync single-account audio probe)
        he_run = client.post(
            "/api/protection/inspect?sync=true",
            headers=_headers(),
            json={"cpa_names": [target], "mode": "audio_only"},
        )
        assert he_run.status_code == 200
        assert he_run.json()["accounts"][target]["audio_status"] == "unavailable"

        # Merged /api/accounts exposes audio_status & health_verdict
        accts = client.get("/api/accounts", headers=_headers()).json()["accounts"]
        matched = next(a for a in accts if a["cpa_name"] == target)
        assert matched["audio_status"] == "unavailable"
        assert matched["health_verdict"] == "degraded"

        # test-notification fails cleanly when not configured
        tn = client.post("/api/protection/test-notification", headers=_headers(), json={})
        assert tn.status_code == 200
        assert tn.json()["ok"] is False

        # Dedicated Protection Center v2 + standalone Eval tab markers exist
        assert 'id="tab-protection"' in idx
        assert 'id="tab-eval"' in idx
        assert 'id="candyEvalPanel"' in idx
        assert 'id="gotoProtectionTabBtn"' in idx
        assert 'id="protectionPolicyForm"' in idx
        assert 'id="quarantineQueueCard"' in idx
        assert 'id="evalSelectAllCb"' in idx

        # Native self-contained eval endpoints (ZERO external plugin dependency)
        mock_cpa.candy_plugin_installed = False
        ev_state = client.get("/api/eval/state", headers=_headers())
        assert ev_state.status_code == 200
        assert ev_state.json()["builtin"] is True
        assert len(ev_state.json()["accounts"]) == 4

        ev_run = client.post(
            "/api/eval/run",
            headers=_headers(),
            json={"kind": "candy", "cpa_names": ["codex-recover@icloud.com-plus.json"], "model": "gpt-6.3-astra", "effort": "low", "runs": 1},
        )
        assert ev_run.status_code == 200
        assert ev_run.json()["started"] == 1

        import time

        for _ in range(40):
            st = client.get("/api/eval/state", headers=_headers()).json()
            if st["running_count"] == 0:
                break
            time.sleep(0.05)
        rec_row = next(a for a in st["accounts"] if a["cpa_name"] == "codex-recover@icloud.com-plus.json")
        assert len(rec_row["candies"]) >= 1
        assert rec_row["candies"][-1]["status"] == "correct"
        assert rec_row["candies"][-1]["answer"] == 21

        # Detail endpoint returns full excerpt
        cid = rec_row["candies"][-1]["id"]
        det = client.get(
            f"/api/eval/record/candy?cpa_name=codex-recover@icloud.com-plus.json&id={cid}",
            headers=_headers(),
        )
        assert det.status_code == 200
        assert det.json()["answer"] == 21

        # Pelican run & HTML extraction
        pel_run = client.post(
            "/api/eval/run",
            headers=_headers(),
            json={"kind": "pelican", "cpa_names": ["codex-recover@icloud.com-plus.json"], "model": "gpt-6.3-astra", "effort": "low", "variant": "original"},
        )
        assert pel_run.status_code == 200
        for _ in range(40):
            st2 = client.get("/api/eval/state", headers=_headers()).json()
            if st2["running_count"] == 0:
                break
            time.sleep(0.05)
        rec_row2 = next(a for a in st2["accounts"] if a["cpa_name"] == "codex-recover@icloud.com-plus.json")
        assert rec_row2["pelicans"][-1]["status"] == "completed"
        pid = rec_row2["pelicans"][-1]["id"]
        pdet = client.get(
            f"/api/eval/record/pelican?cpa_name=codex-recover@icloud.com-plus.json&id={pid}",
            headers=_headers(),
        )
        assert pdet.status_code == 200
        assert "<svg>" in pdet.json()["code"]

        # Clear records works cleanly
        clr = client.delete("/api/eval/records/all", headers=_headers())
        assert clr.status_code == 200
        st3 = client.get("/api/eval/state", headers=_headers()).json()
        assert all(not a["candies"] and not a["pelicans"] for a in st3["accounts"])

        # Scheduled protection engine exposes next_run_at & live health_progress
        pr_off = client.get("/api/protection", headers=_headers()).json()
        assert pr_off["schedulers"]["health_probe"]["next_run_at"] is None
        pr_on = client.put(
            "/api/protection/policy",
            headers=_headers(),
            json={"health_probe": {"enabled": True, "interval_minutes": 180}},
        )
        assert pr_on.status_code == 200
        assert pr_on.json()["schedulers"]["health_probe"]["next_run_at"] is not None
        assert "health_progress" in pr_on.json()
        assert isinstance(pr_on.json()["health_progress"]["live_logs"], list)


def test_classify_auth_probe_and_proxy_history(tmp_store: StateStore) -> None:
    import asyncio
    from cpa_cockpit.audio_probe import classify_auth_probe_response
    from cpa_cockpit.models import ProxyEntry

    assert classify_auth_probe_response(401, "")[0] == "requires_sign_in"
    assert classify_auth_probe_response(403, "refresh_token_reused")[0] == "requires_sign_in"
    assert classify_auth_probe_response(200, '{"plan_type":"plus"}')[0] == "ok"
    assert classify_auth_probe_response(500, "upstream error")[0] == "error"

    async def _run() -> None:
        px = ProxyEntry(id="px_hist", label="hk-1", protocol="http", host="127.0.0.1", port=10099)
        await tmp_store.upsert_proxy(px)
        await tmp_store.record_proxy_binding("px_hist", "a@example.com")
        await tmp_store.record_proxy_binding("px_hist", "A@EXAMPLE.COM")
        await tmp_store.record_proxy_binding("px_hist", "b@example.com")
        loaded = tmp_store.get_proxy("px_hist")
        assert loaded is not None
        assert loaded.bound_history == ["a@example.com", "b@example.com"]
        assert loaded.to_public().bound_history_count == 2

    asyncio.run(_run())


@pytest.mark.asyncio
async def test_priority_guard_does_not_clobber_health_degraded_accounts(tmp_store: StateStore) -> None:
    from cpa_cockpit.models import Overload529Update, ProtectionAccountRecord

    mock_cpa = MockHealthCPA()
    mock_cpa.credentials[0]["priority"] = 0  # codex-audio-bad
    mock_cpa.credentials[1]["priority"] = 0  # codex-recover

    pst = tmp_store.get_protection_state()
    pst.policy.routing.adjust_priority = True
    pst.policy.health_probe.degrade_action = "full_isolate"
    pst.accounts["codex-audio-bad+1@icloud.com-plus.json"] = ProtectionAccountRecord(
        cpa_name="codex-audio-bad+1@icloud.com-plus.json",
        audio_status="unavailable",
        health_verdict="degraded",
    )
    await tmp_store.save_protection_state(pst)

    cpa_client = CPAClient("http://127.0.0.1:8317", "k", transport=mock_cpa.transport())
    engine = ProtectionEngine(tmp_store, lambda: cpa_client)
    await engine.update_policy(ProtectionPolicyUpdate(overload_529=Overload529Update(enabled=True)))
    await engine.scan_529_once()

    assert mock_cpa.credentials[0]["priority"] == 0
    assert mock_cpa.credentials[1]["priority"] == 100


def test_siwc_fields_and_auto_siwc_setting(tmp_store: StateStore) -> None:
    from cpa_cockpit.config import merge_settings_update, to_public_settings
    from cpa_cockpit.cpa_client import _normalize_credential_item
    from cpa_cockpit.models import SettingsUpdateRequest

    item = _normalize_credential_item(
        {
            "name": "codex-s@icloud.com.json",
            "provider": "codex",
            "siwc_bind_supported": True,
            "siwc_bound": False,
            "siwc_status": "off",
            "use_siwc": False,
        }
    )
    assert item["siwc_bind_supported"] is True
    assert item["siwc_bound"] is False
    assert item["siwc_status"] == "off"
    assert item["use_siwc"] is False

    cfg = tmp_store.get_config()
    assert to_public_settings(cfg).auto_siwc_on_new is False
    updated = merge_settings_update(cfg, SettingsUpdateRequest(auto_siwc_on_new=True))
    assert to_public_settings(updated).auto_siwc_on_new is True
