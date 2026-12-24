"""Tests for opt-in ChatGPT Dot bridge integration (disabled by default globally and per account)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import yaml
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.cpa_config_editor import apply_cpa_dot_channel, read_local_cpa_dot_channel
from cpa_cockpit.dot_bridge import DotBridgeClient, pick_best_dot_account
from cpa_cockpit.models import ProtectionAccountRecord, ProtectionPolicy, ProtectionState
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from test_app_and_vnc import _headers


def test_dot_bridge_default_off_and_strict_opt_in_selector() -> None:
    st = ProtectionState()
    assert st.dot_bridge.enabled is False
    rec = ProtectionAccountRecord(cpa_name="a.json")
    assert rec.dot_enabled is False

    now_ts = 1_800_000_000.0
    creds = [
        {"name": "a.json", "disabled": False, "requires_sign_in": False},
        {"name": "b.json", "disabled": False, "requires_sign_in": False},
        {"name": "c.json", "disabled": False, "requires_sign_in": False},
    ]
    records = {
        "a.json": ProtectionAccountRecord(cpa_name="a.json", dot_enabled=False, five_hour_used_pct=1.0),
        "b.json": ProtectionAccountRecord(cpa_name="b.json", dot_enabled=False, fast_drain=True),
    }
    policy = ProtectionPolicy()
    # Neither account has dot_enabled=True -> MUST return None
    assert pick_best_dot_account(creds, records, policy, now_ts) is None

    # Enable b (normal) and c (fast_drain) -> picks c first
    records["b.json"] = ProtectionAccountRecord(cpa_name="b.json", dot_enabled=True, five_hour_used_pct=20.0)
    records["c.json"] = ProtectionAccountRecord(cpa_name="c.json", dot_enabled=True, fast_drain=True, five_hour_used_pct=80.0)
    assert pick_best_dot_account(creds, records, policy, now_ts) == "c.json"
    # Preferred b still eligible -> picks b
    assert pick_best_dot_account(creds, records, policy, now_ts, preferred_name="b.json") == "b.json"


def test_apply_cpa_dot_channel_upsert_and_remove(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "port: 8317\n"
        "openai-compatibility:\n"
        "  - name: existing-vendor\n"
        "    base-url: http://127.0.0.1:9999/v1\n",
        encoding="utf-8",
    )
    res = apply_cpa_dot_channel(
        str(cfg),
        bridge_url="http://127.0.0.1:14326",
        api_key="cae_test_key_123456",
        models=["gpt-6.3-astra", "gpt-image-2-codex"],
        model_prefix="dot/",
    )
    assert res["ok"] is True
    assert res["action"] == "upserted"
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    names = [x["name"] for x in data["openai-compatibility"]]
    assert names == ["existing-vendor", "chatgpt-dot"]
    dot_entry = data["openai-compatibility"][1]
    assert dot_entry["base-url"] == "http://127.0.0.1:14326/v1"
    assert dot_entry["models"][0] == {"name": "gpt-6.3-astra", "alias": "dot/gpt-6.3-astra"}

    rem = apply_cpa_dot_channel(
        str(cfg),
        bridge_url="http://127.0.0.1:14326",
        api_key="",
        models=[],
        remove=True,
    )
    assert rem["action"] == "removed"
    data2 = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    assert [x["name"] for x in data2["openai-compatibility"]] == ["existing-vendor"]


V8_DOT_SAMPLE = """\
# CPA v8 config header comment
config-version: 8
port: 8317
api-keys:
  openai-compatibility:
    - name: existing-vendor
      base-url: http://127.0.0.1:9999/v1
      keys:
        - api-key: "sk-other"
    - name: "chatgpt-dot"
      base-url: "http://127.0.0.1:14326/v1"  # dot bridge
      keys:
        - api-key: "cae_old_key_should_rotate"
          proxy-url: "direct"  # required for loopback
      models:
        - name: gpt-6.3-astra
          alias: dot/gpt-6.3-astra
"""


def test_apply_cpa_dot_channel_v8_updates_in_place_preserves_comments(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text(V8_DOT_SAMPLE, encoding="utf-8")
    before = cfg.read_text(encoding="utf-8")
    assert "# CPA v8 config header comment" in before
    assert "# dot bridge" in before

    res = apply_cpa_dot_channel(
        str(cfg),
        bridge_url="http://127.0.0.1:14326",
        api_key="cae_new_rotated_key",
        models=["gpt-6.3-astra", "gpt-image-2-codex"],
        model_prefix="dot/",
    )
    assert res["ok"] is True
    assert res["storage"] == "v8"
    after = cfg.read_text(encoding="utf-8")
    assert "# CPA v8 config header comment" in after
    assert "# required for loopback" in after or "proxy-url" in after

    data = yaml.safe_load(after)
    api_oc = data["api-keys"]["openai-compatibility"]
    names = [x["name"] for x in api_oc]
    assert names.count("chatgpt-dot") == 1
    assert "existing-vendor" in names
    dot_entry = next(x for x in api_oc if x["name"] == "chatgpt-dot")
    assert dot_entry["base-url"] == "http://127.0.0.1:14326/v1"
    assert dot_entry["keys"][0]["api-key"] == "cae_new_rotated_key"
    assert dot_entry["keys"][0]["proxy-url"] == "direct"
    assert "openai-compatibility" not in data or data.get("openai-compatibility") is None

    st = read_local_cpa_dot_channel(cfg)
    assert st["mounted"] is True
    assert st["storage"] == "v8"
    assert st["has_direct_proxy"] is True

    rem = apply_cpa_dot_channel(
        str(cfg),
        bridge_url="http://127.0.0.1:14326",
        api_key="",
        models=[],
        remove=True,
    )
    assert rem["action"] == "removed"
    data2 = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    names2 = [x["name"] for x in data2["api-keys"]["openai-compatibility"]]
    assert names2 == ["existing-vendor"]
    assert read_local_cpa_dot_channel(cfg)["mounted"] is False


def test_apply_cpa_dot_channel_v8_adds_with_direct_proxy(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text(
        "config-version: 8\n"
        "api-keys:\n"
        "  openai-compatibility:\n"
        "    - name: vendor-only\n"
        "      base-url: http://example/v1\n"
        "      keys:\n"
        "        - api-key: sk-x\n",
        encoding="utf-8",
    )
    apply_cpa_dot_channel(
        str(cfg),
        bridge_url="http://127.0.0.1:14326",
        api_key="cae_mount_new",
        models=["gpt-6.3-astra"],
    )
    data = yaml.safe_load(cfg.read_text(encoding="utf-8"))
    dot = next(x for x in data["api-keys"]["openai-compatibility"] if x["name"] == "chatgpt-dot")
    assert dot["keys"][0]["proxy-url"] == "direct"


def test_apply_cpa_dot_channel_v8_creates_api_keys_section(tmp_path: Path) -> None:
    cfg = tmp_path / "config.yaml"
    cfg.write_text("# minimal v8\nconfig-version: 8\nport: 8317\n", encoding="utf-8")
    apply_cpa_dot_channel(
        str(cfg),
        bridge_url="http://127.0.0.1:14326",
        api_key="cae_fresh",
        models=["gpt-6.3-astra"],
    )
    text = cfg.read_text(encoding="utf-8")
    assert "# minimal v8" in text
    data = yaml.safe_load(text)
    assert "chatgpt-dot" in [x["name"] for x in data["api-keys"]["openai-compatibility"]]


def test_dot_bridge_api_endpoints_and_opt_in_gate(tmp_store: StateStore) -> None:
    cfg = tmp_store.get_config()
    cfg.cpa_base_url = "http://cpa.test"
    cfg.cpa_management_key = "k"
    asyncio.run(tmp_store.save_config(cfg))

    pushed_auths: list[dict[str, Any]] = []

    def cpa_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v8/management/credentials":
            return httpx.Response(
                200,
                json={"files": [{"name": "dot-acc.json", "email": "dot@example.com", "provider": "codex"}]},
            )
        if req.url.path == "/v8/management/credentials/download":
            return httpx.Response(
                200,
                json={"access_token": "at_secret", "refresh_token": "rt_secret", "account_id": "acc_123"},
            )
        return httpx.Response(404)

    def dot_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text='<script>const UI_TOKEN = "tok_test_1234567890"</script>')
        if req.url.path == "/api/ui/state":
            assert req.headers.get("x-ui-token") == "tok_test_1234567890"
            return httpx.Response(
                200,
                json={
                    "state": {"models": [{"id": "gpt-6.3-astra"}], "callerApiKey": "cae_demo_123456789"},
                    "upstream": {"connected": bool(pushed_auths and pushed_auths[-1].get("accessToken")), "email": "dot@example.com"},
                    "rateLimits": None,
                },
            )
        if req.url.path == "/api/ui/auth/manual":
            pushed_auths.append(json.loads(req.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True})
        if req.url.path == "/api/ui/models/refresh":
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base, key: CPAClient(base, key, transport=httpx.MockTransport(cpa_handler)),
        dot_bridge_transport=httpx.MockTransport(dot_handler),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    hdrs = _headers()
    with TestClient(app) as client:
        # Initially off globally & no opted-in accounts
        st = client.get("/api/dot-bridge/status", headers=hdrs).json()
        assert st["config"]["enabled"] is False
        assert st["enabled_accounts"] == []
        assert st["live"]["reachable"] is True
        assert st["live"]["api_key_masked"] == "cae_de…6789"

        # Attempting to sync an account NOT opted in must fail with 400
        r_bad = client.post("/api/dot-bridge/sync", headers=hdrs, json={"cpa_name": "dot-acc.json"})
        assert r_bad.status_code == 400

        # Opt in the account and enable bridge globally
        r_en = client.put("/api/dot-bridge/config", headers=hdrs, json={"enabled": True})
        assert r_en.status_code == 200
        r_opt = client.post("/api/accounts/dot-acc.json/dot", headers=hdrs, json={"enabled": True, "activate_now": True})
        assert r_opt.status_code == 200
        assert pushed_auths[-1]["accessToken"] == "at_secret"
        assert pushed_auths[-1]["accountId"] == "acc_123"

        # Disable bridge -> disconnects active credential
        r_off = client.put("/api/dot-bridge/config", headers=hdrs, json={"enabled": False})
        assert r_off.status_code == 200
        assert pushed_auths[-1]["accessToken"] == ""


def test_dot_bridge_client_token_extraction() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text='<script>const UI_TOKEN = "abc1234567890def"</script>')
        if req.url.path == "/api/ui/state":
            assert req.headers.get("x-ui-token") == "abc1234567890def"
            return httpx.Response(200, json={"state": {"models": ["gpt-6.3-astra"], "apiKey": "cae_xyz"}, "upstream": {"connected": True}})
        return httpx.Response(404)

    cl = DotBridgeClient("http://127.0.0.1:14326", transport=httpx.MockTransport(handler))
    res = asyncio.run(cl.get_state())
    assert res["reachable"] is True
    assert res["models"] == ["gpt-6.3-astra"]
    assert res["api_key"] == "cae_xyz"


def test_dot_bridge_usage_history_and_test_stream() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text='<script>const UI_TOKEN = "tok_usage_123456"</script>')
        if req.url.path == "/api/ui/usage":
            assert req.headers.get("x-ui-token") == "tok_usage_123456"
            return httpx.Response(
                200,
                json={
                    "history": [
                        {
                            "at": "2026-12-22T10:00:00.000Z",
                            "model": "gpt-6.2-astra",
                            "requestedModel": "gpt-6.3-astra",
                            "requestedEffort": "medium",
                            "reportedStatus": "completed",
                            "durationMs": 2340,
                            "usageSource": "upstream",
                            "inputTokens": 120,
                            "cachedInputTokens": 40,
                            "outputTokens": 55,
                            "reasoningOutputTokens": 12,
                            "clientToolCalls": 1,
                        },
                        {
                            "at": "2026-12-22T10:05:00.000Z",
                            "model": "gpt-6.3-astra",
                            "requestedModel": "gpt-6.3-astra",
                            "requestedEffort": "low",
                            "reportedStatus": "completed",
                            "durationMs": 980,
                            "usageSource": "estimated",
                            "inputTokens": 10,
                            "outputTokens": 2,
                        },
                    ]
                },
            )
        if req.url.path == "/api/ui/test-stream":
            assert req.headers.get("x-ui-token") == "tok_usage_123456"
            payload = json.loads(req.content.decode("utf-8"))
            if payload.get("model") == "fail-model":
                ndjson = "\n".join(
                    [
                        json.dumps({"type": "error", "message": "upstream 401 unauthorized"}),
                    ]
                )
                return httpx.Response(200, text=ndjson, headers={"content-type": "application/x-ndjson"})
            ndjson = "\n".join(
                [
                    json.dumps({"type": "thread_ready", "appliedServiceTier": "default"}),
                    json.dumps({"type": "text_delta", "delta": "PONG"}),
                    json.dumps(
                        {
                            "type": "summary",
                            "ok": True,
                            "model": "gpt-6.3-astra",
                            "effort": "low",
                            "serviceTier": "priority",
                            "ttftMs": 420,
                            "latencyMs": 910,
                            "outputTokens": 2,
                            "tokensPerSec": 4.1,
                            "usage": {"inputTokens": 12, "outputTokens": 2},
                            "text": "PONG",
                        }
                    ),
                ]
            )
            return httpx.Response(200, text=ndjson, headers={"content-type": "application/x-ndjson"})
        return httpx.Response(404)

    cl = DotBridgeClient("http://127.0.0.1:14326", transport=httpx.MockTransport(handler))
    hist = asyncio.run(cl.get_usage_history())
    assert len(hist) == 2
    # Newest first
    assert hist[0]["at"] == "2026-12-22T10:05:00.000Z"
    assert hist[0]["usage_source"] == "estimated"
    assert hist[1]["requested_model"] == "gpt-6.3-astra"
    assert hist[1]["effective_model"] == "gpt-6.2-astra"
    assert hist[1]["cached_input_tokens"] == 40
    assert hist[1]["reasoning_output_tokens"] == 12
    assert hist[1]["client_tool_calls"] == 1

    ok_res = asyncio.run(cl.run_test_prompt(model="gpt-6.3-astra", effort="low"))
    assert ok_res["ok"] is True
    assert ok_res["effective_model"] == "gpt-6.3-astra"
    assert ok_res["service_tier"] == "priority"
    assert ok_res["ttft_ms"] == 420
    assert ok_res["latency_ms"] == 910
    assert ok_res["text"] == "PONG"
    assert ok_res["error"] is None

    err_res = asyncio.run(cl.run_test_prompt(model="fail-model", effort="low"))
    assert err_res["ok"] is False
    assert "401" in (err_res["error"] or "")


def test_dot_bridge_status_and_test_endpoint(tmp_store: StateStore) -> None:
    usage_records: list[dict[str, Any]] = []

    def dot_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text='<script>const UI_TOKEN = "tok_ep_123456789"</script>')
        if req.url.path == "/api/ui/state":
            return httpx.Response(
                200,
                json={
                    "state": {"models": [{"id": "gpt-6.3-astra"}], "callerApiKey": "cae_demo_123456789"},
                    "upstream": {"connected": True, "email": "dot@example.com"},
                    "rateLimits": {"primary": {"usedPercent": 15}, "secondary": {"usedPercent": 32}},
                },
            )
        if req.url.path == "/api/ui/usage":
            return httpx.Response(200, json={"history": list(usage_records)})
        if req.url.path == "/api/ui/test-stream":
            usage_records.append(
                {
                    "at": "2026-12-22T12:00:00.000Z",
                    "model": "gpt-6.3-astra",
                    "requestedModel": "gpt-6.3-astra",
                    "requestedEffort": "low",
                    "reportedStatus": "completed",
                    "durationMs": 750,
                    "usageSource": "upstream",
                    "inputTokens": 9,
                    "outputTokens": 2,
                }
            )
            ndjson = json.dumps(
                {
                    "type": "summary",
                    "ok": True,
                    "model": "gpt-6.3-astra",
                    "effort": "low",
                    "serviceTier": "default",
                    "ttftMs": 300,
                    "latencyMs": 750,
                    "outputTokens": 2,
                    "tokensPerSec": 4.4,
                    "text": "PONG",
                }
            )
            return httpx.Response(200, text=ndjson, headers={"content-type": "application/x-ndjson"})
        return httpx.Response(404)

    manager = SessionManager(
        tmp_store,
        dot_bridge_transport=httpx.MockTransport(dot_handler),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    hdrs = _headers()
    with TestClient(app) as client:
        st0 = client.get("/api/dot-bridge/status", headers=hdrs).json()
        assert st0["live"]["usage_history"] == []
        assert st0["live"]["rate_limits"]["primary"]["usedPercent"] == 15

        resp = client.post("/api/dot-bridge/test", headers=hdrs, json={"model": "gpt-6.3-astra", "effort": "low"})
        assert resp.status_code == 200
        body = resp.json()
        assert body["result"]["ok"] is True
        assert body["result"]["text"] == "PONG"
        assert len(body["status"]["live"]["usage_history"]) == 1
        assert body["status"]["live"]["usage_history"][0]["effective_model"] == "gpt-6.3-astra"
        assert body["status"]["live"]["usage_history"][0]["input_tokens"] == 9


def test_dot_bridge_fetch_failed_hint() -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text='<script>const UI_TOKEN = "tok_err_123456789"</script>')
        if req.url.path == "/api/ui/auth/manual":
            return httpx.Response(502, json={"error": "fetch failed"})
        return httpx.Response(404)

    cl = DotBridgeClient("http://127.0.0.1:14326", transport=httpx.MockTransport(handler))
    try:
        asyncio.run(cl.set_manual_credential(access_token="at_demo"))
    except Exception as exc:
        msg = str(exc)
        assert "fetch failed" in msg
        assert "NODE_USE_ENV_PROXY=1" in msg
        assert "HTTPS_PROXY" in msg
    else:
        raise AssertionError("Expected DotBridgeError for fetch failed response")


def test_dot_bridge_eval_candy_pelican_batch_and_static_page(tmp_store: StateStore) -> None:
    cfg = tmp_store.get_config()
    cfg.cpa_base_url = "http://cpa.test"
    cfg.cpa_management_key = "k"
    asyncio.run(tmp_store.save_config(cfg))

    current_token = {"val": ""}
    sync_sequence: list[str] = []

    def cpa_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v8/management/credentials":
            return httpx.Response(
                200,
                json={
                    "files": [
                        {"name": "acc1.json", "email": "one@example.com", "provider": "codex"},
                        {"name": "acc2.json", "email": "two@example.com", "provider": "codex"},
                        {"name": "acc3.json", "email": "three@example.com", "provider": "codex"},
                    ]
                },
            )
        if req.url.path == "/v8/management/credentials/download":
            name = req.url.params.get("name", "")
            tok_map = {"acc1.json": "at_one", "acc2.json": "at_two", "acc3.json": "at_three"}
            return httpx.Response(
                200,
                json={"access_token": tok_map.get(name, ""), "refresh_token": "rt", "account_id": f"id_{name}"},
            )
        return httpx.Response(404)

    def dot_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/":
            return httpx.Response(200, text='<script>const UI_TOKEN = "tok_eval_123456"</script>')
        if req.url.path == "/api/ui/state":
            return httpx.Response(
                200,
                json={
                    "state": {"models": [{"id": "gpt-6.3-astra"}], "callerApiKey": "cae_eval_123"},
                    "upstream": {"connected": bool(current_token["val"])},
                    "rateLimits": None,
                },
            )
        if req.url.path == "/api/ui/usage":
            return httpx.Response(200, json={"history": []})
        if req.url.path == "/api/ui/auth/manual":
            body = json.loads(req.content.decode("utf-8"))
            current_token["val"] = body.get("accessToken", "")
            sync_sequence.append(current_token["val"])
            return httpx.Response(200, json={"ok": True})
        if req.url.path == "/api/ui/test-stream":
            body = json.loads(req.content.decode("utf-8"))
            prompt = body.get("prompt", "")
            if "鹈鹕" in prompt:
                reply = '```svg\n<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><circle cx="50" cy="50" r="30"/></svg>\n```'
            elif current_token["val"] == "at_one":
                reply = "推理过程...\n21"
            else:
                reply = "推理过程...\n19"
            ndjson = json.dumps(
                {
                    "type": "summary",
                    "ok": True,
                    "model": "gpt-6.3-astra",
                    "effort": body.get("effort", "low"),
                    "serviceTier": "default",
                    "ttftMs": 120,
                    "latencyMs": 450,
                    "outputTokens": 12,
                    "tokensPerSec": 30.0,
                    "text": reply,
                }
            )
            return httpx.Response(200, text=ndjson, headers={"content-type": "application/x-ndjson"})
        return httpx.Response(404)

    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base, key: CPAClient(base, key, transport=httpx.MockTransport(cpa_handler)),
        dot_bridge_transport=httpx.MockTransport(dot_handler),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    hdrs = _headers()
    with TestClient(app) as client:
        # Standalone page and JS asset checks
        r_index = client.get("/")
        assert r_index.status_code == 200
        assert 'id="tab-dot"' in r_index.text
        r_dot_js = client.get("/dot.js")
        assert r_dot_js.status_code == 200
        assert "no-cache" in r_dot_js.headers.get("cache-control", "")

        # Enable bridge globally and opt in acc1 & acc2 only (acc3 stays disabled)
        client.put("/api/dot-bridge/config", headers=hdrs, json={"enabled": True})
        client.post("/api/accounts/acc1.json/dot", headers=hdrs, json={"enabled": True, "activate_now": True})
        client.post("/api/accounts/acc2.json/dot", headers=hdrs, json={"enabled": True, "activate_now": False})
        assert current_token["val"] == "at_one"
        sync_sequence.clear()

        # Batch candy test across acc1 (21=correct), acc2 (19=wrong), acc3 (not opted in -> skipped)
        r_candy = client.post(
            "/api/dot-bridge/eval",
            headers=hdrs,
            json={"test_type": "candy", "cpa_names": ["acc1.json", "acc2.json", "acc3.json"], "model": "gpt-6.3-astra"},
        )
        assert r_candy.status_code == 200
        res_map = {x["cpa_name"]: x for x in r_candy.json()["results"]}
        assert res_map["acc1.json"]["status"] == "correct"
        assert res_map["acc1.json"]["answer"] == 21
        assert res_map["acc2.json"]["status"] == "wrong"
        assert res_map["acc2.json"]["answer"] == 19
        assert res_map["acc3.json"]["status"] == "skipped"

        # Original active account (acc1 / at_one) MUST be restored after batch run
        assert current_token["val"] == "at_one"
        assert sync_sequence == ["at_two", "at_one"]

        # accounts_eval reflects both candy results
        eval_map = r_candy.json()["status"]["accounts_eval"]
        assert eval_map["acc1.json"]["dot_candy_status"] == "correct"
        assert eval_map["acc2.json"]["dot_candy_status"] == "wrong"

        # Pelican test on acc1 + preview endpoint
        r_pel = client.post(
            "/api/dot-bridge/eval",
            headers=hdrs,
            json={"test_type": "pelican", "cpa_names": ["acc1.json"], "model": "gpt-6.3-astra"},
        )
        assert r_pel.status_code == 200
        assert r_pel.json()["results"][0]["status"] == "completed"
        assert r_pel.json()["results"][0]["has_pelican_markup"] is True

        r_prev = client.get("/api/dot-bridge/pelican/acc1.json", headers=hdrs)
        assert r_prev.status_code == 200
        assert "<svg" in r_prev.json()["markup"]

        r_prev_missing = client.get("/api/dot-bridge/pelican/acc2.json", headers=hdrs)
        assert r_prev_missing.status_code == 404
