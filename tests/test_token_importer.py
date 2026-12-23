"""Tests for Sub2API / CPA / Codex CLI / raw token JSON import (no email or password required)."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Any

import httpx
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.models import ProxyEntry, ProxyProbeResult, ProxyScoreResult
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from cpa_cockpit.token_importer import parse_token_import_payload, to_public_preview
from test_app_and_vnc import _headers


def _make_fake_jwt(payload: dict[str, Any]) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).rstrip(b"=").decode()
    return f"{hdr}.{body}.sig"


def test_parse_sub2api_cpa_codex_cli_and_raw_without_email() -> None:
    jwt_no_email = _make_fake_jwt(
        {
            "https://api.openai.com/auth": {
                "chatgpt_account_id": "acc_jwt_plus_001",
                "chatgpt_plan_type": "plus",
            },
            "exp": 1893456000,
        }
    )
    sub2_export = {
        "accounts": [
            {
                "platform": "openai",
                "name": "no-email-sub2",
                "credentials": {
                    "access_token": jwt_no_email,
                    "refresh_token": "rt_sub2_001",
                },
                "extra": {"chatgpt_account_id": "acc_jwt_plus_001", "plan_type": "plus"},
            },
            {
                "platform": "claude",
                "name": "should-skip",
                "credentials": {"access_token": "sk-ant-123"},
            },
        ]
    }
    codex_cli = {
        "tokens": {
            "access_token": "at_cli_002",
            "refresh_token": "rt_cli_002",
            "id_token": _make_fake_jwt(
                {
                    "https://api.openai.com/auth": {
                        "chatgpt_account_id": "acc_cli_002",
                        "chatgpt_plan_type": "team",
                    }
                }
            ),
            "account_id": "acc_cli_002",
        }
    }
    raw_only = json.dumps({"access_token": "at_raw_003", "refresh_token": "rt_raw_003"})

    parsed = parse_token_import_payload(
        files=[
            {"filename": "sub2-export.json", "content": json.dumps(sub2_export)},
            {"filename": "auth.json", "content": json.dumps(codex_cli)},
        ],
        text=raw_only,
    )
    items = parsed["items"]
    skipped = parsed["skipped"]
    assert len(items) == 3
    assert any("claude" in s["reason"] for s in skipped)

    by_fmt = {it.source_format: it for it in items}
    assert by_fmt["sub2api"].email is None
    assert by_fmt["sub2api"].account_id == "acc_jwt_plus_001"
    assert by_fmt["sub2api"].plan_type == "plus"
    assert by_fmt["sub2api"].expired == "2030-01-01T00:00:00Z"
    assert by_fmt["sub2api"].suggested_name.endswith(".json")

    assert by_fmt["codex_cli"].email is None
    assert by_fmt["codex_cli"].account_id == "acc_cli_002"
    assert by_fmt["codex_cli"].plan_type == "team"

    assert by_fmt["raw_token"].email is None
    assert by_fmt["raw_token"].access_token == "at_raw_003"

    # Preview MUST NOT leak raw tokens
    prev = to_public_preview(by_fmt["sub2api"])
    dumped = json.dumps(prev)
    assert "rt_sub2_001" not in dumped
    assert jwt_no_email not in dumped
    assert prev["has_access_token"] is True
    assert prev["has_refresh_token"] is True


def test_token_import_preview_and_execute_api(tmp_store: StateStore) -> None:
    cfg = tmp_store.get_config()
    cfg.cpa_base_url = "http://cpa.test"
    cfg.cpa_management_key = "k"
    asyncio.run(tmp_store.save_config(cfg))

    # Add two free proxies: p_dirty (score 40) and p_clean (score 95)
    p_dirty = ProxyEntry(
        id="p_dirty",
        label="dirty-node",
        host="127.0.0.1",
        port=10010,
        last_probe=ProxyProbeResult(ok=True, latency_ms=500, exit_ip="1.1.1.1"),
        last_score=ProxyScoreResult(status="done", score=40),
    )
    p_clean = ProxyEntry(
        id="p_clean",
        label="clean-node",
        host="127.0.0.1",
        port=10011,
        last_probe=ProxyProbeResult(ok=True, latency_ms=80, exit_ip="2.2.2.2"),
        last_score=ProxyScoreResult(status="done", score=95),
    )
    asyncio.run(tmp_store.upsert_proxy(p_dirty))
    asyncio.run(tmp_store.upsert_proxy(p_clean))

    uploaded: list[tuple[str, dict[str, Any]]] = []

    def cpa_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/v8/management/credentials" and req.method == "GET":
            return httpx.Response(
                200,
                json={
                    "files": [
                        {
                            "name": "codex-existing.json",
                            "account_id": "acc_dup_999",
                            "provider": "codex",
                        }
                    ]
                },
            )
        if req.url.path == "/v8/management/credentials" and req.method == "POST":
            name = req.url.params.get("name", "")
            payload = json.loads(req.content.decode("utf-8"))
            uploaded.append((name, payload))
            return httpx.Response(200, json={"ok": True, "name": name})
        return httpx.Response(404)

    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base, key: CPAClient(base, key, transport=httpx.MockTransport(cpa_handler)),
        enable_prewarm=False,
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)
    hdrs = _headers()

    batch_json = json.dumps(
        [
            {
                "type": "codex",
                "access_token": "secret_at_new",
                "refresh_token": "secret_rt_new",
                "account_id": "acc_new_123",
                "plan_type": "team",
            },
            {
                "type": "codex",
                "access_token": "secret_at_dup",
                "refresh_token": "secret_rt_dup",
                "account_id": "acc_dup_999",
            },
        ]
    )

    with TestClient(app) as client:
        # 1. Preview detects duplicate & never leaks secrets
        r_prev = client.post("/api/accounts/import-tokens/preview", headers=hdrs, json={"text": batch_json})
        assert r_prev.status_code == 200
        assert "secret_at_new" not in r_prev.text
        assert "secret_rt_new" not in r_prev.text
        items = r_prev.json()["items"]
        assert len(items) == 2
        by_aid = {it["account_id"]: it for it in items}
        assert by_aid["acc_new_123"]["exists"] is False
        assert by_aid["acc_dup_999"]["exists"] is True
        assert by_aid["acc_dup_999"]["existing_cpa_name"] == "codex-existing.json"

        # 2. Execute import with auto_clean proxy, fast_drain=True, dot_enabled=False (default)
        r_imp = client.post(
            "/api/accounts/import-tokens",
            headers=hdrs,
            json={
                "text": batch_json,
                "proxy_mode": "auto_clean",
                "enable_websockets": True,
                "fast_drain": True,
                "skip_existing": True,
            },
        )
        assert r_imp.status_code == 200
        body = r_imp.json()
        assert body["imported"] == 1
        assert body["skipped"] == 1
        assert body["failed"] == 0
        assert len(uploaded) == 1

        up_name, up_payload = uploaded[0]
        assert up_payload["type"] == "codex"
        assert up_payload["access_token"] == "secret_at_new"
        assert up_payload["refresh_token"] == "secret_rt_new"
        assert up_payload["websockets"] is True
        assert up_payload["priority"] == 500
        assert up_payload["weight"] == 100
        # Should pick clean-node (10011) over dirty-node (10010)
        assert up_payload["proxy_url"] == "http://127.0.0.1:10011"

        # Local AccountRecord saved & dot_enabled stays strictly False by default
        rec = tmp_store.find_account_by_cpa_name(up_name)
        assert rec is not None
        assert rec.email is None
        assert rec.account_id == "acc_new_123"
        assert rec.proxy_id == "p_clean"

        p_rec = tmp_store.get_protection_state().accounts.get(up_name)
        assert p_rec is not None
        assert p_rec.fast_drain is True
        assert p_rec.dot_enabled is False
