"""Contract tests for CLIProxyAPI v8 client."""

from __future__ import annotations

import json

import httpx
import pytest

from cpa_cockpit.cpa_client import (
    CPAClient,
    CPAClientError,
    diff_new_credential,
    hydrate_matched_credential,
    slim_credentials_for_reconcile,
)


@pytest.mark.asyncio
async def test_start_codex_oauth_puts_proxy_in_json_body_only() -> None:
    captured: dict[str, object] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("Authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        assert "proxy_url" not in request.url.params
        return httpx.Response(
            200,
            json={"status": "ok", "state": "st-123", "url": "https://auth.openai.com/oauth/authorize?state=st-123"},
        )

    client = CPAClient("http://127.0.0.1:8317", "secret-mgmt", transport=httpx.MockTransport(handler))
    res = await client.start_codex_oauth(proxy_url="http://127.0.0.1:7890", target_name="codex-a.json")

    assert res["state"] == "st-123"
    assert captured["auth"] == "Bearer secret-mgmt"
    assert captured["body"] == {
        "provider": "codex",
        "proxy_url": "http://127.0.0.1:7890",
        "name": "codex-a.json",
    }


@pytest.mark.asyncio
async def test_start_codex_oauth_refuses_empty_proxy() -> None:
    client = CPAClient("http://127.0.0.1:8317", "secret-mgmt")
    with pytest.raises(CPAClientError, match="proxy_url"):
        await client.start_codex_oauth(proxy_url="")


@pytest.mark.asyncio
async def test_list_codex_credentials_hydrates_proxy_url_and_filters_provider() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v8/management/credentials":
            return httpx.Response(
                200,
                json={
                    "files": [
                        {
                            "name": "codex-a@example.com.json",
                            "provider": "codex",
                            "auth_index": "idx-1",
                            "email": "a@example.com",
                            "status": "active",
                            "id_token": {"chatgpt_account_id": "acc-1", "plan_type": "plus"},
                        },
                        {
                            "name": "claude-b.json",
                            "provider": "claude",
                            "email": "b@example.com",
                        },
                    ]
                },
            )
        if request.url.path == "/v8/management/credentials/download":
            assert request.url.params["name"] == "codex-a@example.com.json"
            return httpx.Response(
                200,
                json={
                    "type": "codex",
                    "access_token": "super-secret-token",
                    "proxy_url": "http://127.0.0.1:7891",
                },
            )
        return httpx.Response(404)

    client = CPAClient("http://127.0.0.1:8317", "k", transport=httpx.MockTransport(handler))
    creds = await client.list_codex_credentials(include_proxy_url=True)
    assert len(creds) == 1
    assert creds[0]["name"] == "codex-a@example.com.json"
    assert creds[0]["proxy_url"] == "http://127.0.0.1:7891"
    assert creds[0]["plan_type"] == "plus"
    assert "access_token" not in creds[0]


@pytest.mark.asyncio
async def test_list_codex_credentials_infers_requires_sign_in_from_error_fields() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v8/management/credentials":
            return httpx.Response(
                200,
                json={
                    "files": [
                        {
                            "name": "a.json",
                            "provider": "codex",
                            "status": "active",
                            "disabled": True,
                            "status_message": "Your refresh token has been used (refresh_token_reused)",
                        },
                        {
                            "name": "b.json",
                            "provider": "codex",
                            "status": "error",
                            "last_error": {"code": "token_invalidated", "message": "Please sign in again"},
                        },
                        {
                            "name": "c.json",
                            "provider": "codex",
                            "status": "active",
                            "status_message": "Selected model is at capacity",
                        },
                    ]
                },
            )
        return httpx.Response(404)

    client = CPAClient("http://127.0.0.1:8317", "k", transport=httpx.MockTransport(handler))
    creds = await client.list_codex_credentials(include_proxy_url=False)
    by_name = {c["name"]: c for c in creds}
    assert by_name["a.json"]["requires_sign_in"] is True
    assert by_name["b.json"]["requires_sign_in"] is True
    assert by_name["c.json"]["requires_sign_in"] is False


@pytest.mark.asyncio
async def test_proxy_api_call_falls_back_to_v0_on_404() -> None:
    seen_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_paths.append(request.url.path)
        if request.url.path == "/v8/management/api-call":
            return httpx.Response(404)
        if request.url.path == "/v0/management/api-call":
            return httpx.Response(200, json={"status_code": 200, "body": "ok"})
        return httpx.Response(404)

    client = CPAClient("http://127.0.0.1:8317", "k", transport=httpx.MockTransport(handler))
    res = await client.proxy_api_call(auth_index="idx-1", method="GET", url="https://example.com")
    assert res["status_code"] == 200
    assert seen_paths == ["/v8/management/api-call", "/v0/management/api-call"]


@pytest.mark.asyncio
async def test_callback_status_cancel_and_patch_proxy() -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        calls.append((request.method, request.url.path, body))
        if request.url.path == "/v8/management/oauth/callback":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/v8/management/oauth/status":
            return httpx.Response(200, json={"status": "ok"})
        if request.url.path == "/v8/management/oauth/session":
            return httpx.Response(200, json={"cancelled": True})
        if request.url.path == "/v8/management/credentials/fields":
            return httpx.Response(200, json={"status": "ok"})
        return httpx.Response(404)

    client = CPAClient("http://127.0.0.1:8317", "k", transport=httpx.MockTransport(handler))
    await client.submit_oauth_callback(redirect_url="http://localhost:1455/auth/callback?code=abc&state=s1")
    st = await client.get_oauth_status("s1")
    assert st["status"] == "ok"
    await client.patch_credential_proxy("codex-a.json", "http://127.0.0.1:7899")
    await client.cancel_oauth_session("s1")

    assert calls[0] == (
        "POST",
        "/v8/management/oauth/callback",
        {"provider": "codex", "redirect_url": "http://localhost:1455/auth/callback?code=abc&state=s1"},
    )
    assert calls[2] == (
        "PATCH",
        "/v8/management/credentials/fields",
        {"name": "codex-a.json", "proxy_url": "http://127.0.0.1:7899"},
    )


def test_slim_credentials_for_reconcile_strips_secrets() -> None:
    full = [
        {
            "name": "codex-a.json",
            "proxy_url": "http://127.0.0.1:7890",
            "last_refresh": "2026-12-01",
            "access_token": "secret-token",
            "refresh_token": "secret-refresh",
        }
    ]
    slim = slim_credentials_for_reconcile(full)
    assert slim == [
        {
            "name": "codex-a.json",
            "proxy_url": "http://127.0.0.1:7890",
            "last_refresh": "2026-12-01",
            "updated_at": None,
            "access_token_expires_at": None,
            "requires_sign_in": None,
        }
    ]
    after = slim + [
        {
            "name": "codex-b.json",
            "proxy_url": "http://127.0.0.1:7892",
            "last_refresh": "2026-12-18",
        }
    ]
    assert diff_new_credential(slim, after)["name"] == "codex-b.json"


def test_hydrate_matched_credential_restores_identity_fields() -> None:
    before = slim_credentials_for_reconcile(
        [{"name": "codex-a.json", "last_refresh": "2026-12-01", "proxy_url": "http://127.0.0.1:7890"}]
    )
    after_full = [
        {"name": "codex-a.json", "last_refresh": "2026-12-01", "proxy_url": "http://127.0.0.1:7890"},
        {
            "name": "codex-new@example.com.json",
            "proxy_url": "http://127.0.0.1:7892",
            "last_refresh": "2026-12-18",
            "email": "new@example.com",
            "account_id": "acct-99",
            "access_token": "must-not-appear-in-slim-diff",
        },
    ]
    slim_after = slim_credentials_for_reconcile(after_full)
    matched_slim = diff_new_credential(before, slim_after, expected_proxy_url="http://127.0.0.1:7892")
    assert matched_slim is not None
    assert matched_slim.get("email") is None
    matched = hydrate_matched_credential(matched_slim, after_full)
    assert matched is not None
    assert matched["email"] == "new@example.com"
    assert matched["account_id"] == "acct-99"
    assert matched["access_token"] == "must-not-appear-in-slim-diff"


def test_diff_new_credential() -> None:
    before = [{"name": "a.json", "last_refresh": "2026-12-01"}]
    after_added = [
        {"name": "a.json", "last_refresh": "2026-12-01"},
        {"name": "b.json", "last_refresh": "2026-12-18", "proxy_url": "http://127.0.0.1:7892"},
    ]
    assert diff_new_credential(before, after_added)["name"] == "b.json"

    after_updated = [{"name": "a.json", "last_refresh": "2026-12-18"}]
    assert diff_new_credential(before, after_updated)["name"] == "a.json"
