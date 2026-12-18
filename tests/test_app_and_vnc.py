"""End-to-end FastAPI, CPA sync, occupancy guard, mock login flow, and WS VNC bridge tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from cpa_clean_login.app import create_app
from cpa_clean_login.cpa_client import CPAClient
from cpa_clean_login.session_manager import SessionManager
from cpa_clean_login.storage import StateStore


class FakeCPAServer:
    """In-memory mock of CLIProxyAPI v8 management endpoints."""

    def __init__(self) -> None:
        self.credentials: list[dict[str, Any]] = [
            {
                "name": "codex-existing@example.com.json",
                "provider": "codex",
                "auth_index": "idx-1",
                "email": "existing@example.com",
                "status": "active",
                "proxy_url": "http://127.0.0.1:7890",
                "id_token": {"chatgpt_account_id": "acc-existing", "plan_type": "plus"},
            }
        ]
        self.patched_calls: list[dict[str, Any]] = []
        self.oauth_sessions: dict[str, dict[str, Any]] = {}

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/v8/management/server/server-id":
                return httpx.Response(200, json={"server_id": "cpa-test-srv"})
            if path == "/v8/management/credentials":
                return httpx.Response(200, json={"files": self.credentials})
            if path == "/v8/management/credentials/fields" and request.method == "PATCH":
                body = json.loads(request.content.decode("utf-8"))
                self.patched_calls.append(body)
                for c in self.credentials:
                    if c["name"] == body["name"]:
                        c["proxy_url"] = body["proxy_url"]
                return httpx.Response(200, json={"status": "ok"})
            if path == "/v8/management/oauth/auth-url" and request.method == "POST":
                assert "proxy_url" not in request.url.params
                body = json.loads(request.content.decode("utf-8"))
                state = f"st-{len(self.oauth_sessions) + 1}"
                self.oauth_sessions[state] = {
                    "proxy_url": body["proxy_url"],
                    "target_name": body.get("name"),
                    "status": "wait",
                }
                return httpx.Response(
                    200,
                    json={"status": "ok", "state": state, "url": f"https://auth.openai.com/oauth?state={state}"},
                )
            if path == "/v8/management/oauth/callback" and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                # Extract state from redirect_url or mark latest pending session ok
                for st, info in self.oauth_sessions.items():
                    if st in body["redirect_url"] or len(self.oauth_sessions) == 1:
                        info["status"] = "ok"
                        if not info["target_name"]:
                            self.credentials.append(
                                {
                                    "name": "codex-newuser@example.com.json",
                                    "provider": "codex",
                                    "auth_index": "idx-2",
                                    "email": "newuser@example.com",
                                    "status": "active",
                                    "proxy_url": info["proxy_url"],
                                    "id_token": {"chatgpt_account_id": "acc-new", "plan_type": "plus"},
                                }
                            )
                return httpx.Response(200, json={"status": "ok"})
            if path == "/v8/management/oauth/status":
                st = request.url.params.get("state", "")
                info = self.oauth_sessions.get(st, {"status": "error"})
                return httpx.Response(200, json={"status": info["status"]})
            if path == "/v8/management/oauth/session" and request.method == "DELETE":
                st = request.url.params.get("state", "")
                self.oauth_sessions.pop(st, None)
                return httpx.Response(200, json={"cancelled": True})
            return httpx.Response(404)

        return httpx.MockTransport(handler)


def _headers(token: str = "test-admin-token-123") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_admin_auth_and_proxy_cpa_sync_flow(
    tmp_store: StateStore,
    fake_worker_script: Path,
    python_exe: str,
    identity_generator: Any,
) -> None:
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        worker_command=[python_exe, str(fake_worker_script)],
    )
    app = create_app(store=tmp_store, session_manager=manager)

    with TestClient(app) as client:
        # 1. Unauthenticated request rejected
        assert client.get("/api/health").status_code == 401
        assert client.get("/api/auth/status").json() == {"authenticated": False}
        assert client.get("/api/auth/status", headers=_headers()).json() == {"authenticated": True}

        # 2. Import 2 Clash ports (with auth password -> verify redaction)
        r = client.post(
            "/api/proxies/import-range",
            headers=_headers(),
            json={
                "host": "127.0.0.1",
                "start_port": 7890,
                "count": 2,
                "protocol": "http",
                "username": "u",
                "password": "topsecret-password",
            },
        )
        assert r.status_code == 200
        assert r.json()["added_count"] == 2

        proxies = client.get("/api/proxies", headers=_headers()).json()["proxies"]
        assert len(proxies) == 2
        assert "topsecret-password" not in json.dumps(proxies)
        px0_id = proxies[0]["id"]
        px1_id = proxies[1]["id"]

        # 3. Bind existing CPA account to px0 -> verify PATCH /credentials/fields called
        b_res = client.post(
            "/api/accounts/codex-existing@example.com.json/bind",
            headers=_headers(),
            json={"proxy_id": px0_id},
        )
        assert b_res.status_code == 200
        assert fake_cpa.patched_calls[-1]["name"] == "codex-existing@example.com.json"

        # 4. Updating px0 port propagates to CPA credential automatically
        u_res = client.put(
            f"/api/proxies/{px0_id}",
            headers=_headers(),
            json={"port": 7905},
        )
        assert u_res.status_code == 200
        assert u_res.json()["cpa_sync"]["synced"] == ["codex-existing@example.com.json"]
        assert fake_cpa.patched_calls[-1]["proxy_url"] == "http://u:topsecret-password@127.0.0.1:7905"

        # 5. Starting a new login on occupied px0 fails with 409 unless force_shared_proxy=True
        occ_res = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": px0_id},
        )
        assert occ_res.status_code == 409

        # 6. Start clean login on unoccupied px1 -> connect WS VNC -> test echo & callback reconciliation
        start_res = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": px1_id},
        )
        assert start_res.status_code == 200
        sess = start_res.json()["session"]
        sid = sess["session_id"]
        ws_tok = sess["vnc_ws_token"]
        assert sess["status"] == "awaiting_login"

        # Reject invalid WS token
        with pytest.raises(Exception):
            with client.websocket_connect(f"/ws/vnc/{sid}?token=wrong"):
                pass

        # Valid WS token pipes binary RFB frames to loopback echo TCP server
        with client.websocket_connect(f"/ws/vnc/{sid}?token={ws_tok}") as ws:
            ws.send_bytes(b"RFB 003.008\n")
            assert ws.receive_bytes() == b"RFB 003.008\n"

        # Paste endpoint supports press_enter flag
        paste_res = client.post(
            f"/api/login/{sid}/paste",
            headers=_headers(),
            json={"text": "123456", "press_enter": True},
        )
        assert paste_res.status_code == 200
        assert paste_res.json() == {"ok": True}

        # Submit callback (simulating captured localhost:1455 redirect)
        cb_res = client.post(
            f"/api/login/{sid}/callback",
            headers=_headers(),
            json={"redirect_url": f"http://localhost:1455/auth/callback?code=c1&state={sess['oauth_state']}"},
        )
        assert cb_res.status_code == 200
        final_sess = cb_res.json()["session"]
        assert final_sess["status"] == "done"
        assert final_sess["result_cpa_name"] == "codex-newuser@example.com.json"
        new_key = final_sess["result_account_key"]
        assert tmp_store.get_identity(new_key) is not None
        assert tmp_store.profile_dir(new_key).exists()

        # 7. Background score and identity check jobs are serialized and complete via mock worker
        score_job = client.post(f"/api/proxies/{px1_id}/score", headers=_headers()).json()["job"]
        # Concurrent background check while score is running is rejected with 409
        busy_resp = client.post(f"/api/accounts/{new_key}/identity-check", headers=_headers())
        assert busy_resp.status_code == 409

        import time

        for _ in range(40):
            s_st = client.get(f"/api/jobs/{score_job['job_id']}", headers=_headers()).json()["job"]
            if s_st["status"] != "running":
                break
            time.sleep(0.05)

        assert s_st["status"] == "done"
        assert s_st["result"]["score"] == 92.5

        id_resp = client.post(f"/api/accounts/{new_key}/identity-check", headers=_headers())
        assert id_resp.status_code == 200
        id_job = id_resp.json()["job"]
        for _ in range(40):
            i_st = client.get(f"/api/jobs/{id_job['job_id']}", headers=_headers()).json()["job"]
            if i_st["status"] != "running":
                break
            time.sleep(0.05)

        assert i_st["status"] == "done"
        assert i_st["result"]["status"] == "pass"

        # 8. Conflict flow: logging in as an already-tracked account under "new" mode triggers conflict,
        #    and resolve-conflict supports keep_existing without wiping existing profile.
        px2_res = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "clash-7892", "protocol": "http", "host": "127.0.0.1", "port": 7892},
        )
        assert px2_res.status_code == 200
        px2_id = px2_res.json()["proxy"]["id"]

        (tmp_store.profile_dir(new_key) / "marker.txt").write_text("original-profile", encoding="utf-8")

        # Override mock CPA callback to return existing account instead of adding a new one
        orig_oauth = fake_cpa.oauth_sessions
        start2 = client.post(
            "/api/login/start",
            headers=_headers(),
            json={"mode": "new", "proxy_id": px2_id},
        )
        assert start2.status_code == 200
        s2 = start2.json()["session"]

        # Simulate CPA refreshing the already-tracked codex-newuser credential
        for c in fake_cpa.credentials:
            if c["name"] == "codex-newuser@example.com.json":
                c["last_refresh"] = "2026-12-18T12:00:00Z"
        # Call callback via CPA mock directly without adding duplicate entry
        orig_oauth[s2["oauth_state"]]["target_name"] = "codex-newuser@example.com.json"
        cb2 = client.post(
            f"/api/login/{s2['session_id']}/callback",
            headers=_headers(),
            json={"redirect_url": f"http://localhost:1455/auth/callback?code=c2&state={s2['oauth_state']}"},
        )
        assert cb2.status_code == 200
        s2_after = cb2.json()["session"]
        assert s2_after["status"] == "conflict"
        assert s2_after["conflict_existing_key"] == new_key

        res_conf = client.post(
            f"/api/login/{s2['session_id']}/resolve-conflict",
            headers=_headers(),
            json={"resolution": "keep_existing"},
        )
        assert res_conf.status_code == 200
        assert res_conf.json()["session"]["status"] == "done"
        assert (tmp_store.profile_dir(new_key) / "marker.txt").read_text(encoding="utf-8") == "original-profile"


def test_novnc_static_assets_and_index_served(tmp_store: StateStore) -> None:
    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        idx_resp = client.get("/")
        assert idx_resp.status_code == 200
        assert "/favicon.svg" in idx_resp.text
        assert client.head("/").status_code == 200

        fav_resp = client.get("/favicon.svg")
        assert fav_resp.status_code == 200
        assert "image/svg+xml" in fav_resp.headers.get("content-type", "")
        assert "<svg" in fav_resp.text

        rfb_resp = client.get("/vendor/novnc/core/rfb.js")
        assert rfb_resp.status_code == 200
        assert "RFB" in rfb_resp.text
        inflate_resp = client.get("/vendor/novnc/vendor/pako/lib/zlib/inflate.js")
        assert inflate_resp.status_code == 200

        # Regression: openBindOrLoginModal must read #loginProxySelect BEFORE calling closeModal()
        app_js = client.get("/app.js").text
        start_idx = app_js.index("function openBindOrLoginModal")
        submit_idx = app_js.index("#startLoginForm", start_idx)
        read_idx = app_js.index("#loginProxySelect", submit_idx)
        close_idx = app_js.index("closeModal()", submit_idx)
        assert read_idx < close_idx


def test_discover_and_import_local_clash_endpoints(tmp_store: StateStore, tmp_path: Path) -> None:
    cfg_file = tmp_path / "clash.yaml"
    cfg_file.write_text(
        "listeners:\n  - name: us-1\n    type: mixed\n    port: 7950\n    listen: 0.0.0.0\n    proxy: US-Node\n",
        encoding="utf-8",
    )
    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        disc = client.get("/api/proxies/discover-clash", headers=_headers())
        assert disc.status_code == 200
        assert "candidates" in disc.json()

        imp = client.post(
            "/api/proxies/import-local-clash",
            headers=_headers(),
            json={"path": str(cfg_file), "default_host": "127.0.0.1"},
        )
        assert imp.status_code == 200
        assert imp.json()["added_count"] == 1
        assert imp.json()["config_path"] == str(cfg_file)

        proxies = client.get("/api/proxies", headers=_headers()).json()["proxies"]
        assert any(p["port"] == 7950 and p["label"] == "us-1 (US-Node)" for p in proxies)


def test_totp_endpoint(tmp_store: StateStore) -> None:
    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        assert client.post("/api/tools/totp", json={"secret": "JBSWY3DPEHPK3PXP"}).status_code == 401

        ok_resp = client.post(
            "/api/tools/totp",
            headers=_headers(),
            json={"secret": "otpauth://totp/OpenAI:a@b.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenAI"},
        )
        assert ok_resp.status_code == 200
        data = ok_resp.json()
        assert len(data["code"]) == 6
        assert data["code"].isdigit()
        assert 1 <= data["remaining_sec"] <= 30
        assert data["label"] == "OpenAI:a@b.com"

        bad_resp = client.post(
            "/api/tools/totp",
            headers=_headers(),
            json={"secret": "bad-secret-1890!"},
        )
        assert bad_resp.status_code == 400
