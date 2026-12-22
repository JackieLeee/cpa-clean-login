"""End-to-end FastAPI, CPA sync, occupancy guard, mock login flow, and WS VNC bridge tests."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore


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
                "priority": 100,
                "weight": 10,
                "id_token": {"chatgpt_account_id": "acc-existing", "plan_type": "plus"},
            }
        ]
        self.patched_calls: list[dict[str, Any]] = []
        self.oauth_sessions: dict[str, dict[str, Any]] = {}
        self._oauth_seq: int = 0
        self.log_lines: list[str] = []
        self.logs_disabled: bool = False
        self.cleared_affinity: list[tuple[str, str]] = []
        self.siwc_queries: list[tuple[str, str]] = []
        self.siwc_bind_calls: list[str] = []
        self.next_new_email: str = "newuser@example.com"

    def transport(self) -> httpx.MockTransport:
        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/v8/management/server/server-id":
                return httpx.Response(200, json={"server_id": "cpa-test-srv"})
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
                self.patched_calls.append(body)
                for c in self.credentials:
                    if c["name"] == body["name"]:
                        for k in ("proxy_url", "priority", "weight", "websockets", "excluded_models"):
                            if k in body:
                                c[k] = body[k]
                return httpx.Response(200, json={"status": "ok"})
            if path == "/v8/management/routing/model-definitions/codex":
                return httpx.Response(200, json={"models": [{"id": "gpt-6.3-astra"}, {"id": "gpt-5.9-custom"}]})
            if path == "/v8/management/observability/logs":
                if self.logs_disabled:
                    return httpx.Response(400, json={"error": "logging to file disabled"})
                return httpx.Response(
                    200,
                    json={
                        "lines": self.log_lines,
                        "latest-timestamp": 1700000100,
                        "line-count": len(self.log_lines),
                    },
                )
            if path == "/v8/management/oauth/auth-url" and request.method == "POST":
                assert "proxy_url" not in request.url.params
                body = json.loads(request.content.decode("utf-8"))
                self._oauth_seq += 1
                state = f"st-{self._oauth_seq}"
                self.oauth_sessions[state] = {
                    "proxy_url": body["proxy_url"],
                    "target_name": body.get("name"),
                    "status": "wait",
                }
                return httpx.Response(
                    200,
                    json={"status": "ok", "state": state, "url": f"https://auth.openai.com/oauth?state={state}"},
                )
            if path == "/v8/management/oauth/siwc/bind" and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                target_name = str(body.get("name") or "")
                self.siwc_bind_calls.append(target_name)
                self._oauth_seq += 1
                state = f"siwc-{self._oauth_seq}"
                self.oauth_sessions[state] = {
                    "proxy_url": "",
                    "target_name": target_name,
                    "status": "wait",
                }
                return httpx.Response(
                    200,
                    json={"status": "ok", "state": state, "url": f"https://auth.openai.com/siwc?state={state}"},
                )
            if path == "/v8/management/oauth/callback" and request.method == "POST":
                body = json.loads(request.content.decode("utf-8"))
                # Extract state from redirect_url or mark latest pending session ok
                for st, info in self.oauth_sessions.items():
                    if st in body["redirect_url"] or len(self.oauth_sessions) == 1:
                        info["status"] = "ok"
                        if not info["target_name"]:
                            em = self.next_new_email
                            acc_tag = em.split("@", 1)[0]
                            self.credentials.append(
                                {
                                    "name": f"codex-{em}.json",
                                    "provider": "codex",
                                    "auth_index": f"idx-{self._oauth_seq}",
                                    "email": em,
                                    "status": "active",
                                    "proxy_url": info["proxy_url"],
                                    "id_token": {"chatgpt_account_id": f"acc-{acc_tag}", "plan_type": "plus"},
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
            if path == "/v8/management/routing/session-affinity" and request.method == "DELETE":
                raw_q = request.url.query.decode("utf-8") if isinstance(request.url.query, bytes) else str(request.url.query)
                name = request.url.params.get("name", "")
                self.cleared_affinity.append((name, raw_q))
                return httpx.Response(200, json={"removed": 2})
            if path == "/v8/management/credentials/siwc/status" and request.method == "GET":
                raw_q = request.url.query.decode("utf-8") if isinstance(request.url.query, bytes) else str(request.url.query)
                name = request.url.params.get("name", "")
                self.siwc_queries.append((name, raw_q))
                return httpx.Response(200, json={"name": name, "status": "off"})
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
        auto_probe_enabled=False,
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
        assert final_sess["os_family"] == "macos"
        assert final_sess["result_cpa_name"] == "codex-newuser@example.com.json"
        assert final_sess["auto_check_job_id"]
        new_key = final_sess["result_account_key"]
        assert tmp_store.get_identity(new_key) is not None
        assert tmp_store.profile_dir(new_key).exists()
        # New account automatically enables websockets: true on CPA
        new_cpa_cred = next(c for c in fake_cpa.credentials if c["name"] == "codex-newuser@example.com.json")
        assert new_cpa_cred.get("websockets") is True

        import time

        # Wait for the automatically triggered identity check to finish before launching score job
        for _ in range(40):
            auto_st = client.get(f"/api/jobs/{final_sess['auto_check_job_id']}", headers=_headers()).json()["job"]
            if auto_st["status"] != "running":
                break
            time.sleep(0.05)
        assert auto_st["status"] == "done"
        assert auto_st["result"]["status"] == "pass"

        # 7. Background score and identity check jobs are serialized and complete via mock worker
        score_job = client.post(f"/api/proxies/{px1_id}/score", headers=_headers()).json()["job"]
        # Concurrent background check while score is running is rejected with 409
        busy_resp = client.post(f"/api/accounts/{new_key}/identity-check", headers=_headers())
        assert busy_resp.status_code == 409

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

        # 9. Regression: relogin on an account that already has a local AccountRecord must succeed
        #    without UnboundLocalError on `rec` / `cpa_name`.
        start_relogin = client.post(
            "/api/login/start",
            headers=_headers(),
            json={
                "mode": "relogin",
                "cpa_name": "codex-newuser@example.com.json",
                "proxy_id": px2_id,
            },
        )
        assert start_relogin.status_code == 200
        sr = start_relogin.json()["session"]
        cb_relogin = client.post(
            f"/api/login/{sr['session_id']}/callback",
            headers=_headers(),
            json={"redirect_url": f"http://localhost:1455/auth/callback?code=c3&state={sr['oauth_state']}"},
        )
        assert cb_relogin.status_code == 200
        sr_after = cb_relogin.json()["session"]
        assert sr_after["status"] == "done"
        assert sr_after["result_account_key"] == new_key
        assert "newuser@example.com" in (tmp_store.get_proxy(px2_id).bound_history or [])


def test_novnc_static_assets_and_index_served(tmp_store: StateStore) -> None:
    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        idx_resp = client.get("/")
        assert idx_resp.status_code == 200
        assert "/favicon.svg" in idx_resp.text
        assert 'id="wsPasteEnter" type="checkbox" checked' in idx_resp.text
        assert 'id="wsRotateFpBtn"' in idx_resp.text
        assert 'id="scoreBatchBtn"' in idx_resp.text
        assert 'id="pruneMissingBtn"' in idx_resp.text
        assert 'id="wsVaultSelect"' in idx_resp.text
        assert 'id="accountDrawer"' in idx_resp.text
        assert 'id="accountFilterPills"' in idx_resp.text
        assert 'id="accountSearchInput"' in idx_resp.text
        assert 'id="rowActionMenu"' in idx_resp.text
        assert 'id="statFpWarn"' in idx_resp.text
        assert "macOS（推荐）" in idx_resp.text
        assert client.head("/").status_code == 200

        fav_resp = client.get("/favicon.svg")
        assert fav_resp.status_code == 200
        assert "image/svg+xml" in fav_resp.headers.get("content-type", "")
        assert "<svg" in fav_resp.text
        assert "max-age=86400" in fav_resp.headers.get("cache-control", "")

        rfb_resp = client.get("/vendor/novnc/core/rfb.js")
        assert rfb_resp.status_code == 200
        assert "RFB" in rfb_resp.text
        assert "max-age=86400" in rfb_resp.headers.get("cache-control", "")
        inflate_resp = client.get("/vendor/novnc/vendor/pako/lib/zlib/inflate.js")
        assert inflate_resp.status_code == 200

        # Regression: gzip compression and lazy-loaded noVNC
        js_gz = client.get("/app.js", headers={"Accept-Encoding": "gzip"})
        assert js_gz.status_code == 200
        assert js_gz.headers.get("content-encoding") == "gzip"
        assert "no-cache" in js_gz.headers.get("cache-control", "")

        prot_js = client.get("/protection.js")
        assert prot_js.status_code == 200
        assert "no-cache" in prot_js.headers.get("cache-control", "")

        # Regression: openBindOrLoginModal must read #loginProxySelect BEFORE calling closeModal()
        app_js = js_gz.text
        assert "import RFB from" not in app_js
        assert "import('./vendor/novnc/core/rfb.js')" in app_js
        start_idx = app_js.index("function openBindOrLoginModal")
        submit_idx = app_js.index("#startLoginForm", start_idx)
        read_idx = app_js.index("#loginProxySelect", submit_idx)
        close_idx = app_js.index("closeModal()", submit_idx)
        assert read_idx < close_idx

        # Regression: renderProxies must not reference undefined account var `a` via isAbnormalAccount(a)
        proxies_start = app_js.index("function renderProxies()")
        proxies_end = app_js.index("function ", proxies_start + 1)
        assert "isAbnormalAccount(" not in app_js[proxies_start:proxies_end]
        assert app_js.count("isAbnormalAccount(a)") == 3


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


def test_protection_api_endpoints(tmp_store: StateStore) -> None:
    fake_cpa = FakeCPAServer()
    fake_cpa.log_lines = [
        "2026-12-19T01:10:00Z [WARN] auth=codex-existing@example.com.json Selected model is at capacity"
    ]
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
    )
    app = create_app(store=tmp_store, session_manager=manager)

    with TestClient(app) as client:
        assert client.get("/api/protection").status_code == 401

        p0 = client.get("/api/protection", headers=_headers()).json()
        assert p0["policy"]["overload_529"]["enabled"] is False

        # Enable 529 guard -> triggers immediate scan -> drops priority 100 -> 80, weight 10 -> 5
        pol = client.put(
            "/api/protection/policy",
            headers=_headers(),
            json={"overload_529": {"enabled": True}},
        )
        assert pol.status_code == 200
        snap = pol.json()
        acct_snap = snap["accounts"]["codex-existing@example.com.json"]
        assert acct_snap["hits_529_window"] == 1
        assert fake_cpa.credentials[0]["priority"] == 80
        assert fake_cpa.credentials[0]["weight"] == 5

        # Merged /api/accounts includes routing, verdict, and 529 fields
        accts = client.get("/api/accounts", headers=_headers()).json()
        row = accts["accounts"][0]
        assert row["cpa_priority"] == 80
        assert row["cpa_weight"] == 5
        assert row["hits_529_window"] == 1
        assert row["protection_state"] == "overload_529"
        assert accts["stats"]["degraded_529"] == 1

        # Manual routing adjustment + lock
        rt = client.post(
            "/api/accounts/codex-existing@example.com.json/routing",
            headers=_headers(),
            json={"priority": 120, "weight": 12, "locked": True},
        )
        assert rt.status_code == 200
        assert fake_cpa.credentials[0]["priority"] == 120
        assert fake_cpa.credentials[0]["weight"] == 12

        # Reset specific account (unlock first so reset updates CPA too)
        client.post(
            "/api/accounts/codex-existing@example.com.json/routing",
            headers=_headers(),
            json={"locked": False},
        )
        rst = client.post(
            "/api/protection/reset-529",
            headers=_headers(),
            json={"cpa_name": "codex-existing@example.com.json"},
        )
        assert rst.status_code == 200
        assert fake_cpa.credentials[0]["priority"] == 100
        assert fake_cpa.credentials[0]["weight"] == 10
        assert rst.json()["accounts"]["codex-existing@example.com.json"]["hits_529_window"] == 0


def test_in_window_chained_siwc_and_skip_and_cookie_flush(
    tmp_store: StateStore,
    fake_worker_script: Path,
    python_exe: str,
    identity_generator: Any,
) -> None:
    import time

    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
        identity_generator=identity_generator,
        worker_command=[python_exe, str(fake_worker_script)],
        auto_probe_enabled=False,
    )
    app = create_app(store=tmp_store, session_manager=manager)

    with TestClient(app) as client:
        # Enable auto_siwc_on_new
        s_res = client.put("/api/settings", headers=_headers(), json={"auto_siwc_on_new": True})
        assert s_res.status_code == 200
        assert s_res.json()["auto_siwc_on_new"] is True

        p1 = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "siwc-p1", "protocol": "http", "host": "127.0.0.1", "port": 7911},
        ).json()["proxy"]["id"]
        p2 = client.post(
            "/api/proxies",
            headers=_headers(),
            json={"label": "siwc-p2", "protocol": "http", "host": "127.0.0.1", "port": 7912},
        ).json()["proxy"]["id"]

        # 1. New login -> first callback chains SIWC inside the SAME session & browser window
        start1 = client.post("/api/login/start", headers=_headers(), json={"mode": "new", "proxy_id": p1}).json()["session"]
        sid1 = start1["session_id"]

        cb1 = client.post(
            f"/api/login/{sid1}/callback",
            headers=_headers(),
            json={"redirect_url": f"http://localhost:1455/auth/callback?code=c1&state={start1['oauth_state']}"},
        )
        assert cb1.status_code == 200
        mid1 = cb1.json()["session"]
        assert mid1["session_id"] == sid1
        assert mid1["mode"] == "siwc_bind"
        assert mid1["status"] == "awaiting_login"
        assert mid1["siwc_chained"] is True
        assert mid1["auto_check_job_id"] is None
        assert mid1["result_cpa_name"] == "codex-newuser@example.com.json"
        assert fake_cpa.siwc_bind_calls == ["codex-newuser@example.com.json"]

        # 2. Second (SIWC) callback completes session, closes browser gracefully, then promotes staging
        cb1_siwc = client.post(
            f"/api/login/{sid1}/callback",
            headers=_headers(),
            json={"redirect_url": f"http://localhost:1455/auth/callback?code=c2&state={mid1['oauth_state']}"},
        )
        assert cb1_siwc.status_code == 200
        done1 = cb1_siwc.json()["session"]
        assert done1["status"] == "done"
        assert done1["siwc_chained"] is False
        assert done1["auto_check_job_id"]
        key1 = done1["result_account_key"]
        assert (tmp_store.profile_dir(key1) / "clean_closed.marker").read_text(encoding="utf-8") == "flushed"

        for _ in range(40):
            st = client.get(f"/api/jobs/{done1['auto_check_job_id']}", headers=_headers()).json()["job"]
            if st["status"] != "running":
                break
            time.sleep(0.05)
        assert st["status"] == "done"

        # 3. Skipping chained SIWC via /cancel preserves the newly created account & flushed cookies
        fake_cpa.next_new_email = "seconduser@example.com"
        start2 = client.post("/api/login/start", headers=_headers(), json={"mode": "new", "proxy_id": p2}).json()["session"]
        sid2 = start2["session_id"]

        cb2 = client.post(
            f"/api/login/{sid2}/callback",
            headers=_headers(),
            json={"redirect_url": f"http://localhost:1455/auth/callback?code=c3&state={start2['oauth_state']}"},
        )
        assert cb2.status_code == 200
        mid2 = cb2.json()["session"]
        assert mid2["siwc_chained"] is True
        assert mid2["status"] == "awaiting_login"

        skip_res = client.post(f"/api/login/{sid2}/cancel", headers=_headers())
        assert skip_res.status_code == 200
        done2 = skip_res.json()["session"]
        assert done2["status"] == "done"
        assert done2["siwc_chained"] is False
        assert done2["siwc_status"] == "skipped"
        key2 = done2["result_account_key"]
        assert tmp_store.get_account(key2) is not None
        assert (tmp_store.profile_dir(key2) / "clean_closed.marker").read_text(encoding="utf-8") == "flushed"


def test_codex_models_and_excluded_models_endpoints(tmp_store: StateStore) -> None:
    fake_cpa = FakeCPAServer()
    manager = SessionManager(
        tmp_store,
        cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=fake_cpa.transport()),
    )
    app = create_app(store=tmp_store, session_manager=manager)

    with TestClient(app) as client:
        assert client.get("/api/models/codex").status_code == 401
        m_res = client.get("/api/models/codex", headers=_headers())
        assert m_res.status_code == 200
        models = m_res.json()["models"]
        assert "gpt-6.3-astra" in models
        assert "gpt-5.9-custom" in models

        e_res = client.post(
            "/api/accounts/codex-existing@example.com.json/excluded-models",
            headers=_headers(),
            json={"excluded_models": ["gpt-6.3-astra", "o3", "gpt-6.3-astra"]},
        )
        assert e_res.status_code == 200
        assert e_res.json()["excluded_models"] == ["gpt-6.3-astra", "o3"]
        assert fake_cpa.credentials[0]["excluded_models"] == ["gpt-6.3-astra", "o3"]

        accts = client.get("/api/accounts", headers=_headers()).json()["accounts"]
        assert accts[0]["excluded_models"] == ["gpt-6.3-astra", "o3"]
