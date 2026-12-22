"""Tests for Turnstile geometry/COOP hygiene and customizable CPA SIWC identifier."""

from __future__ import annotations

import asyncio
import sys
import types
import urllib.request
from pathlib import Path

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.browser_adapter import build_camoucat_launch_kwargs
from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.cpa_config_editor import (
    DEFAULT_SAFE_SIWC_IDENTIFIER,
    apply_cpa_siwc_identifier,
    read_local_cpa_siwc_identifier,
)
from cpa_cockpit.identity import generate_pinned_identity, is_firefox_fingerprint
from cpa_cockpit.models import AccountRecord, ProxyEntry
from cpa_cockpit.session_manager import SessionManager
from cpa_cockpit.storage import StateStore
from cpa_cockpit.worker import start_local_callback_server, write_openbox_maximize_rc


def _headers(token: str = "test-admin-token-123") -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_openbox_rc_does_not_maximize_past_spoofed_screen() -> None:
    rc_path = write_openbox_maximize_rc()
    try:
        xml = rc_path.read_text(encoding="utf-8")
        assert "<decor>no</decor>" in xml
        assert "<maximized>yes</maximized>" not in xml
        assert '<position force="yes">' in xml
    finally:
        rc_path.unlink(missing_ok=True)


def test_launch_kwargs_turnstile_hygiene_and_virtual_display(tmp_path: Path) -> None:
    identity = {
        "window": [1920, 1200],
        "fingerprint": {
            "screen": {"width": 1440, "height": 900},
            "gpu": {"vendor": "Apple Inc.", "renderer": "Apple M2"},
        },
    }

    def fake_launch_options(
        *,
        headless=False,
        fingerprint=None,
        canvas_noise=False,
        exclude_addons=None,
        enable_cache=False,
        geoip=False,
        proxy=None,
        proxy_dns=None,
        window=None,
        firefox_user_prefs=None,
        virtual_display=None,
    ):
        return {}

    kwargs = build_camoucat_launch_kwargs(
        identity=identity,
        proxy_url="http://127.0.0.1:7890",
        user_data_dir=tmp_path / "profile",
        headless=False,
        display=":101",
        launch_options_fn=fake_launch_options,
    )
    w, h = kwargs["window"]
    assert w <= 1440 and h <= 900
    assert (w, h) == (1380, 800)
    assert kwargs["canvas_noise"] is False
    assert kwargs["exclude_addons"] == ["UBO"]
    assert kwargs["enable_cache"] is True
    assert "disable_coop" not in kwargs
    assert "i_know_what_im_doing" not in kwargs
    assert kwargs["virtual_display"] == ":101"
    assert "env" not in kwargs


def test_worker_no_context_route_and_local_callback_server() -> None:
    worker_src = Path(__file__).resolve().parent.parent / "src" / "cpa_cockpit" / "worker.py"
    assert "context.route(" not in worker_src.read_text(encoding="utf-8")

    captured: list[str] = []
    pair = start_local_callback_server(captured.append, host="127.0.0.1", port=0)
    assert pair is not None
    srv, _ = pair
    try:
        port = int(srv.server_address[1])
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/auth/callback?code=c1&state=s1", timeout=3) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert "授权回调已捕获" in body
        assert len(captured) == 1
        assert "code=c1&state=s1" in captured[0]
    finally:
        srv.shutdown()
        srv.server_close()


def test_siwc_identifier_read_and_apply_modes(tmp_path: Path) -> None:
    # 1. Existing active key (default CLIProxyAPI)
    cfg1 = tmp_path / "c1.yaml"
    cfg1.write_text(
        "# top comment\n"
        'signin-with-chatgpt-identifier: "CLIProxyAPI"  # keep me\n'
        "port: 8317\n",
        encoding="utf-8",
    )
    info1 = read_local_cpa_siwc_identifier(cfg1)
    assert info1["available"] is True
    assert info1["is_default_cpa"] is True
    assert info1["effective"] == "CLIProxyAPI"

    res1 = apply_cpa_siwc_identifier(cfg1, "Codex Desktop")
    assert res1["ok"] is True
    assert res1["changed"] is True
    assert Path(res1["backup_path"]).is_file()
    text1 = cfg1.read_text(encoding="utf-8")
    assert "# top comment" in text1
    assert "# keep me" in text1
    assert yaml.safe_load(text1)["signin-with-chatgpt-identifier"] == "Codex Desktop"
    info1_after = read_local_cpa_siwc_identifier(cfg1)
    assert info1_after["is_default_cpa"] is False
    assert info1_after["effective"] == "Codex Desktop"

    # 2. Commented key gets uncommented in place
    cfg2 = tmp_path / "c2.yaml"
    cfg2.write_text('# signin-with-chatgpt-identifier: "CLIProxyAPI"\nserver:\n  port: 8317\n', encoding="utf-8")
    res2 = apply_cpa_siwc_identifier(cfg2, "OpenAI Codex")
    assert res2["ok"] is True
    text2 = cfg2.read_text(encoding="utf-8")
    assert text2.startswith('signin-with-chatgpt-identifier: "OpenAI Codex"\n')
    assert yaml.safe_load(text2)["signin-with-chatgpt-identifier"] == "OpenAI Codex"

    # 3. Missing key gets appended cleanly
    cfg3 = tmp_path / "c3.yaml"
    cfg3.write_text("server:\n  port: 8317\n", encoding="utf-8")
    assert read_local_cpa_siwc_identifier(cfg3)["is_default_cpa"] is True
    apply_cpa_siwc_identifier(cfg3, "Codex CLI")
    assert yaml.safe_load(cfg3.read_text(encoding="utf-8"))["signin-with-chatgpt-identifier"] == "Codex CLI"

    # 4. Reject invalid characters
    for bad in ("", 'Bad"Quote', "Bad'Quote", "Bad\nLine", "Bad\\Slash"):
        with pytest.raises(ValueError):
            apply_cpa_siwc_identifier(cfg3, bad)


def test_cpa_siwc_identifier_api_endpoints(tmp_store: StateStore, tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text('signin-with-chatgpt-identifier: "CLIProxyAPI"\n', encoding="utf-8")

    cfg = tmp_store.get_config()
    asyncio.run(tmp_store.save_config(cfg.model_copy(update={"cpa_config_path": str(cfg_file)})))

    app = create_app(store=tmp_store)
    with TestClient(app) as client:
        assert client.get("/api/settings/cpa-siwc-identifier").status_code == 401

        g0 = client.get("/api/settings/cpa-siwc-identifier", headers=_headers())
        assert g0.status_code == 200
        d0 = g0.json()
        assert d0["exists"] is True
        assert d0["is_default_cpa"] is True
        assert d0["recommended_default"] == DEFAULT_SAFE_SIWC_IDENTIFIER

        bad = client.put(
            "/api/settings/cpa-siwc-identifier",
            headers=_headers(),
            json={"identifier": 'evil"name'},
        )
        assert bad.status_code == 400

        put = client.put(
            "/api/settings/cpa-siwc-identifier",
            headers=_headers(),
            json={"identifier": "Codex Desktop"},
        )
        assert put.status_code == 200
        assert put.json()["identifier"] == "Codex Desktop"
        assert Path(put.json()["backup_path"]).is_file()

        g1 = client.get("/api/settings/cpa-siwc-identifier", headers=_headers()).json()
        assert g1["is_default_cpa"] is False
        assert g1["effective"] == "Codex Desktop"


def test_is_firefox_fingerprint_detects_chrome_and_allows_firefox() -> None:
    assert is_firefox_fingerprint(None) is False
    assert is_firefox_fingerprint({"fingerprint": {"client": {"browser": {"name": "Chrome"}}}}) is False
    assert is_firefox_fingerprint({"fingerprint": {"navigator": {"userAgent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"}}}) is False
    assert is_firefox_fingerprint({"fingerprint": {"navigator": {"userAgent": "Mozilla/5.0 Edg/131.0.0.0"}}}) is False
    assert is_firefox_fingerprint({"fingerprint": {"navigator": {"userAgent": "Mozilla/5.0 Version/18.0 Safari/605.1.15"}}}) is False
    assert is_firefox_fingerprint(
        {
            "fingerprint": {
                "client": {"browser": {"name": "Firefox"}},
                "navigator": {"userAgent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:135.0) Gecko/20100101 Firefox/135.0"},
            }
        }
    ) is True


def test_generate_pinned_identity_passes_firefox_browser_filter(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []
    fake_fpgen = types.ModuleType("fpgen")

    def fake_generate(**kwargs: object) -> dict[str, object]:
        calls.append(dict(kwargs))
        return {
            "client": {"browser": {"name": "Firefox"}},
            "screen": {"width": 1440, "height": 900},
            "navigator": {"userAgent": "Mozilla/5.0 Firefox/135.0"},
        }

    fake_fpgen.generate = fake_generate  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "fpgen", fake_fpgen)

    identity = generate_pinned_identity(os_family="macos", window=(1920, 1200))
    assert calls == [{"browser": "Firefox", "os": "macos"}]
    assert identity["window"] == [1380, 800]
    assert identity["canvas_noise"] is False
    assert is_firefox_fingerprint(identity) is True


def test_relogin_auto_heals_legacy_chrome_identity(
    tmp_store: StateStore,
    fake_worker_script: Path,
    python_exe: str,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v8/management/credentials":
            return httpx.Response(
                200,
                json={
                    "files": [
                        {
                            "name": "codex-legacy@example.com.json",
                            "provider": "codex",
                            "email": "legacy@example.com",
                            "proxy_url": "http://127.0.0.1:7920",
                        }
                    ]
                },
            )
        if request.url.path == "/v8/management/oauth/auth-url":
            return httpx.Response(200, json={"status": "ok", "state": "st-heal", "url": "https://auth.openai.com/oauth?state=st-heal"})
        return httpx.Response(404)

    def ff_gen(*, os_family: str = "macos", window: tuple[int, int] = (1280, 820)) -> dict[str, object]:
        return {
            "schema_version": 1,
            "os": os_family,
            "window": [window[0], window[1]],
            "canvas_noise": False,
            "fingerprint": {
                "client": {"browser": {"name": "Firefox"}},
                "navigator": {"userAgent": "Mozilla/5.0 Gecko/20100101 Firefox/135.0"},
            },
        }

    proxy = ProxyEntry(id="p-heal", label="heal-px", protocol="http", host="127.0.0.1", port=7920)
    rec = AccountRecord(account_key="codex_legacy", cpa_name="codex-legacy@example.com.json", email="legacy@example.com", proxy_id="p-heal")
    legacy_chrome_id = {
        "schema_version": 1,
        "os": "macos",
        "window": [1280, 820],
        "canvas_noise": True,
        "fingerprint": {
            "client": {"browser": {"name": "Chrome"}},
            "navigator": {"userAgent": "Mozilla/5.0 Chrome/131.0.0.0 Safari/537.36"},
        },
    }

    async def _run() -> None:
        await tmp_store.save_proxies([proxy])
        await tmp_store.save_account(rec)
        await tmp_store.save_identity(rec.account_key, legacy_chrome_id)
        manager = SessionManager(
            tmp_store,
            cpa_client_factory=lambda base_url, key: CPAClient(base_url, key, transport=httpx.MockTransport(handler)),
            identity_generator=ff_gen,
            worker_command=[python_exe, str(fake_worker_script)],
            auto_probe_enabled=False,
        )
        sess = await manager.start_login(mode="relogin", cpa_name=rec.cpa_name, proxy_id=proxy.id)
        try:
            healed = tmp_store.get_identity(rec.account_key)
            assert is_firefox_fingerprint(healed) is True
        finally:
            await manager.cancel_login(sess.session_id)

    asyncio.run(_run())
