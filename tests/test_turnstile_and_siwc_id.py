"""Tests for Turnstile geometry/COOP hygiene and customizable CPA SIWC identifier."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from cpa_cockpit.app import create_app
from cpa_cockpit.browser_adapter import build_camoucat_launch_kwargs
from cpa_cockpit.cpa_config_editor import (
    DEFAULT_SAFE_SIWC_IDENTIFIER,
    apply_cpa_siwc_identifier,
    read_local_cpa_siwc_identifier,
)
from cpa_cockpit.storage import StateStore
from cpa_cockpit.worker import write_openbox_maximize_rc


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


def test_launch_kwargs_clamp_window_default_no_canvas_noise_and_disable_coop(tmp_path: Path) -> None:
    identity = {
        "window": [1920, 1200],
        "fingerprint": {
            "screen": {"width": 1440, "height": 900},
            "gpu": {"vendor": "Apple Inc.", "renderer": "Apple M2"},
        },
    }
    kwargs = build_camoucat_launch_kwargs(
        identity=identity,
        proxy_url="http://127.0.0.1:7890",
        user_data_dir=tmp_path / "profile",
        headless=False,
        display=":101",
    )
    w, h = kwargs["window"]
    assert w <= 1440 and h <= 900
    assert (w, h) == (1380, 800)
    assert kwargs["canvas_noise"] is False
    assert kwargs["disable_coop"] is True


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
