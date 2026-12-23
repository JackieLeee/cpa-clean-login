"""Tests for loopback OAuth callback canonicalization (Codex vs SIWC redirect_uri)."""

from __future__ import annotations

import urllib.request
from pathlib import Path

from cpa_cockpit.oauth_callback import (
    CODEX_OAUTH_REDIRECT_BASE,
    CODEX_SIWC_REDIRECT_BASE,
    is_codex_loopback_callback_url,
    normalize_codex_oauth_redirect_url,
)
from cpa_cockpit.worker import is_codex_callback_url, start_local_callback_server


def test_is_codex_loopback_callback_url() -> None:
    assert is_codex_loopback_callback_url("http://localhost:1455/auth/callback?code=abc&state=xyz") is True
    assert is_codex_loopback_callback_url("http://127.0.0.1:1455/auth/callback?error=access_denied") is True
    assert is_codex_loopback_callback_url("https://auth.openai.com/oauth/authorize") is False
    assert is_codex_loopback_callback_url("http://localhost:8317/auth/callback") is False
    assert is_codex_loopback_callback_url("http://evil.example:1455/auth/callback?code=x") is False


def test_normalize_codex_oauth_standard_uses_localhost() -> None:
    captured = "http://127.0.0.1:1455/auth/callback?code=c1&state=s1"
    out = normalize_codex_oauth_redirect_url(captured, siwc=False)
    assert out == f"{CODEX_OAUTH_REDIRECT_BASE}?code=c1&state=s1"


def test_normalize_siwc_team_style_uses_loopback_ip() -> None:
    """SIWC registers redirect_uri on 127.0.0.1; cockpit must not submit localhost."""
    captured = "http://localhost:1455/auth/callback?code=team-code&state=st1&client_id=oaiapp_issued"
    out = normalize_codex_oauth_redirect_url(captured, siwc=True)
    assert out == (
        f"{CODEX_SIWC_REDIRECT_BASE}?code=team-code&state=st1&client_id=oaiapp_issued"
    )


def test_normalize_siwc_preserves_127_host_and_strips_fragment() -> None:
    raw = "http://127.0.0.1:1455/auth/callback?code=x&state=y#ignored"
    out = normalize_codex_oauth_redirect_url(raw, siwc=True)
    assert out == f"{CODEX_SIWC_REDIRECT_BASE}?code=x&state=y"
    assert "#" not in out


def test_normalize_rejects_non_loopback() -> None:
    assert normalize_codex_oauth_redirect_url("http://attacker.example/auth/callback?code=x", siwc=True) is None


def test_is_codex_callback_url_alias() -> None:
    assert is_codex_callback_url("http://localhost:1455/auth/callback?code=1") is True


def test_callback_server_preserves_request_host() -> None:
    worker_src = Path(__file__).resolve().parent.parent / "src" / "cpa_cockpit" / "worker.py"
    assert "localhost:{actual_port}" not in worker_src.read_text(encoding="utf-8")

    captured: list[str] = []
    pair = start_local_callback_server(captured.append, host="127.0.0.1", port=0)
    assert pair is not None
    srv, _ = pair
    try:
        port = int(srv.server_address[1])
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/auth/callback?code=c1&state=s1", timeout=3
        ) as resp:
            assert resp.status == 200
        assert len(captured) == 1
        assert captured[0].startswith("http://127.0.0.1:")
        assert "code=c1" in captured[0]
    finally:
        srv.shutdown()
        srv.server_close()