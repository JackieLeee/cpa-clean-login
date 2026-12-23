"""Tests for Camoucat launch option builder and isolated worker callback / watchdog rules."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

from cpa_cockpit.browser_adapter import build_camoucat_launch_kwargs, parse_proxy_for_playwright
from cpa_cockpit.worker import (
    compute_virtual_screen_size,
    is_codex_callback_url,
    parse_xwininfo_largest_window,
    write_openbox_maximize_rc,
)


def test_parse_proxy_for_playwright_sets_bypass() -> None:
    pw = parse_proxy_for_playwright("socks5h://user%401:pass%231@127.0.0.1:7890")
    assert pw["server"] == "socks5://127.0.0.1:7890"
    assert pw["username"] == "user@1"
    assert pw["password"] == "pass#1"
    assert pw["bypass"] == "localhost,127.0.0.1"


def test_build_camoucat_launch_kwargs_enforces_isolation_options(tmp_path: Path) -> None:
    identity = {
        "window": [1280, 820],
        "canvas_noise": True,
        "fingerprint": {"gpu": {"vendor": "V", "renderer": "R"}},
    }
    kwargs = build_camoucat_launch_kwargs(
        identity=identity,
        proxy_url="http://127.0.0.1:7890",
        user_data_dir=tmp_path / "profile",
        headless=False,
        display=":105",
    )
    assert kwargs["persistent_context"] is True
    assert kwargs["canvas_noise"] is True
    assert kwargs["geoip"] is True
    assert kwargs["proxy_dns"] == "exit"
    assert kwargs["telemetry"] is False
    assert kwargs["firefox_user_prefs"]["permissions.default.geo"] == 0
    assert "localhost" in kwargs["firefox_user_prefs"]["network.proxy.no_proxies_on"]
    assert kwargs["env"]["DISPLAY"] == ":105"


def test_is_codex_callback_url() -> None:
    assert is_codex_callback_url("http://localhost:1455/auth/callback?code=abc&state=xyz") is True
    assert is_codex_callback_url("http://127.0.0.1:1455/auth/callback?error=access_denied") is True
    assert is_codex_callback_url("https://auth.openai.com/oauth/authorize") is False
    assert is_codex_callback_url("http://localhost:8317/auth/callback") is False


def test_write_openbox_maximize_rc() -> None:
    rc_path = write_openbox_maximize_rc()
    try:
        xml = rc_path.read_text(encoding="utf-8")
        assert "<decor>no</decor>" in xml
        assert "<maximized>yes</maximized>" not in xml
        assert '<position force="yes">' in xml
    finally:
        rc_path.unlink(missing_ok=True)


def test_compute_virtual_screen_size_caps_large_displays() -> None:
    assert compute_virtual_screen_size(3024, 1964) == (2560, 1600)
    assert compute_virtual_screen_size(1280, 820) == (1280, 820)


def test_parse_xwininfo_largest_window() -> None:
    sample = """
xwininfo: Window id: 0x1e5 (the root window) (has no name)

  Root window id: 0x1e5 (the root window) (has no name)
  Parent window id: 0x0 (none)
     7 children:
     0x400001 "Openbox": ("openbox" "Openbox")  10x10+0+0  +0+0
     0x600003 "helper": ("camoucat" "camoucat")  120x40+10+10  +10+10
     0x800003 "Welcome back - OpenAI — Camoucat": ("Navigator" "camoucat")  1024x768+0+0  +0+0
     0x800009 (has no name): ()  1x1+-1+-1  +-1+-1
"""
    geom = parse_xwininfo_largest_window(sample, 1920, 1200)
    assert geom == (1024, 768, 0, 0)
    assert parse_xwininfo_largest_window("Root window id: 0x1e5\n 0x1: () 50x50+0+0", 1920, 1200) is None


@pytest.mark.asyncio
async def test_worker_stdin_eof_watchdog_exits_cleanly() -> None:
    """Verify the real worker module exits cleanly when stdin closes (parent death watchdog)."""
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "cpa_cockpit.worker",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None
    # Unknown mode returns immediately; test malformed/empty EOF shutdown path
    proc.stdin.close()
    rc = await asyncio.wait_for(proc.wait(), timeout=5.0)
    assert rc != 0
    out = (await proc.stdout.readline()).decode("utf-8")
    ev = json.loads(out)
    assert ev["event"] == "error"
