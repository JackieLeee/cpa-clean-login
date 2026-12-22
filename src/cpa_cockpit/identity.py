"""Deterministic fingerprint identity creation and inspection helpers."""

from __future__ import annotations

import json
from typing import Any

from .models import OsFamily, utc_now_iso


def generate_pinned_identity(
    *,
    os_family: OsFamily = "macos",
    window: tuple[int, int] = (1280, 820),
) -> dict[str, Any]:
    """Generate a single pinned Camoucat/fpgen hardware fingerprint."""
    try:
        import fpgen
    except ImportError as exc:
        raise RuntimeError(
            "fpgen is not installed. Install camoucat[geoip] before generating identities."
        ) from exc

    fp = fpgen.generate(os=os_family)
    if not isinstance(fp, dict):
        raise RuntimeError(f"Expected fpgen.generate() dict, got {type(fp).__name__}")
    # Verify JSON serializability immediately
    json.dumps(fp)

    # Keep window strictly inside the spoofed screen dimensions to avoid Turnstile geometry mismatches
    win_w, win_h = int(window[0]), int(window[1])
    screen = fp.get("screen") or {}
    sw = screen.get("width")
    sh = screen.get("height")
    if isinstance(sw, (int, float)) and sw >= 800:
        win_w = min(win_w, max(960, int(sw) - 60))
    if isinstance(sh, (int, float)) and sh >= 600:
        win_h = min(win_h, max(640, int(sh) - 100))

    return {
        "schema_version": 1,
        "os": os_family,
        "window": [win_w, win_h],
        "canvas_noise": False,
        "fingerprint": fp,
        "created_at": utc_now_iso(),
    }


def check_os_renderer_mismatch(os_family: str | None, webgl_renderer: str | None) -> bool:
    """Detect obvious OS vs WebGL renderer mismatches (e.g. macOS + Direct3D11)."""
    os_val = (os_family or "").strip().lower()
    ren = (webgl_renderer or "").strip().lower()
    if not os_val or not ren:
        return False
    if os_val == "macos":
        return any(tok in ren for tok in ("direct3d", "d3d11", "d3d9", "geforce gtx", "rtx "))
    if os_val == "windows":
        return "apple metal" in ren or "apple m1" in ren or "apple m2" in ren or "apple m3" in ren or "apple m4" in ren
    return False


def summarize_identity(identity: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a concise non-bloated summary of identity.json for UI display."""
    if not identity:
        return None
    fp = identity.get("fingerprint") or {}
    gpu = fp.get("gpu") or {}
    screen = fp.get("screen") or {}
    nav = fp.get("navigator") or {}
    os_val = identity.get("os")
    renderer = gpu.get("renderer")
    return {
        "os": os_val,
        "window": identity.get("window"),
        "canvas_noise": identity.get("canvas_noise", False),
        "created_at": identity.get("created_at"),
        "user_agent": nav.get("userAgent"),
        "webgl_vendor": gpu.get("vendor"),
        "webgl_renderer": renderer,
        "os_renderer_mismatch": check_os_renderer_mismatch(os_val, renderer),
        "screen_width": screen.get("width"),
        "screen_height": screen.get("height"),
    }
