"""Deterministic fingerprint identity creation and inspection helpers."""

from __future__ import annotations

import json
from typing import Any

from .models import OsFamily, utc_now_iso


def generate_pinned_identity(
    *,
    os_family: OsFamily = "windows",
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

    return {
        "schema_version": 1,
        "os": os_family,
        "window": [int(window[0]), int(window[1])],
        "canvas_noise": True,
        "fingerprint": fp,
        "created_at": utc_now_iso(),
    }


def summarize_identity(identity: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a concise non-bloated summary of identity.json for UI display."""
    if not identity:
        return None
    fp = identity.get("fingerprint") or {}
    gpu = fp.get("gpu") or {}
    screen = fp.get("screen") or {}
    nav = fp.get("navigator") or {}
    return {
        "os": identity.get("os"),
        "window": identity.get("window"),
        "canvas_noise": identity.get("canvas_noise", True),
        "created_at": identity.get("created_at"),
        "user_agent": nav.get("userAgent"),
        "webgl_vendor": gpu.get("vendor"),
        "webgl_renderer": gpu.get("renderer"),
        "screen_width": screen.get("width"),
        "screen_height": screen.get("height"),
    }
