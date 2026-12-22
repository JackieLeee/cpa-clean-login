"""Camoucat / Camoufox compatibility adapter and launch option builder."""

from __future__ import annotations

import importlib
import inspect
import os
import shutil
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse


def import_camou_module() -> tuple[Any, str]:
    """Import camoucat (preferred) or legacy camoufox package."""
    for mod_name in ("camoucat", "camoufox"):
        try:
            mod = importlib.import_module(mod_name)
            return mod, mod_name
        except ImportError:
            continue
    raise RuntimeError(
        "Neither 'camoucat' nor 'camoufox' is installed. Install camoucat[geoip] and run `camoucat fetch`."
    )


def import_camou_sync_api() -> tuple[Any, Any, str]:
    """Return (BrowserManagerClass, launch_options_fn, module_name)."""
    _, mod_name = import_camou_module()
    sync_mod = importlib.import_module(f"{mod_name}.sync_api")
    utils_mod = importlib.import_module(f"{mod_name}.utils")
    cls = getattr(sync_mod, "Camoucat", None) or getattr(sync_mod, "Camoufox", None)
    if cls is None:
        raise RuntimeError(f"Module {mod_name}.sync_api has neither Camoucat nor Camoufox")
    launch_options_fn = getattr(utils_mod, "launch_options", None)
    return cls, launch_options_fn, mod_name


def parse_proxy_for_playwright(proxy_url: str) -> dict[str, str]:
    """Parse proxy URL into Playwright proxy dictionary with localhost bypass."""
    parsed = urlparse((proxy_url or "").strip())
    if parsed.scheme not in ("http", "https", "socks5", "socks5h") or not parsed.hostname or not parsed.port:
        raise ValueError("Invalid proxy_url for Playwright")

    # Playwright/Camoufox accepts socks5:// even if CPA uses socks5h://
    pw_scheme = "socks5" if parsed.scheme == "socks5h" else parsed.scheme
    host_part = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    proxy_dict: dict[str, str] = {
        "server": f"{pw_scheme}://{host_part}:{parsed.port}",
        "bypass": "localhost,127.0.0.1",
    }
    if parsed.username is not None:
        proxy_dict["username"] = unquote(parsed.username)
    if parsed.password is not None:
        proxy_dict["password"] = unquote(parsed.password)
    return proxy_dict


def build_camoucat_launch_kwargs(
    *,
    identity: dict[str, Any],
    proxy_url: str,
    user_data_dir: Path,
    headless: bool,
    display: str | None = None,
    launch_options_fn: Any = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build launch kwargs for Camoucat/Camoufox persistent context with pinned identity."""
    window_raw = identity.get("window") or [1280, 820]
    win_w, win_h = int(window_raw[0]), int(window_raw[1])
    screen = ((identity.get("fingerprint") or {}).get("screen")) or {}
    sw = screen.get("width")
    sh = screen.get("height")
    if isinstance(sw, (int, float)) and sw >= 800:
        win_w = min(win_w, max(960, int(sw) - 60))
    if isinstance(sh, (int, float)) and sh >= 600:
        win_h = min(win_h, max(640, int(sh) - 100))
    window_tuple = (win_w, win_h)
    proxy_dict = parse_proxy_for_playwright(proxy_url)

    kwargs: dict[str, Any] = {
        "persistent_context": True,
        "user_data_dir": str(user_data_dir),
        "headless": headless,
        "fingerprint": identity["fingerprint"],
        "canvas_noise": bool(identity.get("canvas_noise", False)),
        "exclude_addons": ["UBO"],
        "enable_cache": True,
        "geoip": True,
        "proxy": proxy_dict,
        "proxy_dns": "exit",
        "window": window_tuple,
        "firefox_user_prefs": {
            "permissions.default.geo": 0,
            "network.proxy.no_proxies_on": "localhost, 127.0.0.1",
            "network.proxy.allow_hijacking_localhost": False,
        },
    }

    # Disable telemetry if supported by launch_options / NewBrowser
    kwargs["telemetry"] = False

    supports_virtual_display = False
    if launch_options_fn is not None:
        try:
            sig = inspect.signature(launch_options_fn)
            params = sig.parameters
            supports_virtual_display = "virtual_display" in params
            accepts_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
            if not accepts_var_kw:
                # Preserve persistent_context, user_data_dir, telemetry which NewBrowser consumes directly
                always_keep = {"persistent_context", "user_data_dir", "headless", "telemetry"}
                kwargs = {k: v for k, v in kwargs.items() if k in params or k in always_keep}
        except (TypeError, ValueError):
            pass

    if display and not headless:
        if supports_virtual_display and not extra_env:
            kwargs["virtual_display"] = display
        else:
            merged_env = dict(os.environ)
            merged_env["DISPLAY"] = display
            if extra_env:
                merged_env.update(extra_env)
            kwargs["env"] = merged_env

    return kwargs


def check_environment() -> dict[str, Any]:
    """Inspect system and Python dependencies needed for clean login."""
    xvfb_path = shutil.which("Xvfb")
    x11vnc_path = shutil.which("x11vnc")
    openbox_path = shutil.which("openbox")

    pkg_name = None
    pkg_ok = False
    binary_ok = False
    binary_path = None
    geoip_ok = False
    fpgen_ok = False
    playwright_ok = False
    details: list[str] = []

    try:
        import fpgen  # noqa: F401
        fpgen_ok = True
    except Exception as exc:
        details.append(f"fpgen unavailable: {exc}")

    try:
        import playwright  # noqa: F401
        playwright_ok = True
    except Exception as exc:
        details.append(f"playwright unavailable: {exc}")

    try:
        _, pkg_name = import_camou_module()
        pkg_ok = True
        pkgman = importlib.import_module(f"{pkg_name}.pkgman")
        try:
            lpath = pkgman.launch_path()
            if lpath and Path(lpath).exists():
                binary_ok = True
                binary_path = str(lpath)
        except Exception as exc:
            details.append(f"browser binary check failed: {exc}")

        try:
            try:
                from camoucore.geolocation import get_mmdb_path, load_geoip_config

                mmdb_path = get_mmdb_path(config=load_geoip_config())
                if mmdb_path and Path(mmdb_path).exists():
                    geoip_ok = True
            except Exception:
                pass

            if not geoip_ok:
                geoip_mod = importlib.import_module(f"{pkg_name}.locale")
                install_dir = getattr(pkgman, "INSTALL_DIR", None)
                if install_dir and Path(install_dir).exists():
                    mmdb_hits = list(Path(install_dir).rglob("*.mmdb"))
                    geoip_ok = len(mmdb_hits) > 0
                if not geoip_ok and hasattr(geoip_mod, "GEOIP_MMDB_PATH"):
                    geoip_ok = Path(getattr(geoip_mod, "GEOIP_MMDB_PATH")).exists()
        except Exception:
            # GeoIP may also download lazily or sit in user cache
            pass
    except Exception as exc:
        details.append(str(exc))

    return {
        "xvfb": {"ok": bool(xvfb_path), "path": xvfb_path},
        "x11vnc": {"ok": bool(x11vnc_path), "path": x11vnc_path},
        "openbox": {"ok": bool(openbox_path), "path": openbox_path},
        "camoucat": {
            "ok": pkg_ok,
            "package": pkg_name,
            "binary_ok": binary_ok,
            "binary_path": binary_path,
        },
        "fpgen": {"ok": fpgen_ok},
        "playwright": {"ok": playwright_ok},
        "geoip_db": {"ok": geoip_ok},
        "ready_for_interactive_login": all(
            [bool(xvfb_path), bool(x11vnc_path), pkg_ok, binary_ok, fpgen_ok, playwright_ok]
        ),
        "ready_for_headless_checks": all([pkg_ok, binary_ok, fpgen_ok, playwright_ok]),
        "notes": details,
    }
