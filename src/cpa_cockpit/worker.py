"""Isolated browser worker subprocess (interactive Xvfb+x11vnc login, score, identity check).

Invoked as `python -m cpa_cockpit.worker` inside its own process group.
Reads a single launch payload JSON line from stdin, then listens for control commands
(`close`, `paste_text`, `focus_page`, `navigate`) on stdin.
Automatically terminates child processes if stdin closes (parent death watchdog).
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .browser_adapter import build_camoucat_launch_kwargs, import_camou_sync_api
from .oauth_callback import is_codex_loopback_callback_url

CALLBACK_CAPTURED_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<title>CPA Cockpit - 授权回调已捕获</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, sans-serif; background: #0f172a; color: #e2e8f0;
         display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
  .card { background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 28px 34px; max-width: 460px; text-align: center; }
  h1 { font-size: 20px; margin: 0 0 10px; color: #38bdf8; }
  p { font-size: 14px; line-height: 1.6; color: #cbd5e1; margin: 0; }
</style>
</head>
<body>
  <div class="card">
    <h1>授权回调已捕获</h1>
    <p>正在把 OAuth 回调提交给 CLIProxyAPI 并同步代理配置，请查看外层网页控制台状态，完成后此窗口将自动关闭。</p>
  </div>
</body>
</html>"""


def emit_event(event: str, **payload: Any) -> None:
    """Write a single JSON-line event to stdout and flush immediately."""
    msg = {"event": event, **payload}
    sys.stdout.write(json.dumps(msg, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def is_codex_callback_url(url: str) -> bool:
    """Return True if URL is OpenAI's loopback port-1455 OAuth callback."""
    return is_codex_loopback_callback_url(url)


class _ReusableCallbackServer(ThreadingHTTPServer):
    allow_reuse_address = True


def start_local_callback_server(
    on_callback: Callable[[str], None],
    *,
    host: str = "127.0.0.1",
    port: int = 1455,
) -> tuple[ThreadingHTTPServer, threading.Thread] | None:
    """Start a minimal loopback HTTP server to capture OAuth callbacks without Playwright .route()."""
    html_bytes = CALLBACK_CAPTURED_HTML.encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            actual_port = int(self.server.server_address[1])
            host_header = (self.headers.get("Host") or "").split(",", 1)[0].strip()
            if not host_header:
                host_header = f"127.0.0.1:{actual_port}"
            full_url = f"http://{host_header}{self.path}"
            if is_codex_callback_url(full_url) or self.path.startswith("/auth/callback"):
                try:
                    on_callback(full_url)
                except Exception:
                    pass
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    try:
        srv = _ReusableCallbackServer((host, port), _Handler)
    except OSError:
        return None
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, t


def find_free_display(start: int = 100, end: int = 199) -> int:
    """Locate an unused X11 display number."""
    for num in range(start, end + 1):
        lock_file = Path(f"/tmp/.X{num}-lock")
        sock_file = Path(f"/tmp/.X11-unix/X{num}")
        if not lock_file.exists() and not sock_file.exists():
            return num
    raise RuntimeError(f"No free X display found in range :{start}..:{end}")


def find_free_loopback_port() -> int:
    """Bind an ephemeral port on 127.0.0.1 and return its port number."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_for_x_socket(display_num: int, timeout: float = 10.0) -> None:
    sock_path = Path(f"/tmp/.X11-unix/X{display_num}")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if sock_path.exists():
            return
        time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for Xvfb :{display_num} socket")


def wait_for_tcp_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"Timed out waiting for x11vnc on 127.0.0.1:{port}")


def terminate_process(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None:
        return
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=3.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=2.0)
        except Exception:
            pass


def _is_private_or_local_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def write_openbox_maximize_rc() -> Path:
    """Write a temporary Openbox rc.xml placing windows borderless at (0, 0) without stretching past spoofed screen."""
    rc_xml = """<?xml version="1.0" encoding="UTF-8"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
  <applications>
    <application class="*">
      <decor>no</decor>
      <position force="yes">
        <x>0</x>
        <y>0</y>
      </position>
    </application>
  </applications>
</openbox_config>
"""
    fd, tmp_name = tempfile.mkstemp(prefix="cpa-openbox-", suffix=".xml")
    path = Path(tmp_name)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(rc_xml)
    return path


_XWININFO_GEOM_RE = re.compile(r"\s(\d+)x(\d+)\+(-?\d+)\+(-?\d+)(?:\s|$)")


def parse_xwininfo_largest_window(
    tree_output: str,
    max_w: int,
    max_h: int,
) -> tuple[int, int, int, int] | None:
    """Parse `xwininfo -root -tree` output and return largest browser window (w, h, x, y)."""
    best: tuple[int, int, int, int] | None = None
    best_area = 0
    for line in (tree_output or "").splitlines():
        if "root window" in line.lower():
            continue
        m = _XWININFO_GEOM_RE.search(line)
        if not m:
            continue
        w, h, raw_x, raw_y = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
        if w < 300 or h < 200:
            continue
        x = max(0, min(raw_x, max_w - 1))
        y = max(0, min(raw_y, max_h - 1))
        clamped_w = min(w, max_w - x)
        clamped_h = min(h, max_h - y)
        if clamped_w < 300 or clamped_h < 200:
            continue
        area = clamped_w * clamped_h
        if area > best_area:
            best_area = area
            best = (clamped_w, clamped_h, x, y)
    return best


def detect_browser_window_geometry(
    display: str,
    max_w: int,
    max_h: int,
    timeout: float = 4.0,
) -> tuple[int, int, int, int] | None:
    """Poll `xwininfo -display <display> -root -tree` until the browser window geometry stabilizes."""
    xwininfo_bin = shutil.which("xwininfo")
    if not xwininfo_bin:
        return None
    deadline = time.monotonic() + timeout
    last_geom: tuple[int, int, int, int] | None = None
    while time.monotonic() < deadline:
        try:
            proc = subprocess.run(
                [xwininfo_bin, "-display", display, "-root", "-tree"],
                capture_output=True,
                text=True,
                timeout=1.5,
            )
            if proc.returncode == 0:
                geom = parse_xwininfo_largest_window(proc.stdout, max_w, max_h)
                if geom is not None:
                    if geom == last_geom:
                        return geom
                    last_geom = geom
        except Exception:
            pass
        time.sleep(0.15)
    return last_geom


def _run_login_mode(
    payload: dict[str, Any],
    stop_event: threading.Event,
    cmd_queue: list[dict[str, Any]],
    cmd_lock: threading.Lock,
    *,
    prewarmed: dict[str, Any] | None = None,
) -> None:
    width = int(payload.get("display_width", 1280))
    height = int(payload.get("display_height", 820))
    xvfb_w = max(width, 1920)
    xvfb_h = max(height, 1200)
    vnc_port = find_free_loopback_port()

    xvfb_bin = shutil.which("Xvfb")
    x11vnc_bin = shutil.which("x11vnc")
    openbox_bin = shutil.which("openbox")
    if not xvfb_bin or not x11vnc_bin:
        raise RuntimeError("Xvfb and x11vnc are required for interactive login on Linux")

    xvfb_proc: subprocess.Popen[bytes] | None = None
    openbox_proc: subprocess.Popen[bytes] | None = None
    vnc_proc: subprocess.Popen[bytes] | None = None
    openbox_rc: Path | None = None
    cb_server_pair: tuple[ThreadingHTTPServer, threading.Thread] | None = None

    try:
        if prewarmed is not None:
            display_num = int(prewarmed["display_num"])
            display_str = str(prewarmed["display_str"])
            xvfb_proc = prewarmed.get("xvfb_proc")
            openbox_proc = prewarmed.get("openbox_proc")
            openbox_rc = prewarmed.get("openbox_rc")
            camou_cls, launch_options_fn = prewarmed["camou_cls"], prewarmed["launch_options_fn"]
        else:
            display_num = find_free_display()
            display_str = f":{display_num}"
            xvfb_proc = subprocess.Popen(
                [xvfb_bin, display_str, "-screen", "0", f"{xvfb_w}x{xvfb_h}x24", "-nolisten", "tcp", "-ac"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_for_x_socket(display_num)

            child_env = dict(os.environ)
            child_env["DISPLAY"] = display_str

            if openbox_bin:
                openbox_rc = write_openbox_maximize_rc()
                openbox_proc = subprocess.Popen(
                    [openbox_bin, "--config-file", str(openbox_rc)],
                    env=child_env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                time.sleep(0.25)

            camou_cls, launch_options_fn, _ = import_camou_sync_api()
        child_env = dict(os.environ)
        child_env["DISPLAY"] = display_str
        user_data_dir = Path(payload["user_data_dir"])
        user_data_dir.mkdir(parents=True, exist_ok=True)

        launch_kwargs = build_camoucat_launch_kwargs(
            identity=payload["identity"],
            proxy_url=payload["proxy_url"],
            user_data_dir=user_data_dir,
            headless=False,
            display=display_str,
            launch_options_fn=launch_options_fn,
        )

        with camou_cls(**launch_kwargs) as context:
            pages_ref: list[Any] = list(context.pages)
            active_idx = 0
            callback_sent = False
            callback_lock = threading.Lock()

            last_pages_emit = 0.0

            def publish_pages(*, force: bool = False) -> None:
                nonlocal last_pages_emit
                now = time.monotonic()
                if not force and (now - last_pages_emit) < 0.35:
                    return
                last_pages_emit = now
                summary = []
                for idx, p in enumerate(pages_ref):
                    try:
                        title = p.title() or ""
                    except Exception:
                        title = ""
                    try:
                        url = p.url or ""
                    except Exception:
                        url = ""
                    summary.append({"index": idx, "title": title[:80], "url": url[:160]})
                emit_event("pages_updated", pages=summary)

            def trigger_callback(req_url: str) -> None:
                nonlocal callback_sent
                if not is_codex_callback_url(req_url):
                    return
                with callback_lock:
                    if callback_sent:
                        return
                    callback_sent = True
                emit_event("callback_captured", redirect_url=req_url)

            # Use a real loopback HTTP listener instead of Playwright route interception, which
            # globally disables Firefox HTTP cache and routes Cloudflare assets via Juggler.
            cb_server_pair = start_local_callback_server(trigger_callback, host="127.0.0.1", port=1455)
            if cb_server_pair is None:
                # Port 1455 already busy: fall back to read-only listeners (still zero .route() interception)
                context.on("request", lambda req: trigger_callback(req.url))
                context.on("requestfailed", lambda req: trigger_callback(req.url))

            def on_new_page(new_page: Any) -> None:
                nonlocal active_idx
                pages_ref.append(new_page)
                active_idx = len(pages_ref) - 1
                publish_pages()

                def on_close() -> None:
                    nonlocal active_idx
                    if new_page in pages_ref:
                        pages_ref.remove(new_page)
                    if active_idx >= len(pages_ref):
                        active_idx = max(0, len(pages_ref) - 1)
                    publish_pages()

                new_page.on("close", lambda _p: on_close())
                new_page.on("load", lambda _p: publish_pages())

            context.on("page", on_new_page)

            page = pages_ref[0] if pages_ref else context.new_page()
            if page not in pages_ref:
                pages_ref.append(page)

            page.on("load", lambda _p: publish_pages())

            geom = detect_browser_window_geometry(display_str, xvfb_w, xvfb_h, timeout=2.5)
            win_w, win_h, win_x, win_y = geom if geom else (width, height, 0, 0)

            vnc_proc = subprocess.Popen(
                [
                    x11vnc_bin,
                    "-display",
                    display_str,
                    "-localhost",
                    "-rfbport",
                    str(vnc_port),
                    "-clip",
                    f"{win_w}x{win_h}+{win_x}+{win_y}",
                    "-forever",
                    "-shared",
                    "-nopw",
                    "-quiet",
                ],
                env=child_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_for_tcp_port(vnc_port)

            publish_pages(force=True)
            emit_event("ready", display=display_str, vnc_port=vnc_port, window_size=[win_w, win_h])

            try:
                page.goto(payload["auth_url"], wait_until="domcontentloaded", timeout=60_000)
                publish_pages(force=True)
            except Exception as nav_exc:
                emit_event("error", message=f"Failed to open auth page: {nav_exc}")
                stop_event.set()

            while not stop_event.is_set():
                pending: list[dict[str, Any]] = []
                with cmd_lock:
                    if cmd_queue:
                        pending = list(cmd_queue)
                        cmd_queue.clear()

                for cmd in pending:
                    action = cmd.get("cmd")
                    if action == "close":
                        stop_event.set()
                        break
                    elif action == "paste_text":
                        text = str(cmd.get("text") or "")
                        if text and pages_ref:
                            target = pages_ref[min(active_idx, len(pages_ref) - 1)]
                            try:
                                target.bring_to_front()
                                target.keyboard.insert_text(text)
                                if cmd.get("press_enter"):
                                    target.keyboard.press("Enter")
                                emit_event("paste_ok")
                            except Exception as exc:
                                emit_event("warning", message=f"Paste failed: {exc}")
                    elif action == "focus_page":
                        idx = int(cmd.get("index", 0))
                        if 0 <= idx < len(pages_ref):
                            active_idx = idx
                            try:
                                pages_ref[idx].bring_to_front()
                            except Exception:
                                pass
                            publish_pages()
                    elif action == "navigate":
                        url = str(cmd.get("url") or "")
                        if url and pages_ref:
                            pages_ref[min(active_idx, len(pages_ref) - 1)].goto(
                                url, wait_until="domcontentloaded", timeout=60_000
                            )
                    elif action == "extract_totp_secrets":
                        request_id = str(cmd.get("request_id") or "")
                        candidates: list[str] = []
                        if pages_ref:
                            from .totp_rotation import extract_totp_candidates_from_text

                            target = pages_ref[min(active_idx, len(pages_ref) - 1)]
                            try:
                                target.bring_to_front()
                                body_text = target.evaluate(
                                    "() => (document.body && document.body.innerText) ? document.body.innerText : ''"
                                )
                                candidates.extend(extract_totp_candidates_from_text(str(body_text or "")))
                                try:
                                    html = target.content()
                                except Exception:
                                    html = ""
                                if html:
                                    extra = extract_totp_candidates_from_text(html)
                                    for item in extra:
                                        if item not in candidates:
                                            candidates.append(item)
                            except Exception as exc:
                                emit_event(
                                    "warning",
                                    message=f"TOTP extract failed: {exc}",
                                )
                        emit_event(
                            "totp_extract_result",
                            request_id=request_id,
                            candidates=candidates,
                        )
                    elif action == "continue_oauth":
                        with callback_lock:
                            callback_sent = False
                        url = str(cmd.get("url") or "")
                        if url:
                            try:
                                if not pages_ref:
                                    new_p = context.new_page()
                                    if new_p not in pages_ref:
                                        pages_ref.append(new_p)
                                    active_idx = len(pages_ref) - 1
                                target = pages_ref[min(active_idx, len(pages_ref) - 1)]
                                target.bring_to_front()
                                target.goto(url, wait_until="domcontentloaded", timeout=60_000)
                                publish_pages()
                                emit_event("continued_oauth", url=url)
                            except Exception as exc:
                                emit_event("warning", message=f"Continue OAuth failed: {exc}")

                # Pump Playwright event loop briefly so routes & page events keep firing
                if pages_ref:
                    try:
                        pages_ref[0].wait_for_timeout(150)
                    except Exception:
                        # All pages closed by user
                        break
                else:
                    time.sleep(0.15)
    finally:
        if cb_server_pair is not None:
            try:
                cb_server_pair[0].shutdown()
                cb_server_pair[0].server_close()
            except Exception:
                pass
        terminate_process(vnc_proc)
        terminate_process(openbox_proc)
        terminate_process(xvfb_proc)
        if openbox_rc is not None:
            try:
                openbox_rc.unlink(missing_ok=True)
            except OSError:
                pass


def _run_score_mode(payload: dict[str, Any], stop_event: threading.Event) -> None:
    camou_cls, launch_options_fn, _ = import_camou_sync_api()
    score_url = payload.get("score_url") or "https://ip.net.coffee/claude/"
    timeout_sec = int(payload.get("timeout_sec", 90))

    temp_dir = Path(tempfile.mkdtemp(prefix="cpa-score-"))
    try:
        launch_kwargs = build_camoucat_launch_kwargs(
            identity=payload["identity"],
            proxy_url=payload["proxy_url"],
            user_data_dir=temp_dir,
            headless=True,
            launch_options_fn=launch_options_fn,
        )
        with camou_cls(**launch_kwargs) as context:
            page = context.pages[0] if context.pages else context.new_page()
            page.goto(score_url, wait_until="domcontentloaded", timeout=60_000)

            deadline = time.monotonic() + timeout_sec
            last_text = ""
            while time.monotonic() < deadline and not stop_event.is_set():
                data = page.evaluate(
                    """() => {
                        const scoreEl = document.querySelector('#gaugeScore');
                        const ipEl = document.querySelector('#ipAddr');
                        const claudeIpEl = document.querySelector('#ipAddrClaude');
                        return {
                            scoreText: scoreEl ? scoreEl.textContent.trim() : '',
                            ipText: ipEl ? ipEl.textContent.trim() : '',
                            claudeIpText: claudeIpEl ? claudeIpEl.textContent.trim() : '',
                            bodyText: document.body ? document.body.innerText.slice(0, 800) : ''
                        };
                    }"""
                )
                score_raw = (data.get("scoreText") or "").strip()
                last_text = (data.get("bodyText") or "").strip()
                m = re.search(r"(\d+(?:\.\d+)?)", score_raw)
                if m and score_raw not in ("--", "...", ""):
                    score_val = float(m.group(1))
                    emit_event(
                        "score_result",
                        status="done",
                        score=score_val,
                        label=score_raw[:40],
                        exit_ip=(data.get("ipText") or "")[:80] or None,
                        claude_ip=(data.get("claudeIpText") or "")[:80] or None,
                        raw_summary=last_text[:400] or None,
                    )
                    return
                page.wait_for_timeout(500)

            emit_event(
                "score_result",
                status="timeout",
                error_code="page_timeout",
                error_message=f"Timed out after {timeout_sec}s waiting for score gauge",
                raw_summary=last_text[:400] or None,
            )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _run_identity_check_mode(payload: dict[str, Any], stop_event: threading.Event) -> None:
    camou_cls, launch_options_fn, _ = import_camou_sync_api()
    check_url = payload.get("identity_check_url") or "https://who.1ms.dog"
    timeout_sec = int(payload.get("timeout_sec", 60))
    identity = payload["identity"]
    expected_gpu = (identity.get("fingerprint") or {}).get("gpu") or {}

    temp_dir = Path(tempfile.mkdtemp(prefix="cpa-idcheck-"))
    try:
        launch_kwargs = build_camoucat_launch_kwargs(
            identity=identity,
            proxy_url=payload["proxy_url"],
            user_data_dir=temp_dir,
            headless=True,
            launch_options_fn=launch_options_fn,
        )
        with camou_cls(**launch_kwargs) as context:
            page = context.pages[0] if context.pages else context.new_page()
            page.goto(check_url, wait_until="domcontentloaded", timeout=45_000)

            # Give client-side checks (WebRTC / external verdict) a moment to populate
            deadline = time.monotonic() + min(timeout_sec, 25)
            verdict_text = ""
            while time.monotonic() < deadline and not stop_event.is_set():
                verdict_text = page.evaluate(
                    "() => document.body ? document.body.innerText.trim().slice(0, 1500) : ''"
                )
                if len(verdict_text) > 40 and "loading" not in verdict_text.lower():
                    break
                page.wait_for_timeout(500)

            audit = page.evaluate(
                """async () => {
                    const res = {
                        webdriver: navigator.webdriver,
                        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
                        language: navigator.language,
                        platform: navigator.platform,
                        webglVendor: null,
                        webglRenderer: null,
                        webrtcIps: [],
                    };
                    try {
                        const canvas = document.createElement('canvas');
                        const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
                        if (gl) {
                            const dbg = gl.getExtension('WEBGL_debug_renderer_info');
                            if (dbg) {
                                res.webglVendor = gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL);
                                res.webglRenderer = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
                            }
                        }
                    } catch (e) {}
                    try {
                        if (window.RTCPeerConnection) {
                            const pc = new RTCPeerConnection({ iceServers: [] });
                            pc.createDataChannel('chk');
                            const offer = await pc.createOffer();
                            await pc.setLocalDescription(offer);
                            await new Promise((resolve) => {
                                const timer = setTimeout(resolve, 1500);
                                pc.onicecandidate = (ev) => {
                                    if (!ev || !ev.candidate) {
                                        clearTimeout(timer);
                                        resolve();
                                    } else if (ev.candidate.candidate) {
                                        const parts = ev.candidate.candidate.split(' ');
                                        if (parts[4]) res.webrtcIps.push(parts[4]);
                                    }
                                };
                            });
                            pc.close();
                        }
                    } catch (e) {}
                    return res;
                }"""
            )

            webdriver_clean = audit.get("webdriver") is False
            expected_vendor = expected_gpu.get("vendor")
            expected_renderer = expected_gpu.get("renderer")
            webgl_match = True
            if expected_vendor and audit.get("webglVendor"):
                webgl_match = webgl_match and (expected_vendor == audit.get("webglVendor"))
            if expected_renderer and audit.get("webglRenderer"):
                webgl_match = webgl_match and (expected_renderer == audit.get("webglRenderer"))

            webrtc_ips = [str(ip) for ip in (audit.get("webrtcIps") or [])]
            webrtc_leak = any(_is_private_or_local_ip(ip) for ip in webrtc_ips)

            status = "pass"
            if not webdriver_clean or webrtc_leak:
                status = "fail"
            elif not webgl_match:
                status = "warn"

            emit_event(
                "identity_result",
                status=status,
                verdict_text=verdict_text[:800] or None,
                webdriver_clean=webdriver_clean,
                webgl_match=webgl_match,
                webrtc_leak=webrtc_leak,
                timezone=audit.get("timezone"),
                details={
                    "language": audit.get("language"),
                    "platform": audit.get("platform"),
                    "webgl_vendor": audit.get("webglVendor"),
                    "webgl_renderer": audit.get("webglRenderer"),
                    "expected_webgl_vendor": expected_vendor,
                    "expected_webgl_renderer": expected_renderer,
                    "webrtc_ips": webrtc_ips,
                },
            )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _run_standby_mode(
    payload: dict[str, Any],
    stop_event: threading.Event,
    cmd_queue: list[dict[str, Any]],
    cmd_lock: threading.Lock,
    launch_box: list[dict[str, Any]],
    launch_event: threading.Event,
) -> None:
    """Pre-warm Python/Camoucat/fpgen imports and an idle Xvfb+openbox display.

    No browser instance or profile is launched until `launch_login` arrives,
    guaranteeing zero cross-account fingerprint or cookie leakage.
    """
    width = int(payload.get("display_width", 1280))
    height = int(payload.get("display_height", 820))
    xvfb_w = max(width, 1920)
    xvfb_h = max(height, 1200)

    xvfb_bin = shutil.which("Xvfb")
    openbox_bin = shutil.which("openbox")
    xvfb_proc: subprocess.Popen[bytes] | None = None
    openbox_proc: subprocess.Popen[bytes] | None = None
    openbox_rc: Path | None = None
    display_num: int | None = None
    display_str = ""
    handed_off = False

    try:
        if xvfb_bin:
            display_num = find_free_display()
            display_str = f":{display_num}"
            xvfb_proc = subprocess.Popen(
                [xvfb_bin, display_str, "-screen", "0", f"{xvfb_w}x{xvfb_h}x24", "-nolisten", "tcp", "-ac"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            wait_for_x_socket(display_num)

            child_env = dict(os.environ)
            child_env["DISPLAY"] = display_str
            if openbox_bin:
                openbox_rc = write_openbox_maximize_rc()
                openbox_proc = subprocess.Popen(
                    [openbox_bin, "--config-file", str(openbox_rc)],
                    env=child_env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )

        camou_cls, launch_options_fn, _ = import_camou_sync_api()
        emit_event("standby_ready", display=display_str)

        while not stop_event.is_set() and not launch_event.is_set():
            launch_event.wait(timeout=0.2)

        if stop_event.is_set() or not launch_box:
            return

        launch_payload = launch_box.pop(0)
        if display_num is not None and xvfb_proc is not None and xvfb_proc.poll() is None:
            handed_off = True
            _run_login_mode(
                launch_payload,
                stop_event,
                cmd_queue,
                cmd_lock,
                prewarmed={
                    "display_num": display_num,
                    "display_str": display_str,
                    "xvfb_proc": xvfb_proc,
                    "openbox_proc": openbox_proc,
                    "openbox_rc": openbox_rc,
                    "camou_cls": camou_cls,
                    "launch_options_fn": launch_options_fn,
                },
            )
        else:
            _run_login_mode(launch_payload, stop_event, cmd_queue, cmd_lock)
    finally:
        if not handed_off:
            terminate_process(openbox_proc)
            terminate_process(xvfb_proc)
            if openbox_rc is not None:
                try:
                    openbox_rc.unlink(missing_ok=True)
                except OSError:
                    pass


def main() -> int:
    stop_event = threading.Event()
    launch_event = threading.Event()
    launch_box: list[dict[str, Any]] = []
    cmd_queue: list[dict[str, Any]] = []
    cmd_lock = threading.Lock()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()
        launch_event.set()

    signal.signal(signal.SIGTERM, _on_signal)
    signal.signal(signal.SIGINT, _on_signal)

    first_line = sys.stdin.readline()
    if not first_line:
        emit_event("error", message="Empty stdin payload")
        return 1

    try:
        payload = json.loads(first_line)
    except Exception as exc:
        emit_event("error", message=f"Invalid launch JSON: {exc}")
        return 1

    # Watchdog reading subsequent commands and triggering shutdown on parent EOF
    def stdin_reader() -> None:
        try:
            for line in sys.stdin:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    cmd = json.loads(stripped)
                    if cmd.get("cmd") == "launch_login":
                        launch_box.append(cmd)
                        launch_event.set()
                        continue
                    with cmd_lock:
                        cmd_queue.append(cmd)
                    if cmd.get("cmd") == "close":
                        stop_event.set()
                        launch_event.set()
                        return
                except Exception:
                    continue
        finally:
            stop_event.set()
            launch_event.set()

    reader_thread = threading.Thread(target=stdin_reader, daemon=True)
    reader_thread.start()

    mode = payload.get("mode")
    try:
        if mode == "standby":
            _run_standby_mode(payload, stop_event, cmd_queue, cmd_lock, launch_box, launch_event)
        elif mode == "login":
            _run_login_mode(payload, stop_event, cmd_queue, cmd_lock)
        elif mode == "score":
            _run_score_mode(payload, stop_event)
        elif mode == "identity_check":
            _run_identity_check_mode(payload, stop_event)
        else:
            emit_event("error", message=f"Unsupported worker mode: {mode!r}")
            return 2
        emit_event("closed")
        return 0
    except Exception as exc:
        emit_event("error", message=str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
