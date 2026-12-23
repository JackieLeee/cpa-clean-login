"""Shared pytest fixtures for CPA Cockpit tests."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from cpa_cockpit.cpa_client import CPAClient
from cpa_cockpit.models import AppConfig
from cpa_cockpit.storage import StateStore


def fake_identity_generator(*, os_family: str = "windows", window: tuple[int, int] = (1280, 820)) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "os": os_family,
        "window": [window[0], window[1]],
        "canvas_noise": True,
        "fingerprint": {
            "gpu": {"vendor": "Google Inc. (NVIDIA)", "renderer": "ANGLE (NVIDIA, RTX 3060)"},
            "navigator": {"userAgent": "Mozilla/5.0 Fake"},
            "screen": {"width": window[0], "height": window[1]},
        },
        "created_at": "2026-12-18T00:00:00+00:00",
    }


@pytest.fixture
def identity_generator():
    return fake_identity_generator


@pytest.fixture
def tmp_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StateStore:
    monkeypatch.setenv("CPA_COCKPIT_ADMIN_TOKEN", "test-admin-token-123")
    monkeypatch.setenv("CPA_BASE_URL", "http://127.0.0.1:8317")
    monkeypatch.setenv("CPA_MANAGEMENT_KEY", "test-cpa-key")
    store = StateStore(tmp_path / "data")
    cfg = store.get_config()
    assert cfg.admin_token == "test-admin-token-123"
    return store


@pytest.fixture
def fake_worker_script(tmp_path: Path) -> Path:
    script = tmp_path / "mock_worker.py"
    script.write_text(
        '''
import json, os, pathlib, socket, sys, threading, time

first = sys.stdin.readline()
payload = json.loads(first)
mode = payload.get("mode")

if mode == "score":
    sys.stdout.write(json.dumps({
        "event": "score_result",
        "status": "done",
        "score": 92.5,
        "label": "92.5",
        "exit_ip": "203.0.113.10",
        "claude_ip": "203.0.113.10",
    }) + "\\n")
    sys.stdout.flush()
    sys.exit(0)

if mode == "identity_check":
    sys.stdout.write(json.dumps({
        "event": "identity_result",
        "status": "pass",
        "verdict_text": "100% consistent",
        "webdriver_clean": True,
        "webgl_match": True,
        "webrtc_leak": False,
        "timezone": "America/Los_Angeles",
        "details": {"webrtc_ips": []},
    }) + "\\n")
    sys.stdout.flush()
    sys.exit(0)

# Login mode: start tiny TCP echo server to stand in for x11vnc
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.bind(("127.0.0.1", 0))
srv.listen(4)
port = srv.getsockname()[1]

def accept_loop():
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            break
        def echo(c):
            try:
                while True:
                    data = c.recv(4096)
                    if not data:
                        break
                    c.sendall(data)
            finally:
                c.close()
        threading.Thread(target=echo, args=(conn,), daemon=True).start()

threading.Thread(target=accept_loop, daemon=True).start()

sys.stdout.write(json.dumps({"event": "ready", "display": ":105", "vnc_port": port}) + "\\n")
sys.stdout.flush()

for line in sys.stdin:
    cmd = json.loads(line.strip() or "{}")
    if cmd.get("cmd") == "paste_text":
        sys.stdout.write(json.dumps({"event": "paste_ok", "text": cmd.get("text")}) + "\\n")
        sys.stdout.flush()
    elif cmd.get("cmd") == "extract_totp_secrets":
        sys.stdout.write(json.dumps({
            "event": "totp_extract_result",
            "request_id": cmd.get("request_id"),
            "candidates": ["GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"],
        }) + "\\n")
        sys.stdout.flush()
    elif cmd.get("cmd") == "trigger_callback":
        sys.stdout.write(json.dumps({"event": "callback_captured", "redirect_url": cmd["redirect_url"]}) + "\\n")
        sys.stdout.flush()
    elif cmd.get("cmd") == "continue_oauth":
        sys.stdout.write(json.dumps({"event": "continued_oauth", "url": cmd.get("url")}) + "\\n")
        sys.stdout.flush()
    elif cmd.get("cmd") == "close":
        udir = payload.get("user_data_dir")
        if udir:
            p = pathlib.Path(udir)
            p.mkdir(parents=True, exist_ok=True)
            (p / "clean_closed.marker").write_text("flushed", encoding="utf-8")
        break

srv.close()
sys.stdout.write(json.dumps({"event": "closed"}) + "\\n")
sys.stdout.flush()
''',
        encoding="utf-8",
    )
    return script


@pytest.fixture
def python_exe() -> str:
    return sys.executable
