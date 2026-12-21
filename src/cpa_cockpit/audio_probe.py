"""codex-pool-style input_audio probe for Codex credentials via CPA v8 /api-call."""

from __future__ import annotations

import base64
import io
import json
import re
import time
import wave
from datetime import datetime, timezone
from typing import Any

from .cpa_client import CPAClient
from .models import AudioProbeStatus

_AUDIO_UNAVAILABLE_RE = re.compile(
    r"(?:"
    r"audio_input_unavailable"
    r"|audio\s+input\s+is\s+not\s+available"
    r"|audio\s+input\s+is\s+not\s+supported"
    r"|unsupported\s+modality[^\n]{0,20}audio"
    r"|does\s+not\s+support\s+audio"
    r")",
    re.IGNORECASE,
)


def build_tiny_silent_wav_base64(*, duration_ms: int = 200, sample_rate: int = 16000) -> str:
    """Generate a tiny valid mono 16-bit PCM silent WAV encoded as base64."""
    frames = max(160, int(sample_rate * (duration_ms / 1000.0)))
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(b"\x00\x00" * frames)
    return base64.b64encode(buf.getvalue()).decode("ascii")


def classify_audio_probe_response(status_code: int, body_text: str) -> tuple[AudioProbeStatus, str]:
    """Classify an upstream Responses API input_audio probe result conservatively."""
    snippet = (body_text or "").strip().replace("\n", " ")[:220]
    if _AUDIO_UNAVAILABLE_RE.search(body_text or ""):
        return "unavailable", snippet or "audio_input_unavailable"
    if 200 <= status_code < 300:
        return "ok", f"HTTP {status_code} 接受 input_audio"
    if status_code == 0:
        return "error", snippet or "未获取到上游状态码"
    return "error", f"HTTP {status_code}: {snippet}" if snippet else f"HTTP {status_code}"


async def probe_credential_audio(
    cpa: CPAClient,
    cred: dict[str, Any],
    *,
    model: str = "gpt-6.3-astra",
    probe_url: str = "https://chatgpt.com/backend-api/codex/responses",
) -> dict[str, Any]:
    """Send a minimal silent input_audio probe pinned to a single credential's auth_index."""
    auth_index = str(cred.get("auth_index") or "").strip()
    if not auth_index:
        return {
            "status": "error",
            "http_status": None,
            "message": "凭证缺少 auth_index，无法发起定向音频探针",
        }

    wav_b64 = build_tiny_silent_wav_base64()
    headers: dict[str, str] = {
        "Authorization": "Bearer $TOKEN$",
        "Content-Type": "application/json",
        "Accept": "text/event-stream, application/json",
        "OpenAI-Beta": "responses=experimental",
        "originator": "codex_cli_rs",
    }
    account_id = str(cred.get("account_id") or "").strip()
    if account_id:
        headers["chatgpt-account-id"] = account_id

    payload = {
        "model": model,
        "instructions": "Reply with OK.",
        "input": [
            {
                "role": "user",
                "content": [
                    {
                        "type": "input_audio",
                        "audio_url": f"data:audio/wav;base64,{wav_b64}",
                    },
                    {"type": "input_text", "text": "ok"},
                ],
            }
        ],
        "stream": True,
        "store": False,
    }

    try:
        res = await cpa.proxy_api_call(
            auth_index=auth_index,
            method="POST",
            url=probe_url,
            header=headers,
            data=json.dumps(payload),
        )
    except Exception as exc:
        return {
            "status": "error",
            "http_status": None,
            "message": f"调用 CPA api-call 失败: {exc}",
        }

    raw_status = res.get("status_code")
    if raw_status is None:
        raw_status = res.get("status")
    try:
        http_status = int(raw_status) if raw_status is not None else 0
    except (TypeError, ValueError):
        http_status = 0

    body = res.get("body")
    body_text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False) if body is not None else ""
    verdict, message = classify_audio_probe_response(http_status, body_text)
    return {
        "status": verdict,
        "http_status": http_status or None,
        "message": message,
    }


_AUTH_INVALID_RE = re.compile(
    r"(?:"
    r"token_invalidated"
    r"|refresh_token_reused"
    r"|refresh_token_expired"
    r"|refresh token has been used"
    r"|refresh token was already used"
    r"|invalid_grant"
    r"|token_revoked"
    r"|token_expired"
    r"|requires_sign_in"
    r"|sign in again"
    r"|re-?authenticate"
    r"|authentication token has been invalidated"
    r"|account_deactivated"
    r")",
    re.IGNORECASE,
)


def _extract_window_usage(win: dict[str, Any], *, ref_now: float) -> tuple[float | None, str | None]:
    used_pct: float | None = None
    if isinstance(win.get("used_percent"), (int, float)):
        used_pct = float(win["used_percent"])
    elif isinstance(win.get("remaining_percent"), (int, float)):
        used_pct = 100.0 - float(win["remaining_percent"])
    elif isinstance(win.get("used"), (int, float)) and isinstance(win.get("limit"), (int, float)) and float(win["limit"]) > 0:
        used_pct = (float(win["used"]) / float(win["limit"])) * 100.0
    if used_pct is not None:
        used_pct = round(max(0.0, min(100.0, used_pct)), 1)

    reset_at: str | None = None
    raw_reset = win.get("reset_at")
    if isinstance(raw_reset, (int, float)) and float(raw_reset) > 1_000_000_000:
        reset_at = datetime.fromtimestamp(float(raw_reset), tz=timezone.utc).isoformat()
    elif isinstance(raw_reset, str) and raw_reset.strip():
        reset_at = raw_reset.strip()
    elif isinstance(win.get("reset_after_seconds"), (int, float)) and float(win["reset_after_seconds"]) >= 0:
        reset_at = datetime.fromtimestamp(ref_now + float(win["reset_after_seconds"]), tz=timezone.utc).isoformat()
    return used_pct, reset_at


def parse_wham_usage(body_text: str, *, now_ts: float | None = None) -> dict[str, Any] | None:
    """Parse ChatGPT wham/usage JSON into 5h and weekly usage percentages + reset timestamps.

    Returns None for non-JSON or responses that carry no rate-limit/window fields.
    """
    raw = (body_text or "").strip()
    if not raw or not raw.startswith("{"):
        return None
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None

    rl = data.get("rate_limit") if isinstance(data.get("rate_limit"), dict) else data
    if not isinstance(rl, dict):
        return None

    ref_now = time.time() if now_ts is None else float(now_ts)
    fh_pct: float | None = None
    fh_reset: str | None = None
    wk_pct: float | None = None
    wk_reset: str | None = None

    def _assign(win: Any, fallback_slot: str | None) -> None:
        nonlocal fh_pct, fh_reset, wk_pct, wk_reset
        if not isinstance(win, dict):
            return
        pct, rst = _extract_window_usage(win, ref_now=ref_now)
        if pct is None and rst is None:
            return
        slot = fallback_slot
        lws = win.get("limit_window_seconds")
        if isinstance(lws, (int, float)) and float(lws) > 0:
            slot = "5h" if float(lws) <= 86400 else "wk"
        if slot == "5h":
            if fh_pct is None and pct is not None:
                fh_pct = pct
            if fh_reset is None and rst is not None:
                fh_reset = rst
        elif slot == "wk":
            if wk_pct is None and pct is not None:
                wk_pct = pct
            if wk_reset is None and rst is not None:
                wk_reset = rst

    _assign(rl.get("primary_window"), "5h")
    _assign(rl.get("secondary_window"), "wk")
    _assign(rl.get("five_hour"), "5h")
    _assign(rl.get("weekly"), "wk")
    windows = rl.get("windows")
    if isinstance(windows, list):
        for w in windows:
            _assign(w, None)

    has_limit_flag = ("limit_reached" in rl) or ("allowed" in rl)
    if fh_pct is None and wk_pct is None and not has_limit_flag:
        return None

    return {
        "five_hour_used_pct": fh_pct,
        "five_hour_reset_at": fh_reset,
        "weekly_used_pct": wk_pct,
        "weekly_reset_at": wk_reset,
        "limit_reached": bool(rl.get("limit_reached") or rl.get("allowed") is False),
    }


def classify_auth_probe_response(status_code: int, body_text: str) -> tuple[str, str]:
    """Classify a Codex usage/auth probe result into ok / requires_sign_in / error."""
    snippet = (body_text or "").strip().replace("\n", " ")[:220]
    if status_code == 401 or _AUTH_INVALID_RE.search(body_text or ""):
        return "requires_sign_in", snippet or f"HTTP {status_code} 鉴权失效，需重新登录"
    if 200 <= status_code < 300:
        return "ok", f"HTTP {status_code} 登录态有效"
    if status_code == 0:
        return "error", snippet or "未获取到上游状态码"
    return "error", f"HTTP {status_code}: {snippet}" if snippet else f"HTTP {status_code}"


async def probe_credential_auth(
    cpa: CPAClient,
    cred: dict[str, Any],
    *,
    usage_url: str = "https://chatgpt.com/backend-api/wham/usage",
) -> dict[str, Any]:
    """Probe whether a credential's token is still valid (detects real re-login needed)."""
    auth_index = str(cred.get("auth_index") or "").strip()
    if not auth_index:
        return {
            "status": "unknown",
            "http_status": None,
            "message": "凭证缺少 auth_index",
        }
    headers: dict[str, str] = {
        "Authorization": "Bearer $TOKEN$",
        "Accept": "application/json",
        "originator": "codex_cli_rs",
    }
    account_id = str(cred.get("account_id") or "").strip()
    if account_id:
        headers["chatgpt-account-id"] = account_id
    try:
        res = await cpa.proxy_api_call(
            auth_index=auth_index,
            method="GET",
            url=usage_url,
            header=headers,
        )
    except Exception as exc:
        msg = str(exc)
        if _AUTH_INVALID_RE.search(msg):
            return {"status": "requires_sign_in", "http_status": 401, "message": msg[:220]}
        return {"status": "error", "http_status": None, "message": f"调用 CPA api-call 失败: {msg[:180]}"}

    raw_status = res.get("status_code")
    if raw_status is None:
        raw_status = res.get("status")
    try:
        http_status = int(raw_status) if raw_status is not None else 0
    except (TypeError, ValueError):
        http_status = 0

    body = res.get("body")
    body_text = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False) if body is not None else ""
    verdict, message = classify_auth_probe_response(http_status, body_text)
    out: dict[str, Any] = {
        "status": verdict,
        "http_status": http_status or None,
        "message": message,
    }
    if 200 <= http_status < 300:
        out["quota"] = parse_wham_usage(body_text)
    return out
