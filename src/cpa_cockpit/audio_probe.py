"""codex-pool-style input_audio probe for Codex credentials via CPA v8 /api-call."""

from __future__ import annotations

import base64
import io
import json
import re
import wave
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
                        "input_audio": {
                            "data": wav_b64,
                            "format": "wav",
                        },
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
    return {
        "status": verdict,
        "http_status": http_status or None,
        "message": message,
    }
