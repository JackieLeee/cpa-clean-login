"""Client and opt-in account selector for the local ChatGPT Dot bridge (chatgpt-dot-bridge)."""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from .models import ProtectionAccountRecord, ProtectionPolicy

_UI_TOKEN_RE = re.compile(
    r"""(?:const\s+UI_TOKEN\s*=\s*|uiToken\s*[:=]\s*)["']([^"']{8,256})["']"""
)


class DotBridgeError(Exception):
    """Raised when communicating with the local chatgpt-dot-bridge service fails."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _format_bridge_error(msg: str) -> str:
    text = str(msg or "").strip()
    if "fetch failed" in text.lower():
        hint = "（Dot 桥接服务访问 OpenAI/ChatGPT 上游网络不通，请为 chatgpt-dot-bridge.service 配置 HTTPS_PROXY 与 NODE_USE_ENV_PROXY=1 后重启）"
        if hint not in text:
            return f"{text}{hint}"
    return text


def _extract_error(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            err = data.get("error")
            if isinstance(err, dict):
                return _format_bridge_error(str(err.get("message") or err))
            if err:
                return _format_bridge_error(str(err))
            if data.get("message"):
                return _format_bridge_error(str(data["message"]))
    except Exception:
        pass
    txt = resp.text.strip()
    return _format_bridge_error(txt[:300] if txt else f"HTTP {resp.status_code}")


def mask_api_key(key: str | None) -> str:
    k = str(key or "").strip()
    if not k:
        return ""
    if len(k) <= 8:
        return "***"
    return f"{k[:6]}…{k[-4:]}"


class DotBridgeClient:
    """Async HTTP client wrapping chatgpt-dot-bridge loopback UI/control APIs."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:14326",
        *,
        timeout: float = 12.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = (base_url or "http://127.0.0.1:14326").strip().rstrip("/")
        self.timeout = timeout
        self._transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            timeout=self.timeout,
            transport=self._transport,
        )

    async def health(self) -> dict[str, Any]:
        try:
            async with self._client() as client:
                resp = await client.get("/health")
                if resp.status_code >= 400:
                    raise DotBridgeError(_extract_error(resp), status_code=resp.status_code)
                data = resp.json() if resp.content else {}
                return data if isinstance(data, dict) else {"ok": True}
        except DotBridgeError:
            raise
        except Exception as exc:
            raise DotBridgeError(f"无法连接 ChatGPT Dot 桥接服务 ({self.base_url}): {exc}") from exc

    async def _fetch_ui_token(self, client: httpx.AsyncClient) -> str:
        resp = await client.get("/")
        if resp.status_code >= 400:
            raise DotBridgeError(_extract_error(resp), status_code=resp.status_code)
        hdr_tok = resp.headers.get("x-ui-token")
        if hdr_tok and hdr_tok.strip():
            return hdr_tok.strip()
        match = _UI_TOKEN_RE.search(resp.text or "")
        if not match:
            raise DotBridgeError("未能从 ChatGPT Dot 控制台页面提取 UI_TOKEN")
        return match.group(1)

    async def get_state(self) -> dict[str, Any]:
        try:
            async with self._client() as client:
                token = await self._fetch_ui_token(client)
                resp = await client.get("/api/ui/state", headers={"X-Ui-Token": token})
                if resp.status_code >= 400:
                    raise DotBridgeError(_extract_error(resp), status_code=resp.status_code)
                data = resp.json() if resp.content else {}
                st = data.get("state") if isinstance(data.get("state"), dict) else {}
                upstream = data.get("upstream") if isinstance(data.get("upstream"), dict) else {}
                rate_limits = data.get("rateLimits") if isinstance(data.get("rateLimits"), dict) else None
                raw_models = st.get("models") or st.get("availableModels") or []
                models: list[str] = []
                for item in raw_models if isinstance(raw_models, list) else []:
                    mid = item if isinstance(item, str) else (
                        item.get("id") or item.get("name") or item.get("model") if isinstance(item, dict) else ""
                    )
                    text = str(mid or "").strip()
                    if text and text not in models:
                        models.append(text)
                caller_key = str(
                    st.get("callerApiKey")
                    or st.get("apiKey")
                    or st.get("accessKey")
                    or ""
                ).strip()
                if not caller_key and isinstance(st.get("accounts"), list):
                    for a in st["accounts"]:
                        if isinstance(a, dict) and a.get("enabled") is not False and a.get("key"):
                            caller_key = str(a["key"]).strip()
                            break
                return {
                    "reachable": True,
                    "state": st,
                    "upstream": upstream,
                    "rate_limits": rate_limits,
                    "models": models,
                    "api_key": caller_key,
                }
        except DotBridgeError:
            raise
        except Exception as exc:
            raise DotBridgeError(f"读取 ChatGPT Dot 状态失败: {exc}") from exc

    async def set_manual_credential(
        self,
        *,
        access_token: str,
        refresh_token: str = "",
        account_id: str = "",
    ) -> dict[str, Any]:
        """Push an active Codex OAuth token into the local Dot bridge (empty access_token disconnects)."""
        try:
            async with self._client() as client:
                token = await self._fetch_ui_token(client)
                resp = await client.post(
                    "/api/ui/auth/manual",
                    headers={"X-Ui-Token": token},
                    json={
                        "accessToken": str(access_token or "").strip(),
                        "refreshToken": str(refresh_token or "").strip(),
                        "accountId": str(account_id or "").strip(),
                    },
                )
                if resp.status_code >= 400:
                    raise DotBridgeError(_extract_error(resp), status_code=resp.status_code)
                data = resp.json() if resp.content else {}
                return data if isinstance(data, dict) else {"ok": True}
        except DotBridgeError:
            raise
        except Exception as exc:
            raise DotBridgeError(f"同步凭据到 ChatGPT Dot 失败: {exc}") from exc

    async def refresh_models(self) -> dict[str, Any]:
        try:
            async with self._client() as client:
                token = await self._fetch_ui_token(client)
                resp = await client.post("/api/ui/models/refresh", headers={"X-Ui-Token": token})
                if resp.status_code >= 400:
                    raise DotBridgeError(_extract_error(resp), status_code=resp.status_code)
                data = resp.json() if resp.content else {}
                return data if isinstance(data, dict) else {"ok": True}
        except DotBridgeError:
            raise
        except Exception as exc:
            raise DotBridgeError(f"刷新 ChatGPT Dot 模型列表失败: {exc}") from exc

    async def get_usage_history(self) -> list[dict[str, Any]]:
        """Fetch recent requests handled by chatgpt-dot-bridge (newest first)."""
        try:
            async with self._client() as client:
                token = await self._fetch_ui_token(client)
                resp = await client.get("/api/ui/usage", headers={"X-Ui-Token": token})
                if resp.status_code >= 400:
                    raise DotBridgeError(_extract_error(resp), status_code=resp.status_code)
                data = resp.json() if resp.content else {}
                raw_history = data.get("history") if isinstance(data, dict) else []
                items: list[dict[str, Any]] = []
                for item in raw_history if isinstance(raw_history, list) else []:
                    if not isinstance(item, dict):
                        continue
                    items.append(
                        {
                            "at": item.get("at"),
                            "requested_model": str(item.get("requestedModel") or item.get("model") or ""),
                            "effective_model": str(item.get("model") or item.get("requestedModel") or ""),
                            "effort": str(item.get("requestedEffort") or ""),
                            "status": str(item.get("reportedStatus") or "ok"),
                            "duration_ms": item.get("durationMs"),
                            "usage_source": str(item.get("usageSource") or "unknown"),
                            "input_tokens": int(item.get("inputTokens") or 0),
                            "cached_input_tokens": int(item.get("cachedInputTokens") or 0),
                            "output_tokens": int(item.get("outputTokens") or 0),
                            "reasoning_output_tokens": int(item.get("reasoningOutputTokens") or 0),
                            "client_tool_calls": int(item.get("clientToolCalls") or 0),
                        }
                    )
                return list(reversed(items))
        except DotBridgeError:
            raise
        except Exception as exc:
            raise DotBridgeError(f"读取 ChatGPT Dot 请求记录失败: {exc}") from exc

    async def run_test_prompt(
        self,
        *,
        model: str = "gpt-6.3-astra",
        effort: str = "low",
        prompt: str = "Reply with exactly: PONG",
    ) -> dict[str, Any]:
        """Run a live end-to-end test via chatgpt-dot-bridge's /api/ui/test-stream NDJSON endpoint."""
        test_timeout = max(self.timeout, 60.0)
        try:
            async with httpx.AsyncClient(
                base_url=self.base_url,
                timeout=test_timeout,
                transport=self._transport,
            ) as client:
                token = await self._fetch_ui_token(client)
                resp = await client.post(
                    "/api/ui/test-stream",
                    headers={"X-Ui-Token": token},
                    json={
                        "model": str(model or "gpt-6.3-astra").strip(),
                        "effort": str(effort or "low").strip(),
                        "prompt": str(prompt or "Reply with exactly: PONG").strip(),
                        "reasoningSummary": False,
                    },
                )
                if resp.status_code >= 400:
                    raise DotBridgeError(_extract_error(resp), status_code=resp.status_code)

                summary: dict[str, Any] = {}
                turn_completed: dict[str, Any] = {}
                text_parts: list[str] = []
                error_msg: str | None = None
                for raw_line in (resp.text or "").splitlines():
                    line = raw_line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    ev_type = ev.get("type")
                    if ev_type == "summary":
                        summary = ev
                    elif ev_type == "error":
                        error_msg = str(ev.get("message") or ev.get("error") or "Dot 测试失败")
                    elif ev_type == "turn_completed":
                        turn_completed = ev
                    elif ev_type == "text_delta" and ev.get("delta"):
                        text_parts.append(str(ev["delta"]))

                if error_msg:
                    return {
                        "ok": False,
                        "requested_model": model,
                        "effective_model": str(summary.get("model") or turn_completed.get("effectiveModel") or model),
                        "effort": str(summary.get("effort") or effort),
                        "service_tier": str(summary.get("serviceTier") or "default"),
                        "ttft_ms": summary.get("ttftMs"),
                        "latency_ms": summary.get("latencyMs"),
                        "output_tokens": summary.get("outputTokens"),
                        "tokens_per_sec": summary.get("tokensPerSec"),
                        "usage": summary.get("usage") or turn_completed.get("usage"),
                        "text": str(summary.get("text") or "".join(text_parts)).strip(),
                        "error": error_msg,
                    }

                has_summary = bool(summary)
                summary_ok = bool(summary.get("ok")) if has_summary else bool(turn_completed or text_parts)
                if not summary_ok and not error_msg:
                    error_msg = "Dot 测试未返回成功响应"
                return {
                    "ok": summary_ok,
                    "requested_model": model,
                    "effective_model": str(summary.get("model") or turn_completed.get("effectiveModel") or model),
                    "effort": str(summary.get("effort") or effort),
                    "service_tier": str(summary.get("serviceTier") or turn_completed.get("serviceTier") or "default"),
                    "ttft_ms": summary.get("ttftMs"),
                    "latency_ms": summary.get("latencyMs"),
                    "output_tokens": summary.get("outputTokens"),
                    "tokens_per_sec": summary.get("tokensPerSec"),
                    "usage": summary.get("usage") or turn_completed.get("usage"),
                    "text": str(summary.get("text") or "".join(text_parts)).strip(),
                    "error": error_msg,
                }
        except DotBridgeError:
            raise
        except Exception as exc:
            raise DotBridgeError(f"执行 ChatGPT Dot 连通性测试失败: {exc}") from exc


def pick_best_dot_account(
    creds: list[dict[str, Any]],
    records: dict[str, ProtectionAccountRecord],
    policy: ProtectionPolicy,
    now_ts: float,
    *,
    preferred_name: str | None = None,
) -> str | None:
    """Select the best eligible account STRICTLY among accounts with dot_enabled=True."""
    from .protection_engine import compute_account_verdict

    candidates: list[tuple[tuple[int, int, float, float], str]] = []
    for cred in creds:
        name = str(cred.get("name") or "").strip()
        if not name:
            continue
        rec = records.get(name)
        # Strict manual opt-in gate: never touch accounts without dot_enabled=True
        if rec is None or not rec.dot_enabled:
            continue
        dec = compute_account_verdict(cred, rec, policy, now_ts)
        if dec.state in ("disabled", "requires_sign_in", "true_idle", "cooldown", "quota_brake"):
            continue
        is_pref = 1 if (preferred_name and name == preferred_name) else 0
        is_fd = 1 if rec.fast_drain else 0
        fh_rem = 100.0 - float(rec.five_hour_used_pct) if rec.five_hour_used_pct is not None else 50.0
        wk_rem = 100.0 - float(rec.weekly_used_pct) if rec.weekly_used_pct is not None else 50.0
        candidates.append(((is_pref, is_fd, fh_rem, wk_rem), name))

    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]
