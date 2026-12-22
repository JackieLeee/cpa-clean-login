"""Client and opt-in account selector for the local ChatGPT Dot bridge (chatgpt-dot-bridge)."""

from __future__ import annotations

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


def _extract_error(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            err = data.get("error")
            if isinstance(err, dict):
                return str(err.get("message") or err)
            if err:
                return str(err)
            if data.get("message"):
                return str(data["message"])
    except Exception:
        pass
    txt = resp.text.strip()
    return txt[:300] if txt else f"HTTP {resp.status_code}"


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
        if dec.state in ("disabled", "requires_sign_in", "cooldown", "quota_brake"):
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
