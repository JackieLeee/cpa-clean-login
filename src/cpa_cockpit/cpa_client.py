"""HTTP client for CLIProxyAPI (CPA) v8 Management API."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx


class CPAClientError(Exception):
    """Raised when CPA Management API returns an error or unexpected payload."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


def _extract_error_message(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict):
            msg = data.get("error") or data.get("message") or data.get("detail")
            if msg:
                return str(msg)
    except Exception:
        pass
    text = resp.text.strip()
    return text[:300] if text else f"HTTP {resp.status_code}"


def _parse_optional_int(val: Any) -> int | None:
    """Parse an optional integer value, rejecting booleans."""
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, float) and val.is_integer():
        return int(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        try:
            return int(s)
        except ValueError:
            return None
    return None


_SIGN_IN_STATUSES = {
    "reauth",
    "relogin",
    "expired",
    "unauthorized",
    "invalid_grant",
    "needs_auth",
    "sign_in_required",
    "requires_sign_in",
}

_SIGN_IN_KEYWORDS = (
    "invalid_grant",
    "refresh_token_expired",
    "refresh_token_reused",
    "refresh token has been used",
    "refresh token was already used",
    "token_invalidated",
    "token_revoked",
    "token revoked",
    "token_expired",
    "requires_sign_in",
    "sign in again",
    "re-authenticate",
    "reauthenticate",
    "authentication token has been invalidated",
    "invalidated oauth",
    "oauth token revoked",
)


def _flatten_error_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        parts = []
        for k in ("message", "error", "code", "type", "status_message", "detail"):
            v = value.get(k)
            if v:
                parts.append(_flatten_error_text(v))
        return " ".join(parts)
    if isinstance(value, list):
        return " ".join(_flatten_error_text(v) for v in value)
    return ""


def _infer_requires_sign_in(item: dict[str, Any]) -> bool:
    if bool(item.get("requires_sign_in", False)):
        return True
    status = str(item.get("status") or "").strip().lower()
    if status in _SIGN_IN_STATUSES:
        return True
    blob = " ".join(
        [
            _flatten_error_text(item.get("status_message")),
            _flatten_error_text(item.get("last_error")),
            _flatten_error_text(item.get("error")),
        ]
    ).lower()
    if any(kw in blob for kw in _SIGN_IN_KEYWORDS):
        return True
    return False


DEFAULT_CODEX_MODELS: list[str] = [
    "gpt-6.3-astra",
    "gpt-6.2",
    "gpt-6.2-codex",
    "gpt-6.1",
    "gpt-6.1-codex",
    "gpt-6.1-mini",
]


def _parse_pct_val(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    if num != num:  # NaN
        return None
    return max(0.0, min(100.0, num))


def _extract_window_quota(obj: Any) -> tuple[float | None, str | None]:
    if not isinstance(obj, dict):
        return None, None
    used = _parse_pct_val(obj.get("used_percent"))
    if used is None:
        used = _parse_pct_val(obj.get("used_pct"))
    if used is None:
        rem = _parse_pct_val(obj.get("remaining_percent"))
        if rem is None:
            rem = _parse_pct_val(obj.get("remaining_pct"))
        if rem is not None:
            used = max(0.0, min(100.0, 100.0 - rem))
    reset_at = obj.get("reset_at") or obj.get("resets_at")
    return used, (str(reset_at) if reset_at else None)


def _extract_cpa_quota_overlay(item: dict[str, Any]) -> dict[str, Any]:
    """Extract live quota exhaustion/signal hints directly from CPA v8 credential item."""
    status_msg = str(item.get("status_message") or "").strip().lower()
    is_cred_quota = status_msg == "credential_quota"
    quota_blocked = bool(item.get("quota_blocked", False)) or is_cred_quota

    five_h_used: float | None = None
    five_h_reset: str | None = None
    weekly_used: float | None = None
    weekly_reset: str | None = None
    has_signal = False

    quota_obj = item.get("quota")
    if isinstance(quota_obj, dict):
        sources: list[dict[str, Any]] = [quota_obj]
        if isinstance(quota_obj.get("signals"), dict):
            sources.append(quota_obj["signals"])
        for src in sources:
            if five_h_used is None:
                for k in ("5h", "five_hour", "primary", "primary_window"):
                    u, r = _extract_window_quota(src.get(k))
                    if u is not None:
                        five_h_used, five_h_reset = u, r
                        has_signal = True
                        break
            if weekly_used is None:
                for k in ("weekly", "7d", "secondary", "secondary_window"):
                    u, r = _extract_window_quota(src.get(k))
                    if u is not None:
                        weekly_used, weekly_reset = u, r
                        has_signal = True
                        break

    if quota_blocked and five_h_used is None:
        five_h_used = 100.0

    return {
        "quota_blocked": quota_blocked,
        "has_signal": has_signal,
        "five_hour_used_pct": five_h_used,
        "five_hour_reset_at": five_h_reset,
        "weekly_used_pct": weekly_used,
        "weekly_reset_at": weekly_reset,
    }


def _normalize_credential_item(item: dict[str, Any]) -> dict[str, Any]:
    id_token = item.get("id_token") if isinstance(item.get("id_token"), dict) else {}
    name = str(item.get("name") or item.get("id") or "").strip()
    provider = str(item.get("provider") or item.get("type") or "").strip().lower()
    email = (item.get("email") or item.get("account") or id_token.get("email") or None)
    if isinstance(email, str):
        email = email.strip() or None
    account_id = (
        item.get("account_id")
        or id_token.get("chatgpt_account_id")
        or id_token.get("account_id")
        or None
    )
    if isinstance(account_id, str):
        account_id = account_id.strip() or None
    plan_type = item.get("plan_type") or id_token.get("plan_type") or id_token.get("chatgpt_plan_type")
    proxy_url = item.get("proxy_url")
    if isinstance(proxy_url, str):
        proxy_url = proxy_url.strip() or None
    else:
        proxy_url = None
    model_states = item.get("model_states") if isinstance(item.get("model_states"), dict) else None
    return {
        "name": name,
        "id": str(item.get("id") or name),
        "auth_index": str(item.get("auth_index") or ""),
        "provider": provider,
        "email": email,
        "account_id": account_id,
        "plan_type": plan_type,
        "proxy_url": proxy_url,
        "priority": _parse_optional_int(item.get("priority")),
        "weight": _parse_optional_int(item.get("weight")),
        "websockets": item.get("websockets") if isinstance(item.get("websockets"), bool) else None,
        "disabled": bool(item.get("disabled", False)),
        "unavailable": bool(item.get("unavailable", False)),
        "request_success": _parse_optional_int(item.get("success")),
        "request_failed": _parse_optional_int(item.get("failed")),
        "recent_requests": item.get("recent_requests") if isinstance(item.get("recent_requests"), list) else [],
        "status": item.get("status"),
        "status_message": item.get("status_message"),
        "last_error": item.get("last_error"),
        "quota_blocked": bool(item.get("quota_blocked", False)),
        "cpa_quota": _extract_cpa_quota_overlay(item),
        "model_states": model_states,
        "excluded_models": [
            str(m).strip()
            for m in (item.get("excluded_models") or item.get("excluded-models") or [])
            if str(m).strip()
        ],
        "requires_sign_in": _infer_requires_sign_in(item),
        "last_refresh": item.get("last_refresh"),
        "created_at": item.get("created_at"),
        "adopted_at": item.get("adopted_at"),
        "updated_at": item.get("updated_at") or item.get("modtime"),
        "access_token_expires_at": item.get("access_token_expires_at"),
        "next_refresh_after": item.get("next_refresh_after"),
        "siwc_bind_supported": item.get("siwc_bind_supported") if isinstance(item.get("siwc_bind_supported"), bool) else None,
        "siwc_bound": item.get("siwc_bound") if isinstance(item.get("siwc_bound"), bool) else None,
        "siwc_status": item.get("siwc_status"),
        "use_siwc": item.get("use_siwc") if isinstance(item.get("use_siwc"), bool) else None,
    }


def _validate_proxy_url_nonempty(proxy_url: str) -> str:
    cleaned = (proxy_url or "").strip()
    if not cleaned:
        raise CPAClientError("Refusing OAuth without an explicit Clash proxy_url")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https", "socks5", "socks5h") or not parsed.hostname or not parsed.port:
        raise CPAClientError(f"Invalid proxy_url for CPA OAuth: scheme/host/port required")
    return cleaned


class CPAClient:
    """Async client wrapping CLIProxyAPI v8 management endpoints."""

    def __init__(
        self,
        base_url: str,
        management_key: str,
        *,
        timeout: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.strip().rstrip("/")
        self.management_key = management_key.strip()
        self.timeout = timeout
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if self.management_key:
            headers["Authorization"] = f"Bearer {self.management_key}"
        return headers

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.base_url,
            headers=self._headers(),
            timeout=self.timeout,
            transport=self._transport,
        )

    async def ping(self) -> dict[str, Any]:
        """Check CPA v8 reachability and management key validity."""
        if not self.base_url:
            raise CPAClientError("CPA base URL is not configured")
        if not self.management_key:
            raise CPAClientError("CPA management key is not configured")
        async with self._client() as client:
            resp = await client.get("/v8/management/server/server-id")
            if resp.status_code == 404:
                resp = await client.get("/v8/management/credentials")
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            data = resp.json() if resp.content else {}
            return {"ok": True, "server_id": data.get("server_id") or data.get("server-id")}

    async def get_routing_safety_config(self) -> dict[str, Any]:
        """Read non-secret routing settings from CPA v8 /config (best-effort)."""
        try:
            async with self._client() as client:
                resp = await client.get("/v8/management/config")
                if resp.status_code >= 400:
                    return {"available": False}
                data: Any = None
                try:
                    data = resp.json()
                except Exception:
                    try:
                        import yaml

                        data = yaml.safe_load(resp.text)
                    except Exception:
                        data = None
                if not isinstance(data, dict):
                    return {"available": False}
                inner_cfg = data.get("config") if isinstance(data.get("config"), dict) else {}
                routing = data.get("routing") if isinstance(data.get("routing"), dict) else inner_cfg.get("routing")
                if not isinstance(routing, dict):
                    routing = {}
                return {
                    "available": True,
                    "strategy": routing.get("strategy"),
                    "session_affinity": routing.get("session-affinity") if "session-affinity" in routing else routing.get("session_affinity"),
                    "session_affinity_ttl": routing.get("session-affinity-ttl") or routing.get("session_affinity_ttl"),
                    "session_affinity_subagents": routing.get("session-affinity-subagents") if "session-affinity-subagents" in routing else routing.get("session_affinity_subagents"),
                    "session_affinity_rebind_on": routing.get("session-affinity-rebind-on") or routing.get("session_affinity_rebind_on"),
                }
        except Exception:
            return {"available": False}

    async def list_codex_credentials(self, *, include_proxy_url: bool = True) -> list[dict[str, Any]]:
        """List Codex credentials from CPA v8, optionally hydrating proxy_url from auth files."""
        async with self._client() as client:
            resp = await client.get("/v8/management/credentials")
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            payload = resp.json()
            if isinstance(payload, list):
                raw_items = payload
            elif isinstance(payload, dict):
                raw_items = payload.get("files") or payload.get("credentials") or []
            else:
                raw_items = []

            codex_items = [
                _normalize_credential_item(item)
                for item in raw_items
                if isinstance(item, dict)
                and str(item.get("provider") or item.get("type") or "").strip().lower() == "codex"
            ]

            if include_proxy_url and codex_items:
                sem = asyncio.Semaphore(24)

                async def hydrate(entry: dict[str, Any]) -> None:
                    if (
                        entry.get("proxy_url") is not None
                        and entry.get("priority") is not None
                        and entry.get("weight") is not None
                        and entry.get("websockets") is not None
                    ) or not entry.get("name"):
                        return
                    if not entry["name"].lower().endswith(".json"):
                        return
                    async with sem:
                        try:
                            dl = await client.get(
                                "/v8/management/credentials/download",
                                params={"name": entry["name"]},
                            )
                            if dl.status_code == 200:
                                file_json = dl.json()
                                if isinstance(file_json, dict):
                                    # Extract only non-secret proxy_url, account_id, priority, weight
                                    p_url = file_json.get("proxy_url")
                                    if entry.get("proxy_url") is None and isinstance(p_url, str) and p_url.strip():
                                        entry["proxy_url"] = p_url.strip()
                                    if not entry.get("account_id") and isinstance(file_json.get("account_id"), str):
                                        entry["account_id"] = file_json["account_id"].strip() or None
                                    if entry.get("priority") is None:
                                        entry["priority"] = _parse_optional_int(file_json.get("priority"))
                                    if entry.get("weight") is None:
                                        entry["weight"] = _parse_optional_int(file_json.get("weight"))
                                    if entry.get("websockets") is None and isinstance(file_json.get("websockets"), bool):
                                        entry["websockets"] = file_json["websockets"]
                        except Exception:
                            # Best-effort hydration; keep credential visible even if download fails
                            pass

                await asyncio.gather(*(hydrate(item) for item in codex_items))

            return codex_items

    async def start_codex_oauth(
        self,
        *,
        proxy_url: str,
        target_name: str | None = None,
        verify: bool = False,
    ) -> dict[str, Any]:
        """Start Codex OAuth session with session-scoped proxy_url strictly in JSON body."""
        clean_proxy = _validate_proxy_url_nonempty(proxy_url)
        body: dict[str, Any] = {
            "provider": "codex",
            "proxy_url": clean_proxy,
        }
        if target_name:
            body["name"] = target_name
        if verify:
            body["verify"] = True

        async with self._client() as client:
            resp = await client.post("/v8/management/oauth/auth-url", json=body)
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            data = resp.json()
            if not data.get("state") or not data.get("url"):
                raise CPAClientError("CPA auth-url response missing state or url")
            return data

    async def submit_oauth_callback(
        self,
        *,
        redirect_url: str,
        provider: str = "codex",
    ) -> dict[str, Any]:
        """Submit captured localhost:1455 OAuth callback URL to CPA v8."""
        async with self._client() as client:
            resp = await client.post(
                "/v8/management/oauth/callback",
                json={"provider": provider, "redirect_url": redirect_url},
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"status": "ok"}

    async def get_oauth_status(self, state: str) -> dict[str, Any]:
        """Poll OAuth session status ('wait' | 'ok' | 'error')."""
        async with self._client() as client:
            resp = await client.get("/v8/management/oauth/status", params={"state": state})
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json()

    async def cancel_oauth_session(self, state: str) -> dict[str, Any]:
        """Cancel pending CPA OAuth session."""
        async with self._client() as client:
            resp = await client.delete("/v8/management/oauth/session", params={"state": state})
            if resp.status_code == 404:
                return {"status": "not_found"}
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"status": "cancelled"}

    async def patch_credential_fields(self, name: str, fields: dict[str, Any]) -> dict[str, Any]:
        """Patch top-level credential fields via PATCH /v8/management/credentials/fields."""
        clean_name = (name or "").strip()
        if not clean_name:
            raise CPAClientError("Credential name is required")
        if not fields:
            raise CPAClientError("At least one field must be provided")
        async with self._client() as client:
            resp = await client.patch(
                "/v8/management/credentials/fields",
                json={"name": clean_name, **fields},
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"status": "ok"}

    async def patch_credential_proxy(self, name: str, proxy_url: str) -> dict[str, Any]:
        """Sync proxy_url onto an existing CPA credential via PATCH /v8/management/credentials/fields."""
        clean_proxy = _validate_proxy_url_nonempty(proxy_url)
        return await self.patch_credential_fields(name, {"proxy_url": clean_proxy})

    async def patch_credential_websockets(self, name: str, enabled: bool = True) -> dict[str, Any]:
        """Enable or disable per-credential websockets transport flag on CPA."""
        return await self.patch_credential_fields(name, {"websockets": bool(enabled)})

    async def patch_credential_disabled(self, name: str, disabled: bool) -> dict[str, Any]:
        """Enable or disable a credential for routing via PATCH /v8/management/credentials/fields."""
        return await self.patch_credential_fields(name, {"disabled": bool(disabled)})

    async def patch_credential_routing(
        self,
        name: str,
        *,
        priority: int | None = None,
        weight: int | None = None,
    ) -> dict[str, Any]:
        """Update priority and/or weight on an existing CPA credential."""
        fields: dict[str, Any] = {}
        if priority is not None:
            fields["priority"] = int(priority)
        if weight is not None:
            w = int(weight)
            if w < 0:
                raise CPAClientError("Credential weight must be >= 0")
            fields["weight"] = w
        if not fields:
            raise CPAClientError("Either priority or weight must be provided")
        return await self.patch_credential_fields(name, fields)

    async def patch_credential_excluded_models(
        self,
        name: str,
        excluded_models: list[str],
    ) -> dict[str, Any]:
        """Update per-credential excluded_models list via PATCH /v8/management/credentials/fields."""
        clean_list: list[str] = []
        seen: set[str] = set()
        for m in excluded_models or []:
            cm = str(m).strip()
            if cm and cm not in seen:
                seen.add(cm)
                clean_list.append(cm)
        return await self.patch_credential_fields(name, {"excluded_models": clean_list})

    async def list_codex_models(self) -> list[str]:
        """Fetch Codex model IDs from CPA v8 runtime definitions merged with curated defaults."""
        discovered: list[str] = []
        try:
            async with self._client() as client:
                resp = await client.get("/v8/management/routing/model-definitions/codex")
                if resp.status_code < 400 and resp.content:
                    data = resp.json()
                    raw_items: list[Any] = []
                    if isinstance(data, list):
                        raw_items = data
                    elif isinstance(data, dict):
                        for key in ("models", "definitions", "data", "items"):
                            val = data.get(key)
                            if isinstance(val, list):
                                raw_items = val
                                break
                    for item in raw_items:
                        if isinstance(item, str) and item.strip():
                            discovered.append(item.strip())
                        elif isinstance(item, dict):
                            mid = str(item.get("id") or item.get("name") or item.get("model") or "").strip()
                            if mid:
                                discovered.append(mid)
        except Exception:
            pass

        merged: list[str] = []
        seen: set[str] = set()
        for m in [*discovered, *DEFAULT_CODEX_MODELS]:
            if m and m not in seen:
                seen.add(m)
                merged.append(m)
        return merged

    async def fetch_observability_logs(
        self,
        *,
        after: int | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """Fetch CPA observability logs, handling disabled file logging gracefully."""
        params: dict[str, Any] = {}
        if after is not None:
            params["after"] = int(after)
        if limit is not None:
            params["limit"] = int(limit)
        async with self._client() as client:
            resp = await client.get("/v8/management/observability/logs", params=params)
            if resp.status_code == 400:
                msg = _extract_error_message(resp)
                if "logging to file disabled" in msg.lower():
                    return {
                        "lines": [],
                        "latest_timestamp": after,
                        "line_count": 0,
                        "disabled": True,
                        "error": msg,
                    }
                raise CPAClientError(msg, status_code=resp.status_code)
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            data = resp.json() if resp.content else {}
            raw_lines = data.get("lines") if isinstance(data, dict) else []
            lines = [str(line) for line in raw_lines] if isinstance(raw_lines, list) else []
            latest_ts = _parse_optional_int(
                data.get("latest-timestamp") if isinstance(data, dict) else None
            )
            if latest_ts is None and isinstance(data, dict):
                latest_ts = _parse_optional_int(data.get("latest_timestamp"))
            line_count = _parse_optional_int(
                data.get("line-count") if isinstance(data, dict) else None
            )
            if line_count is None and isinstance(data, dict):
                line_count = _parse_optional_int(data.get("line_count"))
            return {
                "lines": lines,
                "latest_timestamp": latest_ts,
                "line_count": line_count if line_count is not None else len(lines),
                "disabled": False,
                "error": None,
            }

    async def download_credential_raw(self, name: str) -> dict[str, Any]:
        """Download full credential JSON in-memory (caller MUST never log or expose tokens)."""
        clean_name = (name or "").strip()
        if not clean_name:
            raise CPAClientError("Credential name is required")
        async with self._client() as client:
            resp = await client.get(
                "/v8/management/credentials/download",
                params={"name": clean_name},
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            data = resp.json() if resp.content else {}
            if not isinstance(data, dict):
                raise CPAClientError("Unexpected credential payload")
            return data

    async def upload_codex_credential(self, name: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Upload a Codex credential JSON to CPA v8 (falling back to v0 auth-files on 404/405)."""
        clean_name = (name or "").strip()
        if not clean_name or not clean_name.lower().endswith(".json") or "/" in clean_name or "\\" in clean_name:
            raise CPAClientError("Credential name must be a safe .json filename")
        async with self._client() as client:
            resp = await client.post(
                "/v8/management/credentials",
                params={"name": clean_name},
                json=payload,
            )
            if resp.status_code in (404, 405):
                resp = await client.post(
                    "/v0/management/auth-files",
                    params={"name": clean_name},
                    json=payload,
                )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"ok": True, "name": clean_name}

    async def clear_session_affinity(self, name: str) -> dict[str, Any]:
        """Clear sticky session-affinity bindings for a credential (URL-encodes `+` safely)."""
        clean_name = (name or "").strip()
        if not clean_name:
            raise CPAClientError("Credential name is required")
        async with self._client() as client:
            resp = await client.delete(
                "/v8/management/routing/session-affinity",
                params={"name": clean_name},
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"removed": 0}

    async def get_siwc_status(self, name: str) -> dict[str, Any]:
        """Read SIWC partition status for a Codex credential (URL-encodes `+` safely)."""
        clean_name = (name or "").strip()
        if not clean_name:
            raise CPAClientError("Credential name is required")
        async with self._client() as client:
            resp = await client.get(
                "/v8/management/credentials/siwc/status",
                params={"name": clean_name},
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"status": "unknown"}

    async def start_siwc_bind(self, *, name: str) -> dict[str, Any]:
        """Start Sign in with ChatGPT (SIWC) bind flow for an existing Codex credential."""
        clean_name = (name or "").strip()
        if not clean_name:
            raise CPAClientError("Credential name is required for SIWC bind")
        async with self._client() as client:
            resp = await client.post(
                "/v8/management/oauth/siwc/bind",
                json={"name": clean_name},
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            data = resp.json() if resp.content else {}
            if not data.get("state") or not data.get("url"):
                raise CPAClientError("CPA SIWC bind response missing state or url")
            return data

    async def proxy_api_call(
        self,
        *,
        auth_index: str,
        method: str,
        url: str,
        header: dict[str, str] | None = None,
        data: str | None = None,
    ) -> dict[str, Any]:
        """Make a credential-pinned outbound HTTP call through CPA v8 /api-call."""
        body: dict[str, Any] = {
            "auth_index": auth_index,
            "method": method.upper(),
            "url": url,
        }
        if header:
            body["header"] = header
        if data is not None:
            body["data"] = data
        async with self._client() as client:
            primary_path = getattr(self, "_api_call_path", "/v8/management/api-call")
            resp = await client.post(primary_path, json=body)
            if resp.status_code == 404 and primary_path == "/v8/management/api-call":
                # Some CLIProxyAPI v8.1.x builds only expose /v0/management/api-call
                fallback_path = "/v0/management/api-call"
                fb_resp = await client.post(fallback_path, json=body)
                if fb_resp.status_code != 404:
                    self._api_call_path = fallback_path
                    resp = fb_resp
            if resp.status_code >= 400:
                msg = _extract_error_message(resp)
                raise CPAClientError(f"{msg} ({primary_path})", status_code=resp.status_code)
            return resp.json() if resp.content else {}

    async def get_observability_usage(self) -> dict[str, Any] | None:
        """Best-effort fetch of CPA v8 observability usage details (never raises)."""
        try:
            async with httpx.AsyncClient(
                base_url=self.base_url,
                headers=self._headers(),
                timeout=min(self.timeout, 5.0),
                transport=self._transport,
            ) as client:
                for path in ("/v8/management/observability/usage", "/v0/management/usage"):
                    resp = await client.get(path)
                    if resp.status_code == 404:
                        continue
                    if resp.status_code >= 400:
                        return None
                    data = resp.json() if resp.content else None
                    return data if isinstance(data, dict) else None
                return None
        except Exception:
            return None

    async def get_candy_eval_state(self) -> dict[str, Any]:
        """Fetch cpa-codex-candy-eval plugin state over CPA v8 management API."""
        async with self._client() as client:
            resp = await client.get("/v8/management/plugins/cpa-codex-candy-eval/state")
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"credentials": []}

    async def run_candy_eval(
        self,
        *,
        model: str,
        effort: str,
        runs: int,
        credential_ids: list[str],
    ) -> dict[str, Any]:
        """Trigger cpa-codex-candy-eval candy runs over CPA v8 management API."""
        return await self.candy_eval_request(
            "POST",
            "/candy/run",
            payload={
                "model": model,
                "effort": effort,
                "runs": runs,
                "credential_ids": credential_ids,
            },
        )

    async def candy_eval_request(
        self,
        method: str,
        subpath: str,
        *,
        params: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Call any cpa-codex-candy-eval plugin endpoint over CPA v8 management API."""
        clean_sub = subpath if subpath.startswith("/") else f"/{subpath}"
        url = f"/v8/management/plugins/cpa-codex-candy-eval{clean_sub}"
        async with self._client() as client:
            resp = await client.request(
                method.upper(),
                url,
                params=params,
                json=payload,
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {}


def _parse_usage_ts(value: Any) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        num = float(value)
        return num / 1000.0 if num > 1e12 else num
    text = str(value).strip()
    if not text:
        return None
    try:
        num = float(text)
        return num / 1000.0 if num > 1e12 else num
    except ValueError:
        pass
    try:
        norm = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _short_session_label(raw_id: str, has_explicit: bool) -> str:
    s = raw_id.strip()
    if not s:
        return "未知来源"
    if has_explicit:
        return f"#{s[:8]}…{s[-4:]}" if len(s) > 16 else f"#{s}"
    return s[:22] + "…" if len(s) > 24 else s


def extract_live_work_by_account(
    creds: list[dict[str, Any]],
    usage_payload: dict[str, Any] | None,
    prev_activity_state: dict[str, dict[str, Any]],
    now_ts: float,
    *,
    active_window_sec: float = 180.0,
    session_retention_sec: float = 3600.0,
    max_sessions_per_account: int = 12,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Aggregate live working status and active session/source list per CPA credential."""
    auth_index_to_name: dict[str, str] = {}
    recent_by_name: dict[str, int] = {}
    delta_recent_by_name: dict[str, bool] = {}

    for cred in creds:
        name = str(cred.get("name") or "")
        if not name:
            continue
        ai = str(cred.get("auth_index") or "").strip()
        if ai:
            auth_index_to_name[ai] = name

        # Track request counter deltas for live activity fallback
        succ = cred.get("request_success")
        fail = cred.get("request_failed")
        total = None
        if isinstance(succ, int) or isinstance(fail, int):
            total = int(succ or 0) + int(fail or 0)
        prev = prev_activity_state.get(name)
        if total is not None:
            if prev is None:
                prev_activity_state[name] = {"last_total": total, "last_delta_ts": 0.0}
            else:
                prev_total = int(prev.get("last_total") or 0)
                if total > prev_total:
                    prev["last_total"] = total
                    prev["last_delta_ts"] = now_ts
                elif total < prev_total:
                    prev["last_total"] = total
            last_delta_ts = float(prev_activity_state[name].get("last_delta_ts") or 0.0)
            delta_recent_by_name[name] = last_delta_ts > 0 and (now_ts - last_delta_ts) <= active_window_sec
        else:
            delta_recent_by_name[name] = False

        # Latest 10-minute bucket from CPA credential metadata
        rr = cred.get("recent_requests")
        recent_count = 0
        if isinstance(rr, list) and rr:
            last_bucket = rr[-1]
            if isinstance(last_bucket, dict):
                recent_count = int(last_bucket.get("success") or 0) + int(last_bucket.get("failed") or 0)
        recent_by_name[name] = recent_count

    usage_available = isinstance(usage_payload, dict)
    sessions_grouped: dict[str, dict[tuple[str, str], dict[str, Any]]] = {}

    if usage_available and usage_payload is not None:
        root = usage_payload.get("usage") if isinstance(usage_payload.get("usage"), dict) else usage_payload
        apis = root.get("apis") if isinstance(root.get("apis"), dict) else {}
        for api_data in apis.values():
            if not isinstance(api_data, dict):
                continue
            models = api_data.get("models") if isinstance(api_data.get("models"), dict) else {}
            for model_name, model_data in models.items():
                if not isinstance(model_data, dict):
                    continue
                details = model_data.get("details")
                if not isinstance(details, list):
                    continue
                for entry in details:
                    if not isinstance(entry, dict):
                        continue
                    ai = str(entry.get("auth_index") or "").strip()
                    cpa_name = auth_index_to_name.get(ai)
                    if not cpa_name:
                        continue
                    ts = _parse_usage_ts(entry.get("timestamp"))
                    if ts is None or (now_ts - ts) > session_retention_sec:
                        continue
                    explicit_sid = str(
                        entry.get("session_id")
                        or entry.get("conversation_id")
                        or entry.get("prompt_cache_key")
                        or ""
                    ).strip()
                    raw_src = str(entry.get("source") or entry.get("api_key") or "未知客户端").strip()
                    sid = explicit_sid or raw_src
                    has_explicit = bool(explicit_sid)
                    m_name = str(entry.get("model") or model_name or "unknown").strip()

                    acct_map = sessions_grouped.setdefault(cpa_name, {})
                    key = (sid, m_name)
                    slot = acct_map.get(key)
                    tokens_obj = entry.get("tokens") if isinstance(entry.get("tokens"), dict) else {}
                    req_tokens = int(tokens_obj.get("total_tokens") or 0)
                    if req_tokens == 0:
                        req_tokens = int(tokens_obj.get("input_tokens") or 0) + int(tokens_obj.get("output_tokens") or 0)
                    is_failed = bool(entry.get("failed", False))
                    if slot is None:
                        acct_map[key] = {
                            "session_id": sid,
                            "label": _short_session_label(sid, has_explicit),
                            "has_explicit_session_id": has_explicit,
                            "model": m_name,
                            "requests": 1,
                            "failed": 1 if is_failed else 0,
                            "tokens": req_tokens,
                            "last_seen_ts": ts,
                        }
                    else:
                        slot["requests"] += 1
                        if is_failed:
                            slot["failed"] += 1
                        slot["tokens"] += req_tokens
                        if ts > slot["last_seen_ts"]:
                            slot["last_seen_ts"] = ts

    per_account: dict[str, dict[str, Any]] = {}
    working_accounts = 0
    total_active_sessions = 0
    any_explicit_session = False

    for cred in creds:
        name = str(cred.get("name") or "")
        if not name:
            continue
        raw_sessions = list((sessions_grouped.get(name) or {}).values())
        raw_sessions.sort(key=lambda s: -float(s["last_seen_ts"]))
        formatted_sessions: list[dict[str, Any]] = []
        active_sess_count = 0
        for s in raw_sessions[:max_sessions_per_account]:
            secs_ago = max(0, int(round(now_ts - float(s["last_seen_ts"]))))
            is_active = secs_ago <= int(active_window_sec)
            if is_active:
                active_sess_count += 1
            if s["has_explicit_session_id"]:
                any_explicit_session = True
            formatted_sessions.append(
                {
                    "session_id": s["session_id"],
                    "label": s["label"],
                    "has_explicit_session_id": s["has_explicit_session_id"],
                    "model": s["model"],
                    "requests": s["requests"],
                    "failed": s["failed"],
                    "tokens": s["tokens"],
                    "last_seen_at": datetime.fromtimestamp(float(s["last_seen_ts"]), tz=timezone.utc).isoformat(),
                    "seconds_ago": secs_ago,
                    "is_active": is_active,
                }
            )
        recent_10m = recent_by_name.get(name, 0)
        is_live = active_sess_count > 0 or delta_recent_by_name.get(name, False)
        is_working = is_live or recent_10m > 0
        work_state = "live" if is_live else ("recent" if recent_10m > 0 else "idle")
        if is_working:
            working_accounts += 1
        total_active_sessions += active_sess_count
        per_account[name] = {
            "is_working": is_working,
            "work_state": work_state,
            "active_sessions": active_sess_count,
            "recent_10m_requests": recent_10m,
            "active_model": formatted_sessions[0]["model"] if formatted_sessions else None,
            "last_seen_seconds_ago": formatted_sessions[0]["seconds_ago"] if formatted_sessions else None,
            "sessions": formatted_sessions,
        }

    summary = {
        "working_accounts": working_accounts,
        "active_sessions": total_active_sessions,
        "usage_api_available": usage_available,
        "has_explicit_session_ids": any_explicit_session,
    }
    return per_account, summary


_RECONCILE_SNAPSHOT_KEYS = (
    "name",
    "proxy_url",
    "last_refresh",
    "updated_at",
    "access_token_expires_at",
    "requires_sign_in",
)


def slim_credentials_for_reconcile(creds: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop token-heavy CPA fields; keep only what diff_new_credential needs."""
    slim: list[dict[str, Any]] = []
    for item in creds:
        name = item.get("name")
        if not name:
            continue
        slim.append({k: item.get(k) for k in _RECONCILE_SNAPSHOT_KEYS})
    return slim


def hydrate_matched_credential(
    matched: dict[str, Any] | None,
    full_creds: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """Reattach identity fields (email, account_id, etc.) dropped from slim diff inputs."""
    if not matched:
        return None
    name = matched.get("name")
    if not name:
        return matched
    for item in full_creds:
        if item.get("name") == name:
            return item
    return matched


def diff_new_credential(
    before: list[dict[str, Any]],
    after: list[dict[str, Any]],
    *,
    expected_proxy_url: str | None = None,
) -> dict[str, Any] | None:
    """Identify the newly created or updated Codex credential after OAuth completion."""
    before_by_name = {c["name"]: c for c in before if c.get("name")}
    added = [c for c in after if c.get("name") and c["name"] not in before_by_name]
    if len(added) == 1:
        return added[0]
    if len(added) > 1 and expected_proxy_url:
        matched = [c for c in added if c.get("proxy_url") == expected_proxy_url]
        if len(matched) == 1:
            return matched[0]
    if added:
        return added[-1]

    # Existing credential refreshed or overwritten by CPA (same email / file name)
    changed: list[dict[str, Any]] = []
    for item in after:
        prev = before_by_name.get(item.get("name", ""))
        if prev is None:
            continue
        if (
            item.get("last_refresh") != prev.get("last_refresh")
            or item.get("updated_at") != prev.get("updated_at")
            or item.get("access_token_expires_at") != prev.get("access_token_expires_at")
            or item.get("requires_sign_in") != prev.get("requires_sign_in")
        ):
            changed.append(item)

    if len(changed) == 1:
        return changed[0]
    if len(changed) > 1 and expected_proxy_url:
        matched = [c for c in changed if c.get("proxy_url") == expected_proxy_url]
        if len(matched) == 1:
            return matched[0]
    return changed[0] if changed else None
