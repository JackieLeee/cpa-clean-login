"""HTTP client for CLIProxyAPI (CPA) v8 Management API."""

from __future__ import annotations

import asyncio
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
    "gpt-5.4",
    "gpt-5.3-codex",
    "gpt-5.2-codex",
    "gpt-5.1-codex-max",
    "gpt-5.1-codex",
    "gpt-5.1-codex-mini",
    "gpt-5-codex",
    "o4-mini",
    "o3",
]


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
        "status": item.get("status"),
        "status_message": item.get("status_message"),
        "last_error": item.get("last_error"),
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
        for m in [*DEFAULT_CODEX_MODELS, *discovered]:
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
