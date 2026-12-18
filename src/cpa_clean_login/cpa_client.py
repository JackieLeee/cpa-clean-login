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
    return {
        "name": name,
        "id": str(item.get("id") or name),
        "auth_index": str(item.get("auth_index") or ""),
        "provider": provider,
        "email": email,
        "account_id": account_id,
        "plan_type": plan_type,
        "proxy_url": proxy_url,
        "disabled": bool(item.get("disabled", False)),
        "unavailable": bool(item.get("unavailable", False)),
        "status": item.get("status"),
        "status_message": item.get("status_message"),
        "requires_sign_in": bool(item.get("requires_sign_in", False)),
        "last_refresh": item.get("last_refresh"),
        "updated_at": item.get("updated_at") or item.get("modtime"),
        "access_token_expires_at": item.get("access_token_expires_at"),
        "next_refresh_after": item.get("next_refresh_after"),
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
                sem = asyncio.Semaphore(8)

                async def hydrate(entry: dict[str, Any]) -> None:
                    if entry.get("proxy_url") is not None or not entry.get("name"):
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
                                    # Extract only non-secret proxy_url and account_id
                                    p_url = file_json.get("proxy_url")
                                    if isinstance(p_url, str) and p_url.strip():
                                        entry["proxy_url"] = p_url.strip()
                                    if not entry.get("account_id") and isinstance(file_json.get("account_id"), str):
                                        entry["account_id"] = file_json["account_id"].strip() or None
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

    async def patch_credential_proxy(self, name: str, proxy_url: str) -> dict[str, Any]:
        """Sync proxy_url onto an existing CPA credential via PATCH /v8/management/credentials/fields."""
        clean_proxy = _validate_proxy_url_nonempty(proxy_url)
        async with self._client() as client:
            resp = await client.patch(
                "/v8/management/credentials/fields",
                json={"name": name, "proxy_url": clean_proxy},
            )
            if resp.status_code >= 400:
                raise CPAClientError(_extract_error_message(resp), status_code=resp.status_code)
            return resp.json() if resp.content else {"status": "ok"}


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
