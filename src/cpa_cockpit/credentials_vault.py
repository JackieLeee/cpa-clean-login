"""Parser, vault summaries, and verification-code fetcher for `aaa----bbb----ccc----ddd` lines."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Any
from urllib.parse import urlparse

import httpx

from .models import SavedAccountCredential, utc_now_iso

_DELIMITER_RE = re.compile(r"-{4}")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PRIORITY_CODE_KEYS = (
    "code",
    "otp",
    "verification_code",
    "verify_code",
    "verifycode",
    "captcha",
    "pin",
)
_FALLBACK_CODE_RE = re.compile(r"(?<!\d)(\d{6})(?!\d)")
_LABELED_CODE_RE = re.compile(
    r"(?:code|验证码|verification\s*code|otp)\D{0,16}(\d{4,8})\b",
    re.IGNORECASE,
)


def parse_credential_line(line: str) -> SavedAccountCredential:
    """Parse a single `email----password----totp_secret----email_code_url` line.

    Because values contain at most single `-` characters (never `--`), splitting
    on `----` is unambiguous even when emails or passwords contain `-`.
    """
    raw = (line or "").strip()
    if not raw:
        raise ValueError("凭据内容为空")
    parts = [p.strip() for p in _DELIMITER_RE.split(raw, maxsplit=3)]
    if len(parts) < 2 or not parts[0]:
        raise ValueError("格式无效，应为：账号----密码----2FA密钥----邮箱验证码链接")
    email = parts[0]
    if not _EMAIL_RE.match(email):
        raise ValueError(f"未识别出有效邮箱地址，已忽略: {email!r}")
    password = parts[1] if len(parts) >= 2 else ""
    totp_secret = parts[2] if len(parts) >= 3 else ""
    email_code_url = parts[3] if len(parts) >= 4 else ""
    if email_code_url:
        parsed = urlparse(email_code_url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"邮箱验证码链接无效，已忽略: {email_code_url!r}")
    return SavedAccountCredential(
        email=email,
        password=password,
        totp_secret=totp_secret,
        email_code_url=email_code_url,
        updated_at=utc_now_iso(),
    )


def parse_credential_batch(text: str) -> dict[str, Any]:
    """Parse multi-line credential text, skipping unrecognizable or non-email lines gracefully."""
    entries: list[SavedAccountCredential] = []
    errors: list[dict[str, Any]] = []
    for idx, line in enumerate((text or "").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            entries.append(parse_credential_line(stripped))
        except ValueError as exc:
            errors.append({"line": idx, "error": str(exc)})
    return {"entries": entries, "errors": errors, "skipped_count": len(errors)}


def summarize_vault_entry(
    entry: SavedAccountCredential,
    *,
    totp_rotation_active: bool = False,
    totp_rotation_has_pending: bool = False,
) -> dict[str, Any]:
    """Return a UI-safe summary without exposing raw password or TOTP secret in list views."""
    return {
        "email": entry.email,
        "has_password": bool(entry.password),
        "has_totp": bool(entry.totp_secret),
        "has_email_code_url": bool(entry.email_code_url),
        "email_code_url": entry.email_code_url,
        "note": entry.note,
        "updated_at": entry.updated_at,
        "totp_rotation_active": totp_rotation_active,
        "totp_rotation_has_pending": totp_rotation_has_pending,
    }


def _extract_code_from_json(obj: Any, path: str = "") -> tuple[str | None, str | None]:
    """Recursively search a JSON payload for a verification code field."""
    if isinstance(obj, dict):
        # First pass: exact priority keys at this level
        for k, v in obj.items():
            if str(k).strip().lower() in _PRIORITY_CODE_KEYS:
                if isinstance(v, (str, int)) and not isinstance(v, bool):
                    val_str = str(v).strip()
                    if val_str and re.fullmatch(r"[A-Za-z0-9]{4,10}", val_str):
                        return val_str, (f"{path}.{k}" if path else str(k))
        # Second pass: recurse into nested dicts/lists
        for k, v in obj.items():
            sub_path = f"{path}.{k}" if path else str(k)
            found, matched_path = _extract_code_from_json(v, sub_path)
            if found:
                return found, matched_path
        # Third pass: inspect text-like fields inside JSON (e.g. subject/body/message/content)
        for k, v in obj.items():
            if isinstance(v, str) and v.strip():
                m = _LABELED_CODE_RE.search(v) or _FALLBACK_CODE_RE.search(v)
                if m:
                    return m.group(1), (f"{path}.{k}" if path else str(k))
    elif isinstance(obj, list):
        # Inspect newest-first or in order
        for idx, item in enumerate(obj):
            found, matched_path = _extract_code_from_json(item, f"{path}[{idx}]")
            if found:
                return found, matched_path
    return None, None


def extract_verification_code_from_response(
    *,
    json_data: Any | None = None,
    text: str = "",
) -> tuple[str | None, str | None]:
    """Extract verification code from JSON payload or plain text/HTML fallback."""
    if json_data is not None:
        code, field = _extract_code_from_json(json_data)
        if code:
            return code, field
    if text:
        m = _LABELED_CODE_RE.search(text)
        if m:
            return m.group(1), "text_labeled"
        m2 = _FALLBACK_CODE_RE.search(text)
        if m2:
            return m2.group(1), "text_6digit"
    return None, None


def validate_public_http_url(raw_url: str, *, allow_private_for_tests: bool = False) -> str:
    """Validate URL is http/https and refuse loopback/link-local metadata addresses."""
    cleaned = (raw_url or "").strip()
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("URL 必须是有效的 http:// 或 https:// 地址")
    if allow_private_for_tests:
        return cleaned

    host = parsed.hostname.strip().lower()
    if host in ("localhost", "localhost.localdomain"):
        raise ValueError("出于安全考虑，不允许请求本机 localhost 地址")
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_link_local or ip.is_unspecified:
            raise ValueError(f"出于安全考虑，不允许请求内网保留/元数据地址: {host}")
    except ValueError as exc:
        if "不允许" in str(exc):
            raise
        # Hostname: resolve best-effort to block loopback/metadata SSRF
        try:
            infos = socket.getaddrinfo(host, None)
            for info in infos:
                addr = info[4][0]
                resolved_ip = ipaddress.ip_address(addr)
                if resolved_ip.is_loopback or resolved_ip.is_link_local or resolved_ip.is_unspecified:
                    raise ValueError(f"域名解析到受限地址: {addr}")
        except socket.gaierror:
            pass
    return cleaned


async def fetch_email_verification_code(
    url: str,
    *,
    proxy_url: str | None = None,
    timeout: float = 15.0,
    transport: httpx.AsyncBaseTransport | None = None,
    allow_private_for_tests: bool = False,
) -> dict[str, Any]:
    """Fetch an email-code endpoint URL and extract the verification code."""
    clean_url = validate_public_http_url(url, allow_private_for_tests=allow_private_for_tests)
    client_kwargs: dict[str, Any] = {
        "timeout": timeout,
        "follow_redirects": True,
        "headers": {"Accept": "application/json, text/plain;q=0.9, */*;q=0.8"},
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    elif proxy_url:
        client_kwargs["proxy"] = proxy_url

    async with httpx.AsyncClient(**client_kwargs) as client:
        resp = await client.get(clean_url)
        if resp.status_code >= 400:
            raise ValueError(f"验证码接口返回 HTTP {resp.status_code}: {resp.text.strip()[:200]}")

        json_data: Any | None = None
        try:
            json_data = resp.json()
        except Exception:
            json_data = None

        raw_text = resp.text or ""
        code, matched_field = extract_verification_code_from_response(
            json_data=json_data,
            text=raw_text,
        )
        return {
            "ok": bool(code),
            "code": code,
            "matched_field": matched_field,
            "status_code": resp.status_code,
            "raw_preview": raw_text.strip()[:400],
        }
