"""Pure parser and normalizer for Sub2API / CPA / Codex CLI / raw token JSON imports.

Supports accounts that carry ONLY OAuth tokens (access_token / refresh_token / id_token)
with NO email and NO password required.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import PurePosixPath
from typing import Any

_SAFE_CPA_FILENAME_RE = re.compile(r"^codex-[A-Za-z0-9._+@%-]+\.json$")
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._+@%-]+")
_ALLOWED_PLATFORMS = {"", "openai", "codex", "chatgpt"}


def _decode_jwt_payload(token: str) -> dict[str, Any]:
    """Safely decode the middle payload segment of a JWT without raising."""
    raw = str(token or "").strip()
    if not raw or raw.count(".") < 2:
        return {}
    try:
        parts = raw.split(".")
        if len(parts) < 2:
            return {}
        seg = parts[1].strip()
        if not seg:
            return {}
        pad = "=" * ((4 - len(seg) % 4) % 4)
        decoded = base64.urlsafe_b64decode((seg + pad).encode("ascii"))
        obj = json.loads(decoded.decode("utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _iso_from_exp(val: Any) -> str | None:
    if val is None or val == "":
        return None
    if isinstance(val, (int, float)):
        ts = float(val)
        if ts > 1e12:
            ts /= 1000.0
        if ts <= 0:
            return None
        try:
            return datetime.fromtimestamp(ts, tz=timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except Exception:
            return None
    text = str(val).strip()
    if not text:
        return None
    if text.isdigit():
        return _iso_from_exp(int(text))
    return text


def _clean_slug(raw: str, max_len: int = 40) -> str:
    s = _SAFE_SLUG_RE.sub("-", str(raw or "").strip()).strip("-.")
    return s[:max_len] if s else ""


def _first_non_empty(*values: Any) -> str:
    for v in values:
        if v is None:
            continue
        s = str(v).strip()
        if s:
            return s
    return ""


@dataclass
class ParsedTokenAccount:
    source_format: str  # "sub2api" | "cpa" | "codex_cli" | "raw_token"
    suggested_name: str
    label: str
    email: str | None = None
    account_id: str | None = None
    plan_type: str | None = None
    access_token: str = ""
    refresh_token: str = ""
    id_token: str = ""
    expired: str | None = None
    last_refresh: str | None = None
    proxy_url: str | None = None
    priority: int | None = None
    weight: int | None = None
    websockets: bool | None = None
    source_filename: str | None = None
    warnings: list[str] = field(default_factory=list)


def _extract_single_item(
    obj: dict[str, Any],
    *,
    source_filename: str | None = None,
) -> tuple[ParsedTokenAccount | None, str | None]:
    """Parse one dict object into a ParsedTokenAccount or return (None, skip_reason)."""
    platform = str(obj.get("platform") or obj.get("provider") or "").strip().lower()
    if platform and platform not in _ALLOWED_PLATFORMS:
        return None, f"跳过非 OpenAI/Codex 平台: {platform}"

    creds = obj.get("credentials") if isinstance(obj.get("credentials"), dict) else {}
    tokens = obj.get("tokens") if isinstance(obj.get("tokens"), dict) else {}
    extra = obj.get("extra") if isinstance(obj.get("extra"), dict) else {}

    if creds:
        fmt = "sub2api"
    elif tokens:
        fmt = "codex_cli"
    elif str(obj.get("type") or "").strip().lower() == "codex":
        fmt = "cpa"
    elif obj.get("extra") or obj.get("platform"):
        fmt = "sub2api"
    else:
        fmt = "raw_token"

    access_token = _first_non_empty(
        creds.get("access_token"),
        creds.get("accessToken"),
        tokens.get("access_token"),
        tokens.get("accessToken"),
        obj.get("access_token"),
        obj.get("accessToken"),
    )
    refresh_token = _first_non_empty(
        creds.get("refresh_token"),
        creds.get("refreshToken"),
        tokens.get("refresh_token"),
        tokens.get("refreshToken"),
        obj.get("refresh_token"),
        obj.get("refreshToken"),
    )
    id_token = _first_non_empty(
        creds.get("id_token"),
        creds.get("idToken"),
        tokens.get("id_token"),
        tokens.get("idToken"),
        obj.get("id_token"),
        obj.get("idToken"),
    )

    if not access_token and not refresh_token:
        return None, "缺少 access_token 与 refresh_token"

    # Decode JWT metadata when available (id_token first, then access_token)
    jwt_id = _decode_jwt_payload(id_token)
    jwt_ac = _decode_jwt_payload(access_token)
    auth_claim = (
        jwt_id.get("https://api.openai.com/auth")
        if isinstance(jwt_id.get("https://api.openai.com/auth"), dict)
        else (
            jwt_ac.get("https://api.openai.com/auth")
            if isinstance(jwt_ac.get("https://api.openai.com/auth"), dict)
            else {}
        )
    )
    profile_claim = (
        jwt_id.get("https://api.openai.com/profile")
        if isinstance(jwt_id.get("https://api.openai.com/profile"), dict)
        else (
            jwt_ac.get("https://api.openai.com/profile")
            if isinstance(jwt_ac.get("https://api.openai.com/profile"), dict)
            else {}
        )
    )

    email = _first_non_empty(
        obj.get("email"),
        creds.get("email"),
        extra.get("email"),
        profile_claim.get("email"),
        jwt_id.get("email"),
        jwt_ac.get("email"),
    ) or None

    account_id = _first_non_empty(
        obj.get("account_id"),
        obj.get("chatgpt_account_id"),
        creds.get("account_id"),
        creds.get("chatgpt_account_id"),
        creds.get("accountId"),
        tokens.get("account_id"),
        extra.get("chatgpt_account_id"),
        extra.get("account_id"),
        auth_claim.get("chatgpt_account_id"),
        jwt_id.get("chatgpt_account_id"),
        jwt_ac.get("chatgpt_account_id"),
    ) or None

    plan_type = _first_non_empty(
        obj.get("plan_type"),
        creds.get("plan_type"),
        extra.get("plan_type"),
        extra.get("subscription_type"),
        auth_claim.get("chatgpt_plan_type"),
    ).lower() or None

    expired = _iso_from_exp(
        obj.get("expired")
        or obj.get("expires_at")
        or obj.get("expiresAt")
        or creds.get("expires_at")
        or creds.get("expired")
        or jwt_ac.get("exp")
        or jwt_id.get("exp")
    )
    last_refresh = _iso_from_exp(
        obj.get("last_refresh")
        or creds.get("last_refresh")
        or obj.get("lastRefresh")
    )
    proxy_url = _first_non_empty(
        obj.get("proxy_url"),
        obj.get("proxyUrl"),
        creds.get("proxy_url"),
        extra.get("proxy_url"),
    ) or None

    def _opt_int(val: Any) -> int | None:
        if val is None or isinstance(val, bool) or val == "":
            return None
        try:
            return int(val)
        except Exception:
            return None

    priority = _opt_int(obj.get("priority"))
    weight = _opt_int(obj.get("weight"))
    websockets = obj.get("websockets") if isinstance(obj.get("websockets"), bool) else None

    seed = account_id or refresh_token or access_token
    h8 = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:8]

    raw_label = _first_non_empty(
        email,
        obj.get("name"),
        obj.get("label"),
        extra.get("name"),
    )
    if not raw_label:
        prefix = "sub2" if fmt == "sub2api" else "token"
        raw_label = f"{prefix}-{h8}"

    # Determine canonical safe filename
    suggested_name = ""
    if source_filename:
        base = PurePosixPath(source_filename.replace("\\", "/")).name
        if _SAFE_CPA_FILENAME_RE.match(base):
            suggested_name = base
    if not suggested_name:
        plan_suffix = f"-{_clean_slug(plan_type, 16)}" if plan_type else ""
        if email:
            safe_part = _clean_slug(email, 48)
        else:
            safe_part = _clean_slug(raw_label, 32) or ("sub2" if fmt == "sub2api" else "token")
        suggested_name = f"codex-{h8}-{safe_part}{plan_suffix}.json"

    warnings: list[str] = []
    if not email:
        warnings.append("无邮箱（已按令牌/ID生成唯一标识）")
    if not refresh_token:
        warnings.append("缺少 refresh_token（到期后需重导或登录）")
    if not access_token:
        warnings.append("仅含 refresh_token（由 CPA 首次刷新）")

    return (
        ParsedTokenAccount(
            source_format=fmt,
            suggested_name=suggested_name,
            label=raw_label,
            email=email,
            account_id=account_id,
            plan_type=plan_type,
            access_token=access_token,
            refresh_token=refresh_token,
            id_token=id_token,
            expired=expired,
            last_refresh=last_refresh,
            proxy_url=proxy_url,
            priority=priority,
            weight=weight,
            websockets=websockets,
            source_filename=source_filename,
            warnings=warnings,
        ),
        None,
    )


def _expand_json_container(
    data: Any,
    *,
    source_filename: str | None = None,
) -> list[tuple[dict[str, Any], str | None]]:
    """Expand a parsed JSON value into a list of (object, source_filename) pairs."""
    if isinstance(data, list):
        out: list[tuple[dict[str, Any], str | None]] = []
        for idx, elem in enumerate(data):
            if isinstance(elem, dict):
                out.append((elem, source_filename if len(data) == 1 else f"{source_filename or 'batch'}#{idx + 1}"))
        return out
    if isinstance(data, dict):
        for key in ("accounts", "data", "items", "files"):
            val = data.get(key)
            if isinstance(val, list) and val and all(isinstance(x, dict) for x in val):
                out = []
                for idx, elem in enumerate(val):
                    out.append((elem, source_filename if len(val) == 1 else f"{source_filename or key}#{idx + 1}"))
                return out
        return [(data, source_filename)]
    return []


def _parse_text_blob(
    content: str,
    *,
    source_filename: str | None = None,
) -> tuple[list[tuple[dict[str, Any], str | None]], list[dict[str, str]]]:
    raw = (content or "").strip()
    if not raw:
        return [], []
    # 1. Try whole-document JSON
    try:
        parsed = json.loads(raw)
        return _expand_json_container(parsed, source_filename=source_filename), []
    except json.JSONDecodeError:
        pass

    # 2. Fallback to NDJSON / JSONL (one JSON object per line)
    objs: list[tuple[dict[str, Any], str | None]] = []
    skipped: list[dict[str, str]] = []
    for line_no, line in enumerate(raw.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                objs.extend(_expand_json_container(obj, source_filename=f"{source_filename or 'line'}:{line_no}"))
            else:
                skipped.append({"source": f"{source_filename or 'line'}:{line_no}", "reason": "非 JSON 对象"})
        except json.JSONDecodeError as exc:
            skipped.append({"source": f"{source_filename or 'line'}:{line_no}", "reason": f"JSON 解析失败: {exc.msg}"})
    return objs, skipped


def parse_token_import_payload(
    *,
    text: str | None = None,
    files: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    """Parse pasted text and/or uploaded files into deduplicated ParsedTokenAccount items."""
    raw_objs: list[tuple[dict[str, Any], str | None]] = []
    skipped: list[dict[str, str]] = []

    for f in files or []:
        if not isinstance(f, dict):
            continue
        fname = str(f.get("filename") or "").strip() or None
        content = str(f.get("content") or "")
        objs, sk = _parse_text_blob(content, source_filename=fname)
        raw_objs.extend(objs)
        skipped.extend(sk)

    if text and text.strip():
        objs, sk = _parse_text_blob(text, source_filename=None)
        raw_objs.extend(objs)
        skipped.extend(sk)

    items: list[ParsedTokenAccount] = []
    seen_keys: set[str] = set()
    for obj, src_name in raw_objs:
        item, err = _extract_single_item(obj, source_filename=src_name)
        if err or item is None:
            skipped.append({"source": src_name or "entry", "reason": err or "无法识别"})
            continue
        dedup_key = item.account_id or item.refresh_token or item.access_token
        if dedup_key in seen_keys:
            skipped.append({"source": src_name or item.label, "reason": "批次内重复账号（已去重）"})
            continue
        seen_keys.add(dedup_key)
        items.append(item)

    return {"items": items, "skipped": skipped}


def build_cpa_credential_json(
    item: ParsedTokenAccount,
    *,
    proxy_url: str | None = None,
    websockets: bool = True,
    priority: int | None = None,
    weight: int | None = None,
) -> dict[str, Any]:
    """Build canonical CPA Codex credential JSON ready to upload to /v8/management/credentials."""
    payload: dict[str, Any] = {
        "type": "codex",
        "access_token": item.access_token,
        "refresh_token": item.refresh_token,
        "id_token": item.id_token,
        "websockets": bool(websockets if item.websockets is None else websockets),
        "priority": int(priority if priority is not None else (item.priority if item.priority is not None else 100)),
        "weight": int(weight if weight is not None else (item.weight if item.weight is not None else 10)),
    }
    if item.account_id:
        payload["account_id"] = item.account_id
    if item.email:
        payload["email"] = item.email
    if item.plan_type:
        payload["plan_type"] = item.plan_type
    if item.expired:
        payload["expired"] = item.expired
    if item.last_refresh:
        payload["last_refresh"] = item.last_refresh
    final_proxy = (proxy_url or "").strip()
    if final_proxy:
        payload["proxy_url"] = final_proxy
    return payload


def to_public_preview(
    item: ParsedTokenAccount,
    *,
    exists: bool = False,
    existing_cpa_name: str | None = None,
) -> dict[str, Any]:
    """Safe preview representation that NEVER includes raw tokens."""
    return {
        "source_format": item.source_format,
        "suggested_name": item.suggested_name,
        "label": item.label,
        "email": item.email,
        "account_id": item.account_id,
        "plan_type": item.plan_type,
        "expired": item.expired,
        "proxy_url": item.proxy_url,
        "has_access_token": bool(item.access_token),
        "has_refresh_token": bool(item.refresh_token),
        "has_id_token": bool(item.id_token),
        "exists": bool(exists),
        "existing_cpa_name": existing_cpa_name,
        "warnings": list(item.warnings),
    }
