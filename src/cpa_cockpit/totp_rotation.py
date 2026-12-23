"""Assisted vault TOTP rotation: pending new secret until explicit confirm."""

from __future__ import annotations

import re
from typing import Any

from .models import SavedAccountCredential, VaultTotpRotationRecord, utc_now_iso
from .totp import parse_totp_input

_OTPAUTH_TOTP_RE = re.compile(r"otpauth://totp[^\s\"'<>]+", re.IGNORECASE)
_BASE32_CANDIDATE_RE = re.compile(r"\b[A-Z2-7]{16,}\b")
# Common authenticator setup UIs show secrets as 4-char Base32 groups (spaces or hyphens).
_GROUPED_BASE32_RE = re.compile(
    r"(?:[A-Za-z2-7]{4})(?:[\s\-]+(?:[A-Za-z2-7]{4})){3,}",
    re.IGNORECASE,
)


def normalize_pending_secret(raw: str) -> str:
    """Validate and return canonical storage form for a pending or vault TOTP secret."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("2FA 密钥不能为空")
    # parse_totp_input validates; store otpauth URIs as provided, Base32 cleaned
    spec = parse_totp_input(text)
    if text.lower().startswith("otpauth://"):
        return text.strip()
    # Reconstruct minimal raw secret from validated bytes path — keep user Base32 normalized
    cleaned = "".join(ch for ch in text.upper() if ch not in (" ", "-", "\t", "\n", "\r"))
    _ = spec
    return cleaned


def secrets_equivalent(a: str, b: str) -> bool:
    try:
        sa = parse_totp_input(a)
        sb = parse_totp_input(b)
    except ValueError:
        return False
    return (
        sa["key_bytes"] == sb["key_bytes"]
        and sa["period"] == sb["period"]
        and sa["digits"] == sb["digits"]
        and sa["algorithm"] == sb["algorithm"]
    )


def extract_totp_candidates_from_text(text: str) -> list[str]:
    """Find otpauth URIs and plausible Base32 secrets in visible page text."""
    if not text:
        return []
    found: list[str] = []
    seen_norm: set[str] = set()

    def _add(candidate: str) -> None:
        try:
            norm = normalize_pending_secret(candidate)
        except ValueError:
            return
        key = norm.lower()
        if key in seen_norm:
            return
        seen_norm.add(key)
        found.append(norm)

    for match in _OTPAUTH_TOTP_RE.finditer(text):
        _add(match.group(0))

    for match in _GROUPED_BASE32_RE.finditer(text):
        _add(match.group(0))

    upper = text.upper()
    for match in _BASE32_CANDIDATE_RE.finditer(upper):
        _add(match.group(0))

    return found


def distinct_new_secrets_from_vault(
    candidates: list[str],
    *,
    current_vault_secret: str,
) -> list[str]:
    """Return normalized secrets that differ from the vault entry, de-duplicated by key material."""
    current = (current_vault_secret or "").strip()
    distinct: list[str] = []
    seen_keys: list[bytes] = []
    for cand in candidates:
        if current and secrets_equivalent(cand, current):
            continue
        try:
            norm = normalize_pending_secret(cand)
            key_bytes = parse_totp_input(norm)["key_bytes"]
        except ValueError:
            continue
        if any(key_bytes == existing for existing in seen_keys):
            continue
        seen_keys.append(key_bytes)
        distinct.append(norm)
    return distinct


def resolve_capture_from_candidates(
    candidates: list[str],
    *,
    current_vault_secret: str,
) -> tuple[str, str | None]:
    """Return (outcome, secret) where outcome is saved | none | ambiguous."""
    distinct = distinct_new_secrets_from_vault(candidates, current_vault_secret=current_vault_secret)
    if len(distinct) == 1:
        return "saved", distinct[0]
    if len(distinct) > 1:
        return "ambiguous", None
    return "none", None


def rotation_status_payload(
    record: VaultTotpRotationRecord | None,
    *,
    include_pending_secret: bool = False,
) -> dict[str, Any]:
    if not record:
        return {
            "active": False,
            "has_pending_secret": False,
            "started_at": None,
            "session_id": None,
        }
    payload: dict[str, Any] = {
        "active": True,
        "has_pending_secret": bool(record.pending_new_secret),
        "started_at": record.started_at,
        "session_id": record.session_id,
    }
    if include_pending_secret and record.pending_new_secret:
        payload["pending_secret"] = record.pending_new_secret
    return payload


def apply_rotation_confirm(
    entry: SavedAccountCredential,
    record: VaultTotpRotationRecord,
) -> SavedAccountCredential:
    if not record.pending_new_secret:
        raise ValueError("尚未录入待确认的新 2FA 密钥")
    pending = normalize_pending_secret(record.pending_new_secret)
    return entry.model_copy(update={"totp_secret": pending, "updated_at": utc_now_iso()})