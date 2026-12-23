"""Assisted vault TOTP rotation: pending new secret until explicit confirm."""

from __future__ import annotations

import re
from typing import Any

from .models import SavedAccountCredential, VaultTotpRotationRecord, utc_now_iso
from .totp import generate_totp, parse_totp_input

_OTPAUTH_TOTP_RE = re.compile(r"otpauth://totp[^\s\"'<>]+", re.IGNORECASE)
_BASE32_CANDIDATE_RE = re.compile(r"\b[A-Z2-7]{16,}\b")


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

    upper = text.upper()
    for match in _BASE32_CANDIDATE_RE.finditer(upper):
        _add(match.group(0))

    return found


def pick_new_secret_candidate(
    candidates: list[str],
    *,
    current_vault_secret: str,
) -> str | None:
    """Choose the best new secret that differs from the saved vault secret."""
    current = (current_vault_secret or "").strip()
    for cand in candidates:
        if not current:
            return cand
        if not secrets_equivalent(cand, current):
            return cand
    return None


def rotation_status_payload(record: VaultTotpRotationRecord | None) -> dict[str, Any]:
    if not record:
        return {
            "active": False,
            "has_pending_secret": False,
            "started_at": None,
            "session_id": None,
        }
    return {
        "active": True,
        "has_pending_secret": bool(record.pending_new_secret),
        "started_at": record.started_at,
        "session_id": record.session_id,
    }


def apply_rotation_confirm(
    entry: SavedAccountCredential,
    record: VaultTotpRotationRecord,
) -> SavedAccountCredential:
    if not record.pending_new_secret:
        raise ValueError("尚未录入待确认的新 2FA 密钥")
    pending = normalize_pending_secret(record.pending_new_secret)
    return entry.model_copy(update={"totp_secret": pending, "updated_at": utc_now_iso()})