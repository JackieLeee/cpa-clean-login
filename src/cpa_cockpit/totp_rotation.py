"""Assisted vault TOTP rotation: pending new secret until explicit confirm."""

from __future__ import annotations

import re
from typing import Any

from .models import SavedAccountCredential, VaultTotpRotationRecord, utc_now_iso
from .totp import parse_totp_input

_OTPAUTH_TOTP_RE = re.compile(r"otpauth://totp[^\s\"'<>]+", re.IGNORECASE)
_BASE32_CANDIDATE_RE = re.compile(r"\b[A-Z2-7]{16,}\b")
_B32_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
_GROUP_SEPARATORS = " \t\r-"
# Quad tokens that decode as Base32 but are usually UI / instruction words, not secrets.
_COMMON_B32_QUADS = frozenset(
    {
        "THIS",
        "THAT",
        "HERE",
        "THERE",
        "WITH",
        "FROM",
        "YOUR",
        "HAVE",
        "WILL",
        "HELP",
        "PAGE",
        "NEXT",
        "TIME",
        "CODE",
        "OPEN",
        "ENTER",
        "TEXT",
        "WORD",
        "MAKE",
        "WHEN",
        "WHAT",
        "ONLY",
        "JUST",
        "BACK",
        "COPY",
        "SAVE",
        "SIGN",
        "STEP",
        "DONE",
        "MENU",
        "LIST",
        "ACCT",
        "THEN",
        "THEY",
        "THEM",
        "READ",
        "SCAN",
        "BACK",
        "LINK",
        "INFO",
        "DATA",
        "MORE",
    }
)


def _is_b32_quad(token: str) -> bool:
    if len(token) != 4:
        return False
    return all(ch.upper() in _B32_CHARS for ch in token)


def _line_has_grouped_quad_run(line: str) -> bool:
    """True when the line looks like a continuation of space/hyphen grouped Base32 quads."""
    parts = [part for part in re.split(r"[\s\-]+", line.strip()) if part]
    if len(parts) < 2:
        return False
    return all(_is_b32_quad(part) for part in parts)


def _grouped_secret_is_plausible(groups: list[str]) -> bool:
    upper_groups = [g.upper() for g in groups]
    if all(g in _COMMON_B32_QUADS for g in upper_groups):
        return False
    common_hits = sum(1 for g in upper_groups if g in _COMMON_B32_QUADS)
    if common_hits >= max(3, (len(upper_groups) + 1) // 2):
        return False
    return True


def _parse_grouped_secret_at(text: str, start: int) -> tuple[str | None, int]:
    """Parse a grouped Base32 display starting at ``start``; return (secret, end_index)."""
    end = start
    if start + 4 > len(text) or not _is_b32_quad(text[start : start + 4]):
        return None, start + 1
    groups: list[str] = [text[start : start + 4]]
    i = start + 4
    while True:
        j = i
        saw_newline = False
        while j < len(text) and text[j] in _GROUP_SEPARATORS:
            j += 1
        while j < len(text) and text[j] == "\n":
            saw_newline = True
            j += 1
        while j < len(text) and text[j] in _GROUP_SEPARATORS:
            j += 1
        if j == i:
            break
        if saw_newline and len(groups) >= 4:
            line_end = text.find("\n", j)
            next_line = text[j:line_end] if line_end != -1 else text[j:]
            if not _line_has_grouped_quad_run(next_line):
                break
        if j + 4 > len(text):
            break
        quad = text[j : j + 4]
        if not _is_b32_quad(quad):
            break
        after = j + 4
        if after < len(text) and text[after] not in _GROUP_SEPARATORS + "\n" and text[after].upper() in _B32_CHARS:
            break
        groups.append(quad)
        i = j + 4

    if len(groups) < 4:
        return None, start + 1
    if not _grouped_secret_is_plausible(groups):
        return None, start + 1
    joined = "".join(g.upper() for g in groups)
    try:
        secret = normalize_pending_secret(joined)
    except ValueError:
        return None, start + 1
    end = i
    return secret, end


def _extract_grouped_base32_secrets(text: str) -> list[str]:
    results: list[str] = []
    seen: set[str] = set()
    i = 0
    length = len(text)
    while i <= length - 4:
        if not _is_b32_quad(text[i : i + 4]):
            i += 1
            continue
        if i > 0 and text[i - 1].upper() in _B32_CHARS and text[i - 1] not in _GROUP_SEPARATORS + "\n":
            i += 1
            continue
        secret, next_i = _parse_grouped_secret_at(text, i)
        if secret and secret.lower() not in seen:
            seen.add(secret.lower())
            results.append(secret)
            i = max(next_i, i + 1)
            continue
        i += 1
    return results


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

    for grouped in _extract_grouped_base32_secrets(text):
        _add(grouped)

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