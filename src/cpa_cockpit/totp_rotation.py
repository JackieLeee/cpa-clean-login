"""Assisted vault TOTP rotation: pending new secret until explicit confirm."""

from __future__ import annotations

import re
from typing import Any

from .models import SavedAccountCredential, VaultTotpRotationRecord, utc_now_iso
from .totp import parse_totp_input

_OTPAUTH_TOTP_RE = re.compile(r"otpauth://totp[^\s\"'<>]+", re.IGNORECASE)
_BASE32_CANDIDATE_RE = re.compile(r"\b[A-Z2-7]{16,}\b")
_B32_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
_B32_DIGITS = frozenset("234567")
_VALID_GROUPED_LENGTHS = (4, 8)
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


def _token_to_quad(token: str) -> str | None:
    cleaned = token.strip().lstrip("([{\"'").rstrip(".,;:!?)]}\"'")
    if _is_b32_quad(cleaned):
        return cleaned
    return None


def _strip_markup(line: str) -> str:
    return re.sub(r"<[^>]*>", " ", line)


def _quads_on_line(line: str) -> list[str]:
    cleaned = _strip_markup(line)
    parts = [part for part in re.split(r"[\s\-]+", cleaned.strip()) if part]
    quads: list[str] = []
    for part in parts:
        quad = _token_to_quad(part)
        if quad is not None:
            quads.append(quad)
    return quads


def _line_single_quad(line: str) -> str | None:
    parts = [part for part in re.split(r"[\s\-]+", _strip_markup(line).strip()) if part]
    if len(parts) != 1:
        return None
    return _token_to_quad(parts[0])


def _grouped_secret_is_plausible(groups: list[str]) -> bool:
    upper_groups = [g.upper() for g in groups]
    if all(g in _COMMON_B32_QUADS for g in upper_groups):
        return False
    common_hits = sum(1 for g in upper_groups if g in _COMMON_B32_QUADS)
    if common_hits >= max(3, (len(upper_groups) + 1) // 2):
        return False
    joined = "".join(upper_groups)
    if not any(ch in _B32_DIGITS for ch in joined):
        return False
    if all(part.isalpha() and not any(ch in _B32_DIGITS for ch in part) for part in upper_groups):
        return False
    return True


def _try_add_grouped_run(groups: list[str], results: list[str], seen: set[str]) -> None:
    if len(groups) not in _VALID_GROUPED_LENGTHS:
        return
    if not _grouped_secret_is_plausible(groups):
        return
    joined = "".join(g.upper() for g in groups)
    try:
        norm = normalize_pending_secret(joined)
    except ValueError:
        return
    key = norm.lower()
    if key in seen:
        return
    seen.add(key)
    results.append(norm)


def _trailing_are_ui_quads(quads: list[str]) -> bool:
    return bool(quads) and all(item.upper() in _COMMON_B32_QUADS for item in quads)


def _candidate_windows_on_line(quads: list[str]) -> list[list[str]]:
    n = len(quads)
    if n < 4:
        return []

    if quads[0].upper() in _COMMON_B32_QUADS:
        wins: list[list[str]] = []
        if n >= 5 and _grouped_secret_is_plausible(quads[1:5]):
            wins.append(quads[1:5])
        if n >= 9 and _grouped_secret_is_plausible(quads[1:9]) and _trailing_are_ui_quads(quads[9:]):
            wins.append(quads[1:9])
        return wins

    if n == 4:
        return [quads]
    if n == 8:
        return [quads]
    if n == 5:
        return [quads[0:4]]
    if n == 6 and quads[4].upper() in _COMMON_B32_QUADS:
        return [quads[0:4]]
    if n > 8 and _grouped_secret_is_plausible(quads[0:8]) and _trailing_are_ui_quads(quads[8:]):
        return [quads[0:8]]
    return []


def _extract_grouped_base32_secrets(text: str) -> list[str]:
    results: list[str] = []
    seen: set[str] = set()
    lines = text.splitlines()

    idx = 0
    while idx < len(lines):
        single_run: list[str] = []
        cursor = idx
        while cursor < len(lines):
            quad = _line_single_quad(lines[cursor])
            if quad is None:
                break
            single_run.append(quad)
            cursor += 1
        if len(single_run) in _VALID_GROUPED_LENGTHS:
            _try_add_grouped_run(single_run, results, seen)
        idx = cursor if cursor > idx else idx + 1

    skip_line_indexes: set[int] = set()
    for line_index, line in enumerate(lines):
        if line_index in skip_line_indexes:
            continue
        quads = _quads_on_line(line)
        if not quads:
            continue

        paired_next = False
        if len(quads) == 4 and line_index + 1 < len(lines):
            next_quads = _quads_on_line(lines[line_index + 1])
            if len(next_quads) == 4:
                _try_add_grouped_run(quads + next_quads, results, seen)
                paired_next = True
                skip_line_indexes.add(line_index + 1)

        if paired_next and len(quads) == 4:
            continue

        for group in _candidate_windows_on_line(quads):
            _try_add_grouped_run(group, results, seen)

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