"""Pure-Python RFC 6238 TOTP generator supporting raw Base32 secrets and otpauth:// URIs."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import struct
import time
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

_HASH_ALGORITHMS = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}


def _decode_base32_secret(raw_secret: str) -> bytes:
    cleaned = "".join(ch for ch in raw_secret.strip().upper() if ch not in (" ", "-", "\t", "\n", "\r"))
    if not cleaned:
        raise ValueError("2FA 密钥不能为空")
    pad_len = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad_len)
    try:
        decoded = base64.b32decode(padded, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("无效的 Base32 2FA 密钥") from exc
    if not decoded:
        raise ValueError("2FA 密钥解码为空")
    return decoded


def parse_totp_input(raw: str) -> dict[str, Any]:
    """Parse either a raw Base32 secret or an otpauth://totp/... URI."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("2FA 密钥不能为空")

    algorithm = "SHA1"
    digits = 6
    period = 30
    label: str | None = None
    secret_str = text

    if text.lower().startswith("otpauth://"):
        parsed = urlparse(text)
        if parsed.netloc.lower() != "totp":
            raise ValueError(f"仅支持 otpauth://totp/ 类型，不支持 {parsed.netloc or 'unknown'}")
        qs = parse_qs(parsed.query)
        secret_vals = qs.get("secret")
        if not secret_vals or not secret_vals[0].strip():
            raise ValueError("otpauth URI 中缺少 secret 参数")
        secret_str = secret_vals[0]

        raw_label = unquote(parsed.path.lstrip("/")).strip()
        issuer = (qs.get("issuer") or [""])[0].strip()
        if raw_label and issuer and not raw_label.startswith(f"{issuer}:"):
            label = f"{issuer}: {raw_label}"
        else:
            label = raw_label or issuer or None

        if alg_vals := qs.get("algorithm"):
            algorithm = alg_vals[0].strip().upper()
            if algorithm not in _HASH_ALGORITHMS:
                raise ValueError(f"不支持的哈希算法: {algorithm}")

        if dig_vals := qs.get("digits"):
            try:
                digits = int(dig_vals[0])
            except ValueError as exc:
                raise ValueError("otpauth URI digits 参数无效") from exc
            if digits < 6 or digits > 8:
                raise ValueError("digits 必须在 6 到 8 之间")

        if per_vals := qs.get("period"):
            try:
                period = int(per_vals[0])
            except ValueError as exc:
                raise ValueError("otpauth URI period 参数无效") from exc
            if period < 15 or period > 120:
                raise ValueError("period 必须在 15 到 120 秒之间")

    key_bytes = _decode_base32_secret(secret_str)
    return {
        "key_bytes": key_bytes,
        "algorithm": algorithm,
        "digits": digits,
        "period": period,
        "label": label,
    }


def generate_totp(raw: str, *, timestamp: float | None = None) -> dict[str, Any]:
    """Compute an RFC 6238 TOTP code and countdown metadata."""
    spec = parse_totp_input(raw)
    now = time.time() if timestamp is None else float(timestamp)
    period: int = spec["period"]
    digits: int = spec["digits"]
    algorithm: str = spec["algorithm"]
    hash_fn = _HASH_ALGORITHMS[algorithm]

    counter = int(now // period)
    remaining_sec = period - (int(now) % period)
    if remaining_sec <= 0:
        remaining_sec = period

    msg = struct.pack(">Q", counter)
    digest = hmac.new(spec["key_bytes"], msg, hash_fn).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    code = str(code_int % (10**digits)).zfill(digits)

    return {
        "code": code,
        "remaining_sec": remaining_sec,
        "period": period,
        "digits": digits,
        "algorithm": algorithm,
        "label": spec["label"],
    }
