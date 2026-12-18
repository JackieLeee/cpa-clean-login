"""Tests for RFC 6238 TOTP generator and otpauth:// parsing."""

from __future__ import annotations

import pytest

from cpa_clean_login.totp import generate_totp


def test_rfc6238_sha1_sha256_sha512_vectors() -> None:
    # Official RFC 6238 Appendix B test vectors (8 digits, period=30)
    # SHA1 secret = "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
    sha1_uri = "otpauth://totp/RFC:sha1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&period=30&algorithm=SHA1"
    assert generate_totp(sha1_uri, timestamp=59)["code"] == "94287082"
    assert generate_totp(sha1_uri, timestamp=1111111109)["code"] == "07081804"
    assert generate_totp(sha1_uri, timestamp=1234567890)["code"] == "89005924"

    # SHA256 secret (32 bytes "12345678901234567890123456789012")
    sha256_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA"
    sha256_uri = f"otpauth://totp/RFC:sha256?secret={sha256_b32}&digits=8&period=30&algorithm=SHA256"
    assert generate_totp(sha256_uri, timestamp=59)["code"] == "46119246"
    assert generate_totp(sha256_uri, timestamp=1234567890)["code"] == "91819424"

    # SHA512 secret (64 bytes)
    sha512_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA"
    sha512_uri = f"otpauth://totp/RFC:sha512?secret={sha512_b32}&digits=8&period=30&algorithm=SHA512"
    assert generate_totp(sha512_uri, timestamp=59)["code"] == "90693936"
    assert generate_totp(sha512_uri, timestamp=1234567890)["code"] == "93441116"


def test_raw_base32_spaces_hyphens_and_otpauth_label() -> None:
    res_clean = generate_totp("JBSWY3DPEHPK3PXP", timestamp=1700000000)
    res_messy = generate_totp(" jbsw-y3dp ehpk 3pxp ", timestamp=1700000000)
    assert res_clean["code"] == res_messy["code"]
    assert len(res_clean["code"]) == 6
    assert 1 <= res_clean["remaining_sec"] <= 30

    uri_res = generate_totp(
        "otpauth://totp/user%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=OpenAI&digits=6&period=30",
        timestamp=1700000000,
    )
    assert uri_res["code"] == res_clean["code"]
    assert uri_res["label"] == "OpenAI: user@example.com"


def test_invalid_base32_raises_value_error() -> None:
    with pytest.raises(ValueError, match="Base32"):
        generate_totp("not-valid-1890!")

    with pytest.raises(ValueError, match="secret"):
        generate_totp("otpauth://totp/OpenAI:test?issuer=OpenAI")
