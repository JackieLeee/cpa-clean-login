"""Loopback OAuth callback URL validation and CPA-canonical normalization.

CLIProxyAPI v8 uses different registered redirect URIs for Codex login vs SIWC:
- Standard Codex OAuth: ``http://localhost:1455/auth/callback``
- Sign in with ChatGPT (SIWC): ``http://127.0.0.1:1455/auth/callback``

Browsers may hit either host on loopback; SIWC rejects a ``localhost`` redirect_url
with ``unexpected SIWC callback URL``.
"""

from __future__ import annotations

from urllib.parse import ParseResult, urlparse

CODEX_CALLBACK_PORT = 1455
CODEX_CALLBACK_PATH = "/auth/callback"
CODEX_OAUTH_REDIRECT_BASE = f"http://localhost:{CODEX_CALLBACK_PORT}{CODEX_CALLBACK_PATH}"
CODEX_SIWC_REDIRECT_BASE = f"http://127.0.0.1:{CODEX_CALLBACK_PORT}{CODEX_CALLBACK_PATH}"

_LOOPBACK_HOSTNAMES = frozenset({"localhost", "127.0.0.1", "::1", "[::1]"})


def _loopback_hostname(parsed: ParseResult) -> bool:
    host = (parsed.hostname or "").lower()
    return host in _LOOPBACK_HOSTNAMES


def is_codex_loopback_callback_url(url: str) -> bool:
    """Return True if URL is OpenAI's loopback port-1455 OAuth callback."""
    try:
        parsed = urlparse((url or "").strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if not _loopback_hostname(parsed):
        return False
    if parsed.port != CODEX_CALLBACK_PORT:
        return False
    path = parsed.path or ""
    if path != CODEX_CALLBACK_PATH and not path.startswith(f"{CODEX_CALLBACK_PATH}/"):
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return True


def normalize_codex_oauth_redirect_url(url: str, *, siwc: bool) -> str | None:
    """Rewrite a captured loopback callback to the CPA-expected redirect_uri (query preserved).

    Returns None when the URL is not an allowed loopback callback (no widening of validation).
    Fragments are stripped because CPA rejects them on SIWC callbacks.
    """
    raw = (url or "").strip()
    if not is_codex_loopback_callback_url(raw):
        return None
    parsed = urlparse(raw)
    base = CODEX_SIWC_REDIRECT_BASE if siwc else CODEX_OAUTH_REDIRECT_BASE
    if parsed.query:
        return f"{base}?{parsed.query}"
    return base