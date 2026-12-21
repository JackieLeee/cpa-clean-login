"""Outbound alert delivery for ntfy and Bark."""

from __future__ import annotations

import base64
from typing import Any
from urllib.parse import quote, urlencode

import httpx

from .models import NotificationConfig


def mask_secret(value: str | None) -> str:
    if not value:
        return ""
    if len(value) <= 6:
        return "***"
    return f"{value[:3]}***{value[-2:]}"


def redact_notification_config(cfg: NotificationConfig) -> dict[str, Any]:
    """Return a UI-safe notification config with credentials masked."""
    return {
        "ntfy_server": cfg.ntfy_server,
        "ntfy_topic": cfg.ntfy_topic,
        "ntfy_username": cfg.ntfy_username,
        "ntfy_password_set": bool(cfg.ntfy_password),
        "ntfy_password_masked": mask_secret(cfg.ntfy_password),
        "bark_url_set": bool(cfg.bark_url),
        "bark_url_masked": mask_secret(cfg.bark_url),
    }


def is_notification_configured(cfg: NotificationConfig) -> bool:
    return bool((cfg.ntfy_server.strip() and cfg.ntfy_topic.strip()) or cfg.bark_url.strip())


async def send_notifications(
    cfg: NotificationConfig,
    title: str,
    message: str,
    *,
    timeout_sec: float = 20.0,
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Send an alert to configured ntfy and/or Bark channels; never raises on delivery errors."""
    sent: list[str] = []
    errors: list[str] = []

    async with httpx.AsyncClient(timeout=timeout_sec, transport=transport, follow_redirects=True) as client:
        # 1. ntfy
        server = (cfg.ntfy_server or "").strip().rstrip("/")
        topic = (cfg.ntfy_topic or "").strip()
        if server and topic:
            try:
                url = f"{server}/{quote(topic, safe='')}?{urlencode({'title': title})}"
                headers: dict[str, str] = {"Content-Type": "text/plain; charset=utf-8"}
                if cfg.ntfy_password:
                    creds = base64.b64encode(f"{cfg.ntfy_username}:{cfg.ntfy_password}".encode("utf-8")).decode("ascii")
                    headers["Authorization"] = f"Basic {creds}"
                resp = await client.post(url, content=message.encode("utf-8"), headers=headers)
                if resp.status_code >= 400:
                    errors.append(f"ntfy HTTP {resp.status_code}")
                else:
                    sent.append("ntfy")
            except Exception as exc:
                errors.append(f"ntfy: {exc}")

        # 2. Bark
        bark = (cfg.bark_url or "").strip()
        if bark:
            try:
                resp = await client.post(
                    bark,
                    data={"title": title, "body": message},
                    headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
                )
                if resp.status_code >= 400:
                    errors.append(f"bark HTTP {resp.status_code}")
                else:
                    sent.append("bark")
            except Exception as exc:
                errors.append(f"bark: {exc}")

    return {"sent": sent, "errors": errors, "ok": bool(sent) and not errors}
