"""Alert notifications via webhook (Discord / Slack / Telegram)."""

from __future__ import annotations

import logging
from urllib.parse import parse_qs, urlparse

import requests

logger = logging.getLogger(__name__)

TIMEOUT_SECONDS = 10


def build_payload(webhook_type: str, webhook_url: str, message: str) -> dict:
    webhook_type = webhook_type.strip().lower()
    if webhook_type == "discord":
        return {"content": message}
    if webhook_type == "telegram":
        chat_id = parse_qs(urlparse(webhook_url).query).get("chat_id", [""])[0]
        return {"text": message, "chat_id": chat_id}
    # slack and any generic JSON webhook
    return {"text": message}


def send_alert(webhook_type: str, webhook_url: str, message: str) -> bool:
    """Post the alert message. Returns True when the delivery attempt succeeded."""
    if not webhook_url:
        logger.debug("no webhook configured - skipping notification")
        return False
    payload = build_payload(webhook_type, webhook_url, message)
    try:
        response = requests.post(webhook_url, json=payload, timeout=TIMEOUT_SECONDS)
        if response.status_code >= 400:
            logger.warning(
                "webhook returned HTTP %s: %s", response.status_code, response.text[:200]
            )
            return False
        return True
    except requests.RequestException as exc:
        logger.warning("webhook delivery failed: %s", exc)
        return False
