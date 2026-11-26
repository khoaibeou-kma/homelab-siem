"""Environment-driven configuration for the detection engine."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


@dataclass(frozen=True)
class Config:
    opensearch_url: str
    opensearch_password: str
    rules_dir: str
    interval_seconds: int
    lookback_minutes: int
    cooldown_minutes: int
    webhook_type: str
    webhook_url: str
    log_retention_days: int
    alert_retention_days: int
    max_total_index_size_gb: int

    @classmethod
    def from_env(cls) -> Config:
        return cls(
            opensearch_url=os.environ.get("OPENSEARCH_URL", "https://opensearch:9200"),
            opensearch_password=os.environ.get("OPENSEARCH_ADMIN_PASSWORD", ""),
            rules_dir=os.environ.get("RULES_DIR", "/app/rules"),
            interval_seconds=_int_env("DETECT_INTERVAL_SECONDS", 60),
            lookback_minutes=_int_env("DETECT_LOOKBACK_MINUTES", 15),
            cooldown_minutes=_int_env("ALERT_COOLDOWN_MINUTES", 120),
            webhook_type=os.environ.get("WEBHOOK_TYPE", "discord").strip().lower(),
            webhook_url=os.environ.get("ALERT_WEBHOOK_URL", "").strip(),
            log_retention_days=_int_env("LOG_RETENTION_DAYS", 14),
            alert_retention_days=_int_env("ALERT_RETENTION_DAYS", 90),
            max_total_index_size_gb=_int_env("MAX_TOTAL_INDEX_SIZE_GB", 20),
        )
