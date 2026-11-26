"""Offline engine unit tests (no OpenSearch connection is attempted)."""

from __future__ import annotations

from detector.config import Config
from detector.engine import Engine, fingerprint


def _config() -> Config:
    return Config(
        opensearch_url="https://opensearch:9200",
        opensearch_password="dummy",
        rules_dir="rules/sigma",
        interval_seconds=1,
        lookback_minutes=15,
        cooldown_minutes=60,
        webhook_type="discord",
        webhook_url="",
        log_retention_days=14,
        alert_retention_days=90,
        max_total_index_size_gb=20,
    )


def test_fingerprint_is_deterministic() -> None:
    assert fingerprint("rule", "key") == fingerprint("rule", "key")
    assert fingerprint("rule", "key") != fingerprint("rule", "key2")


def test_engine_loads_rules() -> None:
    engine = Engine(_config())
    assert len(engine.rules) >= 12


def test_alert_document_single_event() -> None:
    engine = Engine(_config())
    rule = next(r for r in engine.rules if r.path.stem == "ssh-root-login")
    match = {"_id": "abc123", "user": {"name": "root"}, "event": {"action": "ssh_login_success"}}
    doc = engine._alert_document(rule, match)
    assert doc["rule"]["id"] == rule.rule_id
    assert "attack.t1078" in doc["rule"]["mitre"]
    assert doc["alert"]["count"] == 1
    assert doc["alert"]["group_key"] == "abc123"
    assert doc["alert"]["sample"]["user"]["name"] == "root"


def test_alert_document_aggregation() -> None:
    engine = Engine(_config())
    rule = next(r for r in engine.rules if r.path.stem == "ssh-brute-force")
    match = {
        "_group_key": "admin,203.0.113.66",
        "_count": 12,
        "_sample": {"user": {"name": "admin"}},
    }
    doc = engine._alert_document(rule, match)
    assert doc["alert"]["count"] == 12
    assert doc["alert"]["group_key"] == "admin,203.0.113.66"
    assert "sample" in doc["alert"]
