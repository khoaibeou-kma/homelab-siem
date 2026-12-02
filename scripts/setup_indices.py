"""One-shot bootstrap for OpenSearch: index templates + ISM retention policies.

Runs as the `setup` service on every `make up`; idempotent.
"""

from __future__ import annotations

import os
import sys
import time

from opensearchpy import NotFoundError, OpenSearch

LOG_TEMPLATES: dict[str, dict] = {
    # index pattern -> (event.dataset default, extra mappings)
    "logs-linux-*": {"dataset": "linux"},
    "logs-windows-*": {"dataset": "windows"},
    "logs-docker-*": {"dataset": "docker"},
    "logs-network-*": {"dataset": "network"},
}


def client() -> OpenSearch:
    url = os.environ.get("OPENSEARCH_URL", "https://opensearch:9200")
    password = os.environ["OPENSEARCH_ADMIN_PASSWORD"]
    return OpenSearch(
        hosts=[url],
        # opensearch-py 3.2 silently ignores basic_auth - http_auth is required
        http_auth=("admin", password),
        use_ssl=True,
        verify_certs=False,
        ssl_show_warn=False,
        timeout=30,
        max_retries=5,
        retry_on_timeout=True,
    )


def wait_for_cluster(os_client: OpenSearch, minutes: float = 10.0) -> None:
    deadline = time.monotonic() + minutes * 60
    while time.monotonic() < deadline:
        try:
            info = os_client.cluster.health(wait_for_status="yellow")
            print(f"cluster reachable, status={info['status']}")
            return
        except Exception as exc:
            print(f"waiting for cluster: {exc}")
            time.sleep(5)
    raise SystemExit("OpenSearch did not become healthy in time")


def put_index_templates(os_client: OpenSearch) -> None:
    common_settings = {
        "number_of_shards": 1,
        "number_of_replicas": 0,
        "refresh_interval": "5s",
    }
    for pattern, meta in LOG_TEMPLATES.items():
        name = f"siem-{meta['dataset']}-logs"
        body = {
            "index_patterns": [pattern],
            "priority": 100,
            "template": {
                "settings": common_settings,
                "mappings": {
                    "dynamic": True,
                    "properties": {
                        "@timestamp": {"type": "date"},
                        "event.hour": {"type": "integer"},
                        "event.code": {"type": "keyword"},
                        "event.action": {"type": "keyword"},
                        "event.outcome": {"type": "keyword"},
                        "event.dataset": {"type": "keyword"},
                        "labels.siem_validation": {"type": "keyword"},
                        "host.name": {"type": "keyword"},
                        # keyword so message-based wildcard detections match
                        "message": {"type": "keyword", "ignore_above": 8191},
                        "user.name": {"type": "keyword"},
                        "user.effective.name": {"type": "keyword"},
                        "user.target.group.name": {"type": "keyword"},
                        "source.ip": {"type": "ip"},
                        "source.port": {"type": "integer"},
                        "process.name": {"type": "keyword"},
                        # keyword (not text) so wildcard/contains detections match
                        "process.command_line": {"type": "keyword"},
                        "powershell.file.script_block_text": {"type": "wildcard"},
                        "container.name": {"type": "keyword"},
                    },
                },
            },
        }
        os_client.indices.put_index_template(name=name, body=body)
        print(f"index template ok: {name} -> {pattern}")

    alerts_body = {
        "index_patterns": ["alerts-*"],
        "priority": 100,
        "template": {
            "settings": common_settings,
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "alert.fingerprint": {"type": "keyword"},
                    "rule.id": {"type": "keyword"},
                    "rule.title": {"type": "keyword"},
                    "rule.level": {"type": "keyword"},
                    "rule.description": {"type": "text"},
                    "rule.mitre": {"type": "keyword"},
                    "alert.count": {"type": "integer"},
                    "alert.group_key": {"type": "keyword"},
                    "alert.sample": {"type": "object", "enabled": True},
                    "alert.sample.labels.siem_validation": {"type": "keyword"},
                }
            },
        },
    }
    os_client.indices.put_index_template(name="siem-alerts", body=alerts_body)
    print("index template ok: siem-alerts -> alerts-*")


def put_ism_policies(os_client: OpenSearch) -> None:
    """OpenSearch ISM (equivalent of Elasticsearch ILM in this stack)."""

    def policy(pattern: str, retain_days: int, priority: int) -> dict:
        return {
            "policy": {
                "description": f"delete {pattern} indices after {retain_days}d",
                "default_state": "hot",
                "states": [
                    {
                        "name": "hot",
                        "actions": [],
                        "transitions": [
                            {
                                "state_name": "delete",
                                "conditions": {"min_index_age": f"{retain_days}d"},
                            }
                        ],
                    },
                    {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
                ],
                "ism_template": [{"index_patterns": [pattern], "priority": priority}],
            }
        }

    log_days = int(os.environ.get("LOG_RETENTION_DAYS", "14"))
    alert_days = int(os.environ.get("ALERT_RETENTION_DAYS", "90"))

    def idempotent_put(name: str, body: dict) -> None:
        # ISM PUT conflicts on existing policies unless ifseq/primaryterm match
        try:
            current = os_client.http.get(f"/_plugins/_ism/policies/{name}")
            params = {"if_seq_no": current["_seq_no"], "if_primary_term": current["_primary_term"]}
        except NotFoundError:
            params = None
        os_client.http.put(f"/_plugins/_ism/policies/{name}", params=params, body=body)

    idempotent_put("siem-logs-policy", policy("logs-*", log_days, 100))
    idempotent_put("siem-alerts-policy", policy("alerts-*", alert_days, 100))
    print(f"ISM policies ok: logs-* keep {log_days}d, alerts-* keep {alert_days}d")


def main() -> int:
    os_client = client()
    wait_for_cluster(os_client)
    put_index_templates(os_client)
    put_ism_policies(os_client)
    print("setup complete")
    return 0


if __name__ == "__main__":
    sys.exit(main())
