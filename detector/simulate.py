"""Prove fresh per-rule detection using inert ECS fixtures sent to local Vector."""

from __future__ import annotations

import json
import os
import socket
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from opensearchpy import OpenSearch

from .config import Config
from .engine import make_client
from .sigma_loader import load_rules

FIXTURES = Path("/app/tests/fixtures")
RUN_FIELD = "labels.siem_validation"


def send_fixtures(rules, run_id: str, started: str) -> int:
    count = 0
    with socket.create_connection(("vector", 5141), timeout=10) as connection:
        for rule in rules:
            path = FIXTURES / rule.rule_id / "match.json"
            for event in json.loads(path.read_text(encoding="utf-8")):
                event["@timestamp"] = started
                event.setdefault("labels", {})["siem_validation"] = run_id
                connection.sendall((json.dumps(event) + "\n").encode())
                count += 1
    return count


def run_filters(run_id: str, started: str, field: str) -> list[dict]:
    return [
        {"range": {"@timestamp": {"gte": started}}},
        {
            "bool": {
                "should": [{"term": {field: run_id}}, {"term": {field + ".keyword": run_id}}],
                "minimum_should_match": 1,
            }
        },
    ]


def read_results(client: OpenSearch, run_id: str, started: str) -> tuple[int, set[str]]:
    ingest = client.count(
        index="logs-*",
        body={"query": {"bool": {"filter": run_filters(run_id, started, RUN_FIELD)}}},
        allow_no_indices=True,
    )
    result = client.search(
        index="alerts-*",
        body={
            "size": 0,
            "query": {
                "bool": {"filter": run_filters(run_id, started, "alert.sample." + RUN_FIELD)}
            },
            "aggs": {"rules": {"terms": {"field": "rule.id", "size": 100}}},
        },
        allow_no_indices=True,
    )
    buckets = result.get("aggregations", {}).get("rules", {}).get("buckets", [])
    return ingest["count"], {bucket["key"] for bucket in buckets}


def main() -> int:
    config = Config.from_env()
    rules = load_rules(config.rules_dir)
    timeout = int(os.environ.get("SIM_TIMEOUT_SECONDS", max(150, 2 * config.interval_seconds)))
    started = datetime.now(UTC).isoformat(timespec="milliseconds")
    run_id = uuid4().hex
    client = make_client(config)
    sent = send_fixtures(rules, run_id, started)
    print(f"Injected {sent} synthetic ECS events for {len(rules)} rules (run {run_id}).")

    expected = {rule.rule_id for rule in rules}
    deadline = time.monotonic() + timeout
    while True:
        indexed, fired = read_results(client, run_id, started)
        if (indexed == sent and expected <= fired) or time.monotonic() >= deadline:
            break
        time.sleep(3)

    for rule in rules:
        status = "PASS" if rule.rule_id in fired else "FAIL"
        technique = next(
            (
                tag.removeprefix("attack.").upper()
                for tag in rule.mitre
                if tag.startswith("attack.t") and tag[8:9].isdigit()
            ),
            "-",
        )
        print(f"{status}  {technique:10} {rule.title}")
    print(
        f"Fresh logs: {indexed}/{sent}; fresh rule alerts: {len(expected & fired)}/{len(expected)}."
    )
    return int(indexed != sent or not expected <= fired)


if __name__ == "__main__":
    raise SystemExit(main())
