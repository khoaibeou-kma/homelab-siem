"""Detection engine: queries logs-*, writes alerts-*, maintains retention.

Runs as the `detector` container service (python -m detector.engine).
Aggregation rules are grouped in Python over the matched documents - one code
path shared with the matcher (see docs/DECISIONS.md).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import sys
import time
from collections.abc import Iterator
from contextlib import closing
from datetime import UTC, datetime, timedelta
from tempfile import SpooledTemporaryFile
from typing import Any

from opensearchpy import NotFoundError, OpenSearch

from .config import Config
from .matcher import aggregate_events, get_field
from .notify import send_alert
from .query_builder import build_query
from .sigma_loader import RuleFile, load_rules

logger = logging.getLogger("detector")

STATE_INDEX = "detector-state"
LOGS_INDEX = "logs-*"
ALERTS_INDEX = "alerts-*"
STATE_INDEX_BODY = {
    "mappings": {
        "properties": {
            "rule_id": {"type": "keyword"},
            "fingerprint": {"type": "keyword"},
            "last_alert": {"type": "date"},
            "hits": {"type": "integer"},
        }
    }
}
SEARCH_PAGE_SIZE = 500
SEARCH_SCROLL_TTL = "2m"
MATCH_SPOOL_BYTES = 8 * 1024 * 1024
MAINTENANCE_EVERY_CYCLES = 15
BYTES_PER_GB = 1024**3
DAILY_INDEX = re.compile(r"^(logs-(?:linux|windows|docker|network)|alerts)-(\d{4}\.\d{2}\.\d{2})$")


def make_client(cfg: Config) -> OpenSearch:
    return OpenSearch(
        hosts=[cfg.opensearch_url],
        # opensearch-py 3.2 silently ignores basic_auth - http_auth is required
        http_auth=("admin", cfg.opensearch_password),
        use_ssl=cfg.opensearch_url.startswith("https"),
        verify_certs=False,
        ssl_show_warn=False,
        timeout=30,
        max_retries=3,
        retry_on_timeout=True,
    )


def fingerprint(rule_id: str, key: str) -> str:
    return hashlib.sha256(f"{rule_id}|{key}".encode()).hexdigest()


class Engine:
    def __init__(self, cfg: Config, client: OpenSearch | None = None) -> None:
        self.cfg = cfg
        self.client = client or make_client(cfg)
        self.rules: list[RuleFile] = load_rules(cfg.rules_dir)
        self.cycles = 0
        logger.info("loaded %d rules from %s", len(self.rules), cfg.rules_dir)

    # ---------------------------------------------------------------- state --

    def _ensure_state_index(self) -> None:
        if not self.client.indices.exists(index=STATE_INDEX):
            self.client.indices.create(index=STATE_INDEX, body=STATE_INDEX_BODY)

    def _recently_alerted(self, fp: str) -> bool:
        try:
            doc = self.client.get(index=STATE_INDEX, id=fp)
        except NotFoundError:
            return False
        last = doc.get("_source", {}).get("last_alert")
        if not last:
            return False
        last_dt = datetime.fromisoformat(str(last).replace("Z", "+00:00"))
        return datetime.now(UTC) - last_dt < timedelta(minutes=self.cfg.cooldown_minutes)

    def _remember_alert(self, fp: str, rule_id: str, count: int) -> None:
        self.client.index(
            index=STATE_INDEX,
            id=fp,
            body={
                "rule_id": rule_id,
                "fingerprint": fp,
                "last_alert": datetime.now(UTC).isoformat(),
                "hits": count,
            },
        )

    # ------------------------------------------------------------- matching --

    def _time_filter(self) -> dict[str, Any]:
        return {"range": {"@timestamp": {"gte": f"now-{self.cfg.lookback_minutes}m", "lte": "now"}}}

    def _search_events(self, rule: RuleFile) -> Iterator[dict[str, Any]]:
        """Read one consistent scroll snapshot without a total-hit cap."""
        body: dict[str, Any] = {
            "query": {
                "bool": {"filter": [build_query(rule.ast, rule.selection_raw), self._time_filter()]}
            },
            "size": SEARCH_PAGE_SIZE,
            "sort": ["_doc"],
            "_source": True,
        }
        scroll_id = None
        try:
            response = self.client.search(
                index=LOGS_INDEX,
                body=body,
                # opensearch-py 3.2 passes query params through verbatim; Python
                # False becomes "False", which OpenSearch rejects. Use wire form.
                params={"scroll": SEARCH_SCROLL_TTL, "allow_partial_search_results": "false"},
            )
            while True:
                scroll_id = response.get("_scroll_id", scroll_id)
                if response.get("timed_out") or response.get("_shards", {}).get("failed", 0):
                    raise RuntimeError("OpenSearch returned incomplete detection results")
                hits = response["hits"]["hits"]
                if not hits:
                    break
                if not scroll_id:
                    raise RuntimeError("OpenSearch did not return a scroll context")
                for hit in hits:
                    yield hit["_source"] | {"_id": hit["_id"]}
                response = self.client.scroll(
                    body={"scroll_id": scroll_id, "scroll": SEARCH_SCROLL_TTL}
                )
        finally:
            if scroll_id:
                try:
                    self.client.clear_scroll(body={"scroll_id": [scroll_id]})
                except Exception as exc:
                    logger.warning("could not clear detection scroll: %s", exc)

    def _search_matches(self, rule: RuleFile) -> Iterator[dict[str, Any]]:
        """Finish the snapshot before emitting matches or delivering webhooks.

        A single-event rule spills to /tmp beyond 8 MiB instead of retaining
        every event in RAM. This also keeps slow webhook delivery from holding
        a scroll open and prevents alerts from partial aggregation results.
        """
        with closing(self._search_events(rule)) as events:
            if rule.has_aggregation:
                for key, count, sample in aggregate_events(rule.ast, rule.selection_raw, events):
                    yield {"_group_key": ",".join(key), "_count": count, "_sample": sample}
            else:
                with SpooledTemporaryFile(
                    max_size=MATCH_SPOOL_BYTES, mode="w+t", encoding="utf-8"
                ) as spool:
                    for event in events:
                        spool.write(json.dumps(event) + "\n")
                    spool.seek(0)
                    for line in spool:
                        yield json.loads(line)

    def _alert_document(self, rule: RuleFile, match: dict[str, Any]) -> dict[str, Any]:
        if rule.has_aggregation:
            sample = match.get("_sample") or {}
            count = int(match.get("_count", 1))
            key = match.get("_group_key", "")
        else:
            sample = match
            count = 1
            key = str(match.get("_id", ""))
        sample = {k: v for k, v in sample.items() if not k.startswith("_")}
        return {
            "@timestamp": datetime.now(UTC).isoformat(),
            "rule": {
                "id": rule.rule_id,
                "title": rule.title,
                "level": rule.level,
                "description": rule.description,
                "mitre": rule.mitre,
            },
            "alert": {
                "count": count,
                "group_key": key,
                "fingerprint": fingerprint(rule.rule_id, key),
                "sample": sample,
            },
        }

    def process_rule(self, rule: RuleFile) -> int:
        with closing(self._search_matches(rule)) as matches:
            return self._emit_matches(rule, matches)

    def _emit_matches(self, rule: RuleFile, matches: Iterator[dict[str, Any]]) -> int:
        created = 0
        for match in matches:
            key = match.get("_group_key", "") if rule.has_aggregation else str(match.get("_id", ""))
            fp = fingerprint(rule.rule_id, key)
            if self._recently_alerted(fp):
                continue
            doc = self._alert_document(rule, match)
            # the index API rejects wildcards - write into today's daily index
            alert_index = datetime.now(UTC).strftime("alerts-%Y.%m.%d")
            self.client.index(index=alert_index, body=doc)
            self._remember_alert(fp, rule.rule_id, int(doc["alert"]["count"]))
            message = (
                f"[SIEM] {rule.level.upper()}: {rule.title}\n"
                f"MITRE: {', '.join(rule.mitre) or 'n/a'}\n"
                f"count: {doc['alert']['count']}"
            )
            validation_run = get_field(doc["alert"]["sample"], "labels.siem_validation")
            if not (
                isinstance(validation_run, str) and re.fullmatch(r"[0-9a-f]{32}", validation_run)
            ):
                send_alert(self.cfg.webhook_type, self.cfg.webhook_url, message)
            logger.info("alert created: rule=%s key=%s", rule.rule_id, key)
            created += 1
        return created

    # ----------------------------------------------------------- maintenance --

    def maintenance(self) -> None:
        """Prefer old logs over alert history, protecting active/lookback indices."""
        # A refreshed fingerprint can change during the scan. OpenSearch skips
        # it on version conflict so an active cooldown survives cleanup.
        keep_minutes = max(self.cfg.cooldown_minutes, self.cfg.lookback_minutes, 1)
        try:
            self.client.delete_by_query(
                index=STATE_INDEX,
                body={"query": {"range": {"last_alert": {"lt": f"now-{keep_minutes}m"}}}},
                params={"conflicts": "proceed"},
            )
        except NotFoundError:
            pass
        except Exception as exc:
            logger.warning("could not expire old cooldown records: %s", exc)
        try:
            stats = self.client.indices.stats(index="logs-*,alerts-*")
            sizes = {
                name: s["total"]["store"]["size_in_bytes"] for name, s in stats["indices"].items()
            }
            total = sum(sizes.values())
            cap = self.cfg.max_total_index_size_gb * BYTES_PER_GB
            if cap <= 0:
                logger.warning("quota cleanup skipped: MAX_TOTAL_INDEX_SIZE_GB must be positive")
                return
            if total <= cap:
                logger.debug("index size %.2f GB within cap", total / BYTES_PER_GB)
                return
            now = datetime.now(UTC)
            protected_since = min(
                now.date(), (now - timedelta(minutes=self.cfg.lookback_minutes)).date()
            )
            candidates = []
            for name in sizes:
                match = DAILY_INDEX.fullmatch(name)
                if not match:
                    continue  # Never delete unfamiliar or non-daily indices by quota.
                try:
                    day = datetime.strptime(match[2], "%Y.%m.%d").date()
                except ValueError:
                    continue
                if day >= protected_since:
                    continue
                candidates.append((0 if name.startswith("logs-") else 1, day, name))
            removed = 0
            for _priority, _day, name in sorted(candidates):
                if total <= cap * 0.8:
                    break
                if _priority == 1 and total <= cap:
                    break  # Do not discard alert history just to create extra headroom.
                try:
                    self.client.indices.delete(index=name)
                except NotFoundError:
                    continue
                total -= sizes[name]
                removed += 1
                logger.info("quota cleanup: deleted %s", name)
            logger.info("quota cleanup done: removed %d indices", removed)
            if total > cap:
                logger.warning(
                    "index quota still exceeded (%.2f/%.2f GB); active or unrecognized "
                    "indices were protected; reduce ingestion or increase the cap",
                    total / BYTES_PER_GB,
                    cap / BYTES_PER_GB,
                )
        except Exception as exc:
            logger.warning("maintenance failed: %s", exc)

    # ------------------------------------------------------------------ loop --

    def run_once(self) -> int:
        self._ensure_state_index()
        created = 0
        for rule in self.rules:
            try:
                created += self.process_rule(rule)
            except Exception as exc:
                logger.exception("rule %s failed: %s", rule.rule_id, exc)
        return created

    def run_forever(self) -> None:
        while True:
            try:
                created = self.run_once()
                logger.info("cycle done: %d new alerts", created)
            except Exception as exc:
                logger.exception("cycle failed: %s", exc)
            self.cycles += 1
            if self.cycles % MAINTENANCE_EVERY_CYCLES == 0:
                self.maintenance()
            time.sleep(self.cfg.interval_seconds)


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stdout,
    )
    engine = Engine(Config.from_env())
    engine.run_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
