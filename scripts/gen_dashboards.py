"""Generate dashboards/siem-overview.ndjson (OpenSearch Dashboards saved objects).

Run after changing dashboards:  python scripts/gen_dashboards.py
Output is committed as a static file; `make up` imports it automatically.
"""

from __future__ import annotations

import json
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "dashboards" / "siem-overview.ndjson"

LOG_FIELDS = [
    ("@timestamp", "date", ["date"]),
    ("container.name", "string", ["keyword"]),
    ("destination.port", "number", ["long"]),
    ("event.action", "string", ["keyword"]),
    ("event.code", "string", ["keyword"]),
    ("event.dataset", "string", ["keyword"]),
    ("event.hour", "number", ["long"]),
    ("event.outcome", "string", ["keyword"]),
    ("host.name", "string", ["keyword"]),
    ("message", "string", ["text"]),
    ("process.command_line", "string", ["keyword"]),
    ("process.name", "string", ["keyword"]),
    ("source.ip", "string", ["ip"]),
    ("user.effective.name", "string", ["keyword"]),
    ("user.name", "string", ["keyword"]),
    ("user.target.group.name", "string", ["keyword"]),
]


def field_entry(name: str, ftype: str, es_types: list[str]) -> dict:
    return {
        "name": name,
        "type": ftype,
        "esTypes": es_types,
        "count": 0,
        "scripted": False,
        "searchable": True,
        "aggregatable": True,
        "readFromDocValues": True,
    }


def index_pattern(obj_id: str, title: str, fields: list[tuple]) -> dict:
    return {
        "type": "index-pattern",
        "id": obj_id,
        "attributes": {
            "title": title,
            "timeFieldName": "@timestamp",
            "fields": json.dumps([field_entry(*f) for f in fields]),
        },
        "references": [],
    }


def visualization(
    obj_id: str, title: str, index_ref: str, vis_state: dict, search_source: dict
) -> dict:
    ref_name = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return {
        "type": "visualization",
        "id": obj_id,
        "attributes": {
            "title": title,
            "visState": json.dumps(vis_state),
            "uiStateJSON": "{}",
            "description": "",
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(search_source)},
        },
        "references": [{"id": index_ref, "type": "index-pattern", "name": ref_name}],
    }


def histogram_vis() -> dict:
    return {
        "title": "Events over time by dataset",
        "type": "histogram",
        "params": {
            "type": "histogram",
            "grid": {"categoryLines": False},
            "categoryAxes": [
                {
                    "id": "CategoryAxis-1",
                    "type": "category",
                    "position": "bottom",
                    "show": True,
                    "scale": {"type": "linear"},
                    "labels": {"show": True, "truncate": 100},
                    "title": {"text": "@timestamp"},
                }
            ],
            "valueAxes": [
                {
                    "id": "ValueAxis-1",
                    "name": "LeftAxis-1",
                    "type": "value",
                    "position": "left",
                    "show": True,
                    "scale": {"type": "linear", "mode": "normal"},
                    "labels": {"show": True},
                    "title": {"text": "Count"},
                }
            ],
            "seriesParams": [
                {
                    "show": True,
                    "type": "histogram",
                    "mode": "stacked",
                    "data": {"id": "1", "label": "Count"},
                    "drawLinesBetweenPoints": False,
                    "showCircles": False,
                    "valueAxis": "ValueAxis-1",
                }
            ],
            "addTooltip": True,
            "addLegend": True,
            "legendPosition": "right",
            "times": [],
            "addTimeMarker": False,
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {
                "id": "2",
                "enabled": True,
                "type": "date_histogram",
                "schema": "segment",
                "params": {
                    "field": "@timestamp",
                    "useNormalizedEsInterval": True,
                    "interval": "auto",
                    "drop_partials": False,
                    "min_doc_count": 1,
                    "extended_bounds": {},
                },
            },
            {
                "id": "3",
                "enabled": True,
                "type": "terms",
                "schema": "split",
                "params": {
                    "field": "event.dataset",
                    "size": 5,
                    "order": "desc",
                    "orderBy": "_key",
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                },
            },
        ],
    }


def alerts_table_vis() -> dict:
    return {
        "title": "Recent alerts by rule",
        "type": "table",
        "params": {
            "perPage": 10,
            "showPartialRows": False,
            "showMeticsAtAllLevels": False,
            "showTotal": False,
            "totalFunc": "sum",
            "percentageCol": "",
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "bucket",
                "params": {
                    "field": "rule.title",
                    "size": 20,
                    "order": "desc",
                    "orderBy": "1",
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                },
            },
            {
                "id": "3",
                "enabled": True,
                "type": "terms",
                "schema": "bucket",
                "params": {
                    "field": "rule.level",
                    "size": 5,
                    "order": "desc",
                    "orderBy": "1",
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                },
            },
        ],
    }


def timeline_table_vis() -> dict:
    return {
        "title": "Log activity by host",
        "type": "table",
        "params": {
            "perPage": 10,
            "showPartialRows": False,
            "showMeticsAtAllLevels": False,
            "showTotal": False,
            "totalFunc": "sum",
            "percentageCol": "",
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {
                "id": "2",
                "enabled": True,
                "type": "terms",
                "schema": "bucket",
                "params": {
                    "field": "host.name",
                    "size": 15,
                    "order": "desc",
                    "orderBy": "1",
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                },
            },
            {
                "id": "3",
                "enabled": True,
                "type": "terms",
                "schema": "bucket",
                "params": {
                    "field": "event.action",
                    "size": 10,
                    "order": "desc",
                    "orderBy": "1",
                    "otherBucket": False,
                    "otherBucketLabel": "Other",
                    "missingBucket": False,
                    "missingBucketLabel": "Missing",
                },
            },
        ],
    }


def dashboard() -> dict:
    panels = [
        ("panel_1", "1", "siem-vis-timeline", {"h": 15, "i": "1", "w": 24, "x": 0, "y": 0}),
        ("panel_2", "2", "siem-vis-alerts", {"h": 15, "i": "2", "w": 24, "x": 24, "y": 0}),
        ("panel_3", "3", "siem-vis-hosts", {"h": 15, "i": "3", "w": 48, "x": 0, "y": 15}),
    ]
    panels_json = [
        {
            "embeddableConfig": {"enhancements": {}},
            "gridData": grid,
            "panelIndex": index,
            "panelRefName": ref,
            "version": "1",
            "type": "visualization",
        }
        for ref, index, _, grid in panels
    ]
    references = [
        {"id": vis_id, "type": "visualization", "name": ref} for ref, _, vis_id, _ in panels
    ]
    return {
        "type": "dashboard",
        "id": "siem-dashboard",
        "attributes": {
            "title": "SIEM Overview",
            "hits": 0,
            "description": "homelab-siem overview: events, alerts, hosts",
            "panelsJSON": json.dumps(panels_json),
            "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
            "version": 1,
            "timeRestore": False,
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {"query": {"query": "", "language": "kuery"}, "filter": []}
                )
            },
        },
        "references": references,
    }


def alert_search() -> dict:
    index_ref = "kibanaSavedObjectMeta.searchSourceJSON.index"
    return {
        "type": "search",
        "id": "siem-search-alert-triage",
        "attributes": {
            "title": "SIEM Alert Triage",
            "description": "Inspect recent detections and their rule metadata",
            "columns": ["rule.title", "rule.level", "rule.mitre", "alert.count"],
            "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "indexRefName": index_ref,
                        "query": {"language": "kuery", "query": ""},
                        "filter": [],
                    }
                )
            },
        },
        "references": [{"type": "index-pattern", "id": "siem-index-alerts", "name": index_ref}],
    }


def main() -> None:
    search_source = {"index": "", "query": {"query": "", "language": "kuery"}, "filter": []}

    def vis(obj_id: str, title: str, index_ref: str, vis_state: dict) -> dict:
        source = {**search_source, "index": index_ref}
        return visualization(obj_id, title, index_ref, vis_state, source)

    objects = [
        index_pattern("siem-index-logs", "logs-*", LOG_FIELDS),
        index_pattern(
            "siem-index-alerts",
            "alerts-*",
            [
                ("@timestamp", "date", ["date"]),
                ("alert.count", "number", ["long"]),
                ("alert.group_key", "string", ["keyword"]),
                ("rule.id", "string", ["keyword"]),
                ("rule.level", "string", ["keyword"]),
                ("rule.mitre", "string", ["keyword"]),
                ("rule.title", "string", ["keyword"]),
            ],
        ),
        vis("siem-vis-timeline", "Events over time by dataset", "siem-index-logs", histogram_vis()),
        vis("siem-vis-alerts", "Recent alerts by rule", "siem-index-alerts", alerts_table_vis()),
        vis("siem-vis-hosts", "Log activity by host", "siem-index-logs", timeline_table_vis()),
        alert_search(),
        dashboard(),
    ]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(obj, separators=(",", ":")) for obj in objects]
    OUT.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUT} ({len(lines)} saved objects)")


if __name__ == "__main__":
    main()
