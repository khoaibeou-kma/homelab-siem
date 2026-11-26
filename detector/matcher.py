"""Evaluate parsed Sigma detections against events (pure Python).

Single source of truth for match semantics; the OpenSearch query builder in
``query_builder.py`` must produce equivalent queries. CI enforces that rules
only use modifiers supported here.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Iterable
from typing import Any

from .detection import ConditionAST, FieldCondition, parse_selection

MISSING = object()


def get_field(event: dict[str, Any], path: str) -> Any:
    """Resolve a dotted ECS path against nested or flat event representations."""
    if path in event:
        return event[path]
    node: Any = event
    for part in path.split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return MISSING
    return node


def _wildcard_match(pattern: str, value: str) -> bool:
    """Sigma wildcard semantics (* and ?), case-insensitive."""
    regex = "".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(regex, value, flags=re.IGNORECASE) is not None


def _coerce_str(value: Any) -> str | None:
    if value is MISSING or value is None:
        return None
    if isinstance(value, str):
        return value
    return str(value)


def _compare(op: str, actual: Any, threshold: float) -> bool | None:
    if actual is MISSING or actual is None:
        return None
    try:
        number = float(actual)
    except (TypeError, ValueError):
        return None
    return {
        "gte": number >= threshold,
        "gt": number > threshold,
        "lte": number <= threshold,
        "lt": number < threshold,
    }[op]


def match_field_condition(cond: FieldCondition, event: dict[str, Any]) -> bool:
    require_all = "all" in cond.modifiers
    results: list[bool] = []
    for value in cond.values:
        if cond.field == "__keyword__":
            actual = get_field(event, "message")
            actual_str = _coerce_str(actual)
            results.append(actual_str is not None and _wildcard_match(str(value), actual_str))
            continue
        actual = get_field(event, cond.field)

        if value is None:
            results.append(actual is MISSING or actual is None)
            continue

        if "exists" in cond.modifiers:
            wanted = bool(value)
            present = actual is not MISSING and actual is not None
            results.append(present == wanted)
            continue

        if isinstance(value, bool):
            results.append(actual is value)
            continue

        if any(m in cond.modifiers for m in ("gte", "gt", "lte", "lt")):
            op = next(m for m in cond.modifiers if m in ("gte", "gt", "lte", "lt"))
            outcome = _compare(op, actual, float(value))
            if outcome is not None:
                results.append(outcome)
                continue
            results.append(False)
            continue

        actual_str = _coerce_str(actual)
        if actual_str is None:
            results.append(False)
            continue

        pattern = str(value)
        if "contains" in cond.modifiers:
            results.append(_wildcard_match(f"*{pattern}*", actual_str))
        elif "startswith" in cond.modifiers:
            results.append(_wildcard_match(f"{pattern}*", actual_str))
        elif "endswith" in cond.modifiers:
            results.append(_wildcard_match(f"*{pattern}", actual_str))
        else:
            results.append(_wildcard_match(pattern, actual_str))

    if require_all:
        return bool(results) and all(results)
    return any(results)


def _eval_node(
    node: tuple, selections: dict[str, list[FieldCondition]], event: dict[str, Any]
) -> bool:
    kind = node[0]
    if kind == "sel":
        conditions = selections[node[1]]
        return all(match_field_condition(c, event) for c in conditions)
    if kind == "and":
        return _eval_node(node[1], selections, event) and _eval_node(node[2], selections, event)
    if kind == "or":
        return _eval_node(node[1], selections, event) or _eval_node(node[2], selections, event)
    if kind == "not":
        return not _eval_node(node[1], selections, event)
    if kind == "any_of":
        return any(_eval_node(("sel", name), selections, event) for name in node[1])
    if kind == "all_of":
        return all(_eval_node(("sel", name), selections, event) for name in node[1])
    raise ValueError(f"unknown AST node {kind!r}")


def event_matches(ast: ConditionAST, selection_raw: dict[str, Any], event: dict[str, Any]) -> bool:
    selections = {name: parse_selection(raw) for name, raw in selection_raw.items()}
    return _eval_node(ast.base, selections, event)


def _group_key(event: dict[str, Any], group_fields: list[str]) -> tuple:
    return tuple(
        str(get_field(event, f)) if get_field(event, f) is not MISSING else "" for f in group_fields
    )


def _threshold_ok(op: str, count: int, threshold: int) -> bool:
    return {
        ">": count > threshold,
        ">=": count >= threshold,
        "<": count < threshold,
        "<=": count <= threshold,
        "=": count == threshold,
    }[op]


def aggregate_events(
    ast: ConditionAST,
    selection_raw: dict[str, Any],
    events: Iterable[dict[str, Any]],
) -> list[tuple[tuple, int, dict[str, Any]]]:
    """Consume pages once, retaining counts/distinct values and one sample per group.

    Event payloads are not accumulated for the entire lookback window. Exact
    distinct counts still require memory proportional to distinct values.
    """
    assert ast.aggregation is not None
    aggregation = ast.aggregation
    selections = {name: parse_selection(raw) for name, raw in selection_raw.items()}
    counts: dict[tuple, int] = {}
    distinct: dict[tuple, set[str]] = {}
    samples: dict[tuple, dict[str, Any]] = {}
    for event in events:
        if not _eval_node(ast.base, selections, event):
            continue
        key = _group_key(event, aggregation.group_fields)
        run = get_field(event, "labels.siem_validation")
        if isinstance(run, str) and re.fullmatch(r"[0-9a-f]{32}", run):
            key = (*key, run)
        if aggregation.field is None:
            counts[key] = counts.get(key, 0) + 1
        else:
            value = get_field(event, aggregation.field)
            if value is MISSING or value is None:
                continue
            bucket = distinct.setdefault(key, set())
            bucket.add(str(value))
            counts[key] = len(bucket)
        samples.setdefault(key, event)
    results = [
        (key, count, samples[key])
        for key, count in counts.items()
        if _threshold_ok(aggregation.op, count, aggregation.threshold)
    ]
    results.sort(key=lambda result: result[1], reverse=True)
    return results


def aggregation_matches(
    ast: ConditionAST,
    selection_raw: dict[str, Any],
    events: Iterable[dict[str, Any]],
) -> list[tuple[tuple, int]]:
    """Return (group_key, count) pairs above the aggregation threshold."""
    return [(key, count) for key, count, _sample in aggregate_events(ast, selection_raw, events)]


def glob_selections(pattern: str, names: list[str]) -> list[str]:
    return [n for n in names if fnmatch.fnmatchcase(n, pattern)]
