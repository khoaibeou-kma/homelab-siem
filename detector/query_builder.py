"""Build OpenSearch queries from parsed Sigma detections.

Mirrors matcher.py semantics (shared condition AST; enforced by tests).
Aggregation rules are evaluated in Python (see engine.py) over the matched
documents, so only the base query is built here.
"""

from __future__ import annotations

from typing import Any

from .detection import ConditionAST, FieldCondition, parse_selection


def _escape_wildcard(value: str) -> str:
    return value.replace("\\", "\\\\").replace("?", "\\?")


def _wildcard_query(field: str, pattern: str) -> dict[str, Any]:
    return {
        "wildcard": {
            field: {"value": _escape_wildcard(pattern), "case_insensitive": True},
        }
    }


def _field_query(cond: FieldCondition) -> dict[str, Any]:
    require_all = "all" in cond.modifiers
    queries: list[dict[str, Any]] = []

    for value in cond.values:
        if cond.field == "__keyword__":
            queries.append(_wildcard_query("message", f"*{value}*"))
            continue

        if value is None:
            queries.append({"bool": {"must_not": {"exists": {"field": cond.field}}}})
            continue

        if "exists" in cond.modifiers:
            if bool(value):
                queries.append({"exists": {"field": cond.field}})
            else:
                queries.append({"bool": {"must_not": {"exists": {"field": cond.field}}}})
            continue

        if isinstance(value, bool):
            queries.append({"term": {cond.field: value}})
            continue

        if any(m in cond.modifiers for m in ("gte", "gt", "lte", "lt")):
            op = next(m for m in cond.modifiers if m in ("gte", "gt", "lte", "lt"))
            queries.append({"range": {cond.field: {op: value}}})
            continue

        pattern = str(value)
        if "contains" in cond.modifiers:
            queries.append(_wildcard_query(cond.field, f"*{pattern}*"))
        elif "startswith" in cond.modifiers:
            queries.append(_wildcard_query(cond.field, f"{pattern}*"))
        elif "endswith" in cond.modifiers:
            queries.append(_wildcard_query(cond.field, f"*{pattern}"))
        else:
            if any(c in pattern for c in "*?"):
                queries.append(_wildcard_query(cond.field, pattern))
            else:
                queries.append({"term": {cond.field: value}})

    if require_all:
        return {"bool": {"must": queries}}
    if len(queries) == 1:
        return queries[0]
    return {"bool": {"should": queries, "minimum_should_match": 1}}


def _eval_node(node: tuple, selections: dict[str, list[FieldCondition]]) -> dict[str, Any]:
    kind = node[0]
    if kind == "sel":
        return {"bool": {"filter": [_field_query(c) for c in selections[node[1]]]}}
    if kind == "and":
        return {
            "bool": {"filter": [_eval_node(node[1], selections), _eval_node(node[2], selections)]}
        }
    if kind == "or":
        return {
            "bool": {
                "should": [_eval_node(node[1], selections), _eval_node(node[2], selections)],
                "minimum_should_match": 1,
            }
        }
    if kind == "not":
        return {"bool": {"must_not": [_eval_node(node[1], selections)]}}
    if kind in ("any_of", "all_of"):
        clauses = [_eval_node(("sel", name), selections) for name in node[1]]
        if kind == "any_of":
            return {"bool": {"should": clauses, "minimum_should_match": 1}}
        return {"bool": {"filter": clauses}}
    raise ValueError(f"unknown AST node {kind!r}")


def build_query(ast: ConditionAST, selection_raw: dict[str, Any]) -> dict[str, Any]:
    """Search body (query only) for the base expression of a rule."""
    selections = {name: parse_selection(raw) for name, raw in selection_raw.items()}
    return _eval_node(ast.base, selections)
