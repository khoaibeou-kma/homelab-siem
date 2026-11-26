"""Sigma condition parsing for the subset used by this project's rules.

Supported condition grammar (documented in docs/DECISIONS.md):

    expr    := or_expr
    or_expr := and_expr ("or" and_expr)*
    and_expr:= unary ("and" unary)*
    unary   := "not" unary | atom
    atom    := "(" or_expr ")" | name | of_expr
    of_expr := ("1" | "all") "of" name_or_glob_or_them

An aggregation suffix ``| count([field]) by group_field(s) OP N`` may follow
the base expression. ``count(field)`` counts distinct values of the field;
``count()`` counts events (Sigma spec semantics).

Selections are plain dicts of ``field[|modifier] -> value``. Supported
modifiers: contains, startswith, endswith, gte, gt, lte, lt, all, exists.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from dataclasses import field as dc_field
from typing import Any

SUPPORTED_MODIFIERS = {
    "contains",
    "startswith",
    "endswith",
    "all",
    "gte",
    "gt",
    "lte",
    "lt",
    "exists",
}

_AGG_RE = re.compile(
    r"^count\(\s*(?P<field>[\w.]*)\s*\)"
    r"(?:\s+by\s+(?P<group>[\w.\s,]+?))?"
    r"\s*(?P<op>>|>=|<|<=|=)\s*(?P<threshold>\d+)$"
)
_TOKEN_RE = re.compile(r"\(|\)|[\w.*]+|[|,]")


class ConditionError(ValueError):
    """Raised when a rule uses unsupported condition syntax."""


@dataclass(frozen=True)
class Aggregation:
    field: str | None  # None -> count events; set -> count distinct values
    group_fields: list[str]
    op: str
    threshold: int


@dataclass(frozen=True)
class ConditionAST:
    base: tuple
    aggregation: Aggregation | None = None


@dataclass(frozen=True)
class FieldCondition:
    field: str
    modifiers: list[str] = dc_field(default_factory=list)
    values: list[Any] = dc_field(default_factory=list)


def parse_field_key(key: str) -> tuple[str, list[str]]:
    parts = [p for p in key.split("|") if p]
    name, modifiers = parts[0], [m.strip() for m in parts[1:]]
    unknown = [m for m in modifiers if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise ConditionError(f"unsupported modifier(s) {unknown} on field {name!r}")
    return name, modifiers


def parse_selection(raw: Any) -> list[FieldCondition]:
    """A selection may be a field->value dict or a list of keyword strings."""
    conditions: list[FieldCondition] = []
    if isinstance(raw, list):
        for value in raw:
            conditions.append(FieldCondition(field="__keyword__", values=[value]))
        return conditions
    if not isinstance(raw, dict):
        raise ConditionError(f"unsupported selection type: {type(raw).__name__}")
    for key, value in raw.items():
        name, modifiers = parse_field_key(str(key))
        values = value if isinstance(value, list) else [value]
        conditions.append(FieldCondition(field=name, modifiers=modifiers, values=list(values)))
    return conditions


class _Tokens:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def next(self) -> str:
        tok = self.peek()
        if tok is None:
            raise ConditionError("unexpected end of condition")
        self.pos += 1
        return tok


def _parse_or(tokens: _Tokens, names: list[str]) -> tuple:
    node = _parse_and(tokens, names)
    while tokens.peek() == "or":
        tokens.next()
        node = ("or", node, _parse_and(tokens, names))
    return node


def _parse_and(tokens: _Tokens, names: list[str]) -> tuple:
    node = _parse_unary(tokens, names)
    while tokens.peek() == "and":
        tokens.next()
        node = ("and", node, _parse_unary(tokens, names))
    return node


def _parse_unary(tokens: _Tokens, names: list[str]) -> tuple:
    tok = tokens.peek()
    if tok == "not":
        tokens.next()
        return ("not", _parse_unary(tokens, names))
    return _parse_atom(tokens, names)


def _parse_atom(tokens: _Tokens, names: list[str]) -> tuple:
    tok = tokens.next()
    if tok == "(":
        node = _parse_or(tokens, names)
        if tokens.next() != ")":
            raise ConditionError("expected closing parenthesis")
        return node
    if tok in ("1", "all"):
        if tokens.next() != "of":
            raise ConditionError(f"expected 'of' after {tok!r}")
        target = tokens.next()
        matched = _expand_of(target, names)
        if tok == "1":
            return ("any_of", matched)
        return ("all_of", matched)
    if tok in names:
        return ("sel", tok)
    raise ConditionError(f"unknown selection reference {tok!r}")


def _expand_of(target: str, names: list[str]) -> list[str]:
    if target == "them":
        return list(names)
    if target.endswith("*"):
        prefix = target[:-1]
        return [n for n in names if n.startswith(prefix)]
    if target in names:
        return [target]
    raise ConditionError(f"'of' reference {target!r} matches no selection")


def parse_condition(condition: str, selection_names: list[str]) -> ConditionAST:
    parts = condition.split("|", 1)
    base_part = parts[0]
    agg_part: str | None = parts[1] if len(parts) > 1 else None
    tokens = _Tokens(_TOKEN_RE.findall(base_part.strip()))
    base = _parse_or(tokens, list(selection_names))
    if tokens.peek() is not None:
        raise ConditionError(
            f"unexpected trailing tokens in condition: {tokens.tokens[tokens.pos :]}"
        )

    aggregation = None
    if agg_part is not None:
        match = _AGG_RE.match(agg_part.strip())
        if not match:
            raise ConditionError(f"unsupported aggregation: {agg_part.strip()!r}")
        group_fields = [g.strip() for g in (match.group("group") or "").split(",") if g.strip()]
        aggregation = Aggregation(
            field=match.group("field") or None,
            group_fields=group_fields,
            op=match.group("op"),
            threshold=int(match.group("threshold")),
        )
    return ConditionAST(base=base, aggregation=aggregation)
