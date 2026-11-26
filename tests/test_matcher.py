"""Unit tests for the condition parser, matcher semantics and aggregations."""

from __future__ import annotations

import pytest
from detector.detection import ConditionError, parse_condition
from detector.matcher import (
    _wildcard_match,
    aggregation_matches,
    event_matches,
    get_field,
    match_field_condition,
)
from detector.query_builder import build_query


def _match(detection: dict, event: dict) -> bool:
    names = list(detection)
    ast = parse_condition(str(detection["condition"]), [n for n in names if n != "condition"])
    selections = {k: v for k, v in detection.items() if k != "condition"}
    return event_matches(ast, selections, event)


class TestGetField:
    def test_nested(self) -> None:
        assert get_field({"user": {"name": "bob"}}, "user.name") == "bob"

    def test_flat_dotted_key(self) -> None:
        assert get_field({"user.name": "bob"}, "user.name") == "bob"

    def test_missing(self) -> None:
        assert get_field({"a": 1}, "user.name") is None or True  # returns MISSING sentinel
        from detector.matcher import MISSING

        assert get_field({"a": 1}, "user.name") is MISSING


class TestWildcards:
    def test_star(self) -> None:
        assert _wildcard_match("adm*", "admin")
        assert not _wildcard_match("adm*", "root")

    def test_question(self) -> None:
        assert _wildcard_match("us?r", "user")

    def test_case_insensitive(self) -> None:
        assert _wildcard_match("ADMIN", "admin")


class TestModifiers:
    def test_contains_case_insensitive(self) -> None:
        cond = parse_selection_field("process.command_line|contains", "iex")
        assert match_field_condition(cond, {"process": {"command_line": "powershell -c IEX (1)"}})

    def test_startswith(self) -> None:
        cond = parse_selection_field("process.command_line|startswith", "/usr/sbin")
        assert match_field_condition(cond, {"process": {"command_line": "/usr/sbin/usermod"}})
        assert not match_field_condition(cond, {"process": {"command_line": "/bin/ls"}})

    def test_endswith(self) -> None:
        cond = parse_selection_field("file.name|endswith", ".exe")
        assert match_field_condition(cond, {"file": {"name": "evil.exe"}})
        assert not match_field_condition(cond, {"file": {"name": "evil.exe.bak"}})

    def test_gte_lte(self) -> None:
        assert match_field_condition(
            parse_selection_field("event.hour|gte", 22), {"event": {"hour": 23}}
        )
        assert not match_field_condition(
            parse_selection_field("event.hour|gte", 22), {"event": {"hour": 9}}
        )
        assert not match_field_condition(parse_selection_field("event.hour|gte", 22), {})

    def test_exists_true_false(self) -> None:
        assert match_field_condition(
            parse_selection_field("destination.port|exists", True), {"destination": {"port": 80}}
        )
        assert not match_field_condition(parse_selection_field("destination.port|exists", True), {})
        assert match_field_condition(parse_selection_field("destination.port|exists", False), {})

    def test_null_means_absent(self) -> None:
        assert match_field_condition(parse_selection_field("user.name", None), {})
        assert not match_field_condition(
            parse_selection_field("user.name", None), {"user": {"name": "bob"}}
        )

    def test_list_is_or(self) -> None:
        cond = parse_selection_field("event.action", ["a", "b"])
        assert match_field_condition(cond, {"event": {"action": "b"}})
        assert not match_field_condition(cond, {"event": {"action": "c"}})

    def test_all_is_and(self) -> None:
        cond = parse_selection_field("process.command_line|contains|all", ["-enc", "-nop"])
        assert match_field_condition(
            cond, {"process": {"command_line": "powershell -enc x -nop y"}}
        )
        assert not match_field_condition(cond, {"process": {"command_line": "powershell -enc x"}})


def parse_selection_field(key: str, value):
    from detector.detection import FieldCondition, parse_field_key

    name, modifiers = parse_field_key(key)
    values = value if isinstance(value, list) else [value]
    return FieldCondition(field=name, modifiers=modifiers, values=values)


class TestConditionGrammar:
    def test_and_or_parens(self) -> None:
        detection = {
            "sel_login": {"event.action": "logon_success"},
            "sel_hi": {"event.hour|gte": 22},
            "sel_lo": {"event.hour|lte": 5},
            "condition": "sel_login and (sel_hi or sel_lo)",
        }
        assert _match(detection, {"event": {"action": "logon_success", "hour": 3}})
        assert not _match(detection, {"event": {"action": "logon_success", "hour": 14}})

    def test_not(self) -> None:
        detection = {"sel": {"user.name": "root"}, "condition": "not sel"}
        assert _match(detection, {"user": {"name": "bob"}})
        assert not _match(detection, {"user": {"name": "root"}})

    def test_one_of_glob(self) -> None:
        detection = {
            "sel_a": {"user.name": "a"},
            "sel_b": {"user.name": "b"},
            "condition": "1 of sel_*",
        }
        assert _match(detection, {"user": {"name": "b"}})
        assert not _match(detection, {"user": {"name": "z"}})

    def test_all_of_them(self) -> None:
        detection = {
            "sel_a": {"user.name": "a"},
            "sel_role": {"user.role": "admin"},
            "condition": "all of them",
        }
        assert _match(detection, {"user": {"name": "a", "role": "admin"}})
        assert not _match(detection, {"user": {"name": "a"}})

    def test_unknown_selection_rejected(self) -> None:
        with pytest.raises(ConditionError):
            parse_condition("nope", ["sel"])

    def test_aggregation_parsed(self) -> None:
        ast = parse_condition("sel | count(user.name) by source.ip > 5", ["sel"])
        assert ast.aggregation is not None
        assert ast.aggregation.field == "user.name"
        assert ast.aggregation.group_fields == ["source.ip"]
        assert ast.aggregation.threshold == 5

    def test_multi_field_group(self) -> None:
        ast = parse_condition("sel | count() by user.name,source.ip > 10", ["sel"])
        assert ast.aggregation is not None
        assert ast.aggregation.group_fields == ["user.name", "source.ip"]
        assert ast.aggregation.field is None


class TestAggregations:
    def test_count_events_by_group(self) -> None:
        detection = {
            "sel": {"event.action": "ssh_login_failed"},
            "condition": "sel | count() by source.ip > 3",
        }
        ast = parse_condition(detection["condition"], ["sel"])
        events = [
            {"event": {"action": "ssh_login_failed"}, "source": {"ip": "1.1.1.1"}} for _ in range(4)
        ]
        groups = aggregation_matches(
            ast, {k: v for k, v in detection.items() if k != "condition"}, events
        )
        assert groups and groups[0][1] == 4

    def test_count_distinct_field(self) -> None:
        detection = {
            "sel": {"event.action": "ssh_login_failed"},
            "condition": "sel | count(user.name) by source.ip > 2",
        }
        ast = parse_condition(detection["condition"], ["sel"])
        events = [
            {
                "event": {"action": "ssh_login_failed"},
                "source": {"ip": "2.2.2.2"},
                "user": {"name": f"u{i}"},
            }
            for i in range(3)
        ]
        groups = aggregation_matches(
            ast, {k: v for k, v in detection.items() if k != "condition"}, events
        )
        assert groups and groups[0][1] == 3
        # duplicate values must not inflate the distinct count
        groups2 = aggregation_matches(
            ast, {k: v for k, v in detection.items() if k != "condition"}, [*events, events[0]]
        )
        assert groups2[0][1] == 3


class TestQueryBuilder:
    def test_contains_becomes_wildcard(self) -> None:
        ast = parse_condition("sel", ["sel"])
        query = build_query(ast, {"sel": {"user.name|contains": "admin"}})
        assert query["bool"]["filter"][0]["wildcard"]["user.name"]["value"] == "*admin*"
        assert query["bool"]["filter"][0]["wildcard"]["user.name"]["case_insensitive"] is True

    def test_gte_becomes_range(self) -> None:
        ast = parse_condition("sel", ["sel"])
        query = build_query(ast, {"sel": {"event.hour|gte": 22}})
        assert query["bool"]["filter"][0]["range"]["event.hour"]["gte"] == 22

    def test_exists_false(self) -> None:
        ast = parse_condition("sel", ["sel"])
        query = build_query(ast, {"sel": {"destination.port|exists": False}})
        assert "must_not" in query["bool"]["filter"][0]["bool"]

    def test_or_condition(self) -> None:
        detection = {
            "sel_a": {"user.name": "a"},
            "sel_b": {"user.name": "b"},
            "condition": "sel_a or sel_b",
        }
        ast = parse_condition(detection["condition"], ["sel_a", "sel_b"])
        query = build_query(ast, {k: v for k, v in detection.items() if k != "condition"})
        assert query["bool"]["minimum_should_match"] == 1
