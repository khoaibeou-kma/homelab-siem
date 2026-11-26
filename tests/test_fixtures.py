"""Every rule must have one matching and one non-matching fixture."""

from __future__ import annotations

import json
from pathlib import Path

from detector.matcher import aggregation_matches, event_matches


def _load(path: Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))


def test_fixture_files_exist(rules, fixtures_dir: Path) -> None:
    for rule in rules:
        directory = fixtures_dir / rule.rule_id
        assert (directory / "match.json").exists(), f"{rule.path.name}: no match.json"
        assert (directory / "no_match.json").exists(), f"{rule.path.name}: no no_match.json"


def test_match_fixture_matches(rules, fixtures_dir: Path) -> None:
    for rule in rules:
        events = _load(fixtures_dir / rule.rule_id / "match.json")
        if rule.has_aggregation:
            groups = aggregation_matches(rule.ast, rule.selection_raw, events)
            assert groups, f"{rule.path.name}: match fixture does not cross threshold"
        else:
            assert len(events) >= 1
            assert event_matches(rule.ast, rule.selection_raw, events[0]), (
                f"{rule.path.name}: match fixture does not match"
            )


def test_no_match_fixture_does_not_match(rules, fixtures_dir: Path) -> None:
    for rule in rules:
        events = _load(fixtures_dir / rule.rule_id / "no_match.json")
        if rule.has_aggregation:
            groups = aggregation_matches(rule.ast, rule.selection_raw, events)
            assert not groups, f"{rule.path.name}: no_match fixture crossed threshold"
        else:
            assert not event_matches(rule.ast, rule.selection_raw, events[0]), (
                f"{rule.path.name}: no_match fixture unexpectedly matched"
            )
