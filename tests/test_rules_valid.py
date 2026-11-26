"""Structural validation of the Sigma rule set."""

from __future__ import annotations

import pytest
from detector.detection import SUPPORTED_MODIFIERS, parse_field_key
from detector.sigma_loader import load_rule


def test_at_least_twelve_rules(rules) -> None:
    assert len(rules) >= 12, f"expected >= 12 rules, found {len(rules)}"


def test_every_rule_has_mitre_tag(rules) -> None:
    for rule in rules:
        assert rule.mitre, f"{rule.path.name}: no attack.* MITRE tag"


def test_unique_rule_ids(rules) -> None:
    ids = [rule.rule_id for rule in rules]
    assert len(ids) == len(set(ids)), "duplicate rule ids"


def test_rules_parse_with_pysigma(rules) -> None:
    for rule in rules:
        assert rule.sigma.detection.parsed_condition, (
            f"{rule.path.name}: pysigma parsed no condition"
        )
        assert rule.sigma.title == rule.title


def test_rule_metadata_present(rules) -> None:
    for rule in rules:
        assert rule.rule_id
        assert rule.title
        assert rule.level in {"informational", "low", "medium", "high", "critical"}
        assert rule.description.strip()


def test_no_unsupported_modifiers(rules) -> None:
    for rule in rules:
        for selection in rule.selection_raw.values():
            if isinstance(selection, dict):
                for key in selection:
                    name, modifiers = parse_field_key(str(key))
                    assert set(modifiers) <= SUPPORTED_MODIFIERS, (
                        f"{rule.path.name}: field {name!r} uses unsupported modifiers {modifiers}"
                    )


def test_load_rule_rejects_unknown_modifier(tmp_path) -> None:
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "title: bad\nid: 11111111-2222-3333-4444-555555555555\ntags: [attack.t1]\n"
        "logsource:\n    category: authentication\n"
        "detection:\n    sel:\n        user.name|base64offset|contains: x\n    condition: sel\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="unsupported modifier"):
        load_rule(bad)
