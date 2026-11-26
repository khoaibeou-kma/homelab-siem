"""Load and validate Sigma rules from the rules directory.

pySigma parses and validates the YAML (real Sigma format - rules stay portable
to sigma-cli / other SIEMs). The engine additionally needs the raw YAML dict
for metadata and the project-supported condition AST (see detection.py).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from sigma.rule import SigmaRule

from .detection import ConditionAST, ConditionError, parse_condition, parse_field_key


@dataclass(frozen=True)
class RuleFile:
    path: Path
    sigma: SigmaRule
    raw: dict[str, Any]
    rule_id: str
    title: str
    level: str
    description: str
    mitre: list[str]
    condition: str
    selection_raw: dict[str, Any]
    ast: ConditionAST

    @property
    def has_aggregation(self) -> bool:
        return self.ast.aggregation is not None


def _mitre_tags(raw: dict[str, Any]) -> list[str]:
    tags = raw.get("tags") or []
    return [str(t) for t in tags if str(t).startswith("attack.")]


def load_rule(path: Path) -> RuleFile:
    raw: dict[str, Any] = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: not a YAML mapping")

    sigma = SigmaRule.from_yaml(path.read_text(encoding="utf-8"))

    for required in ("id", "title", "detection", "tags"):
        if required not in raw:
            raise ValueError(f"{path}: missing required field {required!r}")
    detection = raw["detection"]
    condition = str(detection.get("condition", "")).strip()
    if not condition:
        raise ValueError(f"{path}: detection.condition is empty")

    selections = {k: v for k, v in detection.items() if k not in ("condition", "timeframe")}
    if not selections:
        raise ValueError(f"{path}: no selections defined")

    try:
        ast = parse_condition(condition, list(selections))
    except ConditionError as exc:
        raise ValueError(f"{path}: {exc}") from exc

    for selection in selections.values():
        if isinstance(selection, dict):
            for key in selection:
                try:
                    parse_field_key(str(key))
                except ConditionError as exc:
                    raise ValueError(f"{path}: {exc}") from exc

    return RuleFile(
        path=path,
        sigma=sigma,
        raw=raw,
        rule_id=str(raw["id"]),
        title=str(raw["title"]),
        level=str(raw.get("level", "medium")),
        description=str(raw.get("description", "")),
        mitre=_mitre_tags(raw),
        condition=condition,
        selection_raw=selections,
        ast=ast,
    )


def load_rules(rules_dir: str | Path) -> list[RuleFile]:
    directory = Path(rules_dir)
    if not directory.is_dir():
        raise FileNotFoundError(f"rules directory not found: {directory}")
    rules: list[RuleFile] = []
    errors: list[str] = []
    # rglob: rules may live in <dir>/*.yml or <dir>/sigma/*.yml (bind mount)
    for path in sorted(directory.rglob("*.yml")):
        try:
            rules.append(load_rule(path))
        except Exception as exc:
            errors.append(str(exc))
    if errors:
        raise ValueError("invalid rules:\n" + "\n".join(errors))
    return rules
