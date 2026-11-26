"""Standalone Sigma rule validator used by CI and `make lint`.

Checks, for every rules/sigma/*.yml:
- pySigma can parse the YAML (authentic Sigma format)
- required metadata present (id, title, level, tags with attack.*)
- condition uses only the modifiers/grammar supported by the engine
- matching + non-matching fixtures exist under tests/fixtures/<rule-id>/
"""

from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

from detector.sigma_loader import load_rule  # noqa: E402


def main() -> int:
    quiet = "--quiet" in sys.argv[1:]
    rules_dir = REPO / "rules" / "sigma"
    fixtures_dir = REPO / "tests" / "fixtures"
    paths = sorted(rules_dir.glob("*.yml"))
    if len(paths) < 12:
        print(f"FAIL: expected at least 12 rules, found {len(paths)}")
        return 1

    failures: list[str] = []
    for path in paths:
        try:
            rule = load_rule(path)
        except Exception as exc:
            failures.append(f"{path.name}: {exc}")
            continue
        if not rule.mitre:
            failures.append(f"{path.name}: no attack.* tag")
        fixture_dir = fixtures_dir / rule.rule_id
        for name in ("match.json", "no_match.json"):
            if not (fixture_dir / name).exists():
                failures.append(f"{path.name}: missing fixture {fixture_dir.name}/{name}")

    if failures:
        print("RULE VALIDATION FAILED:")
        for line in failures:
            print(" -", line)
        return 1
    if not quiet:
        print(f"OK: {len(paths)} rules validated")
    return 0


if __name__ == "__main__":
    sys.exit(main())
