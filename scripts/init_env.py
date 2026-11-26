"""Create .env from .env.example with a generated OpenSearch admin password.

Usage: python scripts/init_env.py [--force]

Refuses to overwrite an existing .env unless --force is given; --force keeps
existing non-empty values and only regenerates empty ones.
"""

from __future__ import annotations

import argparse
import re
import secrets
import string
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = REPO_ROOT / ".env.example"
ENV_FILE = REPO_ROOT / ".env"

ALPHABET = string.ascii_letters + string.digits + "!@%^*_-+=?"
GENERATED_KEYS = {"OPENSEARCH_ADMIN_PASSWORD", "DASHBOARDS_SERVER_PASSWORD"}
ASSIGNMENT = re.compile(r"^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$")

# OpenSearch demo security requires: >=8 chars, upper+lower+digit+special.


def generate_password(length: int = 20) -> str:
    """Generate a password that satisfies the demo-security complexity policy."""
    rng = secrets.SystemRandom()
    while True:
        pw = "".join(rng.choice(ALPHABET) for _ in range(length))
        if (
            any(c.isupper() for c in pw)
            and any(c.islower() for c in pw)
            and any(c.isdigit() for c in pw)
            and any(c in "!@%^*_-+=?" for c in pw)
        ):
            return pw


def _nonempty(value: str) -> bool:
    value = value.strip()
    return (
        bool(value)
        and not value.startswith("#")
        and not re.fullmatch(r"(?:\"\"|'')\s*(?:#.*)?", value)
    )


def merge_env(template: str, existing: str | None) -> tuple[str, bool]:
    """Fill missing/empty settings without rotating credentials or losing comments."""
    lines = (template if existing is None else existing).splitlines()
    if existing is None:
        # A template placeholder is not an existing user credential.
        lines = [
            f"{match[2]}="
            if (match := ASSIGNMENT.match(line)) and match[2] in GENERATED_KEYS
            else line
            for line in lines
        ]
    assignments: dict[str, int] = {}
    nonempty_values: dict[str, str] = {}
    for index, line in enumerate(lines):
        if match := ASSIGNMENT.match(line):
            assignments[match[2]] = index
            if _nonempty(match[4]):
                nonempty_values[match[2]] = match[4]

    generated_password = False
    for template_line in template.splitlines():
        match = ASSIGNMENT.match(template_line)
        if not match:
            continue
        key, default = match[2], match[4]
        if key in assignments:
            current = ASSIGNMENT.match(lines[assignments[key]])
            assert current is not None
            if _nonempty(current[4]):
                continue
            prefix = "".join(current.group(1, 2, 3))
        else:
            prefix = f"{key}="

        if key in nonempty_values:
            value = nonempty_values[key]
        elif key in GENERATED_KEYS:
            value = generate_password()
            generated_password = True
        else:
            value = default
        if key in assignments:
            lines[assignments[key]] = prefix + value
        else:
            lines.append(prefix + value)
    return "\n".join(lines) + "\n", generated_password


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--force", action="store_true", help="fill missing/empty values; preserve existing settings"
    )
    args = parser.parse_args()

    if not EXAMPLE.exists():
        print(f"missing template: {EXAMPLE}", file=sys.stderr)
        return 1

    if ENV_FILE.exists() and not args.force:
        print(
            f".env already exists at {ENV_FILE} - keeping it (use --force to fill missing values)"
        )
        return 0

    content, generated = merge_env(
        EXAMPLE.read_text(encoding="utf-8"),
        ENV_FILE.read_text(encoding="utf-8") if ENV_FILE.exists() else None,
    )
    if ENV_FILE.exists() and ENV_FILE.read_bytes() == content.encode():
        print("Using the existing local credentials.")
        return 0
    ENV_FILE.write_text(content, encoding="utf-8", newline="\n")
    print(f"wrote {ENV_FILE}")
    if generated:
        print("Generated missing credentials. Read the admin value locally before signing in:")
        print("  findstr OPENSEARCH_ADMIN_PASSWORD .env   (Windows)")
        print("  grep OPENSEARCH_ADMIN_PASSWORD .env      (Linux/macOS)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
