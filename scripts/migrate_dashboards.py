"""Rotate the legacy Dashboards account while preserving the security user database."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SECURITYADMIN = r"""
set -euo pipefail
cd /usr/share/opensearch
export OPENSEARCH_JAVA_HOME="$PWD/jdk"
tool=plugins/opensearch-security/tools/securityadmin.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
common=(-h 127.0.0.1 -p 9200 -icl -nhnv -cacert config/root-ca.pem
        -cert config/kirk.pem -key config/kirk-key.pem)
if [ "$1" = backup ]; then
    bash "$tool" "${common[@]}" -backup "$work" >&2
    cat "$work/internal_users.yml"
else
    cat > "$work/internal_users.yml"
    bash "$tool" "${common[@]}" -f "$work/internal_users.yml" -t internalusers >&2
fi
"""


def invoke(command: list[str], data: str | None = None) -> str:
    result = subprocess.run(
        command, cwd=ROOT, input=data, capture_output=True, text=True, check=False, timeout=90
    )
    if result.returncode:
        raise SystemExit(f"OpenSearch security operation failed (exit {result.returncode}).")
    return result.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose", default="docker compose --env-file .env")
    args = parser.parse_args()
    prefix = [*shlex.split(args.compose), "exec", "-T", "opensearch"]
    original = invoke([*prefix, "/bin/bash", "-c", SECURITYADMIN, "siem", "backup"])
    users = yaml.safe_load(original)
    if not isinstance(users, dict) or not isinstance(users.get("kibanaserver"), dict):
        raise SystemExit("The cluster has no kibanaserver user. Review its custom security setup.")

    archive = ROOT / "_review"
    archive.mkdir(exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    with (archive / f"siem-internal-users-{stamp}.yml").open("x", encoding="utf-8") as backup:
        backup.write(original)
    print("Saved the original internal users configuration under _review/.", flush=True)
    digest = invoke([*prefix, "/bin/bash", "/opt/siem/bootstrap-security.sh", "hash-dashboards"])
    digest = digest.strip()
    if not re.fullmatch(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", digest):
        raise SystemExit("Invalid Dashboards password hash. The cluster was not changed.")
    users["kibanaserver"]["hash"] = digest
    serialized = yaml.safe_dump(users, sort_keys=False)
    invoke([*prefix, "/bin/bash", "-c", SECURITYADMIN, "siem", "apply"], serialized)
    print("Updated the Dashboards service account. All other user entries were retained.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
