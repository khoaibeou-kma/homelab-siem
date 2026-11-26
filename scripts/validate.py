"""Check the current Compose project's health, loopback ports and telemetry."""

from __future__ import annotations

import argparse
import json
import shlex
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(*command: str, capture: bool = True) -> str:
    result = subprocess.run(command, cwd=ROOT, capture_output=capture, text=True, check=False)
    if result.returncode:
        # Never echo a rendered Compose model or connection credentials.
        raise RuntimeError(f"{command[0]} check failed (exit {result.returncode})")
    return result.stdout.strip() if capture else ""


def check_services(compose: list[str], expected: tuple[str, ...]) -> None:
    for service in expected:
        identifier = run(*compose, "ps", "--status", "running", "-q", service)
        if not identifier:
            raise RuntimeError(f"{service} is not running; run make up or make setup first")
        state = run(
            "docker",
            "inspect",
            "--format",
            "{{.State.Status}} {{if .State.Health}}{{.State.Health.Status}}{{end}}",
            identifier,
        ).split()
        if state not in (["running"], ["running", "healthy"]):
            raise RuntimeError(f"{service}: {' '.join(state)}")
    print("Healthy/running: " + ", ".join(expected), flush=True)


def listener(compose: list[str], service: str, internal: int) -> int:
    address = run(*compose, "port", service, str(internal))
    host, port = address.rsplit(":", 1)
    if host != "127.0.0.1":
        raise RuntimeError(f"{service} is published outside loopback")
    with socket.create_connection((host, int(port)), timeout=5):
        pass
    print(f"Listening: {service} at {address}", flush=True)
    return int(port)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compose", default="docker compose --env-file .env")
    args = parser.parse_args()
    compose = [*shlex.split(args.compose), "--profile", "demo"]

    model = json.loads(run(*compose, "config", "--format", "json"))
    vector = model["services"]["vector"]
    if any(port["target"] == 5140 for port in vector.get("ports", [])):
        raise RuntimeError("syslog is published in the default Compose model")
    if any(mount.get("target") == "/var/run/docker.sock" for mount in vector["volumes"]):
        raise RuntimeError("the default collector has Docker socket access")
    print("Compose syntax and safe default bindings: OK", flush=True)
    check_services(compose, ("opensearch", "opensearch-dashboards", "vector", "detector", "loggen"))
    listener(compose, "opensearch", 9200)
    listener(compose, "opensearch-dashboards", 5601)
    listener(compose, "vector", 5141)
    run(
        *compose,
        "exec",
        "-T",
        "vector",
        "vector",
        "validate",
        "--skip-healthchecks",
        "/etc/vector/vector.toml",
        capture=False,
    )
    run(*compose, "exec", "-T", "detector", "python", "-m", "scripts.validate_rules", capture=False)
    run(*compose, "exec", "-T", "detector", "python", "-m", "detector.simulate", capture=False)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError) as error:
        print(f"FAIL: {error}", file=sys.stderr)
        raise SystemExit(1) from None
