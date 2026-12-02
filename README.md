# Homelab SIEM

[![License: MIT](docs/badges/license.svg)](LICENSE) [![Runtime: Docker Compose](docs/badges/runtime.svg)](#requirements) [![Checks: local evidence](docs/badges/checks.svg)](docs/RELEASE_READINESS.md)

Collect Linux, Windows, router, and selected Docker logs in OpenSearch. Vector normalizes incoming events to Elastic Common Schema (ECS), and a Python detector evaluates 13 Sigma rules mapped to MITRE ATT&CK.

## Architecture

```mermaid
flowchart LR
    Files["Linux auth/syslog and Windows JSON"] --> Vector["Vector · ECS normalization"]
    Demo["Benign demo logs & synthetic validation fixtures"] --> Vector
    Router["Router / firewall syslog · opt-in"] --> Vector
    Docker["Labeled Docker containers · opt-in"] --> DockerVector["Optional Vector collector"]
    DockerVector -->|logs-docker-*| Search[(OpenSearch)]
    Win["Winlogbeat on Windows"] -->|JSON files| Vector
    Vector -->|logs-*| Search
    Search --> Detector["Python + pySigma"]
    Detector -->|alerts-*| Search
    Search --> Dash["OpenSearch Dashboards · localhost"]
```

## Features

- 13 Sigma detections with positive and negative fixtures, a MITRE ATT&CK mapping, and a live check that requires fresh alerts from every rule.
- An imported **SIEM Overview** dashboard and **SIEM Alert Triage** saved search for filtering by rule, severity, technique, and event count.
- Lifecycle policies for log and alert retention, optional webhook delivery, and a local demo generator.
- Loopback bindings by default. LAN syslog, Docker collection, and the TLS gateway are opt-in.

## Requirements

Install [Docker with the Compose plugin](https://docs.docker.com/compose/install/), Git, GNU Make, and Python 3.12. The first setup downloads images and Python packages. Allow several GB of free disk and about 8 GiB of memory for Docker with the default 4 GiB OpenSearch heap.

- **Windows:** Start Docker Desktop in Linux-container mode with the WSL 2 backend. In the Python 3.12 installer, select **Add python.exe to PATH**. On a machine with WinGet, install GNU Make with `winget install --exact --id ezwinports.make --source winget`. Open a new PowerShell session for the commands below. [Python on Windows](https://docs.python.org/3.12/using/windows.html) · [WinGet install](https://learn.microsoft.com/en-us/windows/package-manager/winget/install)
- **Linux or WSL:** Use Bash and check that `python3` is Python 3.12. On Ubuntu 24.04, run `sudo apt-get update` and then `sudo apt-get install git make python3 python3-venv`. In WSL, enable integration for your distro in Docker Desktop. If your 3.12 executable is named differently, use `make setup PYTHON=python3.12` or substitute its actual name.

From the cloned repository directory, check the tools before starting the lab:

```text
git --version
make --version
docker compose version
docker info --format '{{.ServerVersion}}'
```

Also check `python --version` on Windows or `python3 --version` on Linux/WSL. If `docker info` fails, start Docker before continuing. OpenSearch requires `vm.max_map_count` of at least `262144` on the machine or VM running Docker. Check it with `sysctl vm.max_map_count` on Linux or `wsl -d docker-desktop -u root sysctl vm.max_map_count` in Windows PowerShell. If it is lower, run `sudo sysctl -w vm.max_map_count=262144` on Linux or `wsl -d docker-desktop -u root sysctl -w vm.max_map_count=262144` in PowerShell. [OpenSearch host setup](https://docs.opensearch.org/latest/install-and-configure/install-opensearch/docker/#configure-important-host-settings)

## Quick start

1. From the repository root, run `make setup`. It creates an ignored `.env` with local credentials, a `.venv` with the pinned tools, and the Docker services. Wait until it prints **Local dashboard address**.
2. Run `make verify` while the stack is running. A successful demo ends with `Fresh logs: 43/43; fresh rule alerts: 13/13.` Allow a few minutes for the detector to finish.
3. Open the printed address in your browser. The default is [http://127.0.0.1:5601](http://127.0.0.1:5601). Sign in as `admin` with the `OPENSEARCH_ADMIN_PASSWORD` value in your local `.env`. Choose the **Global** tenant and confirm if prompted. Setup imports the saved objects into that tenant. Open **Dashboards → SIEM Overview**. In **Discover**, select the **SIEM Alert Triage** saved search and set the time range to **Last 15 minutes** if needed.
4. Keep the stack running if you want to run the live tests below. When finished, run `make down`. It retains the named volumes.

If a host port conflicts, run `make init` to create `.env` if missing, then set `OPENSEARCH_PORT`, `DASHBOARDS_PORT`, or `SIM_JSON_TCP_PORT` there and retry `make up`. Keep the existing passwords. For a previously used volume from an older release, use `make upgrade-security` before `make up`.

## Usage

| Task | Command or guide |
| --- | --- |
| Start an installed stack | `make up` |
| Reload a changed bind-mounted config | `make down`, then `make up` |
| Follow logs | `make logs`; press Ctrl+C to stop the tail |
| Inspect logs or add a source | [Log sources and ECS fields](docs/LOG_SOURCES.md) |
| Enable private LAN syslog, labeled Docker logs, or remote UI | [Optional collection and access](docs/OPERATIONS.md#optional-collection-and-access) |
| Add or change a rule | [Detection rules and fixtures](docs/DETECTION_RULES.md) |
| Stop and preserve volumes | `make down` |

## Testing

Run `make init` first if you skipped setup. These commands use the repository’s `.venv`:

```text
make test       # Python and Sigma regression suite; no Docker daemon needed
make lint       # Ruff lint and formatting; no Docker daemon needed
make validate   # Compose syntax and Vector tests; Docker required, lab can be stopped
```

`make verify` is the live check. If you stopped the lab, run `make up` first. It leaves the existing detector state in place and suppresses webhooks for the inert test fixtures. See [local release evidence](docs/RELEASE_READINESS.md) and the [GitHub Actions workflow](.github/workflows/ci.yml).

## Screenshot

![Redacted SIEM verification report showing all 13 rules, ATT&CK techniques, and event counts](docs/screenshots/siem-alerts.png)

The report was rendered from actual synthetic validation alerts. Hosts, addresses, accounts, and raw payloads are omitted.

## Lessons learned

- Install index mappings before ingest starts. A field already indexed as full text may behave differently in a detection than the keyword field the rule expects.
- Tag validation events by run. Historical alerts can hide a broken collector or a rule that no longer fires.
- Keep source collection explicit. Restricting Docker collection to labeled containers avoids collecting unrelated workloads by default.

## Roadmap

- Replace the OpenSearch demo TLS setup with a lab CA and verified client connections.
- Exercise Windows service startup and log rotation, and validate forwarding from a physical router.
- Add correlation across successive events and track alert triage in Dashboards.

## Documentation

[Operations](docs/OPERATIONS.md) · [Detection coverage](docs/DETECTION_RULES.md) · [Design decisions](docs/DECISIONS.md) · [Third-party notices](docs/THIRD_PARTY.md) · [Contributing](CONTRIBUTING.md) · [Tiếng Việt](README.vi.md)

## License and disclaimer

[MIT](LICENSE). **For educational/lab use only.** Use with systems you own or have permission to monitor. The default demo TLS and test fixtures are intended for isolated lab use. See [SECURITY.md](SECURITY.md).
