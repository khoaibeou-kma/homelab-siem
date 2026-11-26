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
    Win["Winlogbeat on Windows"] -->|logs-windows-*| Search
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

Docker Engine with Compose v2, or Docker Desktop with the WSL2 backend on Windows; Python 3.12; and GNU Make. OpenSearch defaults to a 4 GiB Java heap. The Linux Docker host needs `vm.max_map_count` of at least `262144`.

## Quick start

From the repository root:

```bash
make setup   # Generate local credentials, install tools, and start the stack
make verify  # Check health, listeners, fresh logs, and all rule alerts
```

Open [Dashboards on localhost](http://127.0.0.1:5601) and sign in as `admin` with the generated `OPENSEARCH_ADMIN_PASSWORD` in your local `.env`. Stop with `make down` to keep your data. For an existing volume from an older release, start with `make upgrade-security`.

## Usage

| Task | Command or guide |
| --- | --- |
| Restart the installed stack | `make up` |
| Follow logs | `make logs` |
| Inspect logs or add a source | [Log sources and ECS fields](docs/LOG_SOURCES.md) |
| Enable private LAN syslog, labeled Docker logs, or remote UI | [Optional collection and access](docs/OPERATIONS.md#optional-collection-and-access) |
| Add or change a rule | [Detection rules and fixtures](docs/DETECTION_RULES.md) |
| Stop and preserve volumes | `make down` |

## Testing

```bash
make test       # Python and Sigma regression suite
make lint       # Ruff lint and formatting
make validate   # Compose syntax and Vector transform tests
make verify     # Running stack check using a fresh batch of inert ECS events
```

The recorded live run indexed **43/43 events** and produced **13/13 expected rule alerts**. The check leaves existing detector state in place and suppresses webhooks for its test fixtures. See [local release evidence and limitations](docs/RELEASE_READINESS.md) and the [GitHub Actions workflow](.github/workflows/ci.yml).

## Screenshot

![Redacted SIEM verification report showing all 13 rules, ATT&CK techniques, and event counts](docs/screenshots/siem-alerts.png)

The report was rendered from actual synthetic validation alerts. Hosts, addresses, accounts, and raw payloads are omitted.

## Lessons learned

- Install index mappings before ingest starts. A field already indexed as full text may behave differently in a detection than the keyword field the rule expects.
- Tag validation events by run. Historical alerts can hide a broken collector or a rule that no longer fires.
- Keep source collection explicit. Restricting Docker collection to labeled containers avoids collecting unrelated workloads by default.

## Roadmap

- Replace the OpenSearch demo TLS setup with a lab CA and verified client connections.
- Validate ingestion against real Windows and router sources in an isolated test setup.
- Add correlation across successive events and track alert triage in Dashboards.

## Documentation

[Operations](docs/OPERATIONS.md) · [Detection coverage](docs/DETECTION_RULES.md) · [Design decisions](docs/DECISIONS.md) · [Third-party notices](docs/THIRD_PARTY.md) · [Contributing](CONTRIBUTING.md) · [Tiếng Việt](README.vi.md)

## License and disclaimer

[MIT](LICENSE). **For educational/lab use only.** Use with systems you own or have permission to monitor. The default demo TLS and test fixtures are intended for isolated lab use. See [SECURITY.md](SECURITY.md).
