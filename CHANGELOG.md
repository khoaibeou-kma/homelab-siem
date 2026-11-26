# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- Read detection matches beyond the first 500 events using scroll snapshots;
  stream aggregate state and spill single-event results beyond the memory budget.
- Reject incomplete searches and release scroll resources on failures.
- Apply quota cleanup by date, preferring older logs and protecting active indices.
- Preserve existing settings and secrets when filling `.env` with `init --force`.
- Keep remote gateway startup opt-in and propagate dashboard import failures.
- Correct Sysmon XML encoding and Docker socket privilege documentation.

### Maintenance

- Pin direct development tools, limit Docker logs, and exclude local
  credentials/cache/data from build contexts and source publication.

### Added

- `make remote` (compose profile `remote`): nginx TLS gateway publishing only the Dashboards
  UI on all interfaces with a unique per-installation self-signed certificate; OpenSearch API
  and ingestion ports stay on 127.0.0.1 (`docs/DECISIONS.md` D11).
- `REMOTE_HTTPS_PORT` setting (default 443).

## [0.1.0] - 2026-10-31

### Added

- Docker Compose stack: OpenSearch 2.19.2 (single-node, demo TLS, heap 4g),
  OpenSearch Dashboards, Vector 0.45, Sigma detection engine, demo log generator.
- Log collection: Linux auth/syslog files, Docker container logs, router syslog
  over UDP/TCP 5514, JSON injection endpoint on TCP 5141; ECS normalization.
- 13 Sigma rules tagged with MITRE ATT&CK, each with positive + negative fixtures.
- Detection engine (pySigma parse, OpenSearch DSL backend, dedupe, cooldown,
  Discord/Slack/Telegram webhook notifications) writing to `alerts-*`.
- ISM retention policies + total-size quota cleanup.
- Auto-imported dashboards (SIEM Overview + Alerts) via saved-object ndjson.
- `make init|up|down|logs|simulate|test|lint|validate|clean` workflow.
- Safe attack simulation (`make simulate`) - localhost only.
- GitHub Actions CI: lint, test, Sigma validation, compose config validation.
