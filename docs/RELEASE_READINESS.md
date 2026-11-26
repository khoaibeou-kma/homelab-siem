# Release checks, 2026-11-26

Local environment: Windows, Docker Desktop with Linux Engine 29.9.2, Compose
5.6.1, and Python 3.12. Used a dedicated Compose project with new volumes.
Existing lab data volumes were left in place.

| Check | Local result |
|---|---|
| `make test` | 79 passed; two upstream pySigma/pyparsing deprecation warnings |
| `make lint` | Ruff lint and formatting passed |
| `make validate` | Compose model passed; 5 Vector tests passed |
| `make verify` | Five running services; three loopback listeners; 13 Sigma rules loaded; **43/43 fresh events and 13/13 rule alerts** |
| Security migration | Backed up the disposable cluster's internal users and updated the Dashboards account |
| Dashboard saved objects | 7 imported, including the SIEM Alert Triage saved search |
| Clean source rehearsal | `make setup` generated credentials, installed pinned tools, built, and started fresh volumes. `make verify` independently passed at 43/43 events and 13/13 rule alerts |

[Redacted alert evidence from the validation run](screenshots/siem-alerts.png).
The screenshot contains an allowlisted projection of actual alert metadata.

The smoke runner uses a different run marker on each invocation; old alerts
cannot satisfy a new run. The test does not clear detector state or deliver webhooks.
Host firewall, real Windows/router sources, remote access from another device,
and external webhook delivery were not tested. The workflow is configured in
this branch; hosted GitHub Actions has not been run.

Compose and base images are pinned by digest. Python direct dependencies are
pinned in the requirements files. Transitive packages and the optional nginx
image's Alpine packages can still change between builds. OpenSearch uses
upstream demo TLS for this isolated lab. See [Security](../SECURITY.md) and
[third-party notices](THIRD_PARTY.md).
