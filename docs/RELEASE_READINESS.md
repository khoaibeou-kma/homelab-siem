# Release checks

## 2026-12-02 · endpoint ingestion

Tested commit `6c9bde5` on Windows with Python 3.12 and Docker Desktop. A dedicated
Compose project built the detector and log generator from the committed source and
started with fresh volumes.

| Check | Result |
|---|---|
| Python and Vector | 82 Python tests and 11 Vector tests passed. Ruff lint and formatting passed. |
| End-to-end demo | Imported 7 dashboard objects. Indexed 43/43 synthetic events and observed fresh alerts for all 13 rules. |
| Native Windows input | Winlogbeat 7.17.29 passed its configuration check. A foreground run selected one Windows System event (6005), wrote it to JSON, and Vector indexed it. The event code and record ID matched in OpenSearch. |
| File inputs | An SSH session line in `syslog.log` produced the expected login action and local hour. A separate Winlogbeat-shaped PowerShell fixture produced its expected alert. |
| Cooldown cleanup | Maintenance removed an expired fingerprint and preserved a recent one in the same index. |

The native Windows check covered foreground collection. Windows service startup, sustained
collection across rotation, and forwarding from a physical router remain open checks.

## 2026-11-26 · quick start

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
and external webhook delivery were outside that local run.

Compose and base images are pinned by digest. Python direct dependencies are
pinned in the requirements files. Transitive packages and the optional nginx
image's Alpine packages can still change between builds. OpenSearch uses
upstream demo TLS for this isolated lab. See [Security](../SECURITY.md) and
[third-party notices](THIRD_PARTY.md).
