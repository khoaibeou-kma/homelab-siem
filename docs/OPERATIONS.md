# SIEM operations

## Optional collection and access

The default installation only publishes services on loopback. Enable LAN syslog
with `make lan` after setting `SYSLOG_BIND_IP` to a private interface in `.env`
and restricting TCP/UDP 5514 to your senders at the host firewall. Syslog is an
unauthenticated protocol. This repo does not change the host firewall.

Optional Docker collection uses `make docker-logs` and filters on the
`homelab.siem.collect=true` container label. This collector has Docker socket
access. Run it against a dedicated lab Docker engine.

`make remote` starts a self-signed TLS gateway at the configured
`REMOTE_BIND_IP` (loopback by default). Prefer access through a private
network. See [Security](../SECURITY.md) for the remaining lab limitations.

## Configuration

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `OPENSEARCH_ADMIN_PASSWORD` | generated | admin password (never commit) |
| `OPENSEARCH_HEAP` | `4g` | JVM heap for OpenSearch |
| `DETECT_INTERVAL_SECONDS` | `60` | detection cycle period |
| `DETECT_LOOKBACK_MINUTES` | `15` | window queried each cycle |
| `SIEM_TIMEZONE` | `UTC` | IANA time zone for the after-hours rule, e.g. `Asia/Ho_Chi_Minh`. Event timestamps stay in UTC. |
| `ALERT_COOLDOWN_MINUTES` | `120` | re-alert suppression per fingerprint |
| `LOG_RETENTION_DAYS` / `ALERT_RETENTION_DAYS` | `14` / `90` | ISM delete age |
| `MAX_TOTAL_INDEX_SIZE_GB` | `20` | quota; eligible older logs are removed before alert history |
| `WEBHOOK_TYPE` / `ALERT_WEBHOOK_URL` | empty | notifications (leave empty to disable) |

Maintenance expires detector fingerprints older than both the cooldown and the lookback.
Alert documents retain their own retention period.

## Troubleshooting

- **`docker compose` says the daemon is not running** - start Docker Desktop; after enabling
  WSL2/Virtual Machine Platform a reboot is required before the engine can start.
- **`wsl` reports `REGDB_E_CLASSNOTREG`** - the WSL store package registration is broken; install
  the MSI from <https://github.com/microsoft/WSL/releases> (this was needed on the dev machine).
- **Dashboards empty** - check `docker compose logs vector`; the first logs arrive once loggen
  and Vector are both up (a minute at most). Confirm `curl -ku admin:*** https://127.0.0.1:9200/_cat/indices`.
- **Validation misses detections** - review `docker compose logs detector vector`. Each run
  checks its own marker, and returns a nonzero exit status for missed events or rules.
- **Vector won't validate on Windows natively** - `data_dir` must exist; in Docker the volume
  mount handles this (CI runs validation on Linux).
