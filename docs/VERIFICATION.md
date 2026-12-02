# Verification log

How every "done" claim was proven. Updated per phase.

See the [2026-12-02 release checks](RELEASE_READINESS.md) for the latest suite totals
and the native Winlogbeat-to-OpenSearch check. The tables below record earlier phases.
Hosted results are available in the [GitHub Actions runs](https://github.com/khoaibeou-kma/homelab-siem/actions/workflows/ci.yml).

| Check | Command | Result |
| ----- | ------- | ------ |
| Compose file valid | `docker compose config -q` | OK (with generated `.env`) |
| Vector topology + VRL compile | `vector validate --skip-healthchecks config/vector/vector.toml` | Validated (0.45.0) |
| Vector pipeline unit tests (auth parsing end-to-end) | `vector test config/vector/vector.toml` | 4/4 passed |
| Sigma rules parse + metadata + supported syntax | `python scripts/validate_rules.py` | 13/13 OK |
| Test suite | `pytest` | 49 passed |
| Lint | `ruff check` + `ruff format --check` | clean |
| pre-commit | `pre-commit run --all-files` | all hooks passed |
| No secrets in tree | `detect-private-key` hook + `.env` gitignored; `.env.example` contains empty value | pass |

## End-to-end (verified 2026-11-01, after host reboot)

| Check | Evidence | Result |
| ----- | -------- | ------ |
| `make init` | creates `.env` (random password), keeps existing, sets up `.venv` | OK |
| `make up` | 7 containers: opensearch/dashboards/vector/loggen healthy, setup exit 0 (templates + ISM), dashboards-import exit 0 | OK |
| Dashboards import | `_import` API response `successCount: 6` (2 index patterns, 3 visualizations, 1 dashboard) | OK |
| Data pipeline | `logs-linux-*`, `logs-windows-*`, `logs-docker-*`, `logs-network-*` all receiving docs (ECS fields verified by direct queries) | OK |
| `make simulate` | **13/13 rules fired**, target >= 11 PASS; alerts confirmed in `alerts-*` via `rule.id` terms aggregation | OK |
| `make test` / `make lint` re-run after e2e fixes | 49 passed; ruff check + format clean; `vector validate` + `vector test` green | OK |
| Secrets audit | `.env` never tracked; `git log --all` contains no password-shaped strings; `detect-private-key` hook | OK |

### Bugs found and fixed during e2e (all reproduced, fixed, re-verified)

1. **opensearch-py 3.2.0 silently ignores `basic_auth`** - requests without credentials got
   401; verified by probing `http_auth` / `basic_auth` / dict-hosts against the live cluster.
   Fix: use `http_auth` everywhere.
2. **`cluster.health(timeout="5s")`** - opensearch-py 3.x forwards the string as an HTTP
   timeout; urllib3 rejects it. Fix: drop the parameter.
3. **Dashboards healthcheck 401** - `/api/status` requires auth with the security plugin.
   Fix: authenticate as the demo `kibanaserver` user.
4. **`client.index(index="alerts-*")`** - the index API rejects wildcards (search does not).
   Fix: write into `alerts-YYYY.MM.dd`.
5. **Empty `source.ip` broke bulk indexing** - `to_string(null)` yields `""` which fails the
   `ip` mapping, dropping 20-26 events per request (silent data loss for events without IPs).
   Fix: only set the field when the value is non-empty.
6. **`text` mappings broke wildcard detections** - wildcard queries run against analyzed
   tokens (`usr`, `bin`, `passwd`), so patterns containing `/` or spaces never matched.
   Fix: `process.command_line` and `message` mapped as `keyword` in templates.
7. **Index-creation race** - Vector could create indices via dynamic mapping (text) before
   the setup one-shot installed templates. Fix: `vector` depends on
   `setup: service_completed_successfully`.
8. **Rules mount path** - bind mount puts rules under `/app/rules/sigma/`; loader now uses
   `rglob` and honours `RULES_DIR`.

## Remote access (verified 2026-11-01)

| Check | Evidence | Result |
| ----- | -------- | ------ |
| `make remote` gateway | container `siem-gateway` healthy; unique self-signed cert generated into `gateway-tls` volume | OK |
| TLS + proxy from host | `curl -k -u admin:*** https://localhost:443/api/status` → HTTP 200 | OK |
| Reachable beyond localhost | same request against the host LAN IP → HTTP 200 | OK |
| Windows Firewall | rule `homelab-siem-https` (TCP 443, allow inbound) created elevated | OK |
| Access from a genuinely different machine / from the internet | CHƯA kiểm chứng (needs a second device; internet path additionally needs router port-forwarding or a VPN, both user-side) | CHƯA kiểm chứng |

## Explicitly NOT verified (no suitable environment)

- Windows service startup and continuous collection across Winlogbeat file rotation.
- Real router syslog forwarding (simulated via the same UDP socket instead).
- Telegram/Slack/Discord delivery to a real webhook (unit-tested with a fake transport; live
  URLs are user secrets and intentionally absent from the repo).
