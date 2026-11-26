# Log sources

| Source | Configure | Expected result |
|---|---|---|
| Linux auth and general syslog | Put sanitized samples at `data/logs/linux-auth.log` and `data/logs/syslog.log`; these are read-only mounts inside Vector. Start with the benign generator. | `logs-linux-*`, including SSH auth outcomes, sudo, local-account and cron events. |
| Linux auditd | If you collect auditd, forward a sanitized copy through syslog or normalize it to ECS first. The lab indexes generic Linux syslog and has no dedicated auditd decoder. | Generic `linux.syslog` unless the source already matches a supported parser. |
| Router/firewall | Set a private `SYSLOG_BIND_IP`, restrict the host firewall to the senders, then use `make lan`. Send RFC3164/5424 on TCP/UDP 5514. | `logs-network-*` with parsed source addresses and destination ports when present. |
| Windows Security, Sysmon and PowerShell | [Windows guide](windows-agent.md), [Winlogbeat](../config/winlogbeat/winlogbeat.yml), [Sysmon](../config/sysmon/sysmonconfig-export.xml). Keep credentials in the Winlogbeat keystore. | `logs-windows-*`. The included Windows detections cover Security and PowerShell events. Sysmon is supplemental telemetry. |
| Docker | Add the `homelab.siem.collect=true` label to selected lab containers and run `make docker-logs`. | `logs-docker-*` with container metadata. |

`config/vector/vector.toml` contains the Linux, network and Windows parsers, ECS
normalization, routing, and inline tests. `config/vector/docker-logs.toml` holds
the optional Docker pipeline. [The rule table](DETECTION_RULES.md)
maps the 13 rules to MITRE ATT&CK. Each rule UUID has a matching and a negative
JSON fixture under `tests/fixtures/`.

`make verify` passes inert ECS fixtures through Vector and only accepts logs and
alerts bearing its unique run ID. It leaves the existing detection state
intact and skips webhook delivery for these validation events. The JSON fixture
path complements the Vector parser tests. It does not require real endpoint data.
