# Forwarding Windows Event Logs (Winlogbeat + Sysmon)

Goal: stream Windows Security / System / PowerShell events (optionally Sysmon) into
homelab-siem. The agent runs **on the Windows host that runs Docker Desktop**, writing
directly to OpenSearch over `127.0.0.1:9200` (no extra collector).

> Status: instructions are provided but **not yet verified against a live Windows agent**
> (see docs/VERIFICATION.md).

## 1. Install Sysmon (optional but recommended)

1. Download Sysmon from <https://learn.microsoft.com/sysinternals/downloads/sysmon>.
2. Use the provided starting config:

```powershell
.\Sysmon64.exe -accepteula -i <repo>\config\sysmon\sysmonconfig-export.xml
```

Update later with `-c`. The included config is deliberately minimal; tune it for your host.

## 2. Install Winlogbeat 7.17

Winlogbeat 7.17 speaks the Elasticsearch 7.10 protocol that OpenSearch 2.x accepts
(8.x beats require compatibility headers OpenSearch does not provide).

1. Download winlogbeat-7.17.x-windows from
   <https://www.elastic.co/downloads/past-releases#winlogbeat> and extract to
   `C:\Program Files\Winlogbeat`.
2. Copy `<repo>\config\winlogbeat\winlogbeat.yml` over the shipped one.
3. Store the admin password in the beat keystore (keeps it out of the config file):

```powershell
cd "C:\Program Files\Winlogbeat"
.\winlogbeat.exe keystore create
.\winlogbeat.exe keystore add ES_PASS
# paste OPENSEARCH_ADMIN_PASSWORD from homelab-siem\.env
```

4. Test in the foreground:

```powershell
.\winlogbeat.exe -c winlogbeat.yml -e
```

You should see `logs-windows-*` appear in OpenSearch
(`curl -ku admin:<pass> https://127.0.0.1:9200/_cat/indices`).

5. Install as a service:

```powershell
.\install-service-winlogbeat.ps1
Start-Service winlogbeat
```

## 3. What you get

- `logs-windows-YYYY.MM.dd` with ECS events: logon 4624/4625, task creation 4698,
  log clearing 1102/104, PowerShell 4104 - all fields the detection rules expect
  (`event.code`, `process.command_line`, `user.name`, `host.name`).
- The detection rules `suspicious-powershell`, `windows-eventlog-cleared`,
  `new-scheduled-task`, `login-after-hours` start evaluating real endpoint events.

## Troubleshooting

- **401 Unauthorized** - wrong admin password in the keystore; re-add `ES_PASS`.
- **x509 certificate error** - expected with demo certs; `ssl.verification_mode: none` is set
  in the provided config (see SECURITY.md trade-off).
- **Connection refused** - OpenSearch publishes `127.0.0.1:9200` only; the agent must run on
  the same host, or you must deliberately change the binding in `docker-compose.yml`.
