# Collect Windows events with Winlogbeat

On the Windows machine running Docker Desktop, Winlogbeat writes newline-delimited JSON to
`data/logs/windows` in the lab checkout. Vector reads this directory through its existing
read-only mount, normalizes the events and writes them to `logs-windows-*`. Winlogbeat needs
read access to the selected Event Logs and write access to this directory.

1. Start the lab with `make up`. Download and extract [Winlogbeat](https://www.elastic.co/downloads/beats/winlogbeat)
   on the same host. The example uses its [JSON file output](https://www.elastic.co/guide/en/beats/winlogbeat/7.17/file-output.html).
2. From the repository root, run the following in an elevated PowerShell. Set `$beat` to the
   actual install directory. This creates the output directory and writes a separate lab config.

   ```powershell
   $beat = 'C:\Program Files\Winlogbeat'
   $spool = (New-Item -ItemType Directory -Force data/logs/windows).FullName.Replace('\', '/')
   $config = Join-Path $beat 'homelab-siem.yml'
   $template = Get-Content -Raw config/winlogbeat/winlogbeat.yml
   [IO.File]::WriteAllText($config, $template.Replace('C:/homelab-siem/data/logs/windows', $spool.Replace("'", "''")), [Text.UTF8Encoding]::new($false))
   Set-Location $beat
   .\winlogbeat.exe test config -c $config -e
   .\winlogbeat.exe -c $config -e
   ```

3. In Discover, look for a recent event from this computer in `logs-windows-*`. Compare
   `event.code`, `host.name` and the event time against Event Viewer. If no events arrive,
   check that new JSON lines appear in the configured directory, then check `docker compose logs vector`.
4. To use the service, stop the foreground Beat first. Configure the service to use the same
   lab configuration. For a new installation, put its contents in the service's default
   `winlogbeat.yml` before running `.\install-service-winlogbeat.ps1` and `Start-Service winlogbeat`.
   Back up an existing service configuration before replacing it.

The example collects Application, System, Security and PowerShell Operational. To collect
Sysmon, install it and uncomment its Operational channel in the Beat config. PowerShell event
4104 requires script-block logging on the endpoint. Winlogbeat retains seven local files of
about 10 MiB each. If Vector stays offline through all rotations, older events can expire.

When upgrading an existing lab, `make up` installs the new template for future daily indices.
Before starting the Beat, check the active Windows index in Dashboards Dev Tools. If the index
already exists and lacks the script-block mapping, apply this additive mapping to it (replace
the date with the actual index date).

```http
PUT /logs-windows-YYYY.MM.dd/_mapping
{"properties":{"powershell.file.script_block_text":{"type":"wildcard"}}}
```

If the field already has a different type, use the next daily index with the updated template,
or reindex historical events into a correctly mapped index.
