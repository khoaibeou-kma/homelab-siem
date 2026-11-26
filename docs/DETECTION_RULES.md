# Detection rules


All rules are standard Sigma YAML in [`rules/sigma/`](../rules/sigma/) and evaluate ECS fields.

| Rule | MITRE ATT&CK | Level | Signal |
| ---- | ------------ | ----- | ------ |
| SSH Brute Force - Same Source and User | T1110.001 | high | `count() by user.name,source.ip > 10` failed logins |
| SSH Password Spraying | T1110.003 | high | many distinct users failing from one source |
| New Local User Created | T1136.001 | medium | `useradd` account creation |
| User Added to Privileged Group | T1098 | high | membership in sudo/wheel/admin/root |
| Successful SSH Login as Root | T1078 | medium | direct root SSH session |
| Sensitive Command Run via Sudo | T1548.003 | medium | usermod/visudo/passwd/chattr/iptables... via sudo |
| Crontab Modified | T1053.003 | medium | crontab create/replace/delete |
| Suspicious PowerShell Script Block | T1059.001 | high | encoded/download-cradle indicators (EID 4104) |
| Windows Event Log Cleared | T1070.001 | high | Security 1102 / System 104 |
| New Scheduled Task Created | T1053.005 | medium | Security 4698 |
| Login Outside Business Hours | T1078 | low | successful logon 22:00-05:59 |
| Port Scan on Network Device | T1046 | medium | many distinct dropped ports from one source |
| Network Device Configuration Change | T1562.001 | low | config change messages |

## Adding a rule

1. Copy a rule in `rules/sigma/`, keep ECS field names (`user.name`, `event.action`, ...).
2. Use only engine-supported modifiers: `contains`, `startswith`, `endswith`, `gte/gt/lte/lt`,
   `all`, `exists`, and count aggregations (the loader rejects anything else, so this fails fast).
3. Generate fixtures and fill them in:
   `python scripts/gen_fixtures.py` then edit `tests/fixtures/<rule-id>/{match,no_match}.json`.
4. `make test` + `make verify` - the new rule should appear in the report.
