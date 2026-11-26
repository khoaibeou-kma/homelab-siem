# Architectural Decision Records (informal)

Short-lived records of decisions made while building homelab-siem, kept so future
contributors understand *why* instead of *what*.

## D1 - Vector uses the `elasticsearch` sink against OpenSearch

Vector 0.45 has no dedicated `opensearch` sink type. The `elasticsearch` sink speaks the
Elasticsearch 7.10 wire protocol, which OpenSearch 2.x accepts. We pin `api_version = "v7"`
explicitly so Vector does not try to auto-detect (it would fail during startup races and
assume v8 compat headers).

## D2 - pySigma for parsing; own evaluator for conditions

The detection engine uses **pySigma** to parse and validate rule files, so every rule is a
genuine, portable Sigma YAML. For condition evaluation we wrote a small, focused module
(`detector/detection.py`) that supports exactly the grammar this project's rules use:

- boolean `and` / `or` / `not`, parentheses, `1 of x*`, `all of them`
- modifiers: `contains`, `startswith`, `endswith`, `gte/gt/lte/lt`, `all`, `exists`
- count aggregations (`count()` events, `count(field)` distinct values) with group fields

Reasons: pySigma's backend machinery (processing pipelines, deferreds, field mapping) targets
full SIEM backends; wiring it for one query dialect plus a Python matcher was more surface than
value for a homelab engine. The trade-off is enforced by CI: `scripts/validate_rules.py` fails
any rule using syntax outside the supported set, so rules stay honest about portability.

## D3 - Aggregations evaluated in Python, not server-side

Aggregation rules fetch matching documents in pages and maintain counters and distinct-value
sets in Python. The page size limits transfer payloads, not the total number of matches.
Server-side aggregations remain an alternative for high-volume deployments. Exact distinct
counting still uses memory proportional to group/value cardinality; this is a homelab engine,
not a capacity-tested large-scale SIEM.

## D4 - OpenSearch security plugin ON with demo TLS

The stack keeps the security plugin enabled (image default) with demo certificates and a
randomly generated admin password. Consequence: all internal clients (Vector, detector,
Winlogbeat) connect over HTTPS with certificate verification disabled. Combined with
localhost-only port bindings this is a reasonable homelab posture; production would swap in a
real CA. Details in `SECURITY.md`.

## D5 - Simulations travel through sockets, not files

`make simulate` injects crafted events through Vector's UDP syslog port (5140) and TCP JSON
port (5141) instead of appending to log files. File tails on Windows bind mounts may miss
inotify events depending on the Docker Desktop file-sharing backend; sockets are reliable
everywhere and also exercise the network ingestion path. The file path is still first-class:
`loggen` writes ambient demo traffic to the named volume `sim-logs`, which is a real Linux
filesystem inside the WSL2 VM, so tailing works there.

## D6 - after-hours detection uses an overridable `event.hour`

Business-hours rules need the hour-of-day. The pipeline computes `event.hour` from
`@timestamp` **only when the field is absent**, so synthetic events can carry a fake hour to
make the rule testable at any time of day, while real events always get the value derived at
ingest time.

## D7 - ISM instead of ILM naming

The user requirement says "ILM", which is the Elasticsearch term. OpenSearch's equivalent is
**ISM (Index State Management)**; the templates attach `ism_template` policies to `logs-*` and
`alerts-*` that delete indices after the configured age. A total-size quota cleanup also runs
inside the detector as a second line of defense (ISM alone cannot express "cap total storage").

## D8 - Winlogbeat writes directly to OpenSearch (no Vector hop)

Winlogbeat 7.17 emits the Elasticsearch 7.10 protocol and already produces ECS-shaped events.
Sending it straight to `https://127.0.0.1:9200` avoids an extra hop (and a beats-input bridge
that Vector does not provide). Unverified on a real Windows agent so far - see VERIFICATION.md.

## D9 - Two containers run as root, on purpose, documented

- `vector` reads `/var/run/docker.sock` (read-only) for container logs; the socket group is
  root, so the container runs as root.
- `loggen` creates files in the root-owned named volume.

Everything else (`detector`, one-shots) runs as uid 65532 with read-only mounts, and the
detector keeps no local state at all (it lives in the `detector-state` index).

## D10 - Dashboard saved objects are generated, not hand-edited

`dashboards/siem-overview.ndjson` is produced by `scripts/gen_dashboards.py` (index patterns,
three visualizations, one dashboard). Hand-writing nested JSON-in-JSON ndjson is error-prone;
the generator is re-runnable and the output is committed so `make up` needs no generator step.

## D11 - Remote access goes through a TLS gateway, never direct port exposure

"Use the SIEM from any machine" was implemented as an opt-in `remote` compose profile: an
nginx gateway terminates TLS and proxies only the Dashboards UI. Deliberate choices:

- **OpenSearch 9200 is never published.** Direct ES/OpenSearch exposure is a scanning magnet
  and would also expose the alert/log data plane; the UI covers the remote-review use case.
- **Unique self-signed certificate per installation**, generated in the gateway entrypoint on
  first start into a named volume. The image-bundled demo certificates have PUBLIC keys and
  must never terminate internet-facing traffic; a per-install cert is the honest homelab
  middle ground (browsers will show a warning until the cert is trusted).
- **Dashboards authentication stays enforced** behind the proxy (TLS terminates, login does
  not), so the gateway adds transport security without weakening auth.
- **VPN (Tailscale) is the recommended option for internet access**; router port-forwarding
  works but puts the login page on the public internet where it will be scanned and probed.
