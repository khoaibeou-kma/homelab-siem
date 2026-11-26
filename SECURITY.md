# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | yes       |

## Reporting a vulnerability

Use this repository's Security tab to report a vulnerability privately when that
feature is enabled. Otherwise contact the maintainer through their published GitHub
profile contact details. Do not include credentials or exploit details in a public issue.

## Security design of this project

This is a **homelab** project. The hardening choices below are deliberate and
documented; see `docs/DECISIONS.md` for the full reasoning.

- **No secrets in git.** `.env` is gitignored; only `.env.example` is committed.
  `make init` generates the OpenSearch admin password with the `secrets` module.
- **Data-plane exposure is minimal.** OpenSearch (`9200`) and the JSON
  injection port (`5141`) are bound to `127.0.0.1`. The syslog port (`5514`,
  UDP+TCP) is reachable on the LAN so real devices (routers, Linux hosts) can
  send logs; syslog has no authentication. Configure and verify host firewall rules
  for the intended source subnet; Compose does not install firewall rules.
- **Access from the internet.** Two supported paths: (1) port-forward
  `REMOTE_HTTPS_PORT` on your router, or (2) a VPN such as Tailscale, which
  is the recommended option - see `docs/DECISIONS.md` (D11).
- **OpenSearch security plugin is enabled** with the image-bundled demo TLS
  certificates. All clients connect over HTTPS and verify credentials; TLS
  certificate verification is disabled for internal service-to-service traffic
  (self-signed demo certs). For internet-facing deployments, replace demo certs
  with a real CA - see the roadmap in `README.md`.
- **Pinned images.** All container images are pinned to an exact version tag.
- **Container privileges.** `detector` and the setup process run as uid `65532`.
  `vector` runs as root to access the Docker socket; `loggen` runs as root to
  write into its shared demo volume. The Docker socket mount uses `:ro`, but
  that filesystem mount flag does not restrict Docker API methods or privileges.
- **Simulation is local-only.** `make simulate` generates synthetic log lines on
  your own machine/container only. It never touches hosts other than localhost.
- **Webhook confidentiality.** Alert webhook URLs live only in `.env`. Alert
  payloads contain rule metadata and log excerpts - review what your webhook
  endpoint (Discord/Slack/Telegram) exposes before pointing it at real incidents.

## Known trade-offs

- Demo TLS certificates are widely known defaults; combined with localhost-only
  binding this is acceptable for a homelab, not for production.
- Access to `docker.sock` can grant broad control of the Docker daemon, even with a
  read-only mount. Use only on a trusted lab host. Restrict the API with an
  authorization proxy/plugin or remove Docker-log collection before stronger
  isolation is required. See [Docker daemon access](https://docs.docker.com/engine/security/protect-access/).

## Opt-in listeners

The default UI, OpenSearch, and JSON input bind to loopback. Use a private
interface and a host firewall allowlist before enabling LAN syslog; the repo
does not create rules for you. The optional TLS gateway defaults to loopback,
and only forwards the UI. The optional Docker log collector alone has a
Docker socket and selects explicitly labeled containers. The socket can
still grant broad daemon control. OpenSearch demo TLS is for this lab only.
