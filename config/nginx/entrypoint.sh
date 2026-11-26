#!/bin/sh
# Generate a unique per-installation self-signed certificate on first start
# (the OpenSearch demo certificates bundled with the image have PUBLIC keys
# and must never terminate internet-facing traffic - see SECURITY.md).
set -e
CRT=/etc/nginx/certs/siem.crt
KEY=/etc/nginx/certs/siem.key
if [ ! -f "$CRT" ]; then
  echo "gateway: generating unique self-signed TLS certificate..."
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 825 \
    -keyout "$KEY" -out "$CRT" \
    -subj "/CN=homelab-siem" \
    -addext "subjectAltName=DNS:localhost,DNS:homelab-siem,IP:127.0.0.1"
fi
exec "$@"
