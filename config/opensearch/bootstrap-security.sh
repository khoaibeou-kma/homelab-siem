#!/usr/bin/env bash
# Prepare the reserved lab users before the Security plugin's first boot.
set -euo pipefail
cd /usr/share/opensearch
export OPENSEARCH_HOME="$PWD"
export OPENSEARCH_PATH_CONF="$PWD/config"
export OPENSEARCH_JAVA_HOME="$PWD/jdk"
tools="$PWD/plugins/opensearch-security/tools"

hash_password() {
    local hash
    hash=$(bash "$tools/hash.sh" -p "$1" | grep -E '^[$]2[aby][$][0-9]{2}[$][./A-Za-z0-9]{53}$')
    [[ -n "$hash" ]] || { echo "OpenSearch did not generate a password hash" >&2; return 1; }
    printf '%s\n' "$hash"
}

if [[ ! -f config/root-ca.pem ]]; then
    bash "$tools/install_demo_configuration.sh" -y -i -s
fi

if [[ "${1:-}" == "hash-dashboards" ]]; then
    hash_password "$DASHBOARDS_SERVER_PASSWORD"
    exit
fi

admin_hash=$(hash_password "$OPENSEARCH_INITIAL_ADMIN_PASSWORD")
dashboards_hash=$(hash_password "$DASHBOARDS_SERVER_PASSWORD")
umask 077
cat > config/opensearch-security/internal_users.yml <<EOF
_meta:
  type: internalusers
  config_version: 2
admin:
  hash: "$admin_hash"
  reserved: true
  backend_roles:
    - admin
kibanaserver:
  hash: "$dashboards_hash"
  reserved: true
EOF
export DISABLE_INSTALL_DEMO_CONFIG=true
exec "$PWD/opensearch-docker-entrypoint.sh" opensearch
