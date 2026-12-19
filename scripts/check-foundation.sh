#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ -f "${root_dir}/.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "${root_dir}/.env"
  set +a
fi

check_url() {
  local name="$1"
  local url="$2"

  printf 'checking %-12s %s\n' "${name}" "${url}"
  curl --fail --silent --show-error --max-time 5 "${url}" >/dev/null
}

check_url mailpit "http://127.0.0.1:${MAILPIT_HTTP_PORT:-8025}/readyz"
check_url prometheus "http://127.0.0.1:${PROMETHEUS_PORT:-9090}/-/ready"
check_url grafana "http://127.0.0.1:${GRAFANA_PORT:-3000}/api/health"
check_url openbao "http://127.0.0.1:${OPENBAO_PORT:-8200}/v1/sys/health"

docker compose exec -T openbao-agent-auth sh -ec '
  test -s /run/secrets/smirkly-auth/secdist.json
  test -s /run/secrets/smirkly-auth/jwt_private_key.pem
'

printf 'foundation is healthy\n'
