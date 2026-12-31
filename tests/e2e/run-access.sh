#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
python="${PYTHON:-python3}"
"$python" -c 'from websockets.sync.client import connect'
mkdir -p .local
scratch="$(mktemp -d "$PWD/.local/access.XXXXXXXX")"
suffix="$(openssl rand -hex 8)"
export COMPOSE_PROJECT_NAME="smirkly-access-$suffix"
export COMPOSE_FILE="$scratch/compose.yaml:$PWD/tests/e2e/compose.access.yaml${ACCESS_COMPOSE_EXTRA:+:$ACCESS_COMPOSE_EXTRA}"
if [[ "${1:-}" = operations ]]; then
  export COMPOSE_FILE="$COMPOSE_FILE:$PWD/tests/e2e/compose.operations.yaml"
  export OPERATIONS_SCRATCH="$scratch"
  printf '%s' "$COMPOSE_PROJECT_NAME" > "$scratch/operations-project"
fi
export SMIRKLY_AUTH_CONTEXT="${SMIRKLY_AUTH_CONTEXT:-../smirkly-auth}"
export SMIRKLY_CHAT_CONTEXT="${SMIRKLY_CHAT_CONTEXT:-../smirkly-chat}"
[[ "$SMIRKLY_AUTH_CONTEXT" = /* ]] || SMIRKLY_AUTH_CONTEXT="$PWD/$SMIRKLY_AUTH_CONTEXT"
[[ "$SMIRKLY_CHAT_CONTEXT" = /* ]] || SMIRKLY_CHAT_CONTEXT="$PWD/$SMIRKLY_CHAT_CONTEXT"

cleanup() {
  docker compose down --volumes --timeout 5
  for service in auth chat auth-migrate chat-migrate; do
    tag="$COMPOSE_PROJECT_NAME-$service"
    if docker image inspect "$tag" >/dev/null 2>&1; then
      docker image rm "$tag" >/dev/null
    fi
  done
  rm -rf "$scratch"
}
cp -R compose.yaml scripts services openbao "$scratch/"
trap cleanup EXIT
"$scratch/scripts/init-local.sh"
if [[ "${1:-}" = operations ]]; then
  printf '\npasskey-origin: https://localhost:18443\n' >> "$scratch/.local/auth/config_vars.secdist.yaml"
fi
docker compose up --build --wait --wait-timeout 120 --scale smirkly-chat=2 smirkly-chat
auth="$(docker compose port smirkly-auth 8080)"
mailpit="$(docker compose port mailpit 8025)"
chat="$(docker compose port --index 1 smirkly-chat 8080)"
export AUTH_BASE_URL="http://$auth" MAILPIT_BASE_URL="http://$mailpit" CHAT_BASE_URL="http://$chat"
if [[ "${1:-}" = operations ]]; then
  "$python" -m unittest -v tests.e2e.test_auth_operations
elif [[ "${1:-}" = account ]]; then
  "$python" -m unittest -v tests.e2e.test_auth_account
else
  "$python" -m unittest -v tests.e2e.test_auth_chat tests.e2e.test_auth_devices tests.e2e.test_chat_access
fi
