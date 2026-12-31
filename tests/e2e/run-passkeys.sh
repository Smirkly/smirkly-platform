#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
mkdir -p .local
scratch="$(mktemp -d "$PWD/.local/passkeys.XXXXXXXX")"
suffix="$(openssl rand -hex 8)"
export COMPOSE_PROJECT_NAME="smirkly-passkeys-$suffix"
export COMPOSE_FILE="$scratch/compose.yaml:$PWD/tests/e2e/compose.passkeys.yaml${PASSKEY_COMPOSE_EXTRA:+:$PASSKEY_COMPOSE_EXTRA}"
export SMIRKLY_AUTH_CONTEXT="${SMIRKLY_AUTH_CONTEXT:-../smirkly-auth}"
[[ "$SMIRKLY_AUTH_CONTEXT" = /* ]] || SMIRKLY_AUTH_CONTEXT="$PWD/$SMIRKLY_AUTH_CONTEXT"
export PASSKEY_TEST_DIR="$PWD/tests"
if [[ -z "${PASSKEY_BROWSER_IMAGE:-}" ]]; then
  docker build -t smirkly-test-chromium:local - < tests/e2e/Dockerfile.passkeys
fi
cleanup() {
  docker compose down --volumes --timeout 5
  for service in auth auth-migrate; do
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
printf '\npasskey-origin: https://localhost:18443\n' >> "$scratch/.local/auth/config_vars.secdist.yaml"
docker compose up --build --wait --wait-timeout 120 smirkly-auth
docker compose run --rm --no-deps -T passkey-browser
