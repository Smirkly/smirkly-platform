#!/usr/bin/env bash
set -euo pipefail
umask 077

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
auth_local_dir="${root_dir}/.local/auth"
chat_local_dir="${root_dir}/.local/chat"
secrets_dir="${auth_local_dir}/secrets"
openbao_seed_dir="${root_dir}/.local/openbao/seeds"
legacy_config_path="${auth_local_dir}/config_vars.yaml"
config_path="${auth_local_dir}/config_vars.secdist.yaml"
template_path="${root_dir}/services/auth/config_vars.local.example.yaml"
chat_config_path="${chat_local_dir}/config_vars.yaml"
chat_template_path="${root_dir}/services/chat/config_vars.local.example.yaml"
private_key="${secrets_dir}/auth_jwt_private.pem"
public_key="${secrets_dir}/auth_jwt_public.pem"

command -v openssl >/dev/null 2>&1 || {
  printf 'openssl is required to generate local JWT keys\n' >&2
  exit 1
}

install -d -m 0700 "${secrets_dir}" "${chat_local_dir}" \
  "${openbao_seed_dir}"

if [[ ! -f "${config_path}" ]]; then
  if [[ -f "${legacy_config_path}" ]]; then
    # Import simple scalar values only for keys in the new template. Never
    # carry over legacy comments, credentials, or paths to secret files.
    config_tmp="$(mktemp "${auth_local_dir}/config_vars.XXXXXX")"
    trap 'rm -f "${config_tmp}"' EXIT
    awk -F: '
      FILENAME == ARGV[1] {
        if ($1 !~ /^[A-Za-z][A-Za-z0-9_-]*$/ || NF < 2) next
        value = substr($0, length($1) + 2)
        sub(/^[[:space:]]*/, "", value)
        sub(/[[:space:]]+#.*/, "", value)
        sub(/[[:space:]]*$/, "", value)
        plain = value
        if (value ~ /^"[^"]*"$/ || value ~ /^\047[^\047]*\047$/)
          plain = substr(value, 2, length(value) - 2)
        if (plain !~ /^[[:alnum:]_.\/][[:alnum:]_.\/:@+ -]*$/ || plain ~ /: /) next
        if ($1 == "dynamic-config-server-url" && plain ~ /@/) next
        settings[$1] = value
        next
      }
      $1 in settings && $1 !~ /_PATH$/ { print $1 ": " settings[$1]; next }
      { print }
    ' "${legacy_config_path}" "${template_path}" >"${config_tmp}"
    install -m 0644 "${config_tmp}" "${config_path}"
    printf '%s\n' \
      'Review the settings migrated from .local/auth/config_vars.yaml.' \
      'Before starting auth, verify that refresh_token_pepper and verification_code_pepper' \
      'in .local/openbao/seeds match the old peppers to preserve sessions and pending codes.' >&2
  else
    install -m 0644 "${template_path}" "${config_path}"
  fi
  printf 'created %s\n' "${config_path}"
fi

if [[ ! -f "${chat_config_path}" ]]; then
  install -m 0644 "${chat_template_path}" "${chat_config_path}"
  printf 'created %s\n' "${chat_config_path}"
elif [[ -f "${chat_config_path}" && ! -L "${chat_config_path}" ]] &&
  grep -Fxq 'auth-jwks-url: http://smirkly-auth:8080/auth/v0/.well-known/jwks.json' "${chat_config_path}"; then
  chat_config_tmp="$(mktemp "${chat_local_dir}/config_vars.XXXXXX")"
  sed 's|^auth-jwks-url: http://smirkly-auth:8080/auth/v0/\.well-known/jwks\.json$|auth-jwks-url: http://smirkly-auth:8080/.well-known/jwks.json|' \
    "${chat_config_path}" > "${chat_config_tmp}"
  mv -f "${chat_config_tmp}" "${chat_config_path}"
  printf 'updated default JWKS URL in %s\n' "${chat_config_path}"
fi
# This nonsecret file sits inside a private directory on the host. Chat runs
# with a different UID and must be able to read it through the bind mount.
if [[ -f "${chat_config_path}" && ! -L "${chat_config_path}" ]]; then
  chmod 0644 "${chat_config_path}"
fi


if [[ ! -f "${private_key}" ]]; then
  if [[ -f "${public_key}" ]]; then
    printf 'Missing JWT private key. Restore the matching key before starting auth.\n' >&2
    exit 1
  fi
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${private_key}"
  chmod 0600 "${private_key}"
  printf 'created %s\n' "${private_key}"
fi

# Only the private key passes through OpenBao. Verify the separately mounted
# public key before publishing either half of the pair.
derived_public="$(openssl pkey -in "${private_key}" -passin pass: -pubout)"
if [[ -f "${public_key}" ]]; then
  current_public="$(openssl pkey -pubin -in "${public_key}" -pubout)"
  if [[ "${derived_public}" != "${current_public}" ]]; then
    printf 'JWT keys do not match. Restore the matching pair before starting auth.\n' >&2
    exit 1
  fi
else
  printf '%s\n' "${derived_public}" >"${public_key}"
  chmod 0644 "${public_key}"
  printf 'created %s\n' "${public_key}"
fi

create_seed() {
  local path="${openbao_seed_dir}/$1"
  local legacy_default="${2:-}"
  if [[ -f "${path}" ]]; then
    return
  fi

  if [[ -f "${legacy_config_path}" && -n "${legacy_default}" ]]; then
    printf '%s\n' "${legacy_default}" >"${path}"
  else
    openssl rand -hex 32 >"${path}"
  fi
  printf 'created %s\n' "${path}"
}

# Keep provisioning state outside the seed directory so a lost seed
# directory cannot silently strand existing authenticators.
totp_marker="${auth_local_dir}/.totp-provisioned"
if [[ -f "${totp_marker}" && ! -s "${openbao_seed_dir}/totp_key" ]]; then
  printf 'Restore totp_key from protected backup before starting auth.\n' >&2
  exit 1
fi

create_seed postgres_password smirkly_auth
create_seed smtp_password smirkly-local
create_seed refresh_token_pepper
create_seed verification_code_pepper
create_seed totp_key
if [[ ! -f "${totp_marker}" ]]; then
  touch "${totp_marker}"
fi
