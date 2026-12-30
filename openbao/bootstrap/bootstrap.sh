#!/bin/sh
set -eu
umask 077

# Strip only trailing newlines, as PostgreSQL does for POSTGRES_PASSWORD_FILE.
# Use file arguments so the credentials never appear in the bao command line.
for name in postgres_password smtp_password refresh_token_pepper verification_code_pepper totp_key; do
  value="$(cat "/openbao/seeds/$name")"
  case "$value" in
    *[![:space:]]*) ;;
    *) echo "empty OpenBao seed: $name" >&2; exit 1 ;;
  esac
  printf '%s' "$value" >"/run/bootstrap/$name"
done
test -s /openbao/auth-secrets/auth_jwt_private.pem

if ! bao secrets list -format=json | grep -q '"secret/"'; then
  bao secrets enable -path=secret kv-v2
fi

if ! bao auth list -format=json | grep -q '"approle/"'; then
  bao auth enable approle
fi

bao policy write smirkly-auth /openbao/policies/smirkly-auth.hcl

bao write auth/approle/role/smirkly-auth \
  token_policies=smirkly-auth \
  token_num_uses=0 \
  token_ttl=1h \
  token_max_ttl=4h \
  secret_id_num_uses=0 \
  secret_id_ttl=0

bao kv put secret/smirkly-auth \
  postgres_password=@/run/bootstrap/postgres_password \
  smtp_password=@/run/bootstrap/smtp_password \
  refresh_token_pepper=@/run/bootstrap/refresh_token_pepper \
  totp_key=@/run/bootstrap/totp_key \
  verification_code_pepper=@/run/bootstrap/verification_code_pepper \
  jwt_private_key=@/openbao/auth-secrets/auth_jwt_private.pem

bao read -field=role_id auth/approle/role/smirkly-auth/role-id \
  >/openbao/approle/role-id.new
bao write -field=secret_id -f auth/approle/role/smirkly-auth/secret-id \
  >/openbao/approle/secret-id.new
for name in role-id secret-id; do
  chmod 0400 "/openbao/approle/$name.new"
  chown 100:1000 "/openbao/approle/$name.new"
  mv -f "/openbao/approle/$name.new" "/openbao/approle/$name"
done
