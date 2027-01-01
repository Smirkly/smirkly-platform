# Local service contracts

This document defines the stable boundaries between `smirkly-platform` and the
application repositories. Host ports are developer conveniences and may be
overridden in `.env`; container DNS names and internal ports are the service
contract.

## Compose profiles

| Profile | Purpose |
|---|---|
| no profile | PostgreSQL, Redis, Mailpit, migrations, OpenBao, bootstrap, Agent, and application services |
| `observability` | Prometheus and Grafana |

`make up` and `make test-auth-e2e` both start the OpenBao dependencies of
`smirkly-auth`. The latter runs only the auth stack. `make up-foundation`
starts Mailpit, observability, and OpenBao without building either application.
The dedicated `secrets` network connects OpenBao, its bootstrap job, and Agent.
Application containers stay off that network.

## Network endpoints

| Component | Compose address | Host address | Exposure |
|---|---|---|---|
| Auth API | `smirkly-auth:8080` | `127.0.0.1:18080` | loopback |
| Auth monitor | `smirkly-auth:8081` | not published | private |
| Auth PostgreSQL | `smirkly-postgres:5432` | `127.0.0.1:55432` | loopback |
| Chat API | `smirkly-chat:8080` | `127.0.0.1:18081` | loopback |
| Chat monitor | `smirkly-chat:8082` | not published | private |
| Chat PostgreSQL | `smirkly-chat-postgres:5432` | `127.0.0.1:55433` | loopback |
| Mailpit SMTP | `mailpit:1025` | `127.0.0.1:1025` | loopback |
| Mailpit HTTP/API | `mailpit:8025` | `127.0.0.1:8025` | loopback |
| Prometheus | `prometheus:9090` | `127.0.0.1:9090` | loopback |
| Grafana | `grafana:3000` | `127.0.0.1:3000` | loopback |
| OpenBao API | `openbao:8200` | `127.0.0.1:8200` | loopback |

The OpenBao API is published on loopback for local development checks.
Auth consumes the rendered files without calling the OpenBao API.

## Monitor endpoints

| Service | Listener | Metrics path |
|---|---|---|
| `smirkly-auth` | `smirkly-auth:8081` | `/service/monitor` |
| `smirkly-chat` | `smirkly-chat:8082` | `/service/monitor` |

Monitor ports stay unpublished. Prometheus scrapes metrics over the private
observability network. Chat uses the Auth monitor listener over the backend
network for private access checks.

## Secret delivery

Use a `smirkly-auth` revision that supports userver secdist via
`AUTH_SECDIST_PATH` and the PostgreSQL alias `smirkly_auth`. Compose mounts
`.local/auth/config_vars.secdist.yaml` at `/app/configs/config_vars.yaml`
read-only. Keep credential values out of the YAML.

The bootstrap job configures KV v2 at `secret/` and grants the `smirkly-auth`
AppRole read access to `secret/data/smirkly-auth`. OpenBao Agent uses the
AppRole and renders two files in a Docker volume with owner `100:10001`
and mode `0440`. Auth mounts the volume read-only at
`/run/secrets/smirkly-auth`. The service runs as UID `10001` and reads the
files through group `10001`. It receives no root token or AppRole credentials.

| Auth runtime setting | Container path | Source |
|---|---|---|
| `AUTH_SECDIST_PATH` | `/run/secrets/smirkly-auth/secdist.json` | OpenBao Agent |
| `AUTH_JWT_PRIVATE_KEY_PATH` | `/run/secrets/smirkly-auth/jwt_private_key.pem` | OpenBao Agent |
| `AUTH_JWT_PUBLIC_KEY_PATH` | `/app/configs/secrets/auth_jwt_public.pem` | Read-only public PEM from `.local/auth/secrets` |

### Secdist fields

The seed filenames below are relative to `.local/openbao/seeds`.

| Field in `secdist.json` | Source |
|---|---|
| `auth.refresh_token_pepper` | `refresh_token_pepper` |
| `auth.totp_key` | `totp_key` (32 independent random bytes, hexadecimal, preserve across restarts and restores) |
| `auth.verification_code_pepper` | `verification_code_pepper` |
| `auth.smtp_password` | `smtp_password` |
| `auth.openbao_revision` | KV v2 metadata version, an integer for correlating Auth restarts with Agent renders |
| `auth.rotation` | Optional [rotation object](auth-operations.md) from the current KV revision |
| `postgresql_settings.databases.smirkly_auth[0].shard_number` | Integer `0` |
| `postgresql_settings.databases.smirkly_auth[0].hosts[0]` | PostgreSQL DSN for `smirkly-postgres:5432/smirkly_auth`, using `postgres_password` |

PostgreSQL initialization and the migration job read the same
`.local/openbao/seeds/postgres_password` file. For an existing database, keep
the seed synchronized with the password of the `smirkly_auth` role. Changing
the seed alone does not update a role in an existing volume.

### Existing installations

`make init` creates the new runtime YAML separately and preserves the old
`.local/auth/config_vars.yaml`, seed files, and JWT key pair. Before the
first start, compare the effective values previously used by auth against
the seed files. A previous foundation run may have created independent seeds.
Keep a private backup and reconcile differences manually.

| Previous YAML setting | Seed file | What to preserve |
|---|---|---|
| `AUTH_REFRESH_TOKEN_PEPPER` | `refresh_token_pepper` | Exact original value for existing refresh and password reset tokens |
| `AUTH_VERIFICATION_CODE_PEPPER` | `verification_code_pepper` | Exact original value for pending verification codes |
| `AUTH_SMTP_APP_PASSWORD` | `smtp_password` | The current relay password if you customized SMTP |
| `postgres-dbconnection` | `postgres_password` | The database role password only |

Review the imported settings in `.local/auth/config_vars.secdist.yaml`.
If the JWT private key is missing or the pair does not match, restore the
matching pair before retrying `make init`. A missing public key can be
regenerated from the existing private key.
Keep the legacy YAML private because it still contains credentials.

After editing seeds, run `make up-secrets`. Once `openbao-agent-auth` is
healthy, run `docker compose restart smirkly-auth` so auth loads the new
files. Secret updates require a coordinated restart of all auth instances.

This stack uses ephemeral OpenBao dev mode, a fixed local root token,
unlimited SecretID lifetime and plain HTTP. Keep it confined to development.

## Auth API v0 cutover

Deploy matching auth, chat and platform revisions. Stop old auth instances before
running auth migration 0015. It revokes existing sessions and keeps their database
records. Updated clients sign in again using `POST /api/v0/auth/token`. Legacy Chat
validates old access JWTs until their original expiry.

Chat fetches keys from `http://smirkly-auth:8080/.well-known/jwks.json`.
`make init` updates the previous default JWKS URL in existing generated chat
configuration. If you use a custom URL or a proxy, update its routing separately.

Run `make test-auth-e2e` for the HTTP auth lifecycle and
`make test-auth-chat-e2e` for the release check across both services. The latter
uses a temporary trusted TLS endpoint for the test client so that its cookie jar
enforces Secure and Path. The normal local Compose endpoints remain HTTP.

The full check targets the default local JWKS URL. It recreates the Chat container
on each run to empty its key cache and waits for readiness before the first
WebSocket handshake. Use the test stack because active Chat connections close.
The test also keeps a separate copy of the current cookie before logout and
revocation of all sessions, then verifies that Auth rejects each saved cookie.

## Devices and Chat access

Deploy the Auth device migration (0017), Auth workers and the private Chat
access endpoint before upgrading Chat. Existing clients can keep the v0
password grant. Device-aware clients store each returned binding separately
per account and installation. Bindings identify devices after password
authentication and confer no access by themselves.

Updated Chat uses both root JWKS on Auth port 8080 and
`POST http://smirkly-auth:8081/internal/v1/chat/access` over the private
network. Chat's default `auth-access-url` points there. A different deployment
must supply a protected route to the private listener. Do not publish it to
clients. Chat presents only the access Bearer. Auth returns 204 while that
JWT and its session family are live, including across normal refresh.
Revocation denies new handshakes and stops existing access within 30 seconds.
Chat returns HTTP 401 for a denied handshake and 503 for unavailable status.
On existing sockets, 4401 signals revocation and 1008 signals expiry. While
status is unavailable Chat suspends delivery, rejects commands with
`chat.access_unavailable` and retries Auth. It resumes authorized connections
only after a fresh success. Clients can retry temporary failures with backoff.

The cutoff requires every Chat replica to run the new version. Rolling Chat
back restores offline JWT acceptance until expiry. Rolling Auth back first
leaves new Chat unable to check status. Run `make test-auth-access-e2e` with
matching revisions before rollout.
