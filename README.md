# smirkly-platform

Local orchestration, secret delivery, and observability for Smirkly services.

This repository owns the developer stack and service integration configuration. Application code stays in service repositories such as `smirkly-auth` and `smirkly-chat`; PostgreSQL data, generated keys, and secret seeds stay outside Git.

## Repository layout

Keep service repositories next to this one:

```text
smirkly/
|-- smirkly-auth/
|-- smirkly-chat/
`-- smirkly-platform/
```

The default service build contexts assume this layout. Override them in `.env` when needed.

The pinned userver v3.0 image is currently `amd64`-only, so the service containers explicitly use `linux/amd64`. Docker Desktop runs them through emulation on Apple Silicon; builds there are expected to be slower.

## Prerequisites

- Docker Desktop with Compose v2
- OpenSSL
- curl
- jq
- Python 3.10 or later for the auth E2E test
- a compatible `smirkly-auth` checkout with `AUTH_SECDIST_PATH` support,
  the `smirkly_auth` PostgreSQL alias in userver secdist, and Prometheus
  metrics on the private monitor listener
- the `smirkly-chat` repository checked out next to this repository

## Start the stack

For an existing stack, follow [Upgrade an existing stack](#upgrade-an-existing-stack)
before the first start. For a fresh checkout, run the following from the platform
repository.

```bash
cp .env.example .env
make init
make up-observability
```

The first build compiles `smirkly-auth` and `smirkly-chat` and can take several minutes. The stack then exposes only loopback-bound developer endpoints:

| Component | URL |
|---|---|
| Auth API | http://127.0.0.1:18080 |
| Chat API | http://127.0.0.1:18081 |
| Mailpit UI/API | http://127.0.0.1:8025 |
| Mailpit SMTP | `127.0.0.1:1025` |
| OpenBao development API | http://127.0.0.1:8200 |
| Prometheus | http://127.0.0.1:9090 |
| Grafana | http://127.0.0.1:3000 |
| Auth PostgreSQL | `127.0.0.1:55432` |
| Chat PostgreSQL | `127.0.0.1:55433` |

Grafana is provisioned with Prometheus and the **Smirkly Auth** dashboard. Anonymous access is read-only and intended only for this loopback-bound local stack.

The nonstandard host ports deliberately avoid defaults commonly used by the service devcontainers and CLion-run processes. Internal service addresses remain private to the Compose network. Override the host ports in `.env` when needed.

Use `make up` when observability is not needed. Run `make down` to stop containers while preserving data, or `make clean` to also delete local volumes and generated development secrets.

## Auth lifecycle E2E

The local auth E2E test exercises the public API and real SMTP delivery through
Mailpit. It covers sign-up, email verification, sign-in, refresh rotation,
`/me`, session listing, password reset, and logout without reading PostgreSQL
directly.

```bash
make test-auth-e2e
```

The command initializes local keys and config, builds and starts only auth and
its dependencies, waits for the API and email outbox worker, then runs the
test. Mailpit captures messages sent to the test's unique generated address;
no real mailbox or SMTP credential is required. Inspect captured messages at
http://127.0.0.1:8025.

To start the same stack without running the test:

```bash
make up-auth-e2e
```

Override endpoints when the default ports are unavailable:

```bash
make test-auth-e2e \
  SMIRKLY_AUTH_PORT=28080 \
  MAILPIT_HTTP_PORT=28025
```

## Browser passkeys

Run `make test-auth-passkeys-e2e` with the Auth checkout containing
migration 0019. The target uses a separate Compose project with temporary
configuration, OpenBao, PostgreSQL, Mailpit and a browser. Docker builds
Chromium and NSS tools from `tests/e2e/Dockerfile.passkeys`. Set
`PASSKEY_BROWSER_IMAGE` to reuse a compatible local test image. This target
does not change your browser, machine trust store or local credentials.

Inside the browser container, the test creates a short-lived root CA and
localhost leaf certificate. Only the disposable Chromium profile trusts the
CA. Chromium connects to `https://localhost:18443` with certificate checks
enabled. The virtual authenticator uses the private DevTools pipe. Chromium
runs without its internal sandbox in this non-root test container, which
mounts only the read-only test tree. Use it only with this local test page.

The test exercises registration, browser cancellation, missing user
verification, replay, sign-in, a wrong ceremony purpose, a single-use action
proof, unextended session deadlines, simulated loss and password fallback.
It checks both security messages in Mailpit. The stack and generated secrets
are removed on exit. Use `make test-auth-mfa-e2e` separately to test recovery
from a lost TOTP authenticator.

## Devices and Chat revocation

Use `make test-auth-mfa-e2e` with Auth migration 0018 for TOTP activation,
one-time recovery, trusted sign-in and HTTPS session revocation. Run
`make init` and refresh the local OpenBao stack with `make up-secrets`
before upgrading a pre-MFA checkout. Preserve the `totp_key` seed with
your protected backups. Losing it prevents verification of existing seeds.
Keep the nonsecret `.local/auth/.totp-provisioned` marker too. Once present,
initialization refuses to regenerate a missing TOTP key. When restoring onto
a clean machine or upgrading a checkout without that marker, restore the
original seed before running `make init`.

Use `make test-auth-devices-e2e` for the HTTPS device and Mailpit checks with
Auth migration 0017. This uses the local Auth stack and independent Secure
cookie jars. It checks account isolation, device recognition, family rotation,
alert delivery, forgetting a binding and remote logout.

The full check also needs [compatible Auth and Chat revisions](docs/service-contracts.md#devices-and-chat-access),
Compose 2.24.4 or newer and the same WebSocket client as the Chat tests.

```bash
python3 -m venv .local/access-venv
.local/access-venv/bin/python -m pip install websockets==12.0
make test-auth-access-e2e PYTHON=.local/access-venv/bin/python
```

This command creates a disposable Compose project with fresh keys, databases,
OpenBao, Mailpit and two Chat replicas on random loopback ports. It runs the
existing cold JWKS and HTTPS tests, then checks live WebSocket delivery on
each instance before and after a remote revocation. A fixture creates a
conversation and two memberships directly in the disposable Chat database
because Chat has no creation API. All message assertions use WebSockets.
Delivery is local to each replica. The test pauses its own Auth, restores
it and checks that allowed clients resume on the same sockets while revoked
clients lose access. It restarts both Chat replicas and checks the revoked
credential again. It measures the 30-second cutoff with a monotonic clock
and removes the project and volumes on exit.

## Account controls

Run `make test-auth-account-e2e PYTHON=.local/access-venv/bin/python` with
the same environment as the access checks. Apply all Auth migrations in order,
including 0018 (MFA), 0019 (passkeys), 0020 (QR) and 0021 (account).
Drain older Auth servers and mail workers before upgrading to 0021. This
separate disposable project checks Mailpit delivery to the old and new
mailboxes, cancellation, expiry and reset eligibility. It opens conversations
on both Chat replicas and checks the same membership after a username change,
deactivation and return, and cancellation of a deletion request. It checks
saved Secure cookies and live WebSockets at both suspension boundaries.
It never requests physical deletion.

## Infrastructure foundation

The infrastructure foundation can run without building or starting auth or chat:

```bash
make up-foundation
make health-foundation
```

This starts Mailpit, Prometheus, Grafana, and the OpenBao development stack.
The health check covers the foundation endpoints and the files rendered by
OpenBao Agent.

## Credential rotation and recovery

Use the [isolated operations drill](docs/auth-operations.md) for a planned
key change, emergency retirement, dependency outages and backup restoration.
Run `make test-auth-ops-e2e` with the same Python environment as the access
suite. The drill uses fresh credentials and its own temporary volumes.

## Local secrets

`make init` creates the service configs, an RSA key pair under
`.local/auth/secrets`, and missing seed files under `.local/openbao/seeds`.
A fresh auth stack gets random PostgreSQL and SMTP passwords and two
independent peppers. Keep the entire ignored `.local` directory private.

Both `make up` and `make test-auth-e2e` start OpenBao, bootstrap, and OpenBao
Agent as auth dependencies. No extra Compose profile is required.
The agent renders `secdist.json` and
`jwt_private_key.pem`. Auth reads the files from a read-only volume and
receives the matching public key separately. Only the OpenBao components join
the dedicated `secrets` network. See the [file and permission contract](docs/service-contracts.md#secret-delivery).

The in-memory OpenBao server uses a fixed development root token and a
loopback-bound API. Keep this setup local. Never reuse the token, keys,
or generated credentials in production.

### Upgrade an existing stack

1. Check out a secdist-compatible `smirkly-auth` revision and run `make init`.
   It preserves `.local/auth/config_vars.yaml` and existing seeds. Compose
   always uses `.local/auth/config_vars.secdist.yaml`. Review the imported
   non-secret settings in that file and keep the original JWT key pair.
2. Before starting auth, reconcile the old values with
   [the seed files](docs/service-contracts.md#existing-installations).
   To keep password reset tokens and verification codes valid,
   transfer both original peppers exactly. Existing seed files can differ from
   the values previously used by auth. Back them up privately and resolve any
   differences manually.
3. For an existing PostgreSQL volume, ensure the `postgres_password` seed
   matches the current `smirkly_auth` role password. Initialization leaves
   existing roles unchanged.
4. If OpenBao is already running, run `make up-secrets` to load the migrated
   values. For the API v0 upgrade, stop old auth instances before migration
   0015 and deploy matching auth and chat revisions. Existing sessions are
   revoked. Run `make test-auth-e2e` for Mailpit and
   `make test-auth-chat-e2e` for the TLS cookie and chat integration checks.

### Apply seed changes

Recreate OpenBao and wait for `openbao-agent-auth` to report healthy before
restarting auth. The service reads secret files at startup.

```bash
make up-secrets
docker compose ps openbao-agent-auth
# Once the agent is healthy
docker compose restart smirkly-auth
```

Changing the database password also requires updating the existing PostgreSQL
role. PostgreSQL initialization, migrations, and the generated auth DSN all use
`.local/openbao/seeds/postgres_password`.

## Validation

```bash
make validate
```

CI validates shell scripts, Compose interpolation, Prometheus rules and
Grafana dashboards. It also checks local configuration migration and verifies
the rendered credentials and file permissions with the auth UID.

To recreate the local OpenBao stack and run just the secret delivery checks,
use `make test-auth-secrets`. To verify the entire foundation, run

```bash
make up-foundation
make health-foundation
```

The auth monitor listener on port `8081` is not published to the host. Prometheus reaches it through the private Compose network.

### QR sign-in over HTTPS

Run `make test-auth-qr-e2e` with the matching Auth build and migration 0020.
The test clients have separate TLS cookie jars. The phone compares the account,
device and match code before approval. Checks cover simultaneous refusal and
collection, cancellation, account switching, expiry, logout and discarding a
successful response before saving credentials. Mailpit verifies the new device
alert. Only the test request's deadline is moved through Compose in PostgreSQL.
This suite exchanges the scan link as data and does not exercise a camera.
