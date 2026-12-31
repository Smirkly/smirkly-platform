# Auth rotation and recovery drill

Use matching Auth and Chat builds with the lifecycle changes through
[Smirkly Auth #70](https://github.com/Smirkly/smirkly-auth/issues/70).
Run from this repository with Docker Compose, OpenSSL and the Python
environment used by the access suite.

```bash
make validate
make test-auth-ops-e2e PYTHON=.local/access-venv/bin/python
```

The runner creates a private directory under `.local`, generates new
credentials and selects a random Compose project. It uses two Chat
replicas, one Auth instance, Mailpit, PostgreSQL and OpenBao in dev mode.
Auth clients use trusted local TLS and independent cookie jars. Each Chat
client connects directly to the replica on its loopback WebSocket port.
Monitor ports are published on randomly assigned loopback ports for this
drill only. Keep the environment disposable. The runner stops services,
updates the isolated KV, restores a database and deletes its own project
volumes on exit. Never point it at a shared database or persistent KV.

| Probe | Required observation |
| --- | --- |
| Backup | An isolated restored database contains an active session revoked after the dump. With Auth offline, quarantine all restored accounts. Saved refresh and access credentials fail in both services. A user suspended after the dump cannot sign in or self-restore. Only a separately reconciled test user can sign in again. |
| Dependencies | PostgreSQL pause degrades readiness while liveness stays up. After resume, refresh succeeds. Running Auth continues serving with its loaded revision while OpenBao is paused. |
| SMTP | Stop Mailpit, observe retry scheduling, resume delivery and verify the actual mailed code. Check poll time and enqueue-to-acceptance observations. |
| Planned rotation | Warm one Chat instance. Publish a second public key, confirm both IDs and probe both clients. Switch signing and peppers, use outstanding mail, rotate and replay a cookie, then exchange messages with an already connected client. |
| Emergency removal | Withdraw earlier keys, restart Auth and reject saved credentials. Both replicas must deny handshakes and close old sockets within 30 seconds. A current client keeps working. Restart Chat and retry with cold caches. |
| Telemetry | Check the WebSocket handshake trace on Chat and Auth, sign-up mail retries by job UUID, KV revision after restart and the JWKS response trace. Check p95, p99, request and error metrics. Test canaries, URL query values, cookies, passwords, private PEMs and token values must stay out of captures. |

A test failure prints the check or status. Do not attach raw logs, KV reads,
database dumps, messages, headers or full URLs to reports. Report the three
revisions, enabled suites, schema version, test counts, elapsed cutoff times,
and any skipped paths. The shortened emergency test deliberately retires old
credentials early. A planned retirement must wait the full windows in the
[Auth runbook](https://github.com/Smirkly/smirkly-auth/blob/main/docs/rotation.md).
On schema 0018 and later the drill also clears device trust, action proofs,
pending TOTP enrollments and recovery codes. Enrolled factors and failure
counters remain in place. The disposable drill requires at least schema
0021. It discards passkeys, pending passkey challenges, QR requests
and pending email changes. It adds a drill-only `quarantined` state to
the isolated copy, preserving unique identities, suspension IDs and
deadlines. Passwords and TOTP remain inaccessible even via signed-out
return. The offline dump retains original state. Only the test fixture
known to have unchanged account and credential data is released.
Do not use this drill SQL for a production cutover. Before any real
cutover keep the restore offline and reconcile changes since the backup
using an independent trusted record keyed by user UUID. Include passwords,
verified email ownership, login identifiers, factors, passkey removals
and counters, trust, account_state
and the original cancel_before deadline. Preserve suspended accounts and
reserved identifiers even after that deadline. Never restart the 30-day
period on restore. If there is no trustworthy reconciliation source, keep
affected accounts blocked. Neither the drill nor Auth purges Chat data.

## Delivering a rotation

The existing AppRole policy reads one KV v2 path. Store the optional
`rotation` object together with `jwt_private_key` and the existing fields in
one version of `secret/smirkly-auth`. Use a compare-and-set write against
the known revision. Keep secret values off command lines. The template copies
the object to `auth.rotation` in secdist. Public PEMs go in `rotation.jwt`,
with the active `kid`, `public_key` and `verify` entries. The Agent still
renders the private PEM separately. Both files must come from the expected
revision before Auth restarts. Confirm readable mode 0440 as UID 10001,
compare render contents privately, roll instances and probe both public
listeners and private readiness. With inconsistent files, freeze deployment
and repair the revision. Recreating dev OpenBao from seeds discards KV-only
updates. It is unsafe to use that reset as a rotation procedure.

## Reading the signals

Use the Auth dashboard with the private Prometheus scrape. The fixed handler
name and time interval connect aggregates to structured log entries and
their trace IDs. Keep IDs out of Prometheus labels. Userver latency percentiles
are per instance in milliseconds. Use the histogram panels for fleet-level
mail latency and Chat's upper bound from the start of the last successful
grant check to a denial. The histogram excludes initial denials and sockets
already suspended. The timed client test measures actual cutoff. The local
Prometheus target uses a single Chat service address. The drill reads both
replicas directly. Use individual scrape targets for replicated deployments.

A failed JWKS refresh should be investigated together with Auth handler
status and DNS. A stopped poller can leave an old queue age sample, so check
last poll time first. A dead outbox job can mean deliberate scrubbing of
an expired challenge as well as a delivery failure. Use the read-only
retention report for cleanup counts. No public deployment, durable OpenBao
configuration or changes to operational secrets are part of this drill.


## Following a request

* Use the handshake trace ID to find Chat `/chat/v0/ws` and the private
  Auth `/internal/v1/chat/access` check in the two services' structured
  logs. The probe supplies a random trace ID over a real WebSocket.
  Treat client trace IDs as untrusted correlation hints only.
* For verification and reset mail find `mail staged` on the Auth request
  trace. Follow that random `job_id` into worker retry, dead or accepted
  records. Staging can still roll back. SMTP acceptance does not prove
  inbox delivery. SMTP has no HTTP parent span. Security alerts created by
  SQL triggers have worker observations only.
* OpenBao supplies credentials out of band. Compare the KV metadata
  version with the Agent-rendered `openbao_revision` and the corresponding
  Auth startup record for the instance serving the request. The drill
  also checks both rendered files before restart. No request goes to
  OpenBao in a login. Keep credentials, personal data and tracing IDs out
  of metrics, and never attach raw logs or rendered files to a report.
