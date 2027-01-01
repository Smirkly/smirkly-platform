"""Destructive drills are confined to run-access.sh's fresh Compose project."""

import base64
from copy import copy
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import time
import unittest
import uuid

from . import test_auth_chat, test_auth_lifecycle
from .test_auth_chat import SESSIONS, TOKEN
from .test_auth_devices import DESKTOP, PHONE
from .test_auth_lifecycle import extract, request, wait_for_auth, wait_for_endpoint, wait_for_mail
from .test_chat_access import ChatClients, chat_instances, compose, seed_conversation

JWT_PATH = "/.well-known/jwks.json"
RENDERED = "/run/secrets/smirkly-auth/"
ME = "/api/v0/users/me"


def response_trace(response):
    headers = {name.lower(): value for name, value in response.headers.items()}
    if "traceparent" in headers:
        return headers["traceparent"].split("-")[1]
    return headers.get("x-yatraceid") or headers.get("x-trace-id")


def key_id(login):
    encoded = login["tokens"]["access_token"].split(".")[0]
    return json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))["kid"]


def bao(operation, payload=None):
    command = 'export BAO_TOKEN="$BAO_DEV_ROOT_TOKEN_ID"; exec bao ' + operation
    return json.loads(compose("exec", "-T", "openbao", "sh", "-ec", command,
                              stdin=json.dumps(payload) if payload else None))


def keypair():
    private = subprocess.check_output(["openssl", "genrsa", "2048"], stderr=subprocess.DEVNULL)
    public = subprocess.check_output(["openssl", "rsa", "-pubout"], input=private,
                                     stderr=subprocess.DEVNULL)
    return private.decode(), {"kid": "ops-next", "public_key": public.decode()}


@unittest.skipUnless(os.environ.get("OPERATIONS_SCRATCH"), "requires make test-auth-ops-e2e")
class OperationsE2E(ChatClients):
    def setUp(self):
        scratch = Path(os.environ["OPERATIONS_SCRATCH"]).resolve()
        project = (scratch / "operations-project").read_text()
        self.assertTrue(re.fullmatch(r"smirkly-access-[a-f0-9]{16}", project))
        self.assertEqual(os.environ["COMPOSE_PROJECT_NAME"], project)
        self.assertEqual(Path(os.environ["COMPOSE_FILE"].split(":")[0]), scratch / "compose.yaml")
        self.assertEqual(scratch.parent, Path(__file__).resolve().parents[2] / ".local")
        self.scratch = scratch
        self.refresh_endpoints()
        super().setUp()

    def refresh_endpoints(self):
        # Docker may reassign ephemeral host ports after a restart.
        url = "http://" + compose("port", "smirkly-auth", "8080")
        test_auth_chat.AUTH_BASE_URL = test_auth_lifecycle.AUTH_BASE_URL = url
        self.monitor = "http://" + compose("port", "smirkly-auth", "8081")
        wait_for_endpoint(self.monitor, "/health/ready")
        wait_for_auth()

    def update(self, data):
        before = bao("read -format=json secret/data/smirkly-auth")["data"]["metadata"]["version"]
        result = bao("write -format=json secret/data/smirkly-auth -",
                     {"data": data, "options": {"cas": before}})
        self.assertEqual(result["data"]["version"], before + 1)
        # Force an Agent fetch. Both templates must match this revision before restart.
        compose("restart", "--timeout", "2", "openbao-agent-auth")
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            try:
                def read(name):
                    return compose("exec", "-T", "--user", "10001:10001", "openbao-agent-auth",
                                   "sh", "-ec", 'test -s "$1" && cat "$1"', "read", RENDERED + name)
                auth = json.loads(read("secdist.json"))["auth"]
                if (auth.get("openbao_revision") == result["data"]["version"]
                        and auth.get("rotation") == data["rotation"]
                        and auth["totp_key"] == data["totp_key"]
                        and auth["refresh_token_pepper"] == data["refresh_token_pepper"]
                        and auth["verification_code_pepper"] == data["verification_code_pepper"]
                        and read("jwt_private_key.pem") == data["jwt_private_key"].strip()):
                    self.rendered_revision = auth["openbao_revision"]
                    return
            except (subprocess.CalledProcessError, ValueError):
                pass
            time.sleep(0.25)
        self.fail("Agent did not render the complete KV revision")

    def restart(self):
        compose("restart", "--timeout", "2", "smirkly-auth")
        self.refresh_endpoints()
        self.wait_for_log("smirkly-auth", lambda logs:
                          f"loaded OpenBao revision {self.rendered_revision}" in logs)

    def wait_for_log(self, service, predicate):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            logs = compose("logs", "--no-color", service)
            if predicate(logs):
                return logs
            time.sleep(.25)
        self.fail(f"Missing correlated event from {service}")

    def check_keys(self, client, *kids):
        keys = self.call("GET", JWT_PATH, client=client).json()["keys"]
        self.assertCountEqual([key["kid"] for key in keys], kids)
        self.assertTrue(all(set(key) == {"kid", "alg", "use", "kty", "n", "e"} for key in keys))

    def test_planned_overlap_and_emergency_removal(self):
        compose("restart", "--timeout", "3", "smirkly-chat")
        warm, cold = chat_instances()
        desk, phone, replay, recovery = [self.client() for _ in range(4)]
        owner = self.register(desk)
        old = self.login(desk, owner, DESKTOP)
        original, user_id = self.open(warm, old)
        initial = bao("read -format=json secret/data/smirkly-auth")["data"]["data"]
        public = (self.scratch / ".local/auth/secrets/auth_jwt_public.pem").read_text()
        first = {"kid": key_id(old), "public_key": public}
        private, second = keypair()
        publish = {**initial, "rotation": {"jwt": {**first, "verify": [second]}}}
        self.update(publish)
        self.check_keys(desk, first["kid"])
        self.restart()
        self.check_keys(desk, first["kid"], second["kid"])
        for url in (warm, cold):
            self.open(url, old)[0].close()
        self.login(phone, owner, PHONE)
        replay.jar.set_cookie(copy(phone.refresh_cookie()))

        # Keep a real Mailpit code and reset token outstanding during the switch.
        suffix = uuid.uuid4().hex[:12]
        pending = f"pending-{suffix}@example.com"
        self.call("POST", "/api/v0/auth/sign-up", client=recovery, status=201,
                  body={"username": f"pending_{suffix}", "email": pending,
                        "password": f"Lantern sugar {suffix}!"})
        code = extract(r"Your verification code:\s*([0-9]{6})",
                       wait_for_mail(recipient=pending, subject="Smirkly verification code"), "code")
        reset = self.register(recovery)
        reset_path = "/api/v0/auth/password/reset/"
        self.call("POST", reset_path + "request", client=recovery, status=204,
                  body={"email": reset["email"]})
        token = extract(r"Your password reset token:\s*([^\s]+)",
                        wait_for_mail(recipient=reset["email"], subject="Smirkly password reset"), "reset")
        active = {
            **initial, "jwt_private_key": private,
            "refresh_token_pepper": secrets.token_urlsafe(),
            "verification_code_pepper": secrets.token_urlsafe(),
            "rotation": {
                "jwt": {**second, "verify": [first]},
                "previous_refresh_token_pepper": initial["refresh_token_pepper"],
                "reset_token_pepper": secrets.token_urlsafe(),
                "previous_reset_token_pepper": initial["refresh_token_pepper"],
                "previous_verification_code_pepper": initial["verification_code_pepper"],
                "binding_pepper": secrets.token_urlsafe(),
                "previous_binding_pepper": initial["refresh_token_pepper"],
            },
        }

        def request_pending_logins(status):
            for path, body in (("qr", {"action": "create", "device": DESKTOP}),
                               ("passkeys/options", {"purpose": "sign_in"})):
                self.call("POST", "/api/v0/auth/" + path, client=recovery, body=body, status=status)

        self.update(active)
        # Fill all but one slot on the old writer. After rotation the new
        # writer can issue exactly one more for the same client address.
        for _ in range(63):
            request_pending_logins(200)
        self.restart()
        request_pending_logins(200)
        request_pending_logins(429)
        self.check_keys(desk, first["kid"], second["kid"])
        self.call("POST", "/api/v0/auth/email/verify", client=recovery, status=204,
                  body={"email": pending, "code": code})
        self.call("POST", reset_path + "confirm", client=recovery, status=204,
                  body={"email": reset["email"], "token": token,
                        "new_password": f"Orange field {suffix}!"})
        # A connection opened under the old signer must still receive and
        # send after the switch. Both peers use the same Chat process.
        peer = self.login(recovery, {**reset, "password": f"Orange field {suffix}!"}, PHONE)
        sender, peer_id = self.open(warm, peer)
        room = seed_conversation(user_id, peer_id)
        self.deliver(room, sender, original)
        self.deliver(room, original, sender)
        original.close()
        sender.close()
        self.refresh(phone)
        self.refresh(replay, 400)
        self.refresh(phone, 400)
        repeat = self.client()
        device = {**DESKTOP, "binding": old["device_binding"]}
        current = self.login(repeat, owner, device)
        self.assertFalse("device_binding" in current)
        self.assertEqual(key_id(current), second["kid"])
        self.call("GET", ME, client=desk, access=old["tokens"]["access_token"])
        for url in (warm, cold):
            self.open(url, current)[0].close()
            self.open(url, old)[0].close()

        # Remove every prior verifier now, simulating emergency retirement.
        retired = {**active, "rotation": {
            "jwt": {**second, "verify": []},
            "binding_pepper": active["rotation"]["binding_pepper"],
            "reset_token_pepper": active["rotation"]["reset_token_pepper"],
        }}
        self.update(retired)
        sockets = [self.open(url, old)[0] for url in (warm, cold)]
        started = time.monotonic()
        self.restart()
        self.check_keys(desk, second["kid"])
        self.call("GET", ME, client=desk, access=old["tokens"]["access_token"], status=401)
        self.refresh(desk, 400)
        for url, sock in zip((warm, cold), sockets):
            self.denied(url, old)
            self.disconnected(sock, started, 4401)
            self.open(url, current)[0].close()
        for i in ("1", "2"):
            monitor = "http://" + compose("port", "--index", i, "smirkly-chat", "8082")
            metrics = request(monitor, "GET", "/service/monitor").text()
            for family in ("chat_auth_jwks_refreshes_total",
                           "chat_auth_revocation_upper_bound_seconds_count"):
                # userver emits explicit empty braces for unlabelled samples.
                expected = {family, family + "{}"}
                values = [float(parts[-1]) for line in metrics.splitlines()
                          if (parts := line.split()) and parts[0] in expected]
                self.assertTrue(len(values) == 1 and values[0] >= 1, f"Missing {family}")
        self.refresh(repeat)
        self.assertFalse("device_binding" in self.login(self.client(), owner, device))
        compose("restart", "--timeout", "3", "smirkly-chat")
        for url in chat_instances():
            self.denied(url, old)

        metrics = request(self.monitor, "GET", "/service/monitor").text()
        logs = compose("logs", "--no-color", "smirkly-auth", "smirkly-chat", "openbao-agent-auth")
        sensitive = [owner["email"], owner["password"], old["device_binding"], token,
                     old["tokens"]["access_token"], phone.refresh_cookie().value,
                     active["refresh_token_pepper"], active["verification_code_pepper"],
                     active["totp_key"], "BEGIN PRIVATE KEY", "BEGIN RSA PRIVATE KEY"]
        if any(value in logs or value in metrics for value in sensitive):
            self.fail("Telemetry included sensitive data")

    def test_backup_cannot_restore_revoked_access(self):
        client = self.client()
        owner = self.register(client)
        login = self.login(client, owner, DESKTOP)
        saved = self.client()
        saved.jar.set_cookie(copy(client.refresh_cookie()))
        db = ("exec", "-T", "smirkly-postgres")
        user = ("-U", "smirkly_auth")
        target = (*user, "-d", "smirkly_auth")
        psql = ("psql", "-XAtq", "-v", "ON_ERROR_STOP=1")
        changed = self.client()
        credentials = self.register(changed)
        before = self.login(changed, credentials, DESKTOP)
        changed_id = uuid.UUID(before["user"]["id"])
        # A synthetic public-key record lets the drill exercise a removal
        # without requiring a browser in the operations suite.
        compose(*db, *psql, *target, stdin=f"""
            INSERT INTO passkeys(user_id, credential_id, name, public_key,
                                 backup_eligible, backed_up, sign_count)
            VALUES ('{changed_id}', 'fixture', 'Test', 'test', false, false, 0);
        """)
        dump = "/tmp/recovery-test.dump"
        compose(*db, "pg_dump", *target, "--format=custom", "--file", dump)
        access = before["tokens"]["access_token"]

        def confirm(action, **fields):
            return self.call("POST", ME + "/action-proofs", client=changed, access=access, body={
                "action": action, "password": credentials["password"], **fields,
            }).json()["proof"]

        self.call("POST", ME + "/passkeys/remove", client=changed, access=access, status=204,
                  body={"id": "fixture", "proof": confirm("passkey_remove", target="fixture")})
        self.call("POST", ME + "/account", client=changed, access=access, status=204,
                  body={"action": "account_deactivate", "proof": confirm("account_deactivate")})
        self.call("DELETE", f"{SESSIONS}/{login['session_id']}", status=204,
                  client=client, access=login["tokens"]["access_token"])
        self.refresh(saved, 400)
        self.call("GET", ME, client=saved, access=login["tokens"]["access_token"], status=401)
        compose("stop", "--timeout", "3", "smirkly-auth")
        # Restore to a new database, keep the old one until project teardown.
        restored = (*user, "-d", "auth_quarantine")
        compose(*db, "createdb", *user, "auth_quarantine")
        compose(*db, "pg_restore", *restored, "--single-transaction", "--exit-on-error", dump)
        self.assertEqual(compose(*db, *psql, *restored, stdin=(
            f"SELECT count(*) FROM sessions WHERE id='{uuid.UUID(login['session_id'])}' "
            "AND revoked_at IS NULL;"
        )), "1")
        guard = Path(__file__).with_name("quarantine.sql").read_text()
        self.assertEqual(compose(*db, *psql, *restored, stdin=f"""
            SELECT count(*) FROM users JOIN passkeys ON users.id = passkeys.user_id
            WHERE users.id = '{changed_id}' AND account_state = 'active';
        """), "1")
        compose(*db, *psql, *restored, stdin=guard)
        self.assertEqual(compose(*db, *psql, *restored, stdin="""
            SELECT count(*) FROM users WHERE account_state <> 'quarantined';
            SELECT count(*) FROM passkeys;
        """), "0\n0")
        compose(*db, *psql, *user, "-d", "postgres", stdin="""
            ALTER DATABASE smirkly_auth RENAME TO before_recovery;
            ALTER DATABASE auth_quarantine RENAME TO smirkly_auth;
        """)
        compose("start", "smirkly-auth")
        self.refresh_endpoints()
        self.refresh(saved, 400)
        self.call("GET", ME, client=saved, access=login["tokens"]["access_token"], status=401)
        for url in chat_instances():
            self.denied(url, login)
        for creds in (owner, credentials):
            self.call("POST", TOKEN, client=self.client(), status=400,
                      body={"type": "password", **creds})
        for action in ("reactivate", "cancel_deletion"):
            self.call("POST", "/api/v0/auth/account/restore", client=self.client(), status=400,
                      body={"action": action, "username": before["user"]["username"],
                            "password": credentials["password"]})
        # The fixture knows only this owner had no credential or account
        # changes since the dump. Release just that account, offline.
        compose("stop", "--timeout", "3", "smirkly-auth")
        unchanged_id = uuid.UUID(login["user"]["id"])
        self.assertEqual(compose(*db, *psql, *target, stdin=f"""
            UPDATE users SET account_state = 'active'
            WHERE id = '{unchanged_id}' AND account_state = 'quarantined'
              AND suspension_id IS NULL AND cancel_before IS NULL RETURNING 1;
        """), "1")
        compose("start", "smirkly-auth")
        self.refresh_endpoints()
        self.login(self.client(), owner, DESKTOP)
        self.call("POST", TOKEN, client=self.client(), status=400,
                  body={"type": "password", **credentials})

    def test_dependency_outages(self):
        client = self.client()
        login = self.login(client, self.register(client), DESKTOP)
        compose("pause", "openbao")
        try:
            self.call("GET", ME, client=client, access=login["tokens"]["access_token"])
            self.check_keys(client, key_id(login))
        finally:
            compose("unpause", "openbao")
        compose("pause", "smirkly-postgres")
        try:
            degraded = request(self.monitor, "GET", "/health/ready", timeout=12)
            self.assertEqual(degraded.status, 503)
            self.assertFalse(degraded.json()["checks"]["postgres"]["ok"])
            self.assertEqual(request(self.monitor, "GET", "/health/live").status, 200)
        finally:
            compose("unpause", "smirkly-postgres")
        wait_for_endpoint(self.monitor, "/health/ready")
        self.refresh(client)

    def test_mail_retries_after_outage(self):
        client = self.client()
        suffix = uuid.uuid4().hex[:12]
        recipient = f"smtp-{suffix}@example.com"

        def metric(name, condition=""):
            text = request(self.monitor, "GET", "/service/monitor").text()
            return sum(float(line.split()[-1]) for line in text.splitlines()
                       if line.startswith(name) and condition in line)

        counter = "auth_email_outbox_deliveries_total"
        retries = metric(counter, 'result="retry_scheduled"')
        compose("stop", "--timeout", "3", "mailpit")
        try:
            signup = self.call("POST", "/api/v0/auth/sign-up", client=client, status=201,
                      body={"email": recipient, "username": f"smtp_{suffix}",
                            "password": f"Lantern sugar {suffix}!"})
            deadline = time.monotonic() + 40
            while metric(counter, 'result="retry_scheduled"') <= retries:
                self.assertLess(time.monotonic(), deadline, "Missing SMTP retry")
                time.sleep(0.5)
        finally:
            compose("start", "mailpit")
            test_auth_lifecycle.MAILPIT_BASE_URL = "http://" + compose("port", "mailpit", "8025")
        code = extract(r"Your verification code:\s*([0-9]{6})",
                       wait_for_mail(recipient=recipient, subject="Smirkly verification code"), "code")
        self.call("POST", "/api/v0/auth/email/verify", client=client, status=204,
                  body={"email": recipient, "code": code})
        self.assertGreater(metric("auth_email_outbox_enqueue_to_acceptance_seconds_count"), 0)
        self.assertGreater(metric("auth_email_outbox_last_poll_unixtime"), 0)
        trace = response_trace(signup)
        self.assertTrue(trace, "Missing signup trace")
        logs = self.wait_for_log("smirkly-auth", lambda text: any(
            trace in line and "mail staged job_id=" in line for line in text.splitlines()))
        line = next(line for line in logs.splitlines() if trace in line and "mail staged job_id=" in line)
        job = re.search(r"mail staged job_id=([0-9a-f-]{36})", line)
        self.assertTrue(job, "Missing outbox job identifier")
        job_id = job.group(1)
        logs = self.wait_for_log("smirkly-auth", lambda text: all(
            f"mail {event} job_id={job_id}" in text for event in ("retry", "accepted")))
        self.assertFalse(recipient in logs or f"Lantern sugar {suffix}!" in logs)

    def test_chat_handshake_correlates_with_private_auth_check(self):
        from websockets.sync.client import connect

        client = self.client()
        login = self.login(client, self.register(client), DESKTOP)
        trace = secrets.token_hex(16)
        token = login["tokens"]["access_token"]
        headers = {"Authorization": "Bearer " + token,
                   "traceparent": f"00-{trace}-{secrets.token_hex(8)}-01",
                   "X-YaTraceId": trace}
        with connect(chat_instances()[0], additional_headers=headers, open_timeout=5,
                     close_timeout=2, compression=None) as socket:
            self.assertEqual(json.loads(socket.recv(timeout=5))["type"], "system.connected")
        for service, route in (("smirkly-chat", "/chat/v0/ws"),
                               ("smirkly-auth", "/internal/v1/chat/access")):
            logs = self.wait_for_log(service, lambda text: any(
                trace in line and route in line for line in text.splitlines()))
            self.assertFalse(token in logs, "Access token in trace logs")

    def test_telemetry_uses_routes_and_trace_ids(self):
        marker = secrets.token_hex(18)
        response = self.call("GET", JWT_PATH + "?code=" + marker, client=self.client())
        trace = response_trace(response)
        self.assertTrue(trace, "Missing response trace context")
        metrics = request(self.monitor, "GET", "/service/monitor").text()
        logs = compose("logs", "--no-color", "smirkly-auth")
        self.assertTrue(trace in logs, "No structured log for the response trace")
        self.assertFalse(marker in logs or marker in metrics, "Query string escaped into telemetry")
        for family in ("http_handler_rps", "http_handler_timings", "http_handler_reply_codes"):
            samples = [line for line in metrics.splitlines()
                       if line.startswith(family) and 'http_handler="handler-auth-jwks"' in line]
            self.assertTrue(samples, f"Missing bounded JWKS observations for {family}")
            if family.endswith("timings"):
                for p in ("p95", "p99"):
                    self.assertTrue(any(f'percentile="{p}"' in sample for sample in samples))
