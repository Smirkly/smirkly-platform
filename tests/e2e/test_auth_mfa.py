"""Exercise TOTP and loss of the original authenticator through TLS and SMTP."""

import base64
import hmac
import time
import urllib.parse

from .test_auth_chat import HttpsAuthCase, TOKEN
from .test_auth_devices import DESKTOP, DEVICES
from .test_auth_lifecycle import MAILPIT_BASE_URL, POLL_INTERVAL_SECONDS, WAIT_TIMEOUT_SECONDS, request

ME = "/api/v0/users/me"
RECOVER = "/api/v0/auth/totp/recover"


def totp(seed, counter):
    digest = hmac.digest(base64.b32decode(seed), counter.to_bytes(8, "big"), "sha1")
    offset = digest[-1] & 15
    value = int.from_bytes(digest[offset:offset + 4], "big") & 0x7fffffff
    return f"{value % 1000000:06}"


class MfaE2E(HttpsAuthCase):
    def expect_factor_alerts(self, recipient, private):
        expected = {
            "Authenticator app registered",
            "Recovery codes replaced",
            "Device trusted for password sign-in",
            "Device trust revoked",
            "Authenticator app replaced using a recovery code",
        }
        seen = set()
        query = urllib.parse.urlencode({"query": f"to:{recipient}"})
        deadline = time.monotonic() + WAIT_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            response = request(MAILPIT_BASE_URL, "GET", f"/api/v1/search?{query}")
            self.assertEqual(response.status, 200)
            for message in response.json()["messages"]:
                if message["Subject"] != "Smirkly security alert":
                    continue
                message_id = urllib.parse.quote(message["ID"], safe="")
                if message_id in seen:
                    continue
                mail = request(MAILPIT_BASE_URL, "GET", f"/view/{message_id}.txt")
                self.assertEqual(mail.status, 200)
                self.assertFalse(any(value in mail.text() for value in private))
                self.assertTrue("Settings > Devices" in mail.text())
                self.assertTrue(" UTC." in mail.text())
                expected.discard(mail.text().split(" at ", 1)[0])
                seen.add(message_id)
            if not expected:
                return
            time.sleep(POLL_INTERVAL_SECONDS)
        self.fail(f"Missing notifications for {sorted(expected)}")

    def test_device_trust_and_lost_authenticator(self):
        desk, returning, replacement = [self.client() for _ in range(3)]
        credentials = self.register(desk)
        login = self.login(desk, credentials, DESKTOP)
        access = login["tokens"]["access_token"]
        cookie = desk.refresh_cookie().value
        bound = {**DESKTOP, "binding": login["device_binding"]}
        current, = self.devices(desk, login)

        def proof(action, **fields):
            response = self.call("POST", ME + "/action-proofs", client=desk, access=access,
                                 body={"action": action, "password": credentials["password"], **fields})
            self.assertFalse("Set-Cookie" in response.headers)
            self.assertTrue(desk.refresh_cookie().value == cookie)
            return response.json()["proof"]

        enrollment = self.call("POST", ME + "/totp/enroll", client=desk, access=access,
                               body={"proof": proof("totp_enroll")}).json()
        step = login["authenticated_at"] // 30
        first = totp(enrollment["secret"], step)
        codes = self.call("POST", ME + "/totp/confirm", client=desk, access=access, body={
            "enrollment": enrollment["enrollment"], "totp": first,
        }).json()["codes"]
        password = {"type": "password", **credentials, "device": bound}
        for extra in ({}, {"totp": first}):
            denied = self.call("POST", TOKEN, client=returning, body={**password, **extra}, status=403)
            self.assertFalse("tokens" in denied.json() or "Set-Cookie" in denied.headers)
            self.assertFalse(list(returning.jar))

        path = f"{DEVICES}/{current['id']}/trust"
        grant = proof("device_trust", target=current["id"], totp=totp(enrollment["secret"], step + 1))
        trust = self.call("POST", path, client=desk, access=access, body={"proof": grant}).json()
        self.assertEqual(trust["expires_in"], 30 * 86400)
        renewed = self.refresh(desk).json()
        self.assertEqual(renewed["authenticated_at"], login["authenticated_at"])
        self.assertEqual(renewed["absolute_expires_at"], login["absolute_expires_at"])
        trusted = {**password, "trust_token": trust["trust_token"]}
        other = self.call("POST", TOKEN, client=returning, body=trusted).json()
        device, = self.devices(returning, other)
        self.assertTrue(device["trusted"] and device["bound"])

        recovery = {"username": login["user"]["username"], "password": credentials["password"],
                    "code": codes[0]}
        pending = self.call("POST", RECOVER, client=replacement, body=recovery).json()
        self.assertFalse(list(replacement.jar))
        self.assertFalse("tokens" in pending)
        self.call("POST", RECOVER, client=replacement, body=recovery, status=403)
        counter = other["authenticated_at"] // 30
        finish = {"enrollment": pending["enrollment"], "totp": totp(pending["secret"], counter)}
        reset = self.call("POST", RECOVER + "/confirm", client=replacement, body=finish).json()
        self.assertFalse(list(replacement.jar))
        self.assertEqual(len(set(reset["codes"])), 8)
        self.assertTrue(set(reset["codes"]).isdisjoint(codes))
        self.call("POST", RECOVER, client=replacement, body=recovery, status=403)
        self.call("POST", TOKEN, client=replacement, body=trusted, status=403)
        self.refresh(desk, 400)
        self.refresh(returning, 400)
        self.call("POST", TOKEN, client=replacement,
                  body={**password, "totp": totp(pending["secret"], counter + 1)})
        self.assertTrue(replacement.refresh_cookie().secure)
        self.expect_factor_alerts(credentials["email"], [
            *codes, *reset["codes"], pending["secret"], enrollment["secret"], grant,
            trust["trust_token"], login["device_binding"], credentials["password"], cookie,
        ])
