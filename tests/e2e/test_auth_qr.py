"""Two independent HTTPS clients exchange only the scan link and visual match."""

from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import subprocess
import urllib.parse
import uuid

from . import test_auth_devices
from .test_auth_chat import HttpsAuthCase, SESSIONS, TOKEN
from .test_auth_devices import DESKTOP, PHONE

QR = "/api/v0/auth/qr"


class QrE2E(HttpsAuthCase):
    def setUp(self):
        super().setUp()
        self.phone, self.desktop = self.client(), self.client()
        self.owner = self.register(self.phone)
        self.login_phone = self.login(self.phone, self.owner, PHONE)
        self.access = self.login_phone["tokens"]["access_token"]

    def start(self):
        response = self.call("POST", QR, client=self.desktop, body={"action": "create", "device": DESKTOP})
        self.assertFalse("Set-Cookie" in response.headers or list(self.desktop.jar))
        qr = response.json()
        self.assertEqual(qr["state"], "waiting")
        self.assertEqual(qr["expires_in"], 120)
        link = urllib.parse.urlsplit(qr["link"])
        self.assertEqual((link.scheme, link.netloc, link.path, link.query), ("smirkly", "login", "", ""))
        self.assertFalse(qr["secret"] in qr["link"])
        request_id, scan = link.fragment.split(".")
        self.assertTrue(request_id == qr["id"] and len(scan) == 43)
        self.request_id = request_id
        self.secret = qr["secret"]
        self.match = qr["match"]
        self.scan = scan

    def on_phone(self, action, **fields):
        response = self.call("POST", QR, client=self.phone, access=self.access,
                             body={"action": action, "id": self.request_id, **fields})
        self.assertFalse("Set-Cookie" in response.headers or "tokens" in response.json())
        return response.json()

    def on_desktop(self, action):
        response = self.call("POST", QR, client=self.desktop,
                             body={"action": action, "id": self.request_id, "secret": self.secret})
        self.assertFalse("X-Test-Refresh-Sent" in response.headers)
        return response.json()

    def review(self):
        preview = self.on_phone("scan", scan=self.scan)
        self.assertEqual(preview["state"], "scanned")
        self.assertTrue(preview["match"] == self.match)
        self.assertEqual(preview["username"], self.login_phone["user"]["username"])
        self.assertEqual(preview["device"], DESKTOP)
        self.assertEqual(self.on_desktop("collect").get("state"), "scanned")
        self.assertFalse(list(self.desktop.jar))

    def approve(self):
        proof = self.call("POST", "/api/v0/users/me/action-proofs", client=self.phone, access=self.access,
                          body={"action": "qr_approve", "target": self.request_id,
                                "password": self.owner["password"]}).json()["proof"]
        self.assertEqual(self.on_phone("approve", match=self.match, proof=proof)["state"], "approved")
        self.assertEqual(self.on_desktop("status")["state"], "approved")

    def test_phone_consent_creates_one_desktop_family_and_one_alert(self):
        cookie = self.phone.refresh_cookie().value
        self.start()
        self.review()
        self.approve()
        denied = self.call("POST", QR, client=self.client(), status=403, body={
            "action": "collect", "id": self.request_id, "secret": self.scan,
        })
        self.assertFalse("Set-Cookie" in denied.headers)
        login = self.on_desktop("collect")
        self.assertEqual(login["user"]["id"], self.login_phone["user"]["id"])
        self.assertTrue(self.desktop.refresh_cookie().secure)
        self.assertEqual(self.desktop.refresh_cookie().path, TOKEN)
        self.assertTrue(self.phone.refresh_cookie().value == cookie != self.desktop.refresh_cookie().value)
        self.assertTrue(self.on_desktop("collect") == {"state": "collected"})
        devices = self.devices(self.phone, self.login_phone)
        self.assertEqual(len(devices), 2)
        remote, = [d for d in devices if not d["current"]]
        self.assertEqual({key: remote[key] for key in DESKTOP}, DESKTOP)
        self.assertEqual([s["id"] for s in remote["sessions"]], [login["session_id"]])
        events = self.call("GET", "/api/v0/users/me/security-events",
                           client=self.desktop, access=login["tokens"]["access_token"]).json()["events"]
        self.assertEqual([e["type"] for e in events if e["device_id"] == remote["id"]], ["new_device"])
        test_auth_devices.DeviceE2E.expect_alerts(self, self.owner["email"], sign_ins=2)
        self.refresh(self.desktop)
        self.assertEqual(self.refresh(self.phone).json()["absolute_expires_at"],
                         self.login_phone["absolute_expires_at"])

    def test_rejection_cancellation_account_switch_and_expiry(self):
        self.start()
        self.review()
        other = self.client()
        account = self.login(other, self.register(other), PHONE)
        for action in ("reject", "status"):
            self.call("POST", QR, client=other, access=account["tokens"]["access_token"],
                      body={"action": action, "id": self.request_id}, status=403)
        self.assertEqual(self.on_phone("reject")["state"], "rejected")
        self.assertTrue(self.on_desktop("collect") == {"state": "rejected"})

        self.start()
        self.review()
        self.approve()
        self.assertEqual(self.on_desktop("cancel")["state"], "cancelled")
        self.assertEqual(self.on_phone("status")["state"], "cancelled")
        self.assertTrue(self.on_desktop("collect") == {"state": "cancelled"})

        self.start()
        self.review()
        self.approve()
        # Control just this test's deadline. No credentials enter Compose.
        subprocess.run(
            ["docker", "compose", "exec", "-T", "smirkly-postgres", "psql", "-Xq",
             "-v", "ON_ERROR_STOP=1", "-U", "smirkly_auth", "-d", "smirkly_auth"],
            input=f"UPDATE qr_sign_ins SET expires_at = now() WHERE id='{uuid.UUID(self.request_id)}';",
            text=True, timeout=15, check=True,
        )
        self.assertEqual(self.on_phone("status")["state"], "expired")
        self.assertTrue(self.on_desktop("collect") == {"state": "expired"})
        self.assertFalse(list(self.desktop.jar))
        self.assertEqual(len(self.devices(self.phone, self.login_phone)), 1)

    def test_revocation_before_collection(self):
        self.start()
        self.review()
        self.approve()
        self.call("DELETE", SESSIONS + "/" + self.login_phone["session_id"],
                  client=self.phone, access=self.access, status=204)
        self.assertTrue(self.on_desktop("collect") == {"state": "cancelled"})
        self.assertFalse(list(self.desktop.jar))

    def test_phone_rejects_while_desktop_collects(self):
        self.start()
        self.review()
        self.approve()
        with ThreadPoolExecutor(max_workers=2) as pool:
            reject = pool.submit(self.on_phone, "reject")
            collect = pool.submit(self.on_desktop, "collect")
            phone = reject.result(timeout=10)
            desktop = collect.result(timeout=10)
        issued = "tokens" in desktop
        final = "collected" if issued else "rejected"
        self.assertEqual(phone["state"], final)
        self.assertTrue(self.on_desktop("collect") == {"state": final})
        self.assertEqual(bool(list(self.desktop.jar)), issued)
        self.assertEqual(len(self.devices(self.phone, self.login_phone)), 1 + int(issued))

    def test_lost_response_cannot_reissue_and_phone_can_revoke_orphan(self):
        self.start()
        self.review()
        self.approve()
        # Drop the response before either the cookie jar or token parser sees it.
        transport = http.client.HTTPSConnection(urllib.parse.urlsplit(self.base).netloc,
                                                context=self.tls, timeout=10)
        try:
            transport.request("POST", QR, json.dumps({
                "action": "collect", "id": self.request_id, "secret": self.secret,
            }), {"Content-Type": "application/json"})
            with transport.getresponse() as response:
                self.assertEqual(response.status, 200)
        finally:
            transport.close()
        self.assertTrue(self.on_desktop("collect") == {"state": "collected"})
        self.assertFalse(list(self.desktop.jar))
        devices = self.devices(self.phone, self.login_phone)
        self.assertEqual(len(devices), 2)
        remote, = [d for d in devices if not d["current"]]
        session, = remote["sessions"]
        self.call("DELETE", SESSIONS + "/" + session["id"], client=self.phone,
                  access=self.access, status=204)
        self.assertTrue(self.on_desktop("collect") == {"state": "collected"})
        self.assertFalse(list(self.desktop.jar))
        self.refresh(self.phone)
