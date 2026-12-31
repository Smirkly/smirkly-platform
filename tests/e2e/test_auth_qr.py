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
