import re
import time
import urllib.parse
from datetime import datetime

from .test_auth_chat import HttpsAuthCase
from .test_auth_lifecycle import MAILPIT_BASE_URL, POLL_INTERVAL_SECONDS, WAIT_TIMEOUT_SECONDS, request

DEVICES = "/api/v0/users/me/devices"
PHONE = {"name": "Телефон", "client_type": "android", "os_version": "15", "app_version": "1.2"}
DESKTOP = {"name": "Office", "client_type": "desktop", "os_version": "macOS 15", "app_version": "1.2"}


class DeviceE2E(HttpsAuthCase):
    def expect_alerts(self, recipient, *, sign_ins, removals=0):
        query = urllib.parse.urlencode({"query": f"to:{recipient}"})
        deadline = time.monotonic() + WAIT_TIMEOUT_SECONDS
        while True:
            search = request(MAILPIT_BASE_URL, "GET", f"/api/v1/search?{query}")
            self.assertEqual(search.status, 200)
            alerts = [m for m in search.json()["messages"] if m["Subject"] == "Smirkly security alert"]
            if len(alerts) >= sign_ins + removals:
                break
            self.assertLess(time.monotonic(), deadline, "Missing security alert in Mailpit")
            time.sleep(POLL_INTERVAL_SECONDS)
        events = []
        for message in alerts:
            self.assertEqual([to["Address"] for to in message["To"]], [recipient])
            message_id = urllib.parse.quote(message["ID"], safe="")
            response = request(MAILPIT_BASE_URL, "GET", f"/view/{message_id}.txt")
            self.assertEqual(response.status, 200)
            text = response.text()
            match = re.match(
                r"(New device signed in|Device binding removed) at \d{4}-\d\d-\d\d \d\d:\d\d:\d\d UTC\.",
                text,
            )
            self.assertTrue(match and "Settings > Devices" in text, "Unexpected security alert")
            events.append(match[1])
        self.assertCountEqual(events, ["New device signed in"] * sign_ins + ["Device binding removed"] * removals)

    def test_device_recognition_alerts_and_remote_logout(self):
        desk, phone, repeat, stranger = [self.client() for _ in range(4)]
        owner = self.register(desk)
        recipient = owner["email"]
        desktop = self.login(desk, owner, DESKTOP)
        self.expect_alerts(recipient, sign_ins=1)
        first = self.login(phone, owner, PHONE)
        binding = first["device_binding"]
        self.expect_alerts(recipient, sign_ins=2)
        devices = self.devices(desk, desktop)
        self.assertEqual(len(devices), 2)
        current, = [d for d in devices if d["current"]]
        remote, = [d for d in devices if not d["current"]]
        self.assertEqual(current["name"], DESKTOP["name"])
        self.assertEqual({key: remote[key] for key in PHONE}, PHONE)
        self.assertTrue(remote["bound"])
        # Compare server timestamps. The host clock can drift from the Docker VM.
        events = self.call("GET", "/api/v0/users/me/security-events", client=desk,
                           access=desktop["tokens"]["access_token"]).json()["events"]
        added, = [e for e in events if e["type"] == "new_device" and e["device_id"] == remote["id"]]
        self.assertTrue(remote["last_seen_at"].endswith("Z"))
        seen = datetime.fromisoformat(remote["last_seen_at"].replace("Z", "+00:00"))
        created = datetime.fromisoformat(added["occurred_at"].replace("Z", "+00:00"))
        self.assertLess(abs((created - seen).total_seconds()), 5)
        family = remote["sessions"][0]["family_id"]
        path = f"{DEVICES}/{remote['id']}"
        self.call("PATCH", path, client=desk, access=desktop["tokens"]["access_token"], body={"name": "Travel"}, status=204)

        rotated = self.refresh(phone).json()
        renewed = self.login(repeat, owner, {**PHONE, "binding": binding})
        self.assertFalse("device_binding" in renewed)
        devices = self.devices(repeat, renewed)
        self.assertEqual(len(devices), 2)
        known, = [d for d in devices if d["current"]]
        self.assertEqual((known["id"], known["name"]), (remote["id"], "Travel"))
        self.assertGreater(datetime.fromisoformat(known["last_seen_at"].replace("Z", "+00:00")), seen)
        sessions = {s["id"]: s["family_id"] for s in known["sessions"]}
        self.assertEqual(len(sessions), 2)
        self.assertEqual(sessions[rotated["session_id"]], family)
        self.assertNotEqual(sessions[renewed["session_id"]], family)
        foreign = self.login(stranger, self.register(stranger), {**PHONE, "binding": binding})
        self.assertTrue(foreign["device_binding"] != binding)
        self.call("DELETE", path, client=stranger, access=foreign["tokens"]["access_token"], status=404)

        # A later outbox delivery provides a checkpoint for the two silent operations.
        self.call("DELETE", path + "/binding", client=desk, access=desktop["tokens"]["access_token"], status=204)
        self.expect_alerts(recipient, sign_ins=2, removals=1)
        self.refresh(phone)
        fresh = self.client()
        replacement = self.login(fresh, owner, {**PHONE, "binding": binding})
        self.assertTrue(replacement["device_binding"] != binding)
        self.expect_alerts(recipient, sign_ins=3, removals=1)

        for _ in range(2):
            self.call("DELETE", path, client=desk, access=desktop["tokens"]["access_token"], status=204)
        # Each remote jar still holds the last cookie issued to its own family.
        self.refresh(phone, 400)
        self.refresh(repeat, 400)
        for allowed in (desk, fresh, stranger):
            self.refresh(allowed)
