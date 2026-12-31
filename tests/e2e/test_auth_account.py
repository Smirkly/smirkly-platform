"""Account controls on a disposable two-replica Chat and Auth stack."""

from copy import copy
import os
import time
import unittest
import urllib.parse
import uuid

from .test_auth_chat import TOKEN
from .test_auth_devices import DESKTOP, PHONE
from .test_auth_lifecycle import (
    MAILPIT_BASE_URL, POLL_INTERVAL_SECONDS, WAIT_TIMEOUT_SECONDS,
    extract, request, wait_for_mail,
)
from .test_chat_access import ChatClients, chat_instances, compose, seed_conversation

ME = "/api/v0/users/me"
ACCOUNT = ME + "/account"
RESET = "/api/v0/auth/password/reset/"


@unittest.skipUnless(os.getenv("COMPOSE_PROJECT_NAME", "").startswith("smirkly-access-"),
                     "requires make test-auth-account-e2e")
class AccountE2E(ChatClients):
    def setUp(self):
        super().setUp()
        self.desk = self.client()
        self.credentials = self.register(self.desk)
        self.initial = self.login(self.desk, self.credentials, DESKTOP)
        self.access = self.initial["tokens"]["access_token"]

    def change(self, action, target=None, status=204):
        fields = {"action": action}
        if target is not None:
            fields["target"] = target
        confirmation = self.call("POST", ME + "/action-proofs", client=self.desk,
                                 access=self.access, body={
                                     **fields, "password": self.credentials["password"],
                                 })
        return self.call("POST", ACCOUNT, client=self.desk, access=self.access, status=status,
                         body={**fields, "proof": confirmation.json()["proof"]})

    def expect_alert(self, recipient, description, *private):
        deadline = time.monotonic() + WAIT_TIMEOUT_SECONDS
        query = urllib.parse.urlencode({"query": f"to:{recipient}"})
        seen = set()
        while time.monotonic() < deadline:
            response = request(MAILPIT_BASE_URL, "GET", f"/api/v1/search?{query}")
            self.assertEqual(response.status, 200)
            for message in response.json()["messages"]:
                if message["Subject"] != "Smirkly security alert" or message["ID"] in seen:
                    continue
                self.assertTrue([item["Address"] for item in message["To"]] == [recipient])
                message_id = urllib.parse.quote(message["ID"], safe="")
                mail = request(MAILPIT_BASE_URL, "GET", f"/view/{message_id}.txt")
                self.assertEqual(mail.status, 200)
                self.assertFalse(any(value in mail.text() for value in
                                     (self.access, self.credentials["password"], *private)))
                seen.add(message["ID"])
                if mail.text().startswith(description + " at "):
                    self.assertTrue(" UTC." in mail.text() and "Settings > Devices" in mail.text())
                    return
            time.sleep(POLL_INTERVAL_SECONDS)
        self.fail(f"Missing alert for {description}")

    def begin_email(self):
        recipient = f"contact-{uuid.uuid4().hex}@example.com"
        change = self.change("email_change", recipient, 200)
        mail = wait_for_mail(recipient=recipient, subject="Smirkly verification code")
        code = extract(r"Your verification code:\s*([0-9]{6})", mail, "code")
        return recipient, {"action": "email_confirm", **change.json(), "code": code}

    def request_reset(self, recipient):
        self.call("POST", RESET + "request", client=self.client(), status=204,
                  body={"email": recipient})
        mail = wait_for_mail(recipient=recipient, subject="Smirkly password reset")
        return extract(r"Your password reset token:\s*([^\s]+)", mail, "reset token")

    def test_only_confirmed_contact_can_recover(self):
        old = self.credentials["email"]
        _, cancelled = self.begin_email()
        self.change("email_cancel", cancelled["request_id"])
        self.expect_alert(old, "Email change cancelled")
        _, expired = self.begin_email()
        # The disposable database controls only the fixture clock boundary.
        compose("exec", "-T", "smirkly-postgres", "psql", "-v", "ON_ERROR_STOP=1",
                "-U", "smirkly_auth", "-d", "smirkly_auth",
                stdin=f"UPDATE email_changes SET expires_at = now() WHERE id = '{uuid.UUID(expired['request_id'])}';")
        for pending in (cancelled, expired):
            self.call("POST", ACCOUNT, client=self.desk, access=self.access, body=pending, status=410)
        new, confirmation = self.begin_email()
        old_token = self.request_reset(old)
        self.expect_alert(old, "Email change requested")
        self.call("POST", TOKEN, client=self.client(), status=400,
                  body={"type": "password", **self.credentials, "email": new})
        self.call("POST", ACCOUNT, client=self.desk, access=self.access, body=confirmation, status=204)
        self.expect_alert(old, "Your email was removed from this account", old_token, new)
        self.expect_alert(new, "Email address confirmed", old_token, old)
        new_password = f"Forest and ocean {uuid.uuid4().hex[:12]}!"
        self.call("POST", RESET + "confirm", client=self.client(), status=400, body={
            "email": old, "token": old_token, "new_password": new_password,
        })
        self.call("POST", RESET + "confirm", client=self.client(), status=410, body={
            "email": new, "token": old_token, "new_password": new_password,
        })
        token = self.request_reset(new)
        self.call("POST", RESET + "confirm", client=self.client(), status=204, body={
            "email": new, "token": token, "new_password": new_password,
        })
        self.refresh(self.desk, 400)
        fresh = self.login(self.client(), {"email": new, "password": new_password}, PHONE)
        self.assertEqual(fresh["user"]["id"], self.initial["user"]["id"])

    def test_chat_membership_survives_rename_and_both_suspensions(self):
        urls = chat_instances()
        phone, peer = self.client(), self.client()
        second = self.login(phone, self.credentials, PHONE)
        neighbor = self.login(peer, self.register(peer), PHONE)
        room = seed_conversation(self.initial["user"]["id"], neighbor["user"]["id"])
        groups = []
        for url in urls:
            sender, _ = self.open(url, neighbor)
            first, subject = self.open(url, self.initial)
            other, _ = self.open(url, second)
            self.deliver(room, sender, first, other)
            groups.append((url, sender, first, other))

        username = "changed_" + uuid.uuid4().hex[:12]
        self.change("username_change", username)
        owner = {"username": username, "password": self.credentials["password"]}
        fresh_client = self.client()
        fresh = self.login(fresh_client, owner, PHONE)
        self.assertEqual(fresh["user"]["id"], subject)
        for url, sender, first, other in groups:
            renamed, current = self.open(url, fresh)
            self.assertEqual(current, subject)
            self.deliver(room, sender, first, other, renamed)
            renamed.close()

        saved = self.client()
        saved.jar.set_cookie(copy(self.desk.refresh_cookie()))
        start = time.monotonic()
        self.change("account_deactivate")
        self.assertFalse(list(self.desk.jar))
        for client in (phone, saved, fresh_client):
            self.refresh(client, 400)
        self.call("POST", TOKEN, client=self.client(), status=400, body={"type": "password", **owner})
        for url, sender, first, other in groups:
            self.denied(url, self.initial)
            self.denied(url, second)
            self.denied(url, fresh)
            self.disconnected(first, start, 4401)
            self.disconnected(other, start, 4401)
        self.expect_alert(self.credentials["email"], "Account deactivated")
        self.call("POST", "/api/v0/auth/account/restore", client=self.desk, status=204,
                  body={"action": "reactivate", **owner})
        self.assertFalse(list(self.desk.jar))
        resumed = self.login(self.desk, owner, DESKTOP)
        self.access = resumed["tokens"]["access_token"]
        sockets = []
        for url, sender, _, _ in groups:
            self.denied(url, second)
            active, current = self.open(url, resumed)
            self.assertEqual(current, subject)
            self.deliver(room, sender, active)
            sockets.append(active)
        saved.jar.set_cookie(copy(self.desk.refresh_cookie()))
        start = time.monotonic()
        deletion = self.change("account_delete", status=200)
        self.assertGreater(deletion.json()["cancel_before"], time.time())
        self.assertFalse(list(self.desk.jar))
        self.refresh(saved, 400)
        for url, active in zip(urls, sockets):
            self.denied(url, resumed)
            self.disconnected(active, start, 4401)
        self.expect_alert(self.credentials["email"], "Account deletion requested")
        self.call("POST", "/api/v0/auth/account/restore", client=self.desk, status=204,
                  body={"action": "cancel_deletion", **owner})
        self.expect_alert(self.credentials["email"], "Account deletion cancelled")
        after = self.login(self.desk, owner, DESKTOP)
        for url, sender, _, _ in groups:
            self.denied(url, resumed)
            active, current = self.open(url, after)
            self.assertEqual(current, subject)
            self.deliver(room, sender, active)
