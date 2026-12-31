import json
from pathlib import Path
import time
import urllib.parse

from .passkey_browser import browser
from .test_auth_chat import HttpsAuthCase
from .test_auth_lifecycle import MAILPIT_BASE_URL, WAIT_TIMEOUT_SECONDS, request


class PasskeysE2E(HttpsAuthCase):
    def test_registration_login_confirmation_and_loss(self):
        credentials = self.register(self.client())
        with browser() as chrome:
            chrome.evaluate(Path(__file__).with_name("passkeys.js").read_text())

            def step(name, params=None):
                expression = f"passkeys({json.dumps(name)}, {json.dumps(params)})"
                self.assertEqual(chrome.evaluate(expression), "ok", name)

            step("register", credentials)
            step("cancel")
            chrome.send("WebAuthn.setResponseOverrideBits", authenticatorId=chrome.authenticator,
                        isBadUV=True)
            step("noVerification")
            chrome.send("WebAuthn.setResponseOverrideBits", authenticatorId=chrome.authenticator)
            step("signIn")
            step("confirm")
            chrome.send("WebAuthn.removeVirtualAuthenticator", authenticatorId=chrome.authenticator)
            step("loss")

        pending = {"Passkey registered", "Passkey removed"}
        query = urllib.parse.urlencode({"query": "to:" + credentials["email"]})
        deadline = time.monotonic() + WAIT_TIMEOUT_SECONDS
        while pending and time.monotonic() < deadline:
            response = request(MAILPIT_BASE_URL, "GET", "/api/v1/search?" + query)
            self.assertEqual(response.status, 200)
            for message in response.json()["messages"]:
                if message["Subject"] != "Smirkly security alert":
                    continue
                message_id = urllib.parse.quote(message["ID"], safe="")
                mail = request(MAILPIT_BASE_URL, "GET", f"/view/{message_id}.txt")
                self.assertEqual(mail.status, 200)
                self.assertFalse(credentials["password"] in mail.text())
                self.assertFalse("Travel laptop" in mail.text())
                pending.discard(mail.text().split(" at ", 1)[0])
            if pending:
                time.sleep(.25)
        self.assertFalse(pending, "Missing passkey alerts")
