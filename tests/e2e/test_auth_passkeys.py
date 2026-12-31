import json
from pathlib import Path

from .passkey_browser import browser
from .test_auth_chat import HttpsAuthCase
from .test_auth_lifecycle import wait_for_alerts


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

        wait_for_alerts(credentials["email"], ["Passkey registered", "Passkey removed"],
                        private=(credentials["password"], "Travel laptop"))
