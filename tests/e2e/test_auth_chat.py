import base64
import hashlib
import http.cookiejar
import http.client
import http.server
import os
import shlex
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
import uuid
from contextlib import ExitStack, contextmanager
from copy import copy
from http.cookies import SimpleCookie
from pathlib import Path

from .test_auth_lifecycle import (
    AUTH_BASE_URL, bearer, extract, refresh_cookie, request, wait_for_auth,
    wait_for_endpoint, wait_for_mail,
)

TOKEN = "/api/v0/auth/token"
SESSIONS = "/api/v0/users/me/sessions"
CHAT_BASE_URL = os.getenv("CHAT_BASE_URL", "http://127.0.0.1:18081")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class SessionClient:
    def __init__(self, tls):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            NoRedirect(),
            urllib.request.HTTPSHandler(context=tls),
            urllib.request.HTTPCookieProcessor(self.jar),
        )

    def refresh_cookie(self):
        cookies = [c for c in self.jar if c.name == "refresh_token"]
        if len(cookies) != 1 or not cookies[0].value:
            raise AssertionError("Expected one nonempty refresh cookie")
        return cookies[0]


class AuthProxy(http.server.BaseHTTPRequestHandler):
    """Expose the local HTTP service over TLS for real cookie jar tests."""

    def forward(self):
        upstream = urllib.parse.urlsplit(AUTH_BASE_URL)
        with_upstream = http.client.HTTPConnection(upstream.hostname, upstream.port, timeout=10)
        try:
            headers = dict(self.headers)
            headers.pop("Host", None)
            headers.pop("Connection", None)
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else None
            with_upstream.request(self.command, self.path, body, headers)
            response = with_upstream.getresponse()
            payload = response.read()
            self.send_response(response.status)
            for name, value in response.getheaders():
                if name.lower() not in {"connection", "transfer-encoding", "content-length"}:
                    self.send_header(name, value)
            self.send_header("Content-Length", str(len(payload)))
            # Observe the actual request without exposing the credential in failures.
            cookie = SimpleCookie(self.headers.get("Cookie", "")).get("refresh_token")
            if cookie and cookie.value:
                self.send_header("X-Test-Refresh-Sent", "yes")
            self.end_headers()
            self.wfile.write(payload)
        finally:
            with_upstream.close()

    do_GET = do_POST = do_PATCH = do_DELETE = forward

    def log_message(self, _format, *args):
        pass


@contextmanager
def tls_auth_proxy():
    with tempfile.TemporaryDirectory() as directory:
        cert = Path(directory) / "cert.pem"
        key = Path(directory) / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True,
        )
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        client_context = ssl.create_default_context(cafile=str(cert))
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), AuthProxy) as server:
            server.socket = server_context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                yield f"https://127.0.0.1:{server.server_port}", client_context
            finally:
                server.shutdown()
                thread.join()


class HttpsAuthCase(unittest.TestCase):
    def setUp(self):
        wait_for_auth()
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.base, self.tls = stack.enter_context(tls_auth_proxy())

    def client(self):
        return SessionClient(self.tls)

    def call(self, method, path, *, client, body=None, access=None, status=200):
        response = request(self.base, method, path, body=body,
                           headers=bearer(access) if access else None, opener=client.opener)
        self.assertEqual(response.status, status, f"{method} {path}")
        return response

    def register(self, client):
        suffix = uuid.uuid4().hex[:12]
        email = f"auth-chat-{suffix}@example.com"
        creds = {"email": email, "password": f"Maple harbor {suffix}!"}
        self.call("POST", "/api/v0/auth/sign-up", client=client,
                  body={**creds, "username": f"chat_{suffix}"}, status=201)
        mail = wait_for_mail(recipient=email, subject="Smirkly verification code")
        code = extract(r"Your verification code:\s*([0-9]{6})", mail, "code")
        self.call("POST", "/api/v0/auth/email/verify", client=client,
                  body={"email": email, "code": code}, status=204)
        return creds

    def refresh(self, client, status=200):
        previous = client.refresh_cookie().value
        response = self.call("POST", TOKEN, client=client, body={"type": "refresh_token"},
                             status=status)
        self.assertEqual(response.headers.get("X-Test-Refresh-Sent"), "yes")
        if status == 200:
            issued = refresh_cookie(response)
            # Compare as booleans to keep credentials out of assertion messages.
            self.assertTrue(issued != previous and issued == client.refresh_cookie().value)
        else:
            self.assertEqual(response.json()["code"], "auth.invalid_refresh_token")
            self.assertFalse("Set-Cookie" in response.headers)
        return response

    def login(self, client, credentials, device):
        body = {"type": "password", **credentials, "device": device}
        result = self.call("POST", TOKEN, client=client, body=body)
        self.assertTrue(client.refresh_cookie().secure)
        self.assertEqual(client.refresh_cookie().path, TOKEN)
        return result.json()

    def devices(self, client, login):
        return self.call("GET", "/api/v0/users/me/devices", client=client,
                         access=login["tokens"]["access_token"]).json()["devices"]


class AuthChatE2E(HttpsAuthCase):
    def test_cookie_lifecycle_and_chat(self):
        # Read the simple top-level URL from the config mounted by Compose.
        config = subprocess.check_output(
            ["docker", "compose", "exec", "-T", "smirkly-chat", "cat", "/app/configs/config_vars.yaml"],
            text=True,
        )
        urls = [
            shlex.split(line.partition(":")[2], comments=True)
            for line in config.splitlines() if line.startswith("auth-jwks-url:")
        ]
        self.assertTrue(urls == [["http://smirkly-auth:8080/.well-known/jwks.json"]],
                        "Chat must use the root JWKS endpoint")
        # Readiness checks PostgreSQL and Redis without loading the JWKS cache.
        wait_for_endpoint(CHAT_BASE_URL, "/health/ready")

        def access(response):
            return response.json()["tokens"]["access_token"]

        def check_revocation(method, path, client, token):
            replay = self.client()
            replay.jar.set_cookie(copy(client.refresh_cookie()))
            self.call(method, path, client=client, access=token, status=204)
            self.assertEqual(len(client.jar), 0)
            self.refresh(replay, 400)

        current_device = self.client()
        other_devices = [self.client(), self.client()]
        other_user = self.client()
        creds = self.register(current_device)
        for device in [current_device, *other_devices]:
            self.call("POST", TOKEN, client=device, body={"type": "password", **creds})
        other_creds = self.register(other_user)
        self.call("POST", TOKEN, client=other_user, body={"type": "password", **other_creds})

        cookie = current_device.refresh_cookie()
        self.assertTrue(cookie.secure)
        self.assertEqual(cookie.path, TOKEN)
        for url in (AUTH_BASE_URL + TOKEN, self.base + "/api/v0/users/me", self.base + SESSIONS):
            probe = urllib.request.Request(url)
            current_device.jar.add_cookie_header(probe)
            self.assertFalse(probe.has_header("Cookie"))
        current = access(self.refresh(current_device))
        for path in ("/api/v0/users/me", SESSIONS):
            response = self.call("GET", path, client=current_device, access=current)
            self.assertFalse("X-Test-Refresh-Sent" in response.headers)
        renewed = self.call("POST", TOKEN, client=current_device, access=current,
                            body={"type": "reauthentication", "password": creds["password"]})
        current = access(renewed)
        for _ in range(2):
            response = self.call("DELETE", SESSIONS + "/others", client=current_device, access=current, status=204)
            self.assertFalse("Set-Cookie" in response.headers)
        for device in other_devices:
            self.refresh(device, 400)
        self.refresh(other_user)
        current = access(self.refresh(current_device))

        jwks = self.call("GET", "/.well-known/jwks.json", client=current_device).json()
        self.assertTrue(jwks["keys"])
        self.call("GET", "/auth/v0/.well-known/jwks.json", client=current_device, status=404)
        self.check_chat_upgrade(current)

        check_revocation("DELETE", SESSIONS, current_device, current)
        check_revocation("POST", "/api/v0/auth/logout", other_user, access(self.refresh(other_user)))

    def check_chat_upgrade(self, access_token):
        parsed = urllib.parse.urlsplit(CHAT_BASE_URL)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        connection = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=5)
        try:
            connection.request("GET", "/chat/v0/ws", headers={
                **bearer(access_token),
                "Connection": "Upgrade",
                "Upgrade": "websocket",
                "Sec-WebSocket-Key": key,
                "Sec-WebSocket-Version": "13",
            })
            response = connection.getresponse()
            self.assertEqual(response.status, 101)
            digest = hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
            self.assertEqual(response.getheader("Sec-WebSocket-Accept"),
                             base64.b64encode(digest).decode())
        finally:
            connection.close()
