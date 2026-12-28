import base64
from copy import copy
import hashlib
import http.cookiejar
import http.client
from http.cookies import SimpleCookie
import http.server
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading
import unittest
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager

from .test_auth_lifecycle import (
    AUTH_BASE_URL, bearer, extract, request, wait_for_auth, wait_for_endpoint, wait_for_mail,
)

TOKEN = "/api/v0/auth/token"
SESSIONS = "/api/v0/users/me/sessions"
CHAT_BASE_URL = os.getenv("CHAT_BASE_URL", "http://127.0.0.1:18081")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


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

    do_GET = do_POST = do_DELETE = forward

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


class AuthChatE2E(unittest.TestCase):
    def test_cookie_lifecycle_and_chat(self):
        wait_for_auth()
        # Readiness checks PostgreSQL and Redis without loading the JWKS cache.
        wait_for_endpoint(CHAT_BASE_URL, "/health/ready")
        with tls_auth_proxy() as (base, tls):
            def new_client():
                jar = http.cookiejar.CookieJar()
                opener = urllib.request.build_opener(
                    NoRedirect(),
                    urllib.request.HTTPSHandler(context=tls),
                    urllib.request.HTTPCookieProcessor(jar),
                )
                return jar, opener

            def call(method, path, *, client, body=None, access=None, status=200):
                response = request(base, method, path, body=body,
                                   headers=bearer(access) if access else None, opener=client)
                self.assertEqual(response.status, status, f"{method} {path}")
                return response

            def register(client):
                suffix = uuid.uuid4().hex[:12]
                email = f"auth-chat-{suffix}@example.com"
                creds = {"email": email, "password": f"Maple harbor {suffix}!"}
                call("POST", "/api/v0/auth/sign-up", client=client,
                     body={**creds, "username": f"chat_{suffix}"}, status=201)
                mail = wait_for_mail(recipient=email, subject="Smirkly verification code")
                code = extract(r"Your verification code:\s*([0-9]{6})", mail, "code")
                call("POST", "/api/v0/auth/email/verify", client=client,
                     body={"email": email, "code": code}, status=204)
                return creds

            def refresh(client, status=200):
                return call("POST", TOKEN, client=client, body={"type": "refresh_token"},
                            status=status)

            def access(response):
                return response.json()["tokens"]["access_token"]

            jar, a = new_client()
            _, b = new_client()
            _, c = new_client()
            jar_d, d = new_client()
            creds = register(a)
            other_creds = register(d)
            for client, credentials in [(a, creds), (b, creds), (c, creds), (d, other_creds)]:
                call("POST", TOKEN, client=client, body={"type": "password", **credentials})

            cookie = next(iter(jar))
            self.assertTrue(cookie.secure)
            self.assertEqual(cookie.path, TOKEN)
            for url in (AUTH_BASE_URL + TOKEN, base + "/api/v0/users/me", base + SESSIONS):
                probe = urllib.request.Request(url)
                jar.add_cookie_header(probe)
                self.assertFalse(probe.has_header("Cookie"))
            current = access(refresh(a))
            for path in ("/api/v0/users/me", SESSIONS):
                response = call("GET", path, client=a, access=current)
                self.assertFalse("X-Test-Refresh-Sent" in response.headers)
            renewed = call("POST", TOKEN, client=a, access=current,
                           body={"type": "reauthentication", "password": creds["password"]})
            current = access(renewed)
            for _ in range(2):
                response = call("DELETE", SESSIONS + "/others", client=a, access=current, status=204)
                self.assertFalse("Set-Cookie" in response.headers)
            for client in (b, c):
                self.assertEqual(refresh(client, 400).json()["code"], "auth.invalid_refresh_token")
            refresh(d)
            current = access(refresh(a))

            jwks = call("GET", "/.well-known/jwks.json", client=a).json()
            self.assertTrue(jwks["keys"])
            call("GET", "/auth/v0/.well-known/jwks.json", client=a, status=404)
            self.check_chat_upgrade(current)

            def check_revocation(method, path, client, cookies, token):
                saved, replay = new_client()
                for cookie in cookies:
                    if cookie.name == "refresh_token":
                        saved.set_cookie(copy(cookie))
                self.assertEqual(len(saved), 1)
                call(method, path, client=client, access=token, status=204)
                self.assertEqual(len(cookies), 0)
                denied = refresh(replay, 400)
                self.assertEqual(denied.headers.get("X-Test-Refresh-Sent"), "yes")
                self.assertEqual(denied.json()["code"], "auth.invalid_refresh_token")
                self.assertFalse("Set-Cookie" in denied.headers)

            check_revocation("DELETE", SESSIONS, a, jar, current)
            check_revocation("POST", "/api/v0/auth/logout", d, jar_d, access(refresh(d)))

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
