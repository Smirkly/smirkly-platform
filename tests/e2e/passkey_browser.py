"""One disposable Chromium profile. The DevTools transport never listens on TCP."""
import http.server
import json
import os
from pathlib import Path
import select
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager
from tempfile import TemporaryDirectory

from .test_auth_chat import AuthProxy


class BrowserProxy(AuthProxy):
    def do_GET(self):
        if self.path != "/":
            return self.forward()
        html = b"<!doctype html><title>Passkey test</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(html)))
        self.end_headers()
        self.wfile.write(html)


@contextmanager
def trusted_origin(home):
    def run(*args):
        subprocess.run(args, cwd=home, check=True, capture_output=True, timeout=15)

    run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-subj", "/CN=Disposable passkeys CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", "ca.key", "-out", "ca.pem")
    run("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
        "-keyout", "leaf.key", "-out", "leaf.csr")
    (home / "extensions").write_text(
        "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n"
    )
    run("openssl", "x509", "-req", "-in", "leaf.csr", "-days", "1", "-CA", "ca.pem",
        "-CAkey", "ca.key", "-CAcreateserial", "-extfile", "extensions", "-out", "leaf.pem")
    database = home / ".pki/nssdb"
    database.mkdir(parents=True)
    run("certutil", "-N", "-d", "sql:" + str(database), "--empty-password")
    run("certutil", "-A", "-d", "sql:" + str(database), "-n", "Disposable passkeys CA",
        "-t", "C,,", "-i", "ca.pem")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(home / "leaf.pem", home / "leaf.key")
    with http.server.ThreadingHTTPServer(("127.0.0.1", 18443), BrowserProxy) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield
        finally:
            server.shutdown()
            thread.join()


class DevTools:
    def __init__(self, process):
        self.process = process
        self.counter = 0
        self.buffer = b""
        self.session = None

    def send(self, method, **params):
        self.counter += 1
        command = {"id": self.counter, "method": method, "params": params}
        if self.session:
            command["sessionId"] = self.session
        self.process.stdin.write(json.dumps(command).encode() + b"\0")
        self.process.stdin.flush()
        deadline = time.monotonic() + 25
        while True:
            while b"\0" not in self.buffer:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                    raise TimeoutError(method)
                chunk = os.read(self.process.stdout.fileno(), 65536)
                if not chunk:
                    raise RuntimeError("Chromium exited during " + method)
                self.buffer += chunk
            raw, self.buffer = self.buffer.split(b"\0", 1)
            message = json.loads(raw)
            if message.get("id") != self.counter:
                continue
            if "error" in message:
                raise RuntimeError("DevTools rejected " + method)
            return message["result"]

    def evaluate(self, expression):
        result = self.send("Runtime.evaluate", expression=expression, awaitPromise=True,
                           userGesture=True, returnByValue=True)
        if "exceptionDetails" in result:
            raise RuntimeError("Browser operation failed")
        return result["result"].get("value")

    def initialize(self):
        target = self.send("Target.createTarget", url="about:blank")
        self.session = self.send("Target.attachToTarget", targetId=target["targetId"],
                                 flatten=True)["sessionId"]
        navigation = self.send("Page.navigate", url="https://localhost:18443/")
        if navigation.get("errorText"):
            raise RuntimeError("Chromium rejected the test HTTPS origin")
        deadline = time.monotonic() + 8
        while not self.evaluate("isSecureContext && location.origin === 'https://localhost:18443'"
                                " && document.title === 'Passkey test' && !!PublicKeyCredential"):
            if time.monotonic() >= deadline:
                raise TimeoutError("WebAuthn secure context")
            time.sleep(.1)
        self.send("WebAuthn.enable")
        result = self.send("WebAuthn.addVirtualAuthenticator", options={
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True,
        })
        self.authenticator = result["authenticatorId"]


@contextmanager
def browser():
    if not Path("/.dockerenv").exists():
        raise RuntimeError("Use the disposable browser container")
    with TemporaryDirectory() as directory, trusted_origin(Path(directory)):
        # The unprivileged test container only mounts the read-only test code.
        # Avoid exposing DevTools or disabling certificate verification.
        with subprocess.Popen([
            "/bin/sh", "-c", 'exec chromium --headless --no-sandbox --disable-dev-shm-usage '
            '--disable-background-networking --no-first-run --user-data-dir="$HOME/profile" '
            '--remote-debugging-pipe 3<&0 4>&1 </dev/null >/dev/null',
        ], env={**os.environ, "HOME": directory}, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL) as process:
            try:
                chrome = DevTools(process)
                chrome.initialize()
                yield chrome
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
