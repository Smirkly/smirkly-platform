"""Run only through run-access.sh. This suite interrupts its own Auth and Chat."""

import json
import os
import re
import subprocess
import time
import unittest
import uuid

from .test_auth_chat import HttpsAuthCase, SESSIONS
from .test_auth_devices import DESKTOP, DEVICES, PHONE
from .test_auth_lifecycle import bearer, wait_for_auth, wait_for_endpoint


def compose(*args, stdin=None):
    project = os.environ.get("COMPOSE_PROJECT_NAME", "")
    if not re.fullmatch(r"smirkly-access-[0-9a-f]{16}", project):
        raise RuntimeError("Requires the disposable project from make test-auth-access-e2e")
    return subprocess.check_output(
        ["docker", "compose", "--project-name", project, *args],
        input=stdin, text=True, timeout=45,
    ).strip()


def chat_instances():
    hosts = [compose("port", "--index", str(i), "smirkly-chat", "8080") for i in (1, 2)]
    if hosts[0] == hosts[1]:
        raise AssertionError("Expected distinct Chat instances")
    for host in hosts:
        wait_for_endpoint(f"http://{host}", "/health/ready")
    return [f"ws://{host}/chat/v0/ws" for host in hosts]


def seed_conversation(owner, peer):
    # Chat has no conversation-creation API. Only fixture setup touches SQL.
    room = uuid.uuid4()
    compose(
        "exec", "-T", "smirkly-chat-postgres", "psql", "-v", "ON_ERROR_STOP=1",
        "-U", "smirkly_chat", "-d", "smirkly_chat",
        stdin=f"""
            INSERT INTO conversations (id) VALUES ('{room}');
            INSERT INTO conversation_members (conversation_id, user_id)
            VALUES ('{room}', '{uuid.UUID(owner)}'), ('{room}', '{uuid.UUID(peer)}');
        """,
    )
    return str(room)


def message(room):
    return json.dumps({
        "type": "message.send",
        "request_id": str(uuid.uuid4()),
        "payload": {"conversation_id": room, "client_message_id": str(uuid.uuid4()),
                    "text": "Delivery check"},
    })


def connect(url, login):
    from websockets.sync.client import connect as open_socket

    return open_socket(url, additional_headers=bearer(login["tokens"]["access_token"]),
                       open_timeout=5, close_timeout=2, compression=None)


class ChatClients(HttpsAuthCase):
    def open(self, url, login):
        socket = connect(url, login)
        self.addCleanup(socket.close)
        event = json.loads(socket.recv(timeout=5))
        self.assertEqual(event["type"], "system.connected")
        self.assertEqual(event["payload"]["session_id"], login["session_id"])
        return socket, event["payload"]["user_id"]

    def denied(self, url, login, status=401):
        from websockets.exceptions import InvalidStatus

        with self.assertRaises(InvalidStatus) as error:
            with connect(url, login):
                self.fail("Chat admitted a denied credential")
        self.assertEqual(error.exception.response.status_code, status)

    def deliver(self, room, sender, *recipients):
        sender.send(message(room))
        created = json.loads(sender.recv(timeout=5))
        self.assertEqual(created["type"], "message.created")
        self.assertEqual(created["payload"]["conversation_id"], room)
        for recipient in recipients:
            event = json.loads(recipient.recv(timeout=5))
            self.assertEqual(event["type"], "message.new")
            self.assertEqual(event["payload"], created["payload"])

    def disconnected(self, socket, started, expected):
        from websockets.exceptions import ConnectionClosed

        with self.assertRaises(ConnectionClosed) as error:
            socket.recv(timeout=max(0, started + 30 - time.monotonic()))
        self.assertEqual(error.exception.code, expected)
        elapsed = time.monotonic() - started
        self.assertLessEqual(elapsed, 30)
        print(f"Chat closed with {expected} within {elapsed:.2f}s", flush=True)

    def open_conversations(self, urls, allowed, target):
        other = self.client()
        peer = self.login(other, self.register(other), DESKTOP)
        groups = []
        for url in urls:
            receiver, user_id = self.open(url, allowed)
            lost, _ = self.open(url, target)
            sender, peer_id = self.open(url, peer)
            room = seed_conversation(user_id, peer_id)
            self.deliver(room, sender, receiver, lost)
            groups.append((room, sender, receiver, lost))

        return groups


@unittest.skipUnless(os.getenv("COMPOSE_PROJECT_NAME", "").startswith("smirkly-access-"),
                     "requires make test-auth-access-e2e")
class ChatAccessE2E(ChatClients):
    def test_device_revocation_stops_delivery_on_both_instances(self):
        from websockets.exceptions import ConnectionClosed

        urls = chat_instances()
        desk, phone = self.client(), self.client()
        owner = self.register(desk)
        allowed = self.login(desk, owner, DESKTOP)
        target = self.login(phone, owner, PHONE)
        remote, = [d for d in self.devices(desk, allowed) if not d["current"]]
        groups = self.open_conversations(urls, allowed, target)
        rotated = self.refresh(phone).json()
        for url in urls:
            # Even a new handshake can use a still-live JWT from the same family.
            self.open(url, target)[0].close()
        # Cross the freshness limit before revocation to exercise revalidation.
        time.sleep(31)
        for room, sender, receiver, lost in groups:
            self.deliver(room, lost, sender, receiver)
            self.deliver(room, sender, receiver, lost)

        started = time.monotonic()
        self.call("DELETE", f"{DEVICES}/{remote['id']}", client=desk,
                  access=allowed["tokens"]["access_token"], status=204)
        for url in urls:
            self.denied(url, target)
            self.denied(url, rotated)
        print(f"Both instances rejected reconnects within {time.monotonic() - started:.2f}s", flush=True)
        for room, sender, receiver, lost in groups:
            self.disconnected(lost, started, 4401)
            with self.assertRaises(ConnectionClosed):
                lost.send(message(room))
            self.deliver(room, sender, receiver)
            with self.assertRaises(ConnectionClosed):
                lost.recv(timeout=1)
        self.refresh(phone, 400)
        self.refresh(desk)

    def expect_suspended(self, room, socket):
        command = message(room)
        socket.send(command)
        event = json.loads(socket.recv(timeout=5))
        self.assertEqual(event["type"], "error")
        self.assertEqual(event["request_id"], json.loads(command)["request_id"])
        self.assertEqual(event["payload"]["code"], "chat.access_unavailable")

    def wait_for_recovery(self, socket):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            request_id = str(uuid.uuid4())
            socket.send(json.dumps({"type": "ping", "request_id": request_id, "payload": {}}))
            event = json.loads(socket.recv(timeout=5))
            self.assertEqual(event["request_id"], request_id)
            if event["type"] == "pong":
                return
            self.assertEqual(event["type"], "error")
            self.assertEqual(event["payload"]["code"], "chat.access_unavailable")
            time.sleep(0.25)
        self.fail("An authorized socket did not resume after Auth recovered")

    def test_outage_and_restart_do_not_restore_a_revoked_session(self):
        urls = chat_instances()
        desk, phone = self.client(), self.client()
        owner = self.register(desk)
        allowed = self.login(desk, owner, DESKTOP)
        target = self.login(phone, owner, PHONE)
        groups = self.open_conversations(urls, allowed, target)
        started = time.monotonic()
        self.call("DELETE", f"{SESSIONS}/{target['session_id']}", client=desk,
                  access=allowed["tokens"]["access_token"], status=204)
        compose("pause", "smirkly-auth")
        try:
            for url in urls:
                self.denied(url, allowed, 503)
            # Once the last grant has expired, neither a revoked nor a valid
            # connection can publish. No stale message may reach the peer.
            time.sleep(max(0, started + 30 - time.monotonic()))
            for room, sender, receiver, lost in groups:
                self.expect_suspended(room, lost)
                self.expect_suspended(room, sender)
                with self.assertRaises(TimeoutError):
                    receiver.recv(timeout=0.25)
        finally:
            compose("unpause", "smirkly-auth")
        wait_for_auth()
        recovered = time.monotonic()
        for room, sender, receiver, lost in groups:
            self.disconnected(lost, recovered, 4401)
            self.wait_for_recovery(sender)
            self.wait_for_recovery(receiver)
            self.deliver(room, sender, receiver)
        for url in urls:
            self.denied(url, target)
        compose("restart", "--timeout", "5", "smirkly-chat")
        for url in chat_instances():
            self.denied(url, target)
            self.open(url, allowed)
