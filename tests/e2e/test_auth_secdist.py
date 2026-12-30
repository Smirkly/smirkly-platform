"""Verify what the auth UID can read, without printing rendered credentials."""

import hashlib
import json
from pathlib import Path
import subprocess
import unittest
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parents[2]
SEEDS = ROOT / ".local/openbao/seeds"
RENDERED = "/run/secrets/smirkly-auth"


def read_as_auth(*command: str) -> bytes:
    return subprocess.check_output(
        [
            "docker", "compose", "exec", "-T", "--user", "10001:10001",
            "openbao-agent-auth", *command,
        ],
        cwd=ROOT,
    )


def seed(name: str) -> str:
    return (SEEDS / name).read_text().rstrip("\n")


class AuthSecdistTest(unittest.TestCase):
    def test_scoped_permissions(self) -> None:
        read_as_auth("sh", "-ec", """
            test ! -r /openbao/approle/role-id
            test ! -r /openbao/approle/secret-id
            cd /run/secrets/smirkly-auth
            test ! -w .
            for file in secdist.json jwt_private_key.pem; do
                test -s "$file" && test -r "$file" || exit 1
                test "$(stat -c '%a:%u:%g' "$file")" = 440:100:10001
            done
        """)

    def test_rendered_credentials(self) -> None:
        data = json.loads(read_as_auth("cat", f"{RENDERED}/secdist.json"))
        for name in ("refresh_token_pepper", "verification_code_pepper", "totp_key", "smtp_password"):
            self.assertTrue(data["auth"][name] == seed(name), f"incorrect auth.{name}")

        db, = data["postgresql_settings"]["databases"]["smirkly_auth"]
        self.assertEqual(db["shard_number"], 0)
        host, = db["hosts"]
        dsn = urlsplit(host)
        self.assertTrue(
            dsn.scheme == "postgresql" and dsn.username == "smirkly_auth"
            and dsn.hostname == "smirkly-postgres" and dsn.port == 5432
            and dsn.path == "/smirkly_auth" and not dsn.query and not dsn.fragment
            and unquote(dsn.password or "") == seed("postgres_password"),
            "incorrect PostgreSQL DSN",
        )

    def test_rendered_private_key(self) -> None:
        pem = ROOT / ".local/auth/secrets/auth_jwt_private.pem"
        digest = read_as_auth("sha256sum", f"{RENDERED}/jwt_private_key.pem").split()[0]
        self.assertTrue(digest.decode() == hashlib.sha256(pem.read_bytes()).hexdigest())
