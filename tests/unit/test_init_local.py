import re
import shutil
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SEED_NAMES = (
    "postgres_password",
    "smtp_password",
    "refresh_token_pepper",
    "verification_code_pepper",
    "totp_key",
)


class InitLocalTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.script = self.root / "scripts/init-local.sh"
        self.script.parent.mkdir()
        shutil.copy2(ROOT / "scripts/init-local.sh", self.script)
        shutil.copytree(ROOT / "services", self.root / "services")

        self.auth = self.root / ".local/auth"
        self.config = self.auth / "config_vars.secdist.yaml"
        self.legacy = self.auth / "config_vars.yaml"
        self.seeds = self.root / ".local/openbao/seeds"

    def initialize(self) -> str:
        result = subprocess.run(
            [self.script],
            cwd=self.root,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=True,
            timeout=15,
        )
        return result.stdout

    def test_new_install_and_repeat(self) -> None:
        output = self.initialize()
        template = self.root / "services/auth/config_vars.local.example.yaml"
        self.assertEqual(self.config.read_text(), template.read_text())
        self.assertFalse(self.legacy.exists())
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o644)

        values = set()
        for name in SEED_NAMES:
            seed = self.seeds / name
            value = seed.read_text().strip()
            self.assertTrue(re.fullmatch(r"[a-f0-9]{64}", value))
            self.assertFalse(value in output)
            self.assertEqual(stat.S_IMODE(seed.stat().st_mode), 0o600)
            values.add(value)
        self.assertEqual(len(values), len(SEED_NAMES))

        with self.config.open("a") as config:
            config.write("# keep local overrides\n")
        files = [path for path in (self.root / ".local").rglob("*") if path.is_file()]
        before = {path: path.read_bytes() for path in files}
        self.initialize()
        for path, data in before.items():
            self.assertTrue(path.read_bytes() == data, path.name)

    def test_upgrades_only_the_old_default_chat_jwks_url(self) -> None:
        self.initialize()
        config = self.root / ".local/chat/config_vars.yaml"
        new = "http://smirkly-auth:8080/.well-known/jwks.json"
        old = "http://smirkly-auth:8080/auth/v0/.well-known/jwks.json"
        initial = config.read_text() + "# keep this setting\n"
        self.assertIn(new, initial)
        config.write_text(initial.replace(new, old))
        self.initialize()
        self.assertEqual(config.read_text(), initial)
        self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o644)
        custom = initial.replace(new, "https://auth.example.com/custom/jwks")
        config.write_text(custom)
        self.initialize()
        self.assertEqual(config.read_text(), custom)

    def test_legacy_config_imports_only_known_nonsecret_settings(self) -> None:
        keys = self.auth / "secrets"
        self.initialize()
        self.config.unlink()
        preserved = [
            keys / "auth_jwt_private.pem",
            keys / "auth_jwt_public.pem",
            *(self.seeds / name for name in SEED_NAMES),
        ]
        before = {path: path.read_bytes() for path in preserved}

        original = """worker-threads: 7  # test-sentinel-comment
AUTH_SMTP_FROM_NAME: "Custom Sender"
AUTH_JWT_KEY_ID: local-custom-key
AUTH_JWT_PRIVATE_KEY_PATH: /test-sentinel-private
AUTH_JWT_PUBLIC_KEY_PATH: /test-sentinel-public
AUTH_SECDIST_PATH: /test-sentinel-secdist
postgres-dbconnection: postgresql://test-sentinel-dsn
AUTH_REFRESH_TOKEN_PEPPER: test-sentinel-refresh
AUTH_VERIFICATION_CODE_PEPPER: test-sentinel-verification
AUTH_SMTP_APP_PASSWORD: test-sentinel-smtp
dynamic-config-server-url: https://user:test-sentinel-password@host/
EXTRA_SETTING: test-sentinel-extra
"""
        self.legacy.write_text(original)
        output = self.initialize()
        self.assertEqual(self.legacy.read_text(), original)
        for path, data in before.items():
            self.assertTrue(path.read_bytes() == data, path.name)
        config = self.config.read_text()
        self.assertNotIn("test-sentinel", config + output)
        self.assertIn("worker-threads: 7\n", config)
        self.assertIn('AUTH_SMTP_FROM_NAME: "Custom Sender"\n', config)
        self.assertIn("AUTH_JWT_KEY_ID: local-custom-key\n", config)
        self.assertIn("AUTH_SECDIST_PATH: /run/secrets/smirkly-auth/secdist.json", config)
        self.assertIn("AUTH_JWT_PRIVATE_KEY_PATH: /run/secrets/smirkly-auth/jwt_private_key.pem", config)
        self.assertIn("AUTH_JWT_PUBLIC_KEY_PATH: /app/configs/secrets/auth_jwt_public.pem", config)
        self.assertIn(".local/openbao/seeds", output)
        self.assertIn("preserve sessions", output)

    def test_legacy_install_without_seeds_keeps_local_defaults(self) -> None:
        self.auth.mkdir(parents=True)
        self.legacy.write_text("logger-level: warning\n")
        self.initialize()
        self.assertEqual((self.seeds / "postgres_password").read_text().strip(), "smirkly_auth")
        self.assertEqual((self.seeds / "smtp_password").read_text().strip(), "smirkly-local")

    def test_missing_signing_key_does_not_replace_the_pair(self) -> None:
        self.initialize()
        private = self.auth / "secrets/auth_jwt_private.pem"
        public = self.auth / "secrets/auth_jwt_public.pem"
        before = public.read_bytes()
        private.unlink()
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.initialize()
        self.assertIn("Missing JWT private key", error.exception.stdout)
        self.assertFalse(private.exists())
        self.assertTrue(public.read_bytes() == before)

    def test_mismatched_signing_key_fails_before_bootstrap(self) -> None:
        self.initialize()
        private = self.auth / "secrets/auth_jwt_private.pem"
        public = self.auth / "secrets/auth_jwt_public.pem"
        first_public = public.read_bytes()
        private.unlink()
        public.unlink()
        self.initialize()
        public.write_bytes(first_public)
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.initialize()
        self.assertIn("JWT keys do not match", error.exception.stdout)
        self.assertTrue(public.read_bytes() == first_public)

    def test_missing_totp_key_fails_after_provisioning(self) -> None:
        self.initialize()
        key = self.seeds / "totp_key"
        key.unlink()
        with self.assertRaises(subprocess.CalledProcessError) as error:
            self.initialize()
        self.assertIn("Restore totp_key", error.exception.stdout)
        self.assertFalse(key.exists())

    def test_pre_mfa_upgrade_preserves_existing_seeds(self) -> None:
        self.seeds.mkdir(parents=True)
        pepper = self.seeds / "refresh_token_pepper"
        pepper.write_text("existing")
        self.initialize()
        self.assertEqual(pepper.read_text(), "existing")
        self.assertRegex((self.seeds / "totp_key").read_text().strip(), r"^[a-f0-9]{64}$")
