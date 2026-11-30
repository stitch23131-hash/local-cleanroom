import json
import pathlib
import tempfile
import unittest

from cleanroom_cli import main as cli_main
from cleanroom_cli import restore_text, sanitize_text


class TestCleanroom(unittest.TestCase):
    def test_masks_pii_and_deduplicates(self) -> None:
        raw = (
            "1,alice@example.com,0912-345-678,4532-1122-3344-5566,sk-1234567890abcdef1234\n"
            "1,alice@example.com,0912-345-678,4532-1122-3344-5566,sk-1234567890abcdef1234\n"
            "   \n"
            "2,safe row\n"
        )
        cleaned, stats = sanitize_text(raw)
        self.assertEqual(stats["rows"], 2)
        self.assertEqual(stats["deduped"], 1)
        self.assertEqual(stats["emails"], 1)
        self.assertEqual(stats["phones"], 1)
        self.assertEqual(stats["cards"], 1)
        self.assertEqual(stats["secrets"], 1)
        self.assertNotIn("alice@example.com", cleaned)
        self.assertIn("[REDACTED_EMAIL]", cleaned)
        self.assertIn("[REDACTED_KEY]", cleaned)

    def test_consistent_pseudonymization_preserves_entity_links(self) -> None:
        raw = (
            "2026-11-29 10:00 alice@example.com 203.0.113.10 login\n"
            "2026-11-29 10:01 bob@example.com 203.0.113.20 login\n"
            "2026-11-29 10:02 alice@example.com 203.0.113.10 purchase\n"
        )
        cleaned, stats = sanitize_text(raw, consistent=True)
        self.assertEqual(stats["emails"], 3)
        self.assertEqual(stats["ips"], 3)
        lines = cleaned.strip().splitlines()
        self.assertIn("[EMAIL_1]", lines[0])
        self.assertIn("[IP_1]", lines[0])
        self.assertIn("[EMAIL_2]", lines[1])
        self.assertIn("[IP_2]", lines[1])
        self.assertIn("[EMAIL_1]", lines[2])
        self.assertIn("[IP_1]", lines[2])
        self.assertIn("2026-11-29", lines[0])

    def test_avoids_false_positives_on_timestamps_and_versions(self) -> None:
        raw = (
            "ts=1732891234567 sec=1732891234 version=v1.2.3.4 card=4242424242424242 "
            "ip=192.168.1.55 tw_id=A123456789 ssn=123-45-6789 mobile=0912345678\n"
        )
        cleaned, stats = sanitize_text(raw)
        self.assertIn("ts=1732891234567", cleaned)
        self.assertIn("sec=1732891234", cleaned)
        self.assertIn("version=v1.2.3.4", cleaned)
        self.assertEqual(stats["cards"], 1)
        self.assertEqual(stats["ips"], 1)
        self.assertEqual(stats["ids"], 2)
        self.assertEqual(stats["phones"], 1)
        self.assertNotIn("4242424242424242", cleaned)
        self.assertNotIn("A123456789", cleaned)
        self.assertNotIn("123-45-6789", cleaned)
        self.assertNotIn("0912345678", cleaned)

    def test_masks_jwt_bearer_url_secrets_pem_and_custom_terms(self) -> None:
        raw = (
            "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456\n"
            "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\n"
            "https://api.example.com/v1/data?api_key=mySecretVal999&page=1\n"
            "Client=ProjectOrion\n"
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n"
        )
        cleaned, stats = sanitize_text(raw, custom_terms=["ProjectOrion"])
        self.assertEqual(stats["secrets"], 4)
        self.assertEqual(stats["custom"], 1)
        self.assertIn("Authorization: Bearer [REDACTED_KEY]", cleaned)
        self.assertIn("api_key=[REDACTED_SECRET]&page=1", cleaned)
        self.assertIn("Client=[REDACTED_CUSTOM]", cleaned)
        self.assertIn("[REDACTED_PRIVATE_KEY]", cleaned)

    def test_cli_batch_directory_dry_run_and_audit_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            in_dir = root / "logs"
            out_dir = root / "out"
            report_file = root / "audit.json"
            in_dir.mkdir()
            (in_dir / "app.log").write_text("user=alice@example.com ip=10.0.0.1\n", encoding="utf-8")

            rc_dry = cli_main([str(in_dir), "--dry-run", "--report", str(report_file)])
            self.assertEqual(rc_dry, 0)
            self.assertTrue(report_file.exists())
            report_data = json.loads(report_file.read_text(encoding="utf-8"))
            self.assertEqual(report_data["totals"]["files"], 1)
            self.assertEqual(report_data["totals"]["emails"], 1)
            self.assertFalse((in_dir / "sanitized_output").exists())

            rc_run = cli_main([str(in_dir), "-o", str(out_dir), "--consistent"])
            self.assertEqual(rc_run, 0)
            out_file = out_dir / "app.log"
            self.assertTrue(out_file.exists())
            self.assertIn("[EMAIL_1]", out_file.read_text(encoding="utf-8"))

    def test_masks_db_uris_env_secrets_and_restores_consistent_tokens(self) -> None:
        raw = (
            "DATABASE_URL=postgres://app_user:Sup3rS3cretPass@10.0.1.5:5432/prod_db\n"
            "STRIPE_WEBHOOK_SECRET=whsec_1234567890abcdef1234\n"
            'APP_PASSWORD="quotedSecretValue"\n'
            "user=alice@example.com\n"
        )
        reverse_map: dict[str, str] = {}
        cleaned, stats = sanitize_text(raw, consistent=True, reverse_map=reverse_map)
        self.assertEqual(stats["secrets"], 3)
        self.assertEqual(stats["emails"], 1)
        self.assertNotIn("Sup3rS3cretPass", cleaned)
        self.assertNotIn("whsec_1234567890abcdef1234", cleaned)
        self.assertNotIn("quotedSecretValue", cleaned)
        self.assertIn("postgres://app_user:[SECRET_1]@", cleaned)
        self.assertIn("STRIPE_WEBHOOK_SECRET=[KEY_1]", cleaned)
        self.assertIn('APP_PASSWORD="[SECRET_2]"', cleaned)

        ai_reply = "Check [EMAIL_1] with [KEY_1] and [SECRET_1]."
        restored = restore_text(ai_reply, reverse_map)
        self.assertEqual(
            restored,
            "Check alice@example.com with whsec_1234567890abcdef1234 and Sup3rS3cretPass.",
        )

    def test_masks_ipv6_http_headers_auth_uris_and_cli_round_trip(self) -> None:
        raw = (
            "time=10:20:30 mac=00:11:22:33:44:55 ipv6=2001:db8::42 full=2001:0db8:85a3:0000:0000:8a2e:0370:7334\n"
            "git=https://oauth2:glpat-1234567890abcdefghij@gitlab.com/org/repo.git\n"
            "Cookie: session_id=secretCookie999\n"
            "Authorization: Basic dXNlcjpwYXNz\n"
            "X-Api-Key: customHeaderSecret123\n"
        )
        cleaned, stats = sanitize_text(raw, consistent=True)
        self.assertIn("time=10:20:30", cleaned)
        self.assertIn("mac=00:11:22:33:44:55", cleaned)
        self.assertEqual(stats["ips"], 2)
        self.assertGreaterEqual(stats["secrets"], 4)
        self.assertNotIn("2001:db8::42", cleaned)
        self.assertNotIn("secretCookie999", cleaned)
        self.assertNotIn("dXNlcjpwYXNz", cleaned)
        self.assertNotIn("customHeaderSecret123", cleaned)
        self.assertNotIn("glpat-1234567890abcdefghij", cleaned)

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "trace.log"
            out = root / "trace.clean.log"
            map_file = root / "map.json"
            reply = root / "reply.txt"
            restored_file = root / "reply.restored.txt"
            src.write_text("user=alice@example.com ip=2001:db8::1\n", encoding="utf-8")

            rc1 = cli_main([str(src), "-o", str(out), "--consistent", "--save-map", str(map_file)])
            self.assertEqual(rc1, 0)
            self.assertTrue(map_file.exists())
            reply.write_text("Inspect [EMAIL_1] from [IP_1]", encoding="utf-8")

            rc2 = cli_main([str(reply), "--restore", "--map", str(map_file), "-o", str(restored_file)])
            self.assertEqual(rc2, 0)
            self.assertEqual(restored_file.read_text(encoding="utf-8"), "Inspect alice@example.com from 2001:db8::1")

    def test_cli_profile_devops_preserves_emails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src = root / "app.env"
            out = root / "app.clean.env"
            src.write_text("OWNER=alice@example.com\nAPI_KEY=superSecretVal999\n", encoding="utf-8")
            rc = cli_main([str(src), "-o", str(out), "--profile", "devops"])
            self.assertEqual(rc, 0)
            content = out.read_text(encoding="utf-8")
            self.assertIn("OWNER=alice@example.com", content)
            self.assertIn("API_KEY=[REDACTED_SECRET]", content)


if __name__ == "__main__":
    unittest.main()
