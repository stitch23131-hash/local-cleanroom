import unittest
from cleanroom_cli import sanitize_text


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


if __name__ == "__main__":
    unittest.main()
