import tempfile
import unittest
from pathlib import Path

import scope_guard


class ScopeGuardTests(unittest.TestCase):
    def test_domain_matches_exact_root(self):
        self.assertTrue(scope_guard.domain_matches_root("example.com", "example.com"))

    def test_subdomain_matches_root(self):
        self.assertTrue(scope_guard.domain_matches_root("api.example.com", "example.com"))

    def test_domain_does_not_match_unrelated_root(self):
        self.assertFalse(scope_guard.domain_matches_root("evil-example.com", "example.com"))
        self.assertFalse(scope_guard.domain_matches_root("example.com.evil.com", "example.com"))

    def test_normalize_url_and_wildcard(self):
        self.assertEqual(scope_guard.normalize_domain("https://*.Example.com/path"), "example.com")
        self.assertEqual(scope_guard.normalize_domain("https://api.example.com:443/path"), "api.example.com")

    def test_validate_scope_allows_matching_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            roots_dir = Path(tmp)
            (roots_dir / "demo.roots.txt").write_text("example.com\n", encoding="utf-8")

            decision = scope_guard.validate_scope("demo", "api.example.com", roots_dir)

            self.assertTrue(decision.allowed)
            self.assertEqual(decision.matched_root, "example.com")

    def test_validate_scope_blocks_missing_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            roots_dir = Path(tmp)

            decision = scope_guard.validate_scope("demo", "api.example.com", roots_dir)

            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason, "scope_roots_file_missing_or_empty")

    def test_validate_scope_blocks_out_of_scope_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            roots_dir = Path(tmp)
            (roots_dir / "demo.roots.txt").write_text("example.com\n", encoding="utf-8")

            decision = scope_guard.validate_scope("demo", "evil.com", roots_dir)

            self.assertFalse(decision.allowed)
            self.assertEqual(decision.reason, "domain_not_in_scope_roots")


if __name__ == "__main__":
    unittest.main()
