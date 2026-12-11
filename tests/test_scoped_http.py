import pathlib
import tempfile
import unittest
from unittest.mock import Mock

from scoped_http import (
    RedirectLimitError,
    UnsafeDestinationError,
    scoped_get,
    validate_destination,
)


def public_resolver(host, port):
    mapping = {
        "example.com": "93.184.216.34",
        "www.example.com": "93.184.216.34",
        "api.example.com": "93.184.216.35",
        "evil.test": "203.0.113.10",
        "private.example.com": "127.0.0.1",
    }
    ip = mapping[host]
    return [(2, 1, 6, "", (ip, 0))]


class ScopedHttpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.roots = pathlib.Path(self.tmp.name)
        (self.roots / "acme.roots.txt").write_text("example.com\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_in_scope_public_destination_is_allowed(self):
        decision = validate_destination(
            "acme",
            "https://api.example.com/v1",
            roots_dir=self.roots,
            resolver=public_resolver,
        )
        self.assertEqual(decision.host, "api.example.com")
        self.assertEqual(decision.matched_root, "example.com")

    def test_initial_out_of_scope_destination_is_blocked_before_request(self):
        session = Mock()
        with self.assertRaises(UnsafeDestinationError):
            scoped_get(
                session,
                "https://evil.test/",
                handle="acme",
                roots_dir=self.roots,
                resolver=public_resolver,
            )
        session.request.assert_not_called()

    def test_redirect_to_out_of_scope_is_blocked_before_second_request(self):
        session = Mock()
        first = Mock(status_code=302, headers={"Location": "https://evil.test/x"})
        session.request.return_value = first

        with self.assertRaises(UnsafeDestinationError):
            scoped_get(
                session,
                "https://www.example.com/start",
                handle="acme",
                roots_dir=self.roots,
                resolver=public_resolver,
            )

        self.assertEqual(session.request.call_count, 1)

    def test_in_scope_redirect_is_followed_and_revalidated(self):
        session = Mock()
        first = Mock(status_code=302, headers={"Location": "https://api.example.com/final"})
        second = Mock(status_code=200, headers={})
        second.url = "https://api.example.com/final"
        session.request.side_effect = [first, second]

        response = scoped_get(
            session,
            "https://www.example.com/start",
            handle="acme",
            roots_dir=self.roots,
            resolver=public_resolver,
        )

        self.assertIs(response, second)
        self.assertEqual(session.request.call_count, 2)
        for call in session.request.call_args_list:
            self.assertFalse(call.kwargs["allow_redirects"])
            self.assertTrue(call.kwargs["verify"])

    def test_redirect_can_be_observed_without_following(self):
        session = Mock()
        first = Mock(
            status_code=302,
            headers={"Location": "https://evil.test/x"},
        )
        first.url = "https://www.example.com/start"
        session.request.return_value = first

        response = scoped_get(
            session,
            "https://www.example.com/start",
            handle="acme",
            roots_dir=self.roots,
            resolver=public_resolver,
            follow_redirects=False,
        )

        self.assertIs(response, first)
        self.assertEqual(session.request.call_count, 1)

        call = session.request.call_args
        self.assertFalse(call.kwargs["allow_redirects"])
        self.assertTrue(call.kwargs["verify"])

    def test_no_follow_mode_still_blocks_initial_out_of_scope_destination(self):
        session = Mock()

        with self.assertRaises(UnsafeDestinationError):
            scoped_get(
                session,
                "https://evil.test/",
                handle="acme",
                roots_dir=self.roots,
                resolver=public_resolver,
                follow_redirects=False,
            )

        session.request.assert_not_called()

    def test_private_or_loopback_resolution_is_blocked(self):
        with self.assertRaisesRegex(UnsafeDestinationError, "unsafe_ip"):
            validate_destination(
                "acme",
                "https://private.example.com/",
                roots_dir=self.roots,
                resolver=public_resolver,
            )

    def test_verify_false_is_rejected(self):
        session = Mock()
        with self.assertRaisesRegex(UnsafeDestinationError, "tls_verification"):
            scoped_get(
                session,
                "https://example.com/",
                handle="acme",
                roots_dir=self.roots,
                resolver=public_resolver,
                verify=False,
            )
        session.request.assert_not_called()

    def test_redirect_limit_is_enforced(self):
        session = Mock()
        redirect = Mock(status_code=302, headers={"Location": "/again"})
        session.request.return_value = redirect

        with self.assertRaises(RedirectLimitError):
            scoped_get(
                session,
                "https://example.com/start",
                handle="acme",
                roots_dir=self.roots,
                resolver=public_resolver,
                max_redirects=1,
            )
        self.assertEqual(session.request.call_count, 2)


class FocusedReconBoundaryTests(unittest.TestCase):
    def test_httpx_does_not_follow_redirects_implicitly(self):
        text = pathlib.Path("target_focused_recon.py").read_text(encoding="utf-8")
        self.assertNotIn('"-follow-redirects"', text)


if __name__ == "__main__":
    unittest.main()
