#!/usr/bin/env python3
"""Tests for export-evidence.py's conversation with the suite (P-2).

Run: python3 -m unittest discover -s conformance/scripts -p 'test_*.py'

The same rule as lib-env.sh's suite_curl_init (pinned in
tests/suite_client_test.sh): TLS verification is skipped only for the local
pinned suite, and SUITE_API_TOKEN travels only over verified https.
"""

import importlib.util
import pathlib
import ssl
import unittest

_spec = importlib.util.spec_from_file_location(
    "export_evidence", pathlib.Path(__file__).with_name("export-evidence.py"))
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)

HOSTED = "https://www.certification.openid.net"
LOCAL = "https://localhost.emobix.co.uk:8442"


class SuiteRequestSetup(unittest.TestCase):
    def test_local_suite_skips_verification_and_sends_nothing(self):
        ctx, headers = ev.suite_request_setup(LOCAL, "")
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)
        self.assertEqual(headers, {})

    def test_hosted_suite_verifies(self):
        ctx, headers = ev.suite_request_setup(HOSTED, "")
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(headers, {})

    def test_hosted_suite_gets_the_token(self):
        ctx, headers = ev.suite_request_setup(HOSTED, "abc.DEF-123_~+/=")
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(headers, {"Authorization": "Bearer abc.DEF-123_~+/="})

    def test_lookalike_hosts_are_not_local(self):
        for url in ("https://localhost.emobix.co.uk.evil.example",
                    "https://localhost@evil.example/", "https://evil.example/localhost"):
            self.assertFalse(ev.suite_is_local(url), url)

    def test_token_refused_where_it_could_leak(self):
        for url, token in (("http://www.certification.openid.net", "tok"),
                           (LOCAL, "tok"),
                           (HOSTED, "tok\r\nX-Evil: 1"),
                           (HOSTED, "tok en")):
            with self.subTest(url=url, token=token), self.assertRaises(ValueError):
                ev.suite_request_setup(url, token)


if __name__ == "__main__":
    unittest.main()
