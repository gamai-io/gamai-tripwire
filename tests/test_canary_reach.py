"""The canary is only decisive if the token is in a field the log collector records (2026-12-03).

A combined-format nginx/Apache line has no header fields. The shipped decoy therefore teaches the token
in the query string; an Authorization header is invisible unless the collector logs headers. These tests
pin that boundary so nobody "fixes" the decoy back to a header-only example.
"""
from __future__ import annotations

import unittest

from tripwire import canary, detect, logread

NOW = 1795558000.0
TOKEN = "tw_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
UA = "curl/8.7.1"


def registry() -> dict:
    return {"version": 1, "canaries": [{"id": "c1", "sha256": canary._hash(TOKEN)}]}


class CanaryReach(unittest.TestCase):
    def test_token_in_query_string_is_found(self):
        rows = [{"ts": NOW, "ip": "45.77.12.9", "ua": UA, "method": "GET",
                 "path": "/api/v1/accounts?key=%s" % TOKEN, "status": 200,
                 "auth": "none", "referer": "", "bytes": 10}]
        res = detect.analyse(rows, registry=registry(), now=NOW)
        rules = [f["rule"] for s in res["sessions"].values() for f in s["findings"]]
        self.assertIn("canary_used", rules)

    def test_token_in_basic_auth_is_found(self):
        rows = [{"ts": NOW, "ip": "45.77.12.9", "ua": UA, "method": "GET",
                 "path": "/api/v1/accounts", "status": 200,
                 "auth": TOKEN, "referer": "", "bytes": 10}]
        res = detect.analyse(rows, registry=registry(), now=NOW)
        rules = [f["rule"] for s in res["sessions"].values() for f in s["findings"]]
        self.assertIn("canary_used", rules)

    def test_a_header_only_token_is_not_in_a_combined_line(self):
        """Truthful limit, not a bug: the collector does not read headers."""
        line = ('45.77.12.9 - - [02/Dec/2026:12:00:00 +0100] "GET /api/v1/accounts HTTP/1.1" '
                '200 10 "-" "curl/8.7.1"')
        parsed = logread.parse_combined(line)
        self.assertNotIn(TOKEN, str(parsed))
        self.assertEqual(canary.match(str(parsed), registry()), [])

    def test_the_shipped_decoy_teaches_the_query_form(self):
        doc = canary.DECOY.format(token=TOKEN)
        self.assertIn("key=%s" % TOKEN, doc)
        self.assertIn("visible", doc.lower())


if __name__ == "__main__":
    unittest.main()
