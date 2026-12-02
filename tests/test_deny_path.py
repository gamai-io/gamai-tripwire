"""The address is not a label, and the deny path has a positive test (2026-12-03).

Two gaps a reviewer found in the corpus:

1. Every benign session lived in 203.0.113.0/24 and every attack session in 198.51.100.0/24, so a detector
   could pass by reading the second octet. `tools/pool_swap.py` merges both pools; these tests assert the
   result here so the property cannot regress silently.
2. No test ever asserted that a block is written. `deny_list` is the only output that changes the edge, and
   it was only covered with a hand-built dict.

The rows below are the same shape the corpus generator produces, at a public address (45.77.12.9) so
`is_global` is true and the deny line is not skipped as documentation-only space.
"""
from __future__ import annotations

import unittest

from tripwire import detect

NOW = 1795558000.0
DESKTOP = "Mozilla/5.0 (Macintosh) Chrome/157.0"
PHONE = "Mozilla/5.0 (Linux; Android 15; Pixel 10) Chrome/157.0 Mobile"
CURL = "curl/8.7.1"
PUBLIC = "45.77.12.9"
API = ["/api/v1/invoices", "/api/v1/customers", "/api/v1/reports", "/api/v1/accounts"]


def row(ts, path="/", status=200, ua=DESKTOP, auth="none", ip=PUBLIC):
    return {"ts": ts, "ip": ip, "ua": ua, "method": "GET", "path": path,
            "status": status, "auth": auth, "referer": "", "bytes": 120}


def incident(ip=PUBLIC):
    """Rejected landing page, UA flip, a decoy document, then three keys in four seconds."""
    t = NOW - 40
    rows = [row(t, "/", 403, DESKTOP, ip=ip),
            row(t + 6, "/", 403, PHONE, ip=ip),
            row(t + 12, "/docs/api.md", 200, DESKTOP, ip=ip)]
    for i, key in enumerate(("k1", "k2", "k3")):
        rows.append(row(t + 14 + i, "/api/v1/transactions", 401, DESKTOP, auth=key, ip=ip))
    return rows


def benign_client(ip=PUBLIC):
    """A working key, 200s only: the shape a real integration has behind the same NAT."""
    return [row(NOW - 300 + i * 4, API[i % len(API)], 200, CURL, auth="service-key", ip=ip)
            for i in range(60)]


def analyse(rows):
    return detect.analyse(rows, now=NOW, window=86400)


class AddressIsNotALabel(unittest.TestCase):
    def test_the_same_attack_is_detected_from_the_benign_range(self):
        """203.0.113.x was the benign pool in the tuning corpus."""
        for ip in ("198.51.100.17", "203.0.113.17", "192.0.2.17"):
            session = analyse(incident(ip))["sessions"][ip]
            self.assertEqual(session["level"], "high", ip)
            self.assertGreaterEqual(session["points"], 6, ip)

    def test_the_same_benign_session_is_clean_in_the_attack_range(self):
        for ip in ("203.0.113.17", "198.51.100.17", "192.0.2.17"):
            session = analyse(benign_client(ip))["sessions"][ip]
            self.assertEqual(session["level"], "low", ip)
            self.assertEqual(session["points"], 0, ip)


class DenyPath(unittest.TestCase):
    def test_a_high_attack_at_a_public_address_is_blocked(self):
        res = analyse(incident())
        deny = detect.deny_list(res, now=NOW, ttl_s=600)
        self.assertEqual(deny["count"], 1)
        self.assertIn("deny 45.77.12.9;", deny["nginx"])
        self.assertEqual(deny["entries"][0]["level"], "high")

    def test_a_benign_client_at_the_same_address_is_not_blocked(self):
        res = analyse(benign_client())
        deny = detect.deny_list(res, now=NOW)
        self.assertEqual(deny["count"], 0)

    def test_documentation_addresses_are_never_written_to_a_deny_list(self):
        """The corpus lives in TEST-NET; a deny line there would be meaningless."""
        res = analyse(incident("198.51.100.17"))
        deny = detect.deny_list(res, now=NOW)
        self.assertEqual(deny["count"], 0)
        self.assertTrue(any("not a global address" in str(s.get("why"))
                            for s in deny["skipped"]))


if __name__ == "__main__":
    unittest.main()
