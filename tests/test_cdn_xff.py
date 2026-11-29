"""Behind a tunnel every request comes from 127.0.0.1; without the suffix, the deny list would block it.

cloudflared writes `cf="…" xff="…"` after the combined line. The parser must read it, and
`resolve_client` must only believe it when the peer is a trusted proxy — otherwise an attacker sets the
header and gets somebody else blocked.
"""
from __future__ import annotations

import unittest

from tripwire import logread

LINE = ('127.0.0.1 - - [29/Nov/2026:09:13:00 +0100] "GET /x HTTP/1.1" 200 10 "-" "Mozilla/5.0" '
        'cf="140.238.222.253" xff="140.238.222.253"')


class Suffix(unittest.TestCase):
    def test_the_suffix_is_parsed(self):
        row = logread.parse_combined(LINE)
        self.assertEqual(row["xff"], "140.238.222.253")
        self.assertEqual(row["ip"], "127.0.0.1")

    def test_a_line_without_the_suffix_has_an_empty_xff(self):
        plain = ('203.0.113.9 - - [29/Nov/2026:09:13:00 +0100] "GET / HTTP/1.1" 200 5 "-" "curl/8"')
        self.assertEqual(logread.parse_combined(plain)["xff"], "")

    def test_a_trusted_tunnel_is_resolved_to_the_client(self):
        row = logread.resolve_client(logread.parse_combined(LINE), ["127.0.0.1"])
        self.assertEqual(row["ip"], "140.238.222.253")
        self.assertEqual(row["peer"], "127.0.0.1")

    def test_an_untrusted_peer_keeps_its_own_address_and_the_spoof_is_recorded(self):
        row = logread.resolve_client(logread.parse_combined(LINE), [])
        self.assertEqual(row["ip"], "127.0.0.1")
        self.assertEqual(row["xff_ignored"], "140.238.222.253")

    def test_a_chain_resolves_to_the_first_untrusted_hop_from_the_right(self):
        line = ('127.0.0.1 - - [29/Nov/2026:09:13:00 +0100] "GET / HTTP/1.1" 200 5 "-" "curl/8" '
                'xff="198.51.100.7, 10.0.0.5"')
        row = logread.resolve_client(logread.parse_combined(line), ["127.0.0.1", "10.0.0.0/8"])
        self.assertEqual(row["ip"], "198.51.100.7")


if __name__ == "__main__":
    unittest.main()
