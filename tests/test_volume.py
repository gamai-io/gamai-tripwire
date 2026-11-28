"""Data volume is the signal three agencies asked for, and it must not become a blocker on its own.

Switzerland's NCSC lists unusual data volume among the behaviour to watch; the UK NCSC warns the
frameworks are noisy. A volume rule is therefore an *alert*: it adds points, it never denies. A CDN or a
corporate NAT shares one address, and blocking it on megabytes would be worse than the attack.
"""
from __future__ import annotations

import os
import time
import unittest

from tripwire import detect, logread


def rows(mb_per_request: float, count: int = 10, ip: str = "203.0.113.9") -> list[dict]:
    now = int(time.time())
    return [{"ts": now - 100 + i, "ip": ip, "method": "GET", "path": "/export/%d" % i,
             "status": 200, "auth": "-", "bytes": int(mb_per_request * 1_000_000),
             "ua": "curl/8"} for i in range(count)]


class Volume(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.get("TRIPWIRE_DATA_VOLUME_MB")

    def tearDown(self):
        if self._saved is None:
            os.environ.pop("TRIPWIRE_DATA_VOLUME_MB", None)
        else:
            os.environ["TRIPWIRE_DATA_VOLUME_MB"] = self._saved

    def test_a_large_transfer_is_flagged(self):
        out = detect.analyse(rows(8.0), window=86400)
        session = out["sessions"]["203.0.113.9"]
        rules = [f["rule"] for f in session["findings"]]
        self.assertIn("data_volume", rules)
        detail = [f["detail"] for f in session["findings"] if f["rule"] == "data_volume"][0]
        self.assertIn("80.0 MB", detail)

    def test_a_normal_traffic_level_is_not_flagged(self):
        out = detect.analyse(rows(1.0), window=86400)
        session = out["sessions"]["203.0.113.9"]
        self.assertNotIn("data_volume", [f["rule"] for f in session["findings"]])

    def test_the_threshold_is_configurable(self):
        os.environ["TRIPWIRE_DATA_VOLUME_MB"] = "5"
        out = detect.analyse(rows(1.0), window=86400)
        rules = [f["rule"] for f in out["sessions"]["203.0.113.9"]["findings"]]
        self.assertIn("data_volume", rules)

    def test_volume_alone_never_denies(self):
        out = detect.analyse(rows(8.0), window=86400)
        session = out["sessions"]["203.0.113.9"]
        block, why = detect.deny_evidence(session, None)
        self.assertFalse(block, why)
        self.assertIn("behaviour", why.lower())

    def test_the_combined_log_format_carries_bytes(self):
        line = ('203.0.113.9 - - [28/Nov/2026:12:00:00 +0100] "GET /export/1 HTTP/1.1" 200 '
                '8388608 "-" "curl/8.0"')
        row = logread.parse_combined(line)
        self.assertEqual(row["bytes"], 8388608)


if __name__ == "__main__":
    unittest.main()
