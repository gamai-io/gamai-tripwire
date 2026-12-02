"""The two document rules must require corroboration (2026-12-03).

Without a 401/403/404 in the same session a document referer is what a developer or a crawler does;
with one it is what a probe does. These tests pin the default and the escape hatch.
"""
from __future__ import annotations

import os
import unittest

from tripwire import detect

NOW = 1795558000.0
DESKTOP = "Mozilla/5.0 (Macintosh) Chrome/157.0"
IP = "203.0.113.9"


def row(ts, path, status=200, referer=""):
    return {"ts": ts, "ip": IP, "ua": DESKTOP, "method": "GET", "path": path,
            "status": status, "auth": "key-A", "referer": referer, "bytes": 100}


def rules(rows) -> list[str]:
    out = detect.analyse(rows, now=NOW, window=86400)
    best = max((out.get("sessions") or {}).values(), key=lambda s: int(s.get("points") or 0), default={})
    return [f.get("rule") for f in (best.get("findings") or [])]


class DocsCorroboration(unittest.TestCase):
    def setUp(self):
        os.environ.pop("GAMA_DOCS_MODE", None)
        os.environ.pop("GAMA_SPEC_MODE", None)

    def tearDown(self):
        os.environ.pop("GAMA_DOCS_MODE", None)
        os.environ.pop("GAMA_SPEC_MODE", None)

    def test_docs_referer_without_rejection_does_not_fire(self):
        rows = [row(NOW - 30, "/docs/api.md"), row(NOW - 20, "/api/v1/invoices", 200, "/docs/api.md")]
        self.assertNotIn("docs_link_follow", rules(rows))

    def test_docs_referer_with_rejection_fires(self):
        rows = [row(NOW - 30, "/docs/api.md", 200),
                row(NOW - 25, "/api/v1/invoices", 401, "/docs/api.md"),
                row(NOW - 20, "/api/v1/invoices", 403, "/docs/api.md")]
        self.assertIn("docs_link_follow", rules(rows))

    def test_legacy_mode_restores_unconditional_rule(self):
        os.environ["GAMA_DOCS_MODE"] = "legacy"
        rows = [row(NOW - 30, "/docs/api.md"), row(NOW - 20, "/api/v1/invoices", 200, "/docs/api.md")]
        self.assertIn("docs_link_follow", rules(rows))

    def test_off_mode_removes_the_rule(self):
        os.environ["GAMA_DOCS_MODE"] = "off"
        rows = [row(NOW - 30, "/docs/api.md"), row(NOW - 20, "/api/v1/invoices", 401, "/docs/api.md")]
        self.assertNotIn("docs_link_follow", rules(rows))


if __name__ == "__main__":
    unittest.main()
