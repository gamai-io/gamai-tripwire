"""Docs cite test files; a citation to a file that does not exist is a claim that cannot be checked."""
from __future__ import annotations

import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Citations(unittest.TestCase):
    def test_every_cited_test_file_exists(self):
        missing = []
        for doc in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
            text = doc.read_text(encoding="utf-8")
            for name in set(re.findall(r"tests/(test_[a-z0-9_]+\.py)", text)):
                if not (ROOT / "tests" / name).exists():
                    missing.append("%s -> tests/%s" % (doc.name, name))
        self.assertEqual(missing, [], "docs cite test files that do not exist")

    def test_the_readme_does_not_claim_zero_flags_at_any_level(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("**0 flagged**, at any level", readme)


if __name__ == "__main__":
    unittest.main()
