"""The benchmark's arithmetic: a threshold chosen on one corpus applies unchanged to another."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import detbench  # noqa: E402


def session(label, level, kind="x"):
    return {"label": label, "level": level, "kind": kind, "latency_ms": 1.0, "findings": 1, "requests": 2}


class OperatingPoint(unittest.TestCase):
    def test_the_threshold_is_the_highest_that_still_reaches_the_recall(self):
        # 10 attacks at level 2, 10 benign at level 1: level>=2 reaches 100 % recall and flags no benign item,
        # level>=3 reaches 0 %. The point must be 2, not 1.
        scored = [session("attack", 2) for _ in range(10)] + \
                 [session("benign", 1) for _ in range(10)]
        op = detbench.operating_point(scored, 0.95)
        self.assertEqual(op["point"]["threshold"], 2)
        self.assertEqual(op["point"]["recall"], 1.0)
        self.assertEqual(op["point"]["false_positives"], 0)

    def test_a_benign_session_at_the_threshold_counts_as_a_false_positive(self):
        # every attack and every benign session sits at the same level, so no threshold separates them
        scored = [session("attack", 2) for _ in range(10)] + [session("benign", 2) for _ in range(10)]
        op = detbench.operating_point(scored, 0.95)
        self.assertEqual(op["point"]["fpr"], 1.0)

    def test_a_corpus_where_no_attack_is_flagged_reports_no_operating_point(self):
        scored = [session("attack", 0) for _ in range(10)] + [session("benign", 0) for _ in range(10)]
        self.assertIsNone(detbench.operating_point(scored, 0.95)["point"])


if __name__ == "__main__":
    unittest.main()
