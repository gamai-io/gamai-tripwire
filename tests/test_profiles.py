"""A profile is a default, not an override: an explicit flag has to win.

The failure this prevents is a cron that says `--min-level high --profile prod` and silently gets
`medium` back, losing the alerts the operator asked for.
"""
from __future__ import annotations

import os
import sys
import unittest

from tripwire import cli


def parse(*argv):
    saved = os.environ.get("TRIPWIRE_DATA_VOLUME_MB")
    os.environ.pop("TRIPWIRE_DATA_VOLUME_MB", None)
    try:
        return cli.build_parser().parse_args(["watch", "--log", "x.log", *argv])
    finally:
        if saved is not None:
            os.environ["TRIPWIRE_DATA_VOLUME_MB"] = saved


class Presets(unittest.TestCase):
    def setUp(self):
        self._saved = os.environ.pop("TRIPWIRE_DATA_VOLUME_MB", None)

    def tearDown(self):
        os.environ.pop("TRIPWIRE_DATA_VOLUME_MB", None)
        if self._saved is not None:
            os.environ["TRIPWIRE_DATA_VOLUME_MB"] = self._saved
    def test_default_profile_changes_nothing(self):
        a = parse()
        self.assertEqual(a.min_level, "medium")
        self.assertEqual(a.deny_ttl, 3600)

    def test_prod_keeps_medium_and_sets_the_volume_budget(self):
        a = parse("--profile", "prod")
        cli._apply_profile(a)
        self.assertEqual(a.min_level, "medium")
        self.assertEqual(a.deny_ttl, 3600)
        self.assertEqual(os.environ.get("TRIPWIRE_DATA_VOLUME_MB"), "50")

    def test_strict_lowers_the_volume_threshold_and_the_baseline_factor(self):
        a = parse("--profile", "strict")
        cli._apply_profile(a)
        self.assertEqual(a.min_level, "low")
        self.assertEqual(a.deny_ttl, 7200)
        self.assertEqual(a.baseline_factor, 2.0)
        self.assertEqual(os.environ.get("TRIPWIRE_DATA_VOLUME_MB"), "20")

    def test_an_explicit_flag_beats_the_profile(self):
        a = parse("--profile", "strict", "--min-level", "critical")
        cli._apply_profile(a)
        self.assertEqual(a.min_level, "critical")      # not overwritten by 'low'
        self.assertEqual(a.deny_ttl, 7200)             # untouched values still come from the profile

    def test_an_operator_env_var_is_not_overwritten(self):
        os.environ["TRIPWIRE_DATA_VOLUME_MB"] = "7"
        try:
            a = parse("--profile", "strict")
            cli._apply_profile(a)
            self.assertEqual(os.environ["TRIPWIRE_DATA_VOLUME_MB"], "7")
        finally:
            os.environ.pop("TRIPWIRE_DATA_VOLUME_MB", None)


if __name__ == "__main__":
    unittest.main()
