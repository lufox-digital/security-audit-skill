#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: Lufox Digital GmbH
"""probe-regex-time.py finds slow patterns, and leaves fast ones alone."""

import subprocess
import sys
import unittest
from pathlib import Path

SCRIPT = (
    Path(__file__).resolve().parent.parent
    / "skills/security-audit/scripts/probe-regex-time.py"
)


def probe(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@unittest.skipIf(sys.platform == "win32", "needs signal.setitimer")
class ProbeTest(unittest.TestCase):
    def assert_slow(self, unit: str, *args: str) -> None:
        done = probe(*args)
        self.assertEqual(done.returncode, 1, done.stdout + done.stderr)
        self.assertIn(f"SLOW, more than 0.5 s: {unit!r} repeated", done.stdout)

    def assert_fast(self, *args: str) -> None:
        done = probe(*args)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("No slow text found.", done.stdout)

    def test_a_repetition_inside_a_repetition(self):
        self.assert_slow("a", "^(a+)+$")

    def test_two_alternatives_that_fit_the_same_text(self):
        # Neither alternative is slow alone, and no single letter shows it.
        self.assert_slow("A-", r"^(?:[A-Z]-|[A-Z]-?)+$")
        self.assert_fast(r"^(?:[A-Z]-)+$")
        self.assert_fast(r"^(?:[A-Z]-?)+$")

    def test_time_that_grows_with_the_square_shows_at_the_real_length(self):
        self.assert_fast(r"\s+$")
        self.assert_slow(" ", r"\s+$", "--length", "40000")

    def test_a_character_of_the_pattern_is_tried(self):
        self.assert_slow("~", "^(~+)+$")
        self.assert_slow("~", "^(~+)+$", "--max-chars", "5")
        self.assert_slow("\t", r"^(\t+)+$")
        self.assert_slow("*", "^([*]+)+$")

    def test_the_end_that_makes_the_match_fail_is_tried(self):
        self.assert_slow("a", r"^(\S+)+$")
        self.assert_slow("a", '^([^"]+)+$')

    def test_a_fixed_start_needs_its_option(self):
        self.assert_fast("^id=(\\w+\\s?)*$")
        done = probe("^id=(\\w+\\s?)*$", "--before", "id=")
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("SLOW, more than 0.5 s: 'id=', then 'a' repeated", done.stdout)

    def test_the_head_of_a_group_does_not_hide_a_character(self):
        for head in ("?:", "?P<name>", "?i:"):
            self.assert_slow("z", f"^({head}z+)+$")

    def test_no_text_is_longer_than_the_length(self):
        self.assert_slow("a", "^(?=.{60}$)(a+)+$")
        self.assert_fast("^(?=.{61}$)(a+)+$")
        self.assert_fast("^id=(?=.{58}$)(a+)+$", "--before", "id=")

    def test_flags_reach_the_pattern(self):
        self.assert_slow("A", "^(a+)+$", "--ignore-case", "--max-chars", "9")

    def test_a_wrong_call_is_no_result(self):
        for args in (
            ["(a"],
            [""],
            ["a", "--length", "0"],
            ["a", "--length", "9" * 20],
            ["a", "--limit", "-1"],
            ["a", "--limit", "nan"],
            ["a", "--limit", "1e-9"],
            ["a", "--limit", "inf"],
            ["a", "--length", "3", "--before", "id="],
            [],
        ):
            with self.subTest(args=args):
                done = probe(*args)
                self.assertEqual((done.returncode, done.stdout), (2, ""))


if __name__ == "__main__":
    unittest.main()
