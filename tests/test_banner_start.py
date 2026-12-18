import re
import unittest
import unicodedata

from aharness.banner import render


class StartScreenTests(unittest.TestCase):
    def test_large_screen_has_honest_status_and_both_commands(self):
        screen = render(columns=100, lines=24, color=True, interactive=True)
        self.assertIn("No scan started.", screen)
        self.assertIn("COMMANDS", screen)
        self.assertIn("./purify scan <folder>", screen)
        self.assertIn("./purify audit --help", screen)
        self.assertIn("Show options for a wider audit", screen)
        self.assertNotRegex(screen, "[가-힣]")
        self.assertNotIn("▀", screen)

    def test_adapts_to_narrow_or_short_terminal(self):
        for columns, lines in ((36, 14), (36, 21), (40, 20), (70, 22), (78, 24), (100, 24)):
            with self.subTest(columns=columns, lines=lines):
                raw = render(columns=columns, lines=lines, color=True, interactive=True)
                rows = re.sub(r"\x1b\[[0-9;]+m", "", raw).splitlines()
                self.assertLess(len(rows), lines)
                for row in rows:
                    self.assertLessEqual(sum(2 if unicodedata.east_asian_width(c) in "FW" else 1 for c in row), columns)
