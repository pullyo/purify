import re
import unittest

from aharness.banner import render


class BannerLayoutTests(unittest.TestCase):
    def test_large_wordmark_fits_available_width(self):
        for width in (37, 72, 118):
            with self.subTest(width=width):
                screen = render(columns=width, lines=23, color=True, interactive=True)
                clean = re.sub(r"\x1b\[[0-9;]+m", "", screen)
                wordmark = [row for row in clean.splitlines() if "█" in row]
                self.assertEqual(len(wordmark), 7)
                self.assertLessEqual(max(map(len, wordmark)), width)

    def test_short_window_uses_plain_header(self):
        screen = render(columns=118, lines=8, color=False, interactive=True)
        self.assertIn("PURIFY", screen)
        self.assertLessEqual(len(screen.splitlines()), 7)
        self.assertNotIn("█", screen)
