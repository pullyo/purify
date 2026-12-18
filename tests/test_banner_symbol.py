import unittest
from unittest.mock import patch

from aharness.banner import render


class TextOnlyTests(unittest.TestCase):
    def test_start_screen_only_draws_text(self):
        with patch("pathlib.Path.open", side_effect=AssertionError("no illustration reads")):
            screen = render(columns=118, lines=23, color=False, interactive=True)
        self.assertIn("PURIFY", screen)
        self.assertIn("SCAN", screen)
        self.assertIn("AUDIT", screen)
        self.assertNotIn("[o]==[o]", screen)
        self.assertNotIn("▀", screen)
