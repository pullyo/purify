import unittest

from aharness.banner import render


class BannerTests(unittest.TestCase):
    def test_wide_terminal_has_color_title(self):
        screen = render(columns=84, lines=28, color=True, interactive=True)
        self.assertIn("PURIFY", screen)
        self.assertIn("\x1b[38;5;", screen)
        self.assertIn("█", screen)

    def test_no_color_keeps_text(self):
        screen = render(columns=45, lines=32, color=False, interactive=True)
        self.assertIn("PURIFY", screen)
        self.assertIn("Read-only security scanner", screen)
        self.assertNotIn("\x1b", screen)

    def test_small_and_redirected_use_compact_text(self):
        for kwargs in ({"columns": 25, "lines": 10, "interactive": True},
                       {"columns": 100, "lines": 50, "interactive": False}):
            with self.subTest(kwargs=kwargs):
                screen = render(color=True, **kwargs)
                self.assertEqual(screen, "PURIFY\n./purify --help\n")
