import io
import shlex
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aharness import start


class StartTests(unittest.TestCase):
    def test_literal_and_escaped_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "안전한 파일 (1).txt"
            path.touch()
            for raw in (str(path), shlex.quote(str(path)), str(path).replace(" ", "\\ "), str(directory)):
                with self.subTest(raw=raw):
                    self.assertIn(start.parse_target(raw), {directory, str(path)})
            link = Path(directory) / "link"
            link.symlink_to(path)
            self.assertIsNone(start.parse_target(str(link)))
            self.assertIsNone(start.parse_target(str(path) + " " + str(link)))
            self.assertIsNone(start.parse_target(str(path) + "\x00"))

    def run_prompt(self, responses, root, *, interactive=True, use_real_cli=False):
        with mock.patch.object(start.banner, "main"), \
                mock.patch.object(start.sys.stdin, "isatty", return_value=interactive), \
                mock.patch.object(start.sys, "stdout", io.StringIO()) as output, \
                mock.patch.object(start.sys.stdout, "isatty", return_value=interactive), \
                mock.patch("builtins.input", side_effect=responses) as prompt, \
                mock.patch.object(start.trust, "default_trust_root", return_value=root), \
                mock.patch.object(start.cli, "main", wraps=start.cli.main if use_real_cli else None,
                                  **({} if use_real_cli else {"return_value": 0})) as scan:
            return start.choose_and_scan(), output.getvalue(), prompt.call_count, scan.call_args

    def test_empty_cancel_and_redirects_do_not_scan_or_create_settings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "settings"
            for responses, interactive in (([""], True), (EOFError(), True),
                                           (KeyboardInterrupt(), True), ([], False)):
                code, _, _, called = self.run_prompt(responses, root, interactive=interactive)
                self.assertEqual(code, 0)
                self.assertIsNone(called)
                self.assertFalse(root.exists())

    def test_first_run_decline_does_not_create_settings_or_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "file.txt"
            path.write_text("Hello\n")
            root = Path(directory) / "settings"
            code, _, count, called = self.run_prompt([str(path), ""], root)
            self.assertEqual((code, count, called), (0, 2, None))
            self.assertFalse(root.exists())

    def test_first_run_single_file_end_to_end(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hello world.txt"
            path.write_text("Hello\n")
            root = Path(directory) / "settings"
            code, output, count, called = self.run_prompt(
                ["/missing/target", shlex.quote(str(path)), "yes"], root, use_real_cli=True)
            self.assertEqual(code, 0)
            self.assertEqual(count, 3)
            self.assertEqual(called.args, (["scan", "--", str(path)],))
            self.assertIn("verdict=CLEAN", output)
            self.assertIn("files=1", output)
            self.assertEqual(root.stat().st_mode & 0o777, 0o700)
            self.assertEqual(path.read_text(), "Hello\n")
