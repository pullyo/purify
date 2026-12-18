import io
import json
from threading import Event
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aharness import cli, progress


class Tty(io.StringIO):
    def isatty(self):
        return True


class ProgressTests(unittest.TestCase):
    def test_periodic_update_and_cleanup_on_cancel(self):
        class ObservedTty(Tty):
            ticks = 0
            updated = Event()

            def write(self, text):
                if "Scanning" in text:
                    self.ticks += 1
                    if self.ticks == 2:
                        self.updated.set()
                return super().write(text)

        stream = ObservedTty()
        with self.assertRaises(KeyboardInterrupt):
            with progress.spinner(stream, "Scanning", enabled=True, interval=0.01):
                self.assertTrue(stream.updated.wait(1))
                raise KeyboardInterrupt
        frames = [line for line in stream.getvalue().split("\r") if "Scanning" in line]
        self.assertEqual(frames[:2], ["| Scanning...", "/ Scanning..."])
        self.assertNotRegex(stream.getvalue(), r"\d+s")
        self.assertEqual(stream.getvalue().split("\r")[-2].strip(), "")

    def test_terminal_text_shows_progress_but_json_and_pipes_do_not(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "settings"
            root.mkdir(mode=0o700)
            target = Path(tmp) / "test.txt"
            target.write_text("Hello\n")
            for is_tty, json_output in ((True, False), (True, True), (False, False)):
                with self.subTest(is_tty=is_tty, json_output=json_output):
                    out = Tty() if is_tty else io.StringIO()
                    err = Tty()
                    args = ["scan"] + (["--json"] if json_output else []) + [str(target)]
                    with mock.patch.object(cli.sys, "stdout", out), mock.patch.object(cli.sys, "stderr", err):
                        code = cli.main(args, trust_root=str(root), prog="purify")
                    self.assertEqual(code, 0)
                    self.assertEqual("Scanning" in err.getvalue(), is_tty and not json_output)
                    self.assertNotIn("Scanning", out.getvalue())
                    if json_output:
                        self.assertEqual(json.loads(out.getvalue())["verdict"], "CLEAN")
                    else:
                        self.assertIn("verdict=CLEAN", out.getvalue())
