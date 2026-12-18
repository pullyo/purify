import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aharness import cli
from tests.test_cli import _make_trust_root, _write_policy


class AuditCLI(unittest.TestCase):
    def run_fixture(self, arrange, *args):
        with tempfile.TemporaryDirectory() as td:
            home = Path(td).resolve()
            root = _make_trust_root(home)
            def configure(policy):
                policy["audit"]["roots"] = ["~/.hermes", "~/.missing"]
                policy["audit"]["user_dirs"] = ["~/Documents"]
                policy["audit"]["user_dirs_depth"] = 1
                policy["network"]["require_cve"] = True
            _write_policy(root, configure)
            arrange(home)
            out, err = io.StringIO(), io.StringIO()
            with patch("aharness.audit.home_dir", return_value=str(home)), \
                    patch("aharness.online.enrich_online", side_effect=AssertionError("network")), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(["audit", "--json", *args], trust_root=str(root))
            self.assertTrue(out.getvalue(), err.getvalue())
            return code, json.loads(out.getvalue())

    def test_missing_root_and_metadata_only_without_network(self):
        def arrange(home):
            profile = home / ".hermes" / "profiles" / "synthetic"
            profile.mkdir(parents=True)
            (profile / ".env").write_text("FIXTURE_SENTINEL_\u202e", encoding="utf-8")
            (profile / "note.txt").write_text("hello")
        code, doc = self.run_fixture(arrange)
        self.assertEqual(code, 0)
        self.assertEqual(doc["kind"], "audit-report")
        self.assertEqual([x["status"] for x in doc["roots"]], ["SCANNED", "NOT_FOUND"])
        self.assertEqual(doc["coverage"]["p0_completed"], 2)
        self.assertEqual(doc["summary"]["metadata_only"], 1)
        self.assertNotIn("FIXTURE_SENTINEL", json.dumps(doc))

    def test_broken_link_prevents_clean(self):
        def arrange(home):
            root = home / ".hermes"
            root.mkdir()
            (root / "broken").symlink_to(root / "missing")
        code, doc = self.run_fixture(arrange)
        self.assertEqual(code, 4)
        self.assertFalse(doc["complete"])
        self.assertEqual(doc["filesystem"]["symlinks_skipped"], 1)

    def test_user_dirs_are_opt_in_and_depth_limited(self):
        def arrange(home):
            nested = home / "Documents" / "deep"
            nested.mkdir(parents=True)
            (nested / "private.txt").write_text("SYNTHETIC")
            (nested.parent / "top.txt").write_text("hello")
        code, doc = self.run_fixture(arrange, "--include-user-dirs")
        self.assertEqual(code, 0)
        self.assertEqual(doc["summary"]["files_scanned"], 1)
        self.assertEqual(len(doc["roots"]), 3)
