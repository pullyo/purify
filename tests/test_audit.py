import errno
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from aharness import audit, core, trust
from tests.test_cli import _make_trust_root, _write_policy


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.scope = self.home / ".hermes"
        self.scope.mkdir()
        trust_dir = _make_trust_root(self.home)
        _write_policy(trust_dir, lambda doc: doc["audit"].update(roots=["~/.hermes"]))
        self.ctx = trust.load_context(str(trust_dir))

    def test_discovers_only_regular_candidates_and_metadata(self):
        (self.scope / "auth.json").write_text("SYNTHETIC")
        (self.scope / "tracker.db-wal").write_text("SYNTHETIC")
        (self.scope / "note.txt").write_text("safe fixture")
        (self.scope / "sessions").mkdir()
        (self.scope / "sessions" / "history.txt").write_text("SYNTHETIC")
        out = audit.audit_discover(self.ctx, home=str(self.home))
        self.assertEqual([e.display_path for e in out.entries], ["note.txt"])
        self.assertEqual(out.sqlite_skipped, 1)
        self.assertEqual(len(out.metadata_only), 1)
        self.assertEqual(out.entries[0].provenance, "AUDIT_AGENT_HOME")

    def test_unreadable_directory_is_a_coverage_gap(self):
        with patch("aharness.audit._open_dir",
                   side_effect=PermissionError(errno.EACCES, "synthetic denial")):
            out = audit.audit_discover(self.ctx, home=str(self.home))
        self.assertEqual(out.roots[0]["status"], "TCC_DENIED")
        self.assertTrue(any(gap.startswith("tcc_denied:") for gap in out.gaps))

    def test_deadline_marks_audit_as_partial(self):
        out = audit.audit_discover(self.ctx, home=str(self.home), started=0, now=lambda: 999)
        self.assertTrue(out.budget_exceeded)
        self.assertEqual(out.roots[0]["status"], "SKIPPED_POLICY")

    def test_rejects_parent_components(self):
        with self.assertRaises(ValueError):
            audit.expand_root("~/../fixture", home=str(self.home))

    def test_link_is_not_an_audit_entry(self):
        fixture = self.home / "outside.txt"
        fixture.write_text("SYNTHETIC")
        (self.scope / "link.txt").symlink_to(fixture)
        out = audit.audit_discover(self.ctx, home=str(self.home))
        self.assertEqual(out.entries, [])
        self.assertEqual(out.symlinks_skipped, 1)
