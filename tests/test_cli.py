"""Tests for aharness.cli / aharness.__main__ (M1, W-C).

Every filesystem test runs inside a tempdir and passes ``trust_root=``
explicitly: the real ``~/.audit-harness`` is never created, read or stat'ed.

Runtime-guard tests always run in a *separate* interpreter via
``subprocess.run`` because ``sys.addaudithook`` is process-wide and cannot be
removed; installing it in the test process would break every later test (and
teardown).  In-process ``cli.main`` calls are safe: ``main`` scopes its guard
activation to the call, and one test below asserts the guards really are
active *during* main and gone afterwards.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aharness import cli, core, report, trust

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

EXPECTED_DOC_KEYS = {
    "schema_version",
    "kind",
    "run_id",
    "mode",
    "target",
    "ruleset_version",
    "policy_hash",
    "allowlist_hash",
    "started_at",
    "finished_at",
    "verdict",
    "exit_code",
    "complete",
    "summary",
    "coverage",
    "findings",
    "errors",
    "judge",
}
EXPECTED_SUMMARY_KEYS = {
    "files_scanned",
    "bytes_scanned",
    "findings",
    "hard",
    "gray",
    "excepted",
    "judge_allowed",
    "errors",
    "cache_hits",
    "duration_ms",
}

_UNSET = object()


# ---------------------------------------------------------------- helpers
def _make_trust_root(parent: Path) -> Path:
    root = parent / trust.TRUST_DIR_NAME
    root.mkdir()
    os.chmod(root, 0o700)
    return root


def _write_policy(root: Path, mutate=None, *, mode: int = 0o600) -> dict:
    doc = copy.deepcopy(trust.DEFAULT_POLICY)
    if mutate is not None:
        mutate(doc)
    path = root / "policy.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    os.chmod(path, mode)
    return doc


@contextlib.contextmanager
def _deadline(seconds: int, label: str):
    """Fail fast (instead of hanging forever) if a scan ever blocks on a FIFO."""
    if not hasattr(signal, "SIGALRM"):  # pragma: no cover - not on this host
        yield
        return

    def _handler(signum, frame):  # noqa: ANN001
        raise AssertionError(f"{label} did not finish within {seconds}s (blocked open?)")

    old = signal.signal(signal.SIGALRM, _handler)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def _snapshot(root: Path) -> dict:
    """Full structural snapshot: names, modes, mtimes, symlink targets, sha256."""
    items: dict[str, tuple] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        st = os.lstat(dirpath)
        items[rel_dir] = ("dir", stat.S_IMODE(st.st_mode), st.st_mtime_ns)
        for name in sorted(dirnames + filenames):
            path = os.path.join(dirpath, name)
            st = os.lstat(path)
            rel = os.path.relpath(path, root)
            if stat.S_ISLNK(st.st_mode):
                items[rel] = ("link", os.readlink(path), st.st_mtime_ns)
            elif stat.S_ISREG(st.st_mode):
                with open(path, "rb") as handle:
                    digest = hashlib.sha256(handle.read()).hexdigest()
                items[rel] = (
                    "file",
                    stat.S_IMODE(st.st_mode),
                    st.st_mtime_ns,
                    st.st_size,
                    digest,
                )
            else:
                items[rel] = ("special", stat.S_IFMT(st.st_mode), st.st_mtime_ns)
    return items


# ---------------------------------------------------------------- parser
class ParserTest(unittest.TestCase):
    def test_build_parser_prog_and_defaults(self):
        parser = cli.build_parser()
        self.assertEqual(parser.prog, "audit-harness")
        args = parser.parse_args(["scan"])
        self.assertEqual(args.command, "scan")
        self.assertEqual(args.path, ".")
        self.assertIs(args.json, False)
        self.assertIs(args.include_user_dirs, False)

    def test_build_parser_flags_and_path(self):
        parser = cli.build_parser()
        args = parser.parse_args(["scan", "some/dir", "--json", "--include-user-dirs"])
        self.assertEqual(args.command, "scan")
        self.assertEqual(args.path, "some/dir")
        self.assertTrue(args.json)
        self.assertTrue(args.include_user_dirs)
        args = parser.parse_args(["scan", "--include-user-dirs", "--json", "x"])
        self.assertEqual(args.path, "x")
        self.assertTrue(args.json)
        self.assertTrue(args.include_user_dirs)

    def test_parser_error_raises_usage_error_not_exit_2(self):
        parser = cli.build_parser()
        with self.assertRaises(core.UsageError) as caught:
            parser.parse_args(["scan", "--definitely-not-a-flag"])
        self.assertEqual(int(caught.exception.exit_code), 3)
        with self.assertRaises(core.UsageError):
            parser.parse_args(["bogus-command"])
        with self.assertRaises(core.UsageError):
            parser.parse_args([])
        with self.assertRaises(core.UsageError) as direct:
            parser.error("synthetic failure")
        self.assertEqual(direct.exception.message, "synthetic failure")
        self.assertEqual(direct.exception.stage, "usage")


# ---------------------------------------------------------------- scan CLI
class CliScanTest(unittest.TestCase):
    maxDiff = None
    json_mode = False

    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="aharness-cli-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.trust_root = _make_trust_root(self.tmp)
        self.workdir = self.tmp / "work"
        self.workdir.mkdir()

    # -- helpers
    def run_cli(self, argv, *, trust_root=_UNSET):
        root = self.trust_root if trust_root is _UNSET else trust_root
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv), trust_root=None if root is None else str(root))
        return code, out.getvalue(), err.getvalue()

    def run_json(self, argv, *, trust_root=_UNSET):
        code, out, err = self.run_cli(list(argv) + ["--json"], trust_root=trust_root)
        doc = None
        if out.strip():
            doc = json.loads(out)
        return code, doc, out, err

    def assert_single_json_doc(self, out: str) -> dict:
        self.assertTrue(out.endswith("\n"), "JSON output must end with one newline")
        self.assertEqual(out.count("\n"), 1, f"expected exactly one JSON line, got {out!r}")
        doc = json.loads(out)
        self.assertIsInstance(doc, dict)
        return doc

    def expected_hashes(self) -> tuple[str, str]:
        ctx = trust.load_context(str(self.trust_root))
        return ctx.policy_hash, ctx.allowlist_hash

    # -- happy paths
    def test_scan_json_normal_clean(self):
        (self.workdir / "a.txt").write_text("hello\n", encoding="utf-8")
        sub = self.workdir / "sub"
        sub.mkdir()
        (sub / "b.txt").write_text("world!\n", encoding="utf-8")

        code, out, err = self.run_cli(["scan", str(self.workdir), "--json"])

        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        doc = self.assert_single_json_doc(out)

        self.assertEqual(set(doc.keys()), EXPECTED_DOC_KEYS)
        self.assertEqual(set(doc["summary"].keys()), EXPECTED_SUMMARY_KEYS)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["kind"], "scan-result")
        self.assertEqual(doc["mode"], "SCAN")
        self.assertEqual(doc["target"], str(self.workdir))
        self.assertEqual(doc["ruleset_version"], core.RULESET_VERSION)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["exit_code"], 0)
        self.assertIs(doc["complete"], True)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["errors"], [])
        self.assertEqual(doc["judge"], {"used": False})
        self.assertEqual(
            doc["coverage"],
            {
                "complete": True,
                "cve": "NOT_REQUESTED",
                "registry": "NOT_REQUESTED",
                "gaps": [],
            },
        )
        self.assertRegex(doc["run_id"], core.RUN_ID_RE)
        self.assertRegex(doc["started_at"], RFC3339_RE)
        self.assertRegex(doc["finished_at"], RFC3339_RE)
        self.assertLessEqual(doc["started_at"], doc["finished_at"])

        policy_hash, allowlist_hash = self.expected_hashes()
        self.assertEqual(doc["policy_hash"], policy_hash)
        self.assertEqual(doc["allowlist_hash"], allowlist_hash)

        summary = doc["summary"]
        self.assertEqual(summary["files_scanned"], 2)
        self.assertEqual(summary["bytes_scanned"], len("hello\n") + len("world!\n"))
        self.assertEqual(summary["findings"], 0)
        self.assertEqual(summary["hard"], 0)
        self.assertEqual(summary["gray"], 0)
        self.assertEqual(summary["excepted"], 0)
        self.assertEqual(summary["judge_allowed"], 0)
        self.assertEqual(summary["errors"], 0)
        self.assertEqual(summary["cache_hits"], 0)
        self.assertIsInstance(summary["duration_ms"], int)
        self.assertGreaterEqual(summary["duration_ms"], 0)

    def test_scan_text_normal(self):
        (self.workdir / "a.txt").write_text("0123456789", encoding="utf-8")
        code, out, err = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        lines = out.splitlines()
        self.assertEqual(len(lines), 1, out)
        self.assertEqual(
            lines[0],
            f"verdict=CLEAN exit=0 complete=true files=1 bytes=10 findings=0 "
            f"errors=0 target={self.workdir}",
        )
        self.assertTrue(out.endswith("\n"))

    def test_default_path_is_current_directory(self):
        (self.workdir / "only.txt").write_text("abc", encoding="utf-8")
        with contextlib.chdir(self.workdir):
            code, out, err = self.run_cli(["scan", "--json"])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        doc = self.assert_single_json_doc(out)
        self.assertEqual(doc["target"], ".")
        self.assertEqual(doc["summary"]["files_scanned"], 1)
        self.assertEqual(doc["summary"]["bytes_scanned"], 3)

    def test_single_file_target(self):
        target = self.workdir / "one.txt"
        target.write_text("only me\n", encoding="utf-8")
        code, doc, out, err = self.run_json(["scan", str(target)])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["target"], str(target))
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["summary"]["files_scanned"], 1)
        self.assertEqual(doc["summary"]["bytes_scanned"], len("only me\n"))

    def test_include_user_dirs_flag_is_accepted(self):
        (self.workdir / "a.txt").write_text("x", encoding="utf-8")
        code, doc, out, err = self.run_json(
            ["scan", str(self.workdir), "--include-user-dirs"]
        )
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["summary"]["files_scanned"], 1)

    def test_help_returns_zero_without_touching_trust_root(self):
        missing_root = self.tmp / "no-such-trust-root"
        for argv in (["-h"], ["--help"], ["scan", "-h"], ["scan", "--help"]):
            with self.subTest(argv=argv):
                code, out, err = self.run_cli(argv, trust_root=missing_root)
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertIn("usage: audit-harness", out)
                if argv[0] == "scan":
                    self.assertIn("usage: audit-harness scan", out)

    # -- error exits
    def test_missing_target_exit_4(self):
        missing = self.workdir / "nope"
        for argv in (["scan", str(missing)], ["scan", str(missing), "--json"]):
            with self.subTest(argv=argv):
                code, out, err = self.run_cli(argv)
                self.assertEqual(code, 4)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("audit-harness: "), err)
                self.assertIn("does not exist", err)
                self.assertNotIn("Traceback", err)
                self.assertEqual(len(err.splitlines()), 1)

    def test_invalid_arguments_exit_3(self):
        cases = [
            ["scan", "--definitely-not-a-flag"],
            ["scan", "--json=maybe", str(self.workdir)],
            ["scan", "one", "two"],
            ["frobnicate"],
            [],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                code, out, err = self.run_cli(argv)
                self.assertEqual(code, 3, f"{argv}: out={out!r} err={err!r}")
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("audit-harness: "), err)
                self.assertEqual(len(err.splitlines()), 1)
                self.assertNotIn("Traceback", err)

    def test_missing_trust_root_exit_3(self):
        missing_root = self.tmp / "no-such-trust-root"
        code, out, err = self.run_cli(
            ["scan", str(self.workdir)], trust_root=missing_root
        )
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: "), err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertNotIn("Traceback", err)

    def test_trust_root_wrong_mode_exit_3(self):
        other_root = self.tmp / "loose-root"
        other_root.mkdir()
        os.chmod(other_root, 0o755)
        code, out, err = self.run_cli(["scan", str(self.workdir)], trust_root=other_root)
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: "), err)

    def test_bad_policy_json_exit_3(self):
        path = self.trust_root / "policy.json"
        path.write_text("{not valid json", encoding="utf-8")
        os.chmod(path, 0o600)
        code, out, err = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: policy.json"), err)
        self.assertEqual(len(err.splitlines()), 1)

    def test_bad_policy_schema_exit_3(self):
        path = self.trust_root / "policy.json"
        path.write_text(json.dumps({"schema_version": 1}), encoding="utf-8")
        os.chmod(path, 0o600)
        code, out, err = self.run_cli(["scan", str(self.workdir), "--json"])
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: "), err)

    def test_policy_wrong_mode_exit_3(self):
        _write_policy(self.trust_root, mode=0o644)
        code, out, err = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code, 3)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: "), err)

    # -- hostile filesystem shapes
    def test_symlinks_and_fifo_are_not_followed_or_opened(self):
        outside = self.tmp / "outside"
        outside.mkdir()
        (outside / "secret.txt").write_text("SECRET-OUTSIDE-DATA\n", encoding="utf-8")
        (self.workdir / "real.txt").write_text("real\n", encoding="utf-8")
        os.symlink(outside, self.workdir / "linkdir")
        os.symlink(outside / "secret.txt", self.workdir / "linkfile.txt")
        os.symlink(self.workdir / "missing-target", self.workdir / "broken-link")
        os.mkfifo(self.workdir / "pipe.fifo")
        self.assertTrue(stat.S_ISFIFO(os.lstat(self.workdir / "pipe.fifo").st_mode))

        with _deadline(15, "symlink/FIFO scan"):
            code, out, err = self.run_cli(["scan", str(self.workdir), "--json"])

        # The broken symlink is a coverage gap: reported, complete=false, exit 4.
        self.assertEqual(code, 4, err)
        self.assertEqual(err, "")
        doc = self.assert_single_json_doc(out)
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 4)
        self.assertIs(doc["complete"], False)
        self.assertEqual(doc["coverage"]["complete"], False)
        self.assertIn("broken_symlink:broken-link", doc["coverage"]["gaps"])
        self.assertEqual(len(doc["errors"]), 1)
        self.assertEqual(doc["errors"][0]["code"], "coverage_gap")
        self.assertEqual(doc["errors"][0]["path"], "broken-link")
        self.assertEqual(doc["errors"][0]["stage"], "scan")
        # Only real.txt was read: the symlinked secret and the FIFO are absent.
        self.assertEqual(doc["summary"]["files_scanned"], 1)
        self.assertEqual(doc["summary"]["bytes_scanned"], len("real\n"))

        # Text mode agrees and never mentions the untrusted outside file.
        with _deadline(15, "symlink/FIFO text scan"):
            code, out, err = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code, 4, err)
        self.assertIn("verdict=ERROR exit=4 complete=false", out.splitlines()[0])
        self.assertIn("files=1 bytes=5", out.splitlines()[0])
        self.assertIn("code=coverage_gap", out)
        self.assertNotIn("secret", out)

    def test_healthy_symlinks_and_specials_are_policy_skips_not_gaps(self):
        # A healthy symlink and a FIFO are intentional policy skips: not gaps.
        (self.workdir / "real.txt").write_text("ok\n", encoding="utf-8")
        os.symlink(self.workdir / "real.txt", self.workdir / "alias.txt")
        os.symlink(self.workdir, self.workdir / "linkdir")
        os.mkfifo(self.workdir / "pipe.fifo")

        with _deadline(15, "healthy-symlink scan"):
            code, doc, out, err = self.run_json(["scan", str(self.workdir)])

        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["errors"], [])
        self.assertIs(doc["complete"], True)
        self.assertEqual(doc["coverage"]["gaps"], [])
        self.assertEqual(doc["summary"]["files_scanned"], 1)
        self.assertEqual(doc["summary"]["bytes_scanned"], 3)

    def test_broken_symlink_root_is_coverage_gap_exit_4(self):
        broken = self.workdir / "broken-root"
        os.symlink(self.workdir / "nowhere", broken)
        code, doc, out, err = self.run_json(["scan", str(broken)])
        self.assertEqual(code, 4, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertIs(doc["complete"], False)
        self.assertEqual(
            doc["coverage"]["gaps"], [f"broken_symlink:{broken.name}"]
        )
        self.assertEqual(len(doc["errors"]), 1)
        self.assertEqual(doc["errors"][0]["code"], "coverage_gap")
        self.assertEqual(doc["errors"][0]["path"], broken.name)
        self.assertEqual(doc["summary"]["files_scanned"], 0)

    def test_multiple_gaps_each_become_error_entries(self):
        sub = self.workdir / "sub"
        sub.mkdir()
        os.symlink(self.workdir / "missing-a", sub / "a-link")
        os.symlink(self.workdir / "missing-b", self.workdir / "b-link")
        (self.workdir / "ok.txt").write_text("ok", encoding="utf-8")

        code, doc, out, err = self.run_json(["scan", str(self.workdir)])

        self.assertEqual(code, 4, err)
        self.assertEqual(
            doc["coverage"]["gaps"],
            ["broken_symlink:b-link", "broken_symlink:sub/a-link"],
        )
        self.assertEqual(
            [e["path"] for e in doc["errors"]], ["b-link", "sub/a-link"]
        )
        self.assertTrue(all(e["code"] == "coverage_gap" for e in doc["errors"]))
        self.assertIs(doc["complete"], False)
        self.assertEqual(doc["summary"]["files_scanned"], 1)

    def test_target_directory_is_never_modified(self):
        (self.workdir / "a.txt").write_text("alpha\n", encoding="utf-8")
        (self.workdir / "b.bin").write_text("beta\n", encoding="utf-8")
        sub = self.workdir / "sub"
        sub.mkdir()
        (sub / "c.txt").write_text("gamma\n", encoding="utf-8")
        os.symlink(self.workdir / "a.txt", self.workdir / "alias.txt")
        os.mkfifo(self.workdir / "pipe.fifo")

        before = _snapshot(self.workdir)
        with _deadline(15, "unchanged-target scans"):
            code_json, doc, out, err = self.run_json(["scan", str(self.workdir)])
        self.assertEqual(code_json, 0, err)
        code_text, out_text, err_text = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code_text, 0, err_text)
        code_json2, doc2, out2, err2 = self.run_json(["scan", str(self.workdir)])
        self.assertEqual(code_json2, 0, err2)
        after = _snapshot(self.workdir)

        self.assertEqual(before, after, "scan must not create/modify/delete anything")
        self.assertEqual(doc["summary"]["files_scanned"], 3)
        self.assertEqual(doc["summary"]["bytes_scanned"], len("alpha\nbeta\ngamma\n"))
        self.assertEqual(doc2["summary"]["files_scanned"], 3)

    # -- partial results / limits
    @unittest.skipIf(os.geteuid() == 0, "root bypasses 0o000 file permissions")
    def test_unreadable_file_is_a_partial_error_exit_4(self):
        locked = self.workdir / "locked.txt"
        locked.write_text("hidden", encoding="utf-8")
        (self.workdir / "ok.txt").write_text("ok", encoding="utf-8")
        os.chmod(locked, 0o000)
        self.addCleanup(lambda: os.chmod(locked, 0o600))

        with _deadline(15, "unreadable scan"):
            code, doc, out, err = self.run_json(["scan", str(self.workdir)])

        self.assertEqual(code, 4, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 4)
        self.assertIs(doc["complete"], False)
        self.assertEqual(doc["coverage"]["complete"], False)
        self.assertEqual(len(doc["errors"]), 1)
        entry = doc["errors"][0]
        self.assertEqual(entry["stage"], "scan")
        self.assertEqual(entry["code"], "unreadable")
        self.assertEqual(entry["path"], "locked.txt")
        self.assertIn("permission denied", entry["message"])
        self.assertEqual(doc["summary"]["files_scanned"], 1)
        self.assertEqual(doc["summary"]["bytes_scanned"], 2)
        self.assertEqual(doc["summary"]["errors"], 1)

        # Text rendering shows the error line and the ERROR verdict.
        with _deadline(15, "unreadable text scan"):
            code, out, err = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code, 4)
        self.assertEqual(err, "")
        lines = out.splitlines()
        self.assertTrue(
            lines[0].startswith("verdict=ERROR exit=4 complete=false files=1 bytes=2"),
            lines[0],
        )
        self.assertEqual(len(lines), 2)
        self.assertIn("error stage=scan code=unreadable path=locked.txt", lines[1])

    def test_total_bytes_limit_stops_scan(self):
        _write_policy(
            self.trust_root, lambda doc: doc["scan"].update({"max_total_bytes": 10})
        )
        for name in ("a.txt", "b.txt", "c.txt"):
            (self.workdir / name).write_text("12345678", encoding="utf-8")

        code, doc, out, err = self.run_json(["scan", str(self.workdir)])

        self.assertEqual(code, 4, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 4)
        self.assertIs(doc["complete"], False)
        self.assertEqual(len(doc["errors"]), 1)
        self.assertEqual(doc["errors"][0]["code"], "total_bytes_exceeded")
        self.assertEqual(doc["errors"][0]["path"], "b.txt")
        # a.txt and b.txt were read (8 + 8 > 10); c.txt was never touched.
        self.assertEqual(doc["summary"]["files_scanned"], 2)
        self.assertEqual(doc["summary"]["bytes_scanned"], 16)
        # The custom policy identity is reflected in the report.
        ctx = trust.load_context(str(self.trust_root))
        self.assertEqual(doc["policy_hash"], ctx.policy_hash)
        self.assertNotEqual(doc["policy_hash"], core.canonical_hash(trust.DEFAULT_POLICY))

    def test_max_file_bytes_too_large_is_an_error_entry(self):
        _write_policy(
            self.trust_root, lambda doc: doc["scan"].update({"max_file_bytes": 4})
        )
        (self.workdir / "big.txt").write_text("12345", encoding="utf-8")
        (self.workdir / "ok.txt").write_text("12", encoding="utf-8")

        code, doc, out, err = self.run_json(["scan", str(self.workdir)])

        self.assertEqual(code, 4, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(len(doc["errors"]), 1)
        self.assertEqual(doc["errors"][0]["code"], "too_large")
        self.assertEqual(doc["errors"][0]["path"], "big.txt")
        # Scanning continued past the oversized file.
        self.assertEqual(doc["summary"]["files_scanned"], 1)
        self.assertEqual(doc["summary"]["bytes_scanned"], 2)

    # -- unsupported policy switches (V-02, V-05)
    def test_require_cve_true_is_refused_exit_3_without_scanning(self):
        # M4: require_cve=true is refused only when network.mode is OFF; online
        # modes attempt the lookup (failure exits 5, see tests/test_cli_online.py).
        (self.workdir / "a.txt").write_text("x", encoding="utf-8")
        for mutate in (
            lambda doc: doc["network"].update({"mode": "OFF", "require_cve": True}),
        ):
            with self.subTest():
                _write_policy(self.trust_root, mutate)
                with mock.patch.object(
                    cli, "discover", side_effect=AssertionError("scan must not start")
                ):
                    code, out, err = self.run_cli(["scan", str(self.workdir), "--json"])
                self.assertEqual(code, 3, f"out={out!r} err={err!r}")
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("audit-harness: "), err)
                self.assertEqual(len(err.splitlines()), 1)
                self.assertIn("require_cve=true", err)
                self.assertIn("OSV", err)
                self.assertIn("OFF", err)
                self.assertNotIn("Traceback", err)

    def test_require_cve_false_offline_mode_scans_not_requested(self):
        # M4: online modes are covered by tests/test_cli_online.py; the offline
        # path must keep reporting NOT_REQUESTED coverage.
        (self.workdir / "a.txt").write_text("ok", encoding="utf-8")
        _write_policy(
            self.trust_root,
            lambda doc: doc["network"].update({"mode": "OFF", "require_cve": False}),
        )
        code, doc, out, err = self.run_json(["scan", str(self.workdir)])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["coverage"]["cve"], "NOT_REQUESTED")
        self.assertEqual(doc["coverage"]["registry"], "NOT_REQUESTED")
        self.assertEqual(doc["judge"], {"used": False})

    def test_judge_enabled_true_without_endpoint_is_refused_exit_3_without_scanning(self):
        # M5: judge.enabled=true is wired, but it still needs judge.endpoint;
        # without one the scan is refused (exit 3, judge_no_endpoint).
        (self.workdir / "a.txt").write_text("x", encoding="utf-8")
        _write_policy(
            self.trust_root,
            lambda doc: doc["judge"].update({"enabled": True, "endpoint": None}),
        )
        with mock.patch.object(
            cli, "discover", side_effect=AssertionError("scan must not start")
        ):
            code, out, err = self.run_cli(["scan", str(self.workdir), "--json"])
        self.assertEqual(code, 3, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: "), err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("judge.enabled", err)
        self.assertIn("judge.endpoint", err)
        self.assertNotIn("Traceback", err)

    def test_judge_disabled_with_null_endpoint_scans(self):
        (self.workdir / "a.txt").write_text("ok", encoding="utf-8")
        _write_policy(
            self.trust_root,
            lambda doc: doc["judge"].update({"enabled": False, "endpoint": None}),
        )
        code, doc, out, err = self.run_json(["scan", str(self.workdir)])
        self.assertEqual(code, 0, err)
        self.assertEqual(doc["judge"], {"used": False})

    # -- install manifest verification on startup (V-03)
    def test_install_manifest_mismatch_exit_3(self):
        lib = self.trust_root / "lib"
        lib.mkdir(mode=0o700)
        mod = lib / "mod.py"
        mod.write_text("print('hi')\n", encoding="utf-8")
        os.chmod(mod, 0o600)
        manifest = self.trust_root / "install-manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "files": {"lib/mod.py": core.sha256_bytes(b"tampered")},
                }
            ),
            encoding="utf-8",
        )
        os.chmod(manifest, 0o600)

        code, out, err = self.run_cli(["scan", str(self.workdir)])

        self.assertEqual(code, 3, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: install-manifest.json"), err)
        self.assertIn("sha256 mismatch", err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertNotIn("Traceback", err)

    def test_install_manifest_missing_listed_file_exit_3(self):
        manifest = self.trust_root / "install-manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "files": {"lib/absent.py": core.sha256_bytes(b"x")},
                }
            ),
            encoding="utf-8",
        )
        os.chmod(manifest, 0o600)
        code, out, err = self.run_cli(["scan", str(self.workdir), "--json"])
        self.assertEqual(code, 3, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: install-manifest.json"), err)

    def test_install_manifest_valid_allows_scan(self):
        lib = self.trust_root / "lib"
        lib.mkdir(mode=0o700)
        mod = lib / "mod.py"
        mod.write_text("print('hi')\n", encoding="utf-8")
        os.chmod(mod, 0o600)
        manifest = self.trust_root / "install-manifest.json"
        manifest.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "files": {
                        "lib/mod.py": core.sha256_bytes(mod.read_bytes()),
                    },
                }
            ),
            encoding="utf-8",
        )
        os.chmod(manifest, 0o600)
        (self.workdir / "a.txt").write_text("ok", encoding="utf-8")

        code, doc, out, err = self.run_json(["scan", str(self.workdir)])

        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(doc["verdict"], "CLEAN")

    # -- invalid path strings (V-04): normalized to 3 / 4, never 7
    def test_nul_or_surrogate_trust_root_exit_3(self):
        for bad in ("\x00", "/tmp/bad\x00root", "bad\ud800root"):
            with self.subTest(bad=repr(bad)):
                code, out, err = self.run_cli(
                    ["scan", str(self.workdir)], trust_root=bad
                )
                self.assertEqual(code, 3, f"out={out!r} err={err!r}")
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("audit-harness: "), err)
                self.assertEqual(len(err.splitlines()), 1)
                self.assertNotIn("Traceback", err)
                self.assertNotIn("internal error", err)

    def test_nul_or_surrogate_target_exit_4(self):
        for bad in ("\x00", "bad\x00target", "bad\ud800target"):
            with self.subTest(bad=repr(bad)):
                code, out, err = self.run_cli(["scan", bad, "--json"])
                self.assertEqual(code, 4, f"out={out!r} err={err!r}")
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("audit-harness: "), err)
                self.assertEqual(len(err.splitlines()), 1)
                self.assertNotIn("Traceback", err)
                self.assertNotIn("internal error", err)

    # -- internal errors
    def test_build_parser_exception_is_internal_error_exit_7(self):
        with mock.patch.object(
            cli, "build_parser", side_effect=RuntimeError("parser boom\x1b[31m")
        ):
            code, out, err = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code, 7, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: internal error: "), err)
        self.assertIn("RuntimeError", err)
        self.assertNotIn("\x1b", err)
        self.assertIn("{U+001B}", err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertNotIn("Traceback", err)

    def test_parse_args_exception_is_internal_error_exit_7(self):
        class _ExplodingParser:
            def parse_args(self, argv=None):  # noqa: ANN001
                raise ValueError("parse boom\x07")

        with mock.patch.object(cli, "build_parser", return_value=_ExplodingParser()):
            code, out, err = self.run_cli(["scan", str(self.workdir)])
        self.assertEqual(code, 7, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: internal error: "), err)
        self.assertIn("ValueError", err)
        self.assertNotIn("\x07", err)
        self.assertIn("{U+0007}", err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertNotIn("Traceback", err)

    def test_help_systemexit_from_parser_is_still_clean(self):
        class _SystemExitParser:
            def __init__(self, code):
                self.code = code

            def parse_args(self, argv=None):  # noqa: ANN001
                raise SystemExit(self.code)

        for code_value, expected in ((0, 0), (None, 0), (2, 2), ("message", 3)):
            with self.subTest(code=code_value):
                with mock.patch.object(
                    cli,
                    "build_parser",
                    return_value=_SystemExitParser(code_value),
                ):
                    code, out, err = self.run_cli(["--help"])
                self.assertEqual(code, expected)
                self.assertEqual(err, "")

    def test_unexpected_exception_is_internal_error_exit_7(self):
        (self.workdir / "a.txt").write_text("x", encoding="utf-8")
        with mock.patch.object(
            report, "build_scan_result", side_effect=RuntimeError("boom\x1b[31m")
        ):
            code, out, err = self.run_cli(["scan", str(self.workdir)])

        self.assertEqual(code, 7)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: internal error: "), err)
        self.assertIn("RuntimeError", err)
        self.assertNotIn("\x1b", err, "raw ANSI must never reach stderr")
        self.assertIn("{U+001B}", err)
        self.assertNotIn("Traceback", err)

    def test_report_error_is_reported_with_its_exit_code(self):
        (self.workdir / "a.txt").write_text("x", encoding="utf-8")
        with mock.patch.object(
            report, "render_json", side_effect=core.ReportError("render exploded")
        ):
            code, out, err = self.run_cli(["scan", str(self.workdir), "--json"])

        self.assertEqual(code, 7)
        self.assertEqual(out, "")
        self.assertEqual(err, "audit-harness: render exploded\n")

    def test_guard_is_active_during_main_and_released_afterwards(self):
        (self.workdir / "a.txt").write_text("x", encoding="utf-8")
        seen: dict[str, object] = {}

        def probe(**kwargs):  # noqa: ANN003, ANN202
            try:
                subprocess.run(["/usr/bin/true"], check=False)
            except RuntimeError as exc:
                seen["blocked"] = "blocked by audit-harness runtime guard: subprocess.Popen" in str(exc)
                seen["error"] = repr(exc)
            except BaseException as exc:  # noqa: BLE001
                seen["unexpected"] = repr(exc)
            else:
                seen["blocked"] = False
            raise ValueError("probe")

        with mock.patch.object(report, "build_scan_result", side_effect=probe):
            code, out, err = self.run_cli(["scan", str(self.workdir)])

        self.assertTrue(cli._HOOK_INSTALLED, "audit hook must be registered by main()")
        self.assertEqual(code, 7)
        self.assertEqual(out, "")
        self.assertEqual(seen.get("blocked"), True, seen)
        self.assertNotIn("unexpected", seen)
        self.assertIn("internal error: ValueError: probe", err)

        # After main() returned, the embedding process is usable again.
        result = subprocess.run(
            [sys.executable, "-B", "-c", "pass"], capture_output=True, text=True, timeout=60
        )
        self.assertEqual(result.returncode, 0, result.stderr)


# ---------------------------------------------------------------- runtime guards
@unittest.skipIf(sys.platform == "win32", "POSIX audit events")
class GuardSubprocessTest(unittest.TestCase):
    maxDiff = None

    def _run_script(self, script: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", "-c", script],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def _guarded_script(self, prelude: str, call: str) -> str:
        return (
            f"{prelude}; from aharness.cli import install_runtime_guards as g; "
            f"g(); {call}"
        )

    def test_subprocess_run_is_blocked(self):
        script = (
            "from aharness.cli import install_runtime_guards as g; g(); "
            "import subprocess; subprocess.run(['/usr/bin/true'])"
        )
        result = self._run_script(script)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("RuntimeError", result.stderr)
        self.assertIn(
            "blocked by audit-harness runtime guard: subprocess.Popen", result.stderr
        )
        # (the guard's own source line also appears in the traceback context)
        self.assertEqual(
            result.stderr.count(
                "RuntimeError: blocked by audit-harness runtime guard: subprocess.Popen"
            ),
            1,
            result.stderr,
        )

    def test_other_process_creation_events_are_blocked(self):
        # (event, prelude, call, accepted events) — os.spawnv() on this host
        # reaches fork()/posix_spawn internally, so either event is a valid block.
        cases = [
            ("os.system", "import os", "os.system('/usr/bin/true')", ("os.system",)),
            (
                "os.exec",
                "import os",
                "os.execv('/usr/bin/true', ['true'])",
                ("os.exec",),
            ),
            (
                "os.spawn",
                "import os",
                "os.spawnv(os.P_NOWAIT, '/usr/bin/true', ['/usr/bin/true'])",
                ("os.spawn", "os.fork", "os.posix_spawn"),
            ),
            (
                "os.posix_spawn",
                "import os",
                "os.posix_spawn('/usr/bin/true', ['/usr/bin/true'], {})",
                ("os.posix_spawn",),
            ),
            ("os.fork", "import os", "os.fork()", ("os.fork",)),
        ]
        if hasattr(os, "forkpty"):
            cases.append(("os.forkpty", "import os", "os.forkpty()", ("os.forkpty",)))
        for event, prelude, call, accepted in cases:
            with self.subTest(event=event):
                result = self._run_script(self._guarded_script(prelude, call))
                self.assertNotEqual(result.returncode, 0)
                blocked_lines = re.findall(
                    r"RuntimeError: blocked by audit-harness runtime guard: (\S+)",
                    result.stderr,
                )
                self.assertTrue(blocked_lines, result.stderr)
                self.assertTrue(
                    any(line in accepted for line in blocked_lines),
                    f"expected one of {accepted}, got {blocked_lines}",
                )

    def test_ctypes_dlopen_is_blocked(self):
        result = self._run_script(
            self._guarded_script("import ctypes", "ctypes.CDLL(None)")
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "blocked by audit-harness runtime guard: ctypes.dlopen", result.stderr
        )

    def test_install_is_idempotent_single_hook(self):
        script = (
            "import sys\n"
            "calls = []\n"
            "orig = sys.addaudithook\n"
            "def counting(hook):\n"
            "    calls.append(hook)\n"
            "    return orig(hook)\n"
            "sys.addaudithook = counting\n"
            "from aharness.cli import install_runtime_guards as g\n"
            "g(); g(); g(allow_unix_socket=True)\n"
            "print('hook-count', len(calls))\n"
            "try:\n"
            "    import subprocess; subprocess.run(['/usr/bin/true'])\n"
            "except RuntimeError as exc:\n"
            "    print('blocked', str(exc))\n"
            "else:\n"
            "    raise SystemExit(9)\n"
        )
        result = self._run_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("hook-count 1", result.stdout)
        self.assertIn("blocked by audit-harness runtime guard: subprocess.Popen", result.stdout)

    def test_af_inet_and_inet6_sockets_are_blocked(self):
        for family in ("AF_INET", "AF_INET6"):
            with self.subTest(family=family):
                script = self._guarded_script(
                    "import socket",
                    f"socket.socket(socket.{family}, socket.SOCK_STREAM)",
                )
                result = self._run_script(script)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("PermissionError", result.stderr)
                self.assertIn("blocked by audit-harness runtime guard", result.stderr)

    def test_af_unix_socket_is_allowed(self):
        script = (
            "import socket; from aharness.cli import install_runtime_guards as g; g(); "
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.close(); "
            "print('af-unix-ok')"
        )
        result = self._run_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "af-unix-ok")

    def test_af_unix_socketpair_is_allowed(self):
        script = (
            "import socket; from aharness.cli import install_runtime_guards as g; g(); "
            "a, b = socket.socketpair(); a.close(); b.close(); print('pair-ok')"
        )
        result = self._run_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "pair-ok")

    def test_af_unix_is_blocked_when_not_allowed(self):
        script = (
            "import socket; from aharness.cli import install_runtime_guards as g; "
            "g(allow_unix_socket=False); "
            "socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)"
        )
        result = self._run_script(script)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("PermissionError", result.stderr)
        self.assertIn("blocked by audit-harness runtime guard", result.stderr)

    def test_allow_inet_sockets_scope_permits_only_allowed_hosts_on_443(self):
        script = r'''
import socket, sys
from aharness.cli import install_runtime_guards, allow_inet_sockets
install_runtime_guards()

def expect_blocked(fn, label):
    try:
        fn()
    except PermissionError:
        return
    raise SystemExit("not blocked: " + label)

# Outside the scope AF_INET/AF_INET6 remain blocked.
expect_blocked(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM), "AF_INET outside")
expect_blocked(lambda: socket.socket(socket.AF_INET6, socket.SOCK_STREAM), "AF_INET6 outside")

original_getaddrinfo = socket.getaddrinfo
with allow_inet_sockets():
    s4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s4.close()
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM); s6.close()
    # Allowed host + 443 passes; everything else is refused.
    sys.audit("socket.connect", None, ("api.osv.dev", 443))
    sys.audit("socket.connect", None, ("pypi.org", 443))
    sys.audit("socket.connect", None, ("registry.npmjs.org", 443))
    expect_blocked(lambda: sys.audit("socket.connect", None, ("evil.example", 443)), "evil host")
    expect_blocked(lambda: sys.audit("socket.connect", None, ("api.osv.dev", 80)), "non-443")
    expect_blocked(lambda: sys.audit("socket.connect", None, ("127.0.0.1", 443)), "raw IP")
    sys.audit("socket.getaddrinfo", "api.osv.dev", 443, 0, 1, 0)
    expect_blocked(lambda: sys.audit("socket.getaddrinfo", "evil.example", 443, 0, 1, 0), "evil getaddrinfo")
    expect_blocked(lambda: sys.audit("socket.getaddrinfo", "api.osv.dev", 80, 0, 1, 0), "getaddrinfo non-443")

# Leaving the scope restores getaddrinfo and blocks sockets again.
assert socket.getaddrinfo is original_getaddrinfo, "getaddrinfo not restored after scope"
expect_blocked(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM), "AF_INET after scope")

# Resolved-IP path: an IP returned by getaddrinfo for an allowed host is
# accepted on port 443 (this is what urllib/http.client actually connects to),
# while another IP is refused.
real = socket.getaddrinfo
fake = lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.7", port))]
socket.getaddrinfo = fake
with allow_inet_sockets():
    socket.getaddrinfo("api.osv.dev", 443)
    sys.audit("socket.connect", None, ("203.0.113.7", 443))
    expect_blocked(lambda: sys.audit("socket.connect", None, ("203.0.113.8", 443)), "other resolved IP")
    expect_blocked(lambda: socket.getaddrinfo("evil.example", 443), "evil via wrapper")
    expect_blocked(lambda: socket.getaddrinfo("api.osv.dev", 80), "port 80 via wrapper")
assert socket.getaddrinfo is fake, "getaddrinfo not restored to previous value"
socket.getaddrinfo = real

# Custom host allowlist is honoured.
with allow_inet_sockets(frozenset({"custom.example"})):
    sys.audit("socket.connect", None, ("custom.example", 443))
    expect_blocked(lambda: sys.audit("socket.connect", None, ("api.osv.dev", 443)), "default host not in custom scope")
    expect_blocked(lambda: sys.audit("socket.connect", None, ("custom.example", 80)), "custom port 80")
expect_blocked(lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM), "AF_INET after custom scope")
assert socket.getaddrinfo is original_getaddrinfo
print("inet-scope-ok")
'''
        result = self._run_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "inet-scope-ok")

    def test_default_fetcher_creates_socket_under_guard_in_allow_scope(self):
        script = r'''
import json, socket
from unittest import mock
from aharness import online
from aharness.cli import install_runtime_guards, allow_inet_sockets

install_runtime_guards()

class FakeStream:
    def __init__(self, raw):
        self._raw = raw
        self.headers = {"content-type": "application/json"}
        self.status = 200
    def getcode(self):
        return 200
    def read(self, n=-1):
        data, self._raw = self._raw, b""
        return data
    def __enter__(self):
        return self
    def __exit__(self, exc_type, exc, tb):
        return False

class FakeOpener:
    def open(self, req, timeout=None):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.close()
        return FakeStream(json.dumps({"ok": True}).encode())

with mock.patch.object(online.urllib.request, "build_opener", lambda *h: FakeOpener()):
    # Outside the scope the default fetcher hits the guard.
    try:
        online._urllib_fetch(
            "GET", "https://api.osv.dev/v1/vulns/X",
            body=None, headers={}, timeout=1.0, max_bytes=100,
            allow_redirects=False, redirect_same_host_only=False,
        )
    except online.core.OnlineError:
        pass
    else:
        raise SystemExit("default fetcher unexpectedly bypassed the guard")

    with allow_inet_sockets():
        status, headers, raw = online._urllib_fetch(
            "GET", "https://api.osv.dev/v1/vulns/X",
            body=None, headers={}, timeout=1.0, max_bytes=100,
            allow_redirects=False, redirect_same_host_only=False,
        )
assert status == 200 and raw == b'{"ok": true}'
print("fetcher-scope-ok")
'''
        result = self._run_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "fetcher-scope-ok")


# ---------------------------------------------------------------- __main__.py
class ModuleEntryTest(unittest.TestCase):
    maxDiff = None

    def _run_module(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-B", "-m", "aharness", *args],
            cwd=str(PROJECT_ROOT),
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_module_help_exits_zero_without_trust_root(self):
        result = self._run_module("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("usage: audit-harness", result.stdout)
        self.assertEqual(result.stderr, "")

    def test_module_usage_error_exits_3_without_trust_root(self):
        for args in (("scan", "--bogus"), ()):
            with self.subTest(args=args):
                result = self._run_module(*args)
                self.assertEqual(result.returncode, 3, result.stderr)
                self.assertEqual(result.stdout, "")
                self.assertTrue(
                    result.stderr.startswith("audit-harness: "), result.stderr
                )
                self.assertNotIn("Traceback", result.stderr)


if __name__ == "__main__":
    unittest.main()
