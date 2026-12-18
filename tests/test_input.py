"""Tests for aharness.input (M1, owner W-I)."""
from __future__ import annotations

import errno
import os
import stat
import tempfile
import types
import unicodedata
import unittest
from unittest import mock

from aharness import core
from aharness import input as ain

PROV = core.Provenance.REPO_CODE.value


class _TempCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def p(self, *parts: str) -> str:
        return os.path.join(self.root, *parts)

    def write(self, rel: str, data: bytes = b"hello\n") -> str:
        full = self.p(rel)
        parent = os.path.dirname(full)
        if parent and not os.path.isdir(parent):
            os.makedirs(parent, exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(data)
        return full


class TestConstantsAndHelpers(_TempCase):
    def test_skip_dir_names_exact(self) -> None:
        expected = frozenset(
            {
                ".git", "node_modules", "__pycache__", "venv", ".venv",
                "site-packages", ".mypy_cache", ".pytest_cache", ".ruff_cache",
                "dist", "build", "installs", "packages", "prefix", "vendor",
            }
        )
        self.assertEqual(ain.SKIP_DIR_NAMES, expected)

    def test_skip_file_suffixes_exact(self) -> None:
        expected = frozenset(
            {
                ".pyc", ".pyo", ".so", ".dylib", ".dll", ".o", ".a", ".class",
                ".jar", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
                ".pdf", ".zip", ".gz", ".bz2", ".xz", ".tar", ".7z", ".mp3",
                ".mp4", ".mov", ".wav", ".sqlite", ".sqlite3", ".db",
                ".db-wal", ".db-shm", ".sock", ".clip",
            }
        )
        self.assertEqual(ain.SKIP_FILE_SUFFIXES, expected)

    def test_normalize_display_path_nfc(self) -> None:
        composed = "café/한글.txt"
        decomposed = unicodedata.normalize("NFD", composed)
        self.assertNotEqual(composed, decomposed)
        self.assertEqual(ain.normalize_display_path(decomposed), composed)
        self.assertEqual(ain.normalize_display_path(composed), composed)
        # Surrogate-escaped names must not raise.
        self.assertEqual(ain.normalize_display_path("bad\udcff.txt"), "bad\udcff.txt")


class TestDiscoverBasics(_TempCase):
    def test_nested_sorted_nfc(self) -> None:
        self.write("b.txt")
        self.write("a.txt")
        self.write("sub/c.txt")
        self.write("sub/deep/d.txt")
        self.write("sub/deep/e\u0301.txt")

        d = ain.discover(self.root, provenance=PROV)

        self.assertIsInstance(d, ain.Discovery)
        displays = [e.display_path for e in d.entries]
        self.assertEqual(
            displays,
            ["a.txt", "b.txt", "sub/c.txt", "sub/deep/d.txt", "sub/deep/é.txt"],
        )
        self.assertEqual(displays, sorted(displays))
        for entry in d.entries:
            self.assertTrue(os.path.isabs(entry.path), entry.path)
            self.assertTrue(os.path.isfile(entry.path), entry.path)
            self.assertEqual(entry.provenance, PROV)
            self.assertEqual(entry.root, str(self.root))
        by_display = {e.display_path: e for e in d.entries}
        self.assertEqual(by_display["sub/deep/é.txt"].path, self.p("sub", "deep", "e\u0301.txt"))
        self.assertEqual(d.dirs_visited, 3)
        self.assertEqual(d.files_seen, 5)
        self.assertEqual(d.skipped, 0)
        self.assertEqual(d.symlinks_skipped, 0)
        self.assertEqual(d.special_skipped, 0)
        self.assertEqual(d.case_aliases, [])
        self.assertEqual(d.gaps, [])

    def test_root_is_single_file(self) -> None:
        target = self.write("only.txt", b"data\n")
        d = ain.discover(target, provenance=PROV)
        self.assertEqual(len(d.entries), 1)
        entry = d.entries[0]
        self.assertEqual(entry.display_path, "only.txt")
        self.assertEqual(entry.path, os.path.abspath(target))
        self.assertEqual(entry.root, target)
        self.assertEqual(entry.provenance, PROV)
        self.assertEqual(d.files_seen, 1)
        self.assertEqual(d.dirs_visited, 0)

    def test_root_missing_raises_scan_error(self) -> None:
        missing = self.p("does-not-exist")
        with self.assertRaises(core.ScanError) as cm:
            ain.discover(missing, provenance=PROV)
        self.assertEqual(cm.exception.code, "missing")

    def test_invalid_root_path_is_scan_error_not_internal(self) -> None:
        for bad in ("\x00", "bad\x00path", "bad\ud800path", "/tmp/\ud800/x"):
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(core.ScanError) as cm:
                    ain.discover(bad, provenance=PROV)
                self.assertIsInstance(cm.exception, core.HarnessError)
                self.assertEqual(cm.exception.code, "invalid_path")
                self.assertEqual(cm.exception.exit_code, core.ExitCode.SCAN_OR_COVERAGE)
                self.assertNotIsInstance(cm.exception, (ValueError, UnicodeError))

    def test_surrogate_escaped_filename_is_handled(self) -> None:
        # APFS rejects non-UTF-8 names on create, so simulate one via a fake
        # scandir entry carrying the os.fsdecode() surrogate-escaped spelling.
        placeholder = self.write("placeholder.txt", b"x\n")
        placeholder_st = os.stat(placeholder)
        root_abs = os.path.abspath(self.root)
        real_scandir = os.scandir

        def fake_scandir(path):
            if os.path.abspath(os.fsdecode(path)) == root_abs:
                return _FakeScandir(
                    [_FakeEntry("bad\udcff.txt", placeholder_st)]
                )
            return real_scandir(path)

        with mock.patch.object(ain.os, "scandir", new=fake_scandir):
            d = ain.discover(self.root, provenance=PROV)
        self.assertEqual([e.display_path for e in d.entries], ["bad\udcff.txt"])
        self.assertEqual(
            d.entries[0].path, os.path.join(root_abs, "bad\udcff.txt")
        )


class TestDiscoverSymlinksSpecialsSkips(_TempCase):
    def test_symlink_file_dir_and_cycle_not_followed(self) -> None:
        real = self.write("real.txt", b"real\n")
        self.write("realdir/in.txt", b"in\n")
        os.symlink(real, self.p("link.txt"))
        os.symlink(self.p("realdir"), self.p("linkdir"))
        os.symlink(self.root, self.p("cycle"))
        os.symlink(self.p("realdir", "loop"), self.p("realdir", "loop"))
        os.symlink(self.p("missing-target"), self.p("broken"))

        d = ain.discover(self.root, provenance=PROV)

        displays = [e.display_path for e in d.entries]
        self.assertEqual(displays, ["real.txt", "realdir/in.txt"])
        self.assertEqual(d.symlinks_skipped, 5)
        self.assertEqual(
            d.gaps, ["broken_symlink:broken", "broken_symlink:realdir/loop"]
        )
        self.assertFalse(any(e.display_path.startswith("linkdir") for e in d.entries))
        self.assertFalse(any(e.display_path == "cycle" for e in d.entries))

    def test_root_symlink_not_followed(self) -> None:
        real = self.write("real.txt", b"x\n")
        link = self.p("rootlink")
        os.symlink(real, link)
        d = ain.discover(link, provenance=PROV)
        self.assertEqual(d.entries, [])
        self.assertEqual(d.symlinks_skipped, 1)

        broken = self.p("brokenroot")
        os.symlink(self.p("nope"), broken)
        d2 = ain.discover(broken, provenance=PROV)
        self.assertEqual(d2.entries, [])
        self.assertEqual(d2.symlinks_skipped, 1)
        self.assertEqual(d2.gaps, ["broken_symlink:brokenroot"])

    def test_fifo_not_opened_and_counted(self) -> None:
        fifo = self.p("pipe")
        os.mkfifo(fifo)
        self.write("normal.txt")

        d = ain.discover(self.root, provenance=PROV)

        self.assertEqual([e.display_path for e in d.entries], ["normal.txt"])
        self.assertEqual(d.special_skipped, 1)
        self.assertEqual(d.files_seen, 1)

        # Root itself being a FIFO is also special, never opened.
        d_root = ain.discover(fifo, provenance=PROV)
        self.assertEqual(d_root.entries, [])
        self.assertEqual(d_root.special_skipped, 1)

    def test_skip_dir_names(self) -> None:
        for name in sorted(ain.SKIP_DIR_NAMES):
            os.makedirs(self.p(name))
            self.write(os.path.join(name, "inside.txt"))

        d = ain.discover(self.root, provenance=PROV)

        self.assertEqual(d.entries, [])
        self.assertEqual(d.skipped, len(ain.SKIP_DIR_NAMES))
        self.assertEqual(d.dirs_visited, 1)

    def test_vendor_dir_skipped(self) -> None:
        self.write("app.py")
        self.write("vendor/lib/thing.py", b"x = 1\n")
        self.write("sub/vendor/nested.txt", b"data\n")

        d = ain.discover(self.root, provenance=PROV)

        self.assertEqual([e.display_path for e in d.entries], ["app.py"])
        self.assertEqual(d.skipped, 2)
        self.assertIn("vendor", ain.SKIP_DIR_NAMES)

    def test_skip_file_suffixes_and_sqlite_sidecars(self) -> None:
        for idx, suffix in enumerate(sorted(ain.SKIP_FILE_SUFFIXES)):
            self.write(f"skip{idx}{suffix}", b"x")
        self.write("keep.py")
        self.write("keep.txt")
        self.write(".env")
        # Sidecars for arbitrary sqlite/db names beyond the literal suffix set.
        self.write("store.sqlite-wal", b"x")
        self.write("store.sqlite-shm", b"x")

        d = ain.discover(self.root, provenance=PROV)

        self.assertEqual(
            [e.display_path for e in d.entries], [".env", "keep.py", "keep.txt"]
        )
        self.assertEqual(d.skipped, len(ain.SKIP_FILE_SUFFIXES) + 2)
        self.assertEqual(d.files_seen, len(ain.SKIP_FILE_SUFFIXES) + 5)

    def test_max_depth(self) -> None:
        self.write("top.txt")
        self.write("d1/f2.txt")
        self.write("d1/d2/f3.txt")
        self.write("d1/d2/d3/f4.txt")

        d2 = ain.discover(self.root, provenance=PROV, max_depth=2)
        self.assertEqual([e.display_path for e in d2.entries], ["d1/f2.txt", "top.txt"])
        self.assertEqual(d2.skipped, 2)
        self.assertEqual(d2.gaps, [])

        d1 = ain.discover(self.root, provenance=PROV, max_depth=1)
        self.assertEqual([e.display_path for e in d1.entries], ["top.txt"])

        d3 = ain.discover(self.root, provenance=PROV, max_depth=3)
        self.assertEqual(
            [e.display_path for e in d3.entries],
            ["d1/d2/f3.txt", "d1/f2.txt", "top.txt"],
        )

        d4 = ain.discover(self.root, provenance=PROV, max_depth=4)
        self.assertEqual(len(d4.entries), 4)


class _FakeEntry:
    def __init__(self, name: str, st: os.stat_result) -> None:
        self.name = name
        self._st = st

    def is_symlink(self) -> bool:
        return False

    def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
        return self._st


class _FailingStatEntry:
    def __init__(self, name: str) -> None:
        self.name = name

    def is_symlink(self) -> bool:
        return False

    def stat(self, *, follow_symlinks: bool = True):
        raise PermissionError(errno.EACCES, "Permission denied", self.name)


class _FakeScandir:
    def __init__(self, items) -> None:
        self._items = list(items)

    def __enter__(self):
        return iter(self._items)

    def __exit__(self, *exc) -> bool:
        return False


class TestDiscoverErrorsAndAliases(_TempCase):
    def test_unreadable_subdir_raises_scan_error(self) -> None:
        self.write("sub/hidden.txt")
        self.write("good.txt")
        blocked = os.path.abspath(self.p("sub"))
        real_scandir = os.scandir

        def fake_scandir(path):
            if os.path.abspath(os.fsdecode(path)) == blocked:
                raise PermissionError(errno.EACCES, "Permission denied", path)
            return real_scandir(path)

        with mock.patch.object(ain.os, "scandir", new=fake_scandir):
            with self.assertRaises(core.ScanError) as cm:
                ain.discover(self.root, provenance=PROV)
        self.assertEqual(cm.exception.code, "unreadable_dir")
        self.assertEqual(cm.exception.path, "sub")

    def test_unreadable_root_dir_raises_scan_error(self) -> None:
        self.write("x.txt")
        root_abs = os.path.abspath(self.root)

        def fake_scandir(path):
            raise PermissionError(errno.EACCES, "Permission denied", path)

        self.assertEqual(os.path.abspath(self.root), root_abs)
        with mock.patch.object(ain.os, "scandir", new=fake_scandir):
            with self.assertRaises(core.ScanError) as cm:
                ain.discover(self.root, provenance=PROV)
        self.assertEqual(cm.exception.code, "unreadable_dir")
        self.assertEqual(cm.exception.path, ".")

    def test_stat_permission_error_in_scandir_raises_scan_error(self) -> None:
        def fake_scandir(path):
            return _FakeScandir([_FailingStatEntry("bad")])

        with mock.patch.object(ain.os, "scandir", new=fake_scandir):
            with self.assertRaises(core.ScanError) as cm:
                ain.discover(self.root, provenance=PROV)
        self.assertEqual(cm.exception.code, "unreadable_dir")
        self.assertEqual(cm.exception.path, "bad")

    def test_duplicate_directory_inode_alias(self) -> None:
        self.write("alpha/a.txt")
        alpha_stat = os.lstat(self.p("alpha"))
        root_abs = os.path.abspath(self.root)
        real_scandir = os.scandir

        def fake_scandir(path):
            if os.path.abspath(os.fsdecode(path)) == root_abs:
                with real_scandir(path) as it:
                    items = list(it)
                items.append(_FakeEntry("beta", alpha_stat))
                return _FakeScandir(items)
            return real_scandir(path)

        with mock.patch.object(ain.os, "scandir", new=fake_scandir):
            d = ain.discover(self.root, provenance=PROV)

        self.assertEqual([e.display_path for e in d.entries], ["alpha/a.txt"])
        self.assertEqual(d.case_aliases, ["beta == alpha"])
        self.assertEqual(d.skipped, 1)


class TestReadBlob(_TempCase):
    def _entry(self, path: str, display: str | None = None) -> core.Entry:
        return core.Entry(
            path=os.path.abspath(path),
            display_path=display if display is not None else os.path.basename(path),
            provenance=PROV,
            root=self.root,
        )

    def test_normal_read(self) -> None:
        data = b"line1\nline2\nline3"
        path = self.write("f.txt", data)
        blob = ain.read_blob(self._entry(path, "f.txt"))

        self.assertIsInstance(blob, core.Blob)
        self.assertEqual(blob.path, os.path.abspath(path))
        self.assertEqual(blob.display_path, "f.txt")
        self.assertEqual(blob.raw, data)
        self.assertEqual(blob.content_hash, core.sha256_bytes(data))
        self.assertEqual(blob.line_starts, [0, 6, 12])
        self.assertEqual(blob.provenance, PROV)
        self.assertEqual(blob.size, len(data))
        self.assertEqual(blob.line_of(0), 1)
        self.assertEqual(blob.line_of(6), 2)
        self.assertEqual(blob.line_of(12), 3)

    def test_empty_file(self) -> None:
        path = self.write("empty.txt", b"")
        blob = ain.read_blob(self._entry(path))
        self.assertEqual(blob.raw, b"")
        self.assertEqual(blob.line_starts, [0])
        self.assertEqual(blob.content_hash, core.sha256_bytes(b""))

    def test_exact_limit_ok_and_too_large(self) -> None:
        path = self.write("exact.txt", b"1234")
        blob = ain.read_blob(self._entry(path), max_file_bytes=4)
        self.assertEqual(blob.raw, b"1234")

        big = self.write("big.txt", b"12345")
        with self.assertRaises(core.ScanError) as cm:
            ain.read_blob(self._entry(big), max_file_bytes=4)
        self.assertEqual(cm.exception.code, "too_large")

        giant = self.write("giant.txt", b"x" * 200000)
        with self.assertRaises(core.ScanError) as cm2:
            ain.read_blob(self._entry(giant), max_file_bytes=1024)
        self.assertEqual(cm2.exception.code, "too_large")

    def test_symlink_rejected(self) -> None:
        real = self.write("real.txt", b"secret\n")
        link = self.p("link.txt")
        os.symlink(real, link)
        with self.assertRaises(core.ScanError) as cm:
            ain.read_blob(self._entry(link, "link.txt"))
        self.assertEqual(cm.exception.code, "symlink")

    def test_non_regular_fifo_rejected_without_blocking(self) -> None:
        fifo = self.p("pipe")
        os.mkfifo(fifo)
        with self.assertRaises(core.ScanError) as cm:
            ain.read_blob(self._entry(fifo, "pipe"))
        self.assertEqual(cm.exception.code, "not_regular")

        # A directory also opens read-only but is not a regular file.
        os.mkdir(self.p("adir"))
        with self.assertRaises(core.ScanError) as cm2:
            ain.read_blob(self._entry(self.p("adir"), "adir"))
        self.assertEqual(cm2.exception.code, "not_regular")

    def test_missing_file(self) -> None:
        with self.assertRaises(core.ScanError) as cm:
            ain.read_blob(self._entry(self.p("nope.txt"), "nope.txt"))
        self.assertEqual(cm.exception.code, "missing")

    def test_invalid_path_in_entry_is_scan_error(self) -> None:
        for bad in ("bad\x00name", "bad\ud800name"):
            with self.subTest(bad=repr(bad)):
                entry = core.Entry(
                    path="/tmp/" + bad,
                    display_path=bad,
                    provenance=PROV,
                    root=self.root,
                )
                with self.assertRaises(core.ScanError) as cm:
                    ain.read_blob(entry)
                self.assertEqual(cm.exception.code, "invalid_path")
                self.assertEqual(cm.exception.exit_code, core.ExitCode.SCAN_OR_COVERAGE)
                self.assertNotIsInstance(cm.exception, (ValueError, UnicodeError))

    def test_unreadable_file(self) -> None:
        path = self.write("locked.txt", b"data\n")
        os.chmod(path, 0o000)
        try:
            with self.assertRaises(core.ScanError) as cm:
                ain.read_blob(self._entry(path, "locked.txt"))
            self.assertEqual(cm.exception.code, "unreadable")
        finally:
            os.chmod(path, 0o644)

    def test_toctou_detected(self) -> None:
        path = self.write("change.txt", b"original\n")
        real_fstat = os.fstat
        calls = {"n": 0}

        def fake_fstat(fd):
            calls["n"] += 1
            st = real_fstat(fd)
            if calls["n"] == 1:
                return st
            return types.SimpleNamespace(
                st_dev=st.st_dev,
                st_ino=st.st_ino,
                st_size=st.st_size,
                st_mtime_ns=st.st_mtime_ns + 1,
            )

        with mock.patch.object(ain.os, "fstat", new=fake_fstat):
            with self.assertRaises(core.ScanError) as cm:
                ain.read_blob(self._entry(path, "change.txt"))
        self.assertEqual(cm.exception.code, "toctou")
        self.assertEqual(calls["n"], 2)

    def test_toctou_size_change_detected(self) -> None:
        path = self.write("grow.txt", b"data\n")
        real_fstat = os.fstat
        calls = {"n": 0}

        def fake_fstat(fd):
            calls["n"] += 1
            st = real_fstat(fd)
            if calls["n"] == 1:
                return st
            return types.SimpleNamespace(
                st_dev=st.st_dev,
                st_ino=st.st_ino,
                st_size=st.st_size + 1,
                st_mtime_ns=st.st_mtime_ns,
            )

        with mock.patch.object(ain.os, "fstat", new=fake_fstat):
            with self.assertRaises(core.ScanError) as cm:
                ain.read_blob(self._entry(path))
        self.assertEqual(cm.exception.code, "toctou")


class TestLineIndex(unittest.TestCase):
    def test_build_line_index_cases(self) -> None:
        cases = [
            (b"", [0]),
            (b"a", [0]),
            (b"a\n", [0]),
            (b"a\nb", [0, 2]),
            (b"a\nb\n", [0, 2]),
            (b"\n", [0]),
            (b"\n\n", [0, 1]),
            (b"a\n\nb\nc\n", [0, 2, 3, 5]),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(ain.build_line_index(raw), expected)

    def test_blob_line_of(self) -> None:
        raw = b"a\nbb\nccc"
        blob = core.Blob(
            path="p",
            display_path="p",
            raw=raw,
            content_hash=core.sha256_bytes(raw),
            line_starts=ain.build_line_index(raw),
            provenance=PROV,
        )
        self.assertEqual(ain.build_line_index(raw), [0, 2, 5])
        self.assertEqual(blob.line_of(0), 1)
        self.assertEqual(blob.line_of(1), 1)
        self.assertEqual(blob.line_of(2), 2)
        self.assertEqual(blob.line_of(4), 2)
        self.assertEqual(blob.line_of(5), 3)
        self.assertEqual(blob.line_of(len(raw) - 1), 3)


class TestRedactAndEscape(unittest.TestCase):
    def test_redact_each_pattern(self) -> None:
        samples = [
            "ghp_" + "A" * 36,
            "gho_" + "b" * 20,
            "ghu_" + "C1" * 11,
            "ghs_" + "d" * 24,
            "ghr_" + "E" * 30,
            "github_pat_" + "A1_" * 10,
            "AKIA" + "ABCDEFGHIJKLMNOP",
            "sk-" + "aB3_-" * 6,
            "sk-ant-api03-" + "x" * 24,
            "xoxb-" + "1234567890",
            "xoxp-" + "abcd-EFGH-12",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\nabcdef\n-----END PRIVATE KEY-----",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----",
        ]
        for secret in samples:
            with self.subTest(secret=secret[:24]):
                out, count = ain.redact_secrets("before " + secret + " after")
                self.assertEqual(count, 1)
                self.assertIn("<REDACTED>", out)
                self.assertNotIn(secret, out)
                self.assertTrue(out.startswith("before "))
                self.assertTrue(out.endswith(" after"))

    def test_redact_multiple_and_plain(self) -> None:
        text = (
            "one ghp_" + "A" * 30 + " two AKIA" + "0123456789ABCDEF"
            + " three xoxb-1234567890"
        )
        out, count = ain.redact_secrets(text)
        self.assertEqual(count, 3)
        self.assertEqual(out.count("<REDACTED>"), 3)

        plain = "just some ordinary text with task-management and disk-usage"
        out2, count2 = ain.redact_secrets(plain)
        self.assertEqual(out2, plain)
        self.assertEqual(count2, 0)

    def test_escape_control_and_hidden_chars(self) -> None:
        text = "hi\x1b[31mred\x07\n"
        res = ain.escape_untrusted(text)
        self.assertEqual(set(res.keys()), {"escaped", "truncated", "redactions"})
        self.assertNotIn("\x1b", res["escaped"])
        self.assertNotIn("\x07", res["escaped"])
        self.assertNotIn("\n", res["escaped"])
        self.assertIn("{U+001B}[31mred{U+0007}{U+000A}", res["escaped"])
        self.assertFalse(res["truncated"])
        self.assertEqual(res["redactions"], 0)

        hidden = "\u200b\u202e\u2028\u2029\ue000\u0378\ud800"
        res2 = ain.escape_untrusted(hidden)
        self.assertEqual(
            res2["escaped"],
            "{U+200B}{U+202E}{U+2028}{U+2029}{U+E000}{U+0378}{U+D800}",
        )
        self.assertFalse(res2["truncated"])

        visible = "한글 café 😀 ok"
        res3 = ain.escape_untrusted(visible)
        self.assertEqual(res3["escaped"], visible)
        self.assertEqual(res3["redactions"], 0)
        self.assertFalse(res3["truncated"])

    def test_escape_redacts_secrets_first(self) -> None:
        secret = "AKIA" + "ABCDEFGHIJKLMNOP"
        res = ain.escape_untrusted("key=" + secret + "\x00")
        self.assertEqual(res["redactions"], 1)
        self.assertNotIn(secret, res["escaped"])
        self.assertIn("key=<REDACTED>{U+0000}", res["escaped"])
        self.assertFalse(res["truncated"])

    def test_escape_truncation(self) -> None:
        res = ain.escape_untrusted("A" * 300)
        self.assertEqual(len(res["escaped"]), 240)
        self.assertEqual(res["escaped"], "A" * 240)
        self.assertTrue(res["truncated"])
        self.assertNotIn("…", res["escaped"])
        self.assertEqual(res["redactions"], 0)

        exact = ain.escape_untrusted("B" * 240)
        self.assertEqual(len(exact["escaped"]), 240)
        self.assertFalse(exact["truncated"])

        short = ain.escape_untrusted("abcdefghijklmno", limit=5)
        self.assertEqual(short["escaped"], "abcde")
        self.assertTrue(short["truncated"])

    def test_escape_truncation_respects_token_boundaries(self) -> None:
        # 238 'A's + one control char: the {U+0000} token does not fit in 240,
        # so the result is cut before the token instead of splitting it.
        mixed = ain.escape_untrusted("A" * 238 + "\x00")
        self.assertEqual(mixed["escaped"], "A" * 238)
        self.assertEqual(len(mixed["escaped"]), 238)
        self.assertLessEqual(len(mixed["escaped"]), 240)
        self.assertTrue(mixed["truncated"])

        # Exactly 232 + 8 = 240: the whole token fits, nothing is truncated.
        fits = ain.escape_untrusted("A" * 232 + "\x00")
        self.assertEqual(fits["escaped"], "A" * 232 + "{U+0000}")
        self.assertEqual(len(fits["escaped"]), 240)
        self.assertFalse(fits["truncated"])

        # 233 + 8 > 240: token excluded, plain prefix kept.
        over = ain.escape_untrusted("A" * 233 + "\x00")
        self.assertEqual(over["escaped"], "A" * 233)
        self.assertTrue(over["truncated"])

        # Every '{' in the output starts a complete 8-char {U+XXXX} token.
        import re as _re

        sample = "x\x1b" * 40 + "y\u200b" * 30 + "z\x00"
        for limit in (1, 2, 3, 5, 7, 8, 9, 10, 13, 16, 17, 24, 31, 40, 63, 100):
            with self.subTest(limit=limit):
                out = ain.escape_untrusted(sample, limit=limit)["escaped"]
                self.assertLessEqual(len(out), limit)
                for idx in (m.start() for m in _re.finditer(r"\{", out)):
                    token = out[idx : idx + 8]
                    self.assertRegex(token, r"^\{U\+[0-9A-F]{4}\}$", out)

    def test_escape_limit_must_be_strict_int_in_range(self) -> None:
        for bad in (0, -1, -240, 4097, 10000, True, False, 2.5, 240.0, "240", None):
            with self.subTest(limit=bad):
                with self.assertRaises(ValueError):
                    ain.escape_untrusted("abc", limit=bad)  # type: ignore[arg-type]
        # Boundaries are accepted (real ints only).
        self.assertEqual(ain.escape_untrusted("abcd", limit=1)["escaped"], "a")
        self.assertTrue(ain.escape_untrusted("abcd", limit=1)["truncated"])
        full = ain.escape_untrusted("abc", limit=4096)
        self.assertEqual(full["escaped"], "abc")
        self.assertFalse(full["truncated"])


if __name__ == "__main__":
    unittest.main()
