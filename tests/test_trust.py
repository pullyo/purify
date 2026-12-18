"""Unit tests for aharness.trust (M1 trust boundary).

All filesystem work happens inside tempfile.TemporaryDirectory; the real
~/.audit-harness is never created, read, modified or even stat'ed (the default
root is only computed from pwd, and load_context(None) is tested with a
patched default_trust_root).
"""
from __future__ import annotations

import contextlib
import copy
import datetime
import json
import os
import pwd
import re
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aharness import core, trust  # noqa: E402

HASH_A = "sha256:" + "a" * 64
HASH_B = "sha256:" + "b" * 64
HASH_C = "sha256:" + "c" * 64

REGISTRY = {
    "AGT-001": {
        "rule_version": "1.0",
        "parser_version": "surface-md-1",
        "hard": False,
        "exceptionable": True,
    },
    "AGT-002": {
        "rule_version": "1.0",
        "parser_version": "surface-md-1",
        "hard": False,
        "exceptionable": True,
    },
    "SEC-001": {
        "rule_version": "1.0",
        "parser_version": "surface-text-1",
        "hard": True,
        "exceptionable": False,
    },
}

CACHE_KM = {
    "content_hash": "sha256:" + "1" * 64,
    "ruleset_version": core.RULESET_VERSION,
    "policy_hash": "sha256:" + "2" * 64,
    "allowlist_hash": "sha256:" + "3" * 64,
    "provenance": "REPO_CODE",
    "parser_version": "surface-text-1",
}


def make_entry(**overrides):
    entry = {
        "rule_id": "AGT-001",
        "rule_version": "1.0",
        "parser_version": "surface-md-1",
        "content_hash": HASH_A,
        "span_hash": HASH_B,
        "reason": "reviewed false positive in vendor doc",
        "approved_by": "tester",
        "created_at": "2026-01-01T00:00:00Z",
    }
    entry.update(overrides)
    return entry


def allowlist_doc(entries):
    return {
        "schema_version": 1,
        "allowlist_version": "test-1",
        "entries": entries,
    }


def make_finding(**overrides):
    kwargs = {
        "rule_id": "AGT-001",
        "rule_version": "1.0",
        "parser_version": "surface-md-1",
        "finding_class": "INSTRUCTION",
        "hard": False,
        "judgeable": False,
        "provenance": "REPO_DOC",
        "path": "doc.md",
        "content_hash": HASH_A,
        "span": core.Span(0, 10, 1),
        "evidence": {"span_hash": HASH_B},
    }
    span_hash = overrides.pop("span_hash", None)
    kwargs.update(overrides)
    if span_hash is not None:
        kwargs["evidence"] = {"span_hash": span_hash}
    return core.Finding(**kwargs)


class _TrustTestBase(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory(prefix="ah-trust-test-")
        self.addCleanup(self._tmpdir.cleanup)
        self.tmp = Path(self._tmpdir.name)
        self.root = self.tmp / "trust"
        self.root.mkdir(mode=0o700)
        os.chmod(self.root, 0o700)

    # -- filesystem helpers -------------------------------------------------
    def write_file(self, rel, data, mode=0o600):
        path = rel if isinstance(rel, Path) else self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            data = data.encode("utf-8")
        path.write_bytes(data)
        os.chmod(path, mode)
        return path

    def write_json(self, rel, obj, mode=0o600):
        return self.write_file(rel, json.dumps(obj), mode)

    def new_root(self, name):
        root = self.tmp / name
        root.mkdir(mode=0o700)
        os.chmod(root, 0o700)
        return root

    # -- policy helpers -----------------------------------------------------
    def policy_set(self, path, value):
        doc = copy.deepcopy(trust.DEFAULT_POLICY)
        target = doc
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return doc

    def policy_del(self, path):
        doc = copy.deepcopy(trust.DEFAULT_POLICY)
        target = doc
        for key in path[:-1]:
            target = target[key]
        del target[path[-1]]
        return doc

    def policy_add(self, path, key, value):
        doc = copy.deepcopy(trust.DEFAULT_POLICY)
        target = doc
        for name in path:
            target = target[name]
        target[key] = value
        return doc

    # -- registry patch -----------------------------------------------------
    @contextlib.contextmanager
    def registry(self, registry):
        with mock.patch.object(trust, "_rule_registry", return_value=registry):
            yield


# ===========================================================================
# Trust root
# ===========================================================================
class TrustRootTests(_TrustTestBase):
    def test_trust_dir_name_constant(self):
        self.assertEqual(trust.TRUST_DIR_NAME, ".audit-harness")

    def test_default_trust_root_uses_pw_dir_and_never_creates(self):
        fake_home = str(self.tmp / "fake-home")
        fake_pw = types.SimpleNamespace(pw_dir=fake_home)
        with mock.patch.object(trust.pwd, "getpwuid", return_value=fake_pw) as m:
            with mock.patch.dict(os.environ, {"HOME": str(self.tmp / "env-home")}):
                result = trust.default_trust_root()
        self.assertEqual(result, Path(fake_home) / trust.TRUST_DIR_NAME)
        m.assert_called_once_with(os.getuid())
        self.assertFalse(result.exists())

    def test_root_missing_raises(self):
        with self.assertRaises(core.TrustError) as cm:
            trust.load_context(self.tmp / "does-not-exist")
        self.assertIsInstance(cm.exception, core.HarnessError)
        self.assertEqual(cm.exception.exit_code, core.ExitCode.TRUST_OR_USAGE)

    def test_root_mode_must_be_0700(self):
        for mode in (0o755, 0o750, 0o777, 0o600):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.root, mode)
                with self.assertRaises(core.TrustError):
                    trust.load_context(self.root)
        os.chmod(self.root, 0o700)
        trust.load_context(self.root)  # 0700 passes

    def test_root_symlink_raises(self):
        real = self.new_root("real-root")
        link = self.tmp / "link-root"
        os.symlink(real, link)
        with self.assertRaises(core.TrustError):
            trust.load_context(link)

    def test_root_broken_symlink_raises(self):
        link = self.tmp / "broken-root"
        os.symlink(self.tmp / "nowhere", link)
        with self.assertRaises(core.TrustError):
            trust.load_context(link)

    def test_root_not_a_directory_raises(self):
        path = self.write_file(self.tmp / "file-root", b"x", mode=0o700)
        with self.assertRaises(core.TrustError):
            trust.load_context(path)

    def test_root_owner_mismatch_raises(self):
        fake_uid = os.getuid() + 1
        with mock.patch("aharness.trust.os.getuid", return_value=fake_uid):
            with self.assertRaises(core.TrustError):
                trust.load_context(self.root)

    def test_load_context_defaults(self):
        ctx = trust.load_context(self.root)
        self.assertIsInstance(ctx, core.Context)
        self.assertEqual(ctx.root, str(self.root))
        self.assertEqual(ctx.policy, trust.DEFAULT_POLICY)
        self.assertIsNot(ctx.policy, trust.DEFAULT_POLICY)
        self.assertEqual(
            ctx.allowlist,
            {"schema_version": 1, "allowlist_version": "builtin-empty", "entries": []},
        )
        self.assertEqual(ctx.policy_hash, core.canonical_hash(trust.DEFAULT_POLICY))
        self.assertEqual(ctx.allowlist_hash, core.canonical_hash(ctx.allowlist))
        self.assertRegex(ctx.policy_hash, core.SHA256_REF_RE)
        self.assertRegex(ctx.allowlist_hash, core.SHA256_REF_RE)

    def test_load_context_accepts_string_root_and_preserves_it(self):
        ctx = trust.load_context(str(self.root))
        self.assertEqual(ctx.root, str(self.root))

    def test_load_context_none_uses_default_trust_root(self):
        with mock.patch.object(trust, "default_trust_root", return_value=self.root):
            ctx = trust.load_context()
        self.assertEqual(ctx.root, str(self.root))
        self.assertEqual(ctx.policy, trust.DEFAULT_POLICY)

    def test_load_context_custom_policy_and_allowlist(self):
        policy = copy.deepcopy(trust.DEFAULT_POLICY)
        policy["policy_version"] = "custom-1"
        policy["scan"]["max_depth"] = 3
        self.write_json("policy.json", policy)
        entries = [make_entry()]
        self.write_json("allowlist.json", allowlist_doc(entries))
        with self.registry(REGISTRY):
            ctx = trust.load_context(self.root)
        self.assertEqual(ctx.policy, policy)
        self.assertEqual(ctx.policy["policy_version"], "custom-1")
        self.assertEqual(ctx.allowlist, allowlist_doc(entries))
        self.assertEqual(ctx.policy_hash, core.canonical_hash(policy))
        self.assertEqual(ctx.allowlist_hash, core.canonical_hash(allowlist_doc(entries)))

    def test_load_context_propagates_policy_errors(self):
        self.write_file("policy.json", b"{not json")
        with self.assertRaises(core.TrustError):
            trust.load_context(self.root)

    def test_load_context_propagates_allowlist_errors(self):
        self.write_json(
            "allowlist.json", allowlist_doc([make_entry(rule_id="AGT-999")])
        )
        with self.registry(REGISTRY):
            with self.assertRaises(core.TrustError):
                trust.load_context(self.root)


# ===========================================================================
# Policy
# ===========================================================================
class PolicyTests(_TrustTestBase):
    def test_default_policy_exact_values(self):
        expected = {
            "schema_version": 1,
            "policy_version": "builtin-m1",
            "scan": {
                "max_file_bytes": 5242880,
                "max_total_bytes": 268435456,
                "max_depth": 12,
                "decode_depth": 2,
                "max_decoded_bytes": 65536,
                "max_decoded_total": 262144,
                "follow_symlinks": False,
            },
            "network": {"mode": "OFF", "require_cve": False},
            "judge": {"enabled": False, "endpoint": None, "timeout_ms": 5000},
            "gate": {
                "cvss_block_x10": 70,
                "unknown_license": "GRAY",
                "allow_hard_exceptions": False,
                "gray_without_judge": "DENY",
            },
            "audit": {
                "roots": ["~/.omh", "~/.claude", "~/.codex", "~/.hermes", "~/projects"],
                "user_dirs": ["~/Desktop", "~/Documents", "~/Downloads"],
                "user_dirs_depth": 3,
                "max_seconds": 300,
            },
        }
        self.assertEqual(trust.DEFAULT_POLICY, expected)
        self.assertIs(type(trust.DEFAULT_POLICY["scan"]["follow_symlinks"]), bool)
        self.assertIs(type(trust.DEFAULT_POLICY["network"]["require_cve"]), bool)
        self.assertIs(type(trust.DEFAULT_POLICY["judge"]["enabled"]), bool)
        self.assertIs(type(trust.DEFAULT_POLICY["gate"]["allow_hard_exceptions"]), bool)

    def test_policy_absent_returns_deep_copy_of_default(self):
        policy = trust.load_policy(self.root)
        self.assertEqual(policy, trust.DEFAULT_POLICY)
        self.assertIsNot(policy, trust.DEFAULT_POLICY)
        self.assertIsNot(policy["scan"], trust.DEFAULT_POLICY["scan"])
        self.assertIsNot(policy["audit"]["roots"], trust.DEFAULT_POLICY["audit"]["roots"])
        policy["scan"]["max_depth"] = 1
        policy["audit"]["roots"].append("~/mutated")
        self.assertEqual(trust.DEFAULT_POLICY["scan"]["max_depth"], 12)
        self.assertNotIn("~/mutated", trust.DEFAULT_POLICY["audit"]["roots"])
        self.assertEqual(trust.load_policy(self.root), trust.DEFAULT_POLICY)

    def test_policy_default_document_validates(self):
        self.write_json("policy.json", trust.DEFAULT_POLICY)
        self.assertEqual(trust.load_policy(self.root), trust.DEFAULT_POLICY)

    def test_policy_valid_custom_document(self):
        doc = copy.deepcopy(trust.DEFAULT_POLICY)
        doc["policy_version"] = "custom-1"
        doc["scan"]["max_depth"] = 3
        doc["scan"]["max_file_bytes"] = 1024
        doc["scan"]["follow_symlinks"] = False
        doc["network"] = {"mode": "OSV_ONLY", "require_cve": True}
        doc["judge"] = {
            "enabled": True,
            "endpoint": "unix:///Users/tester/.audit-harness/run/judge-1.sock",
            "timeout_ms": 100,
        }
        doc["gate"] = {
            "cvss_block_x10": 0,
            "unknown_license": "HARD_BLOCK",
            "allow_hard_exceptions": False,
            "gray_without_judge": "ASK",
        }
        doc["audit"] = {
            "roots": ["~/projects"],
            "user_dirs": [],
            "user_dirs_depth": 12,
            "max_seconds": 10,
        }
        self.write_json("policy.json", doc)
        self.assertEqual(trust.load_policy(self.root), doc)

    def test_policy_bad_json_raises(self):
        for raw in (b"{not json", b"", b'{"schema_version": 1,', b"\xff\xfe"):
            with self.subTest(raw=raw):
                self.write_file("policy.json", raw)
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_document_must_be_object(self):
        for doc in ([], None, 1, "x", True):
            with self.subTest(doc=doc):
                self.write_json("policy.json", doc)
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_unknown_top_level_key_raises(self):
        doc = self.policy_add((), "extra", 1)
        self.write_json("policy.json", doc)
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

    def test_policy_unknown_nested_key_raises(self):
        for section in ("scan", "network", "judge", "gate", "audit"):
            with self.subTest(section=section):
                doc = self.policy_add((section,), "unexpected", 1)
                self.write_json("policy.json", doc)
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_missing_keys_raise(self):
        paths = [("schema_version",), ("policy_version",)] + [
            (name,) for name in ("scan", "network", "judge", "gate", "audit")
        ]
        for section, keys in (
            ("scan", ("max_file_bytes", "max_total_bytes", "max_depth", "decode_depth",
                      "max_decoded_bytes", "max_decoded_total", "follow_symlinks")),
            ("network", ("mode", "require_cve")),
            ("judge", ("enabled", "endpoint", "timeout_ms")),
            ("gate", ("cvss_block_x10", "unknown_license", "allow_hard_exceptions",
                      "gray_without_judge")),
            ("audit", ("roots", "user_dirs", "user_dirs_depth", "max_seconds")),
        ):
            paths.extend((section, key) for key in keys)
        for path in paths:
            with self.subTest(path=path):
                doc = self.policy_del(path)
                self.write_json("policy.json", doc)
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_requires_cve_must_be_strict_bool(self):
        for value in (0, 1, "false", "true", None, [], {}):
            with self.subTest(value=value):
                self.write_json(
                    "policy.json", self.policy_set(("network", "require_cve"), value)
                )
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)
        for value in (True, False):
            with self.subTest(valid=value):
                self.write_json(
                    "policy.json", self.policy_set(("network", "require_cve"), value)
                )
                doc = trust.load_policy(self.root)
                self.assertIs(doc["network"]["require_cve"], value)

    def test_policy_boolean_fields_strict(self):
        cases = [
            (("scan", "follow_symlinks"), 0),
            (("scan", "follow_symlinks"), 1),
            (("scan", "follow_symlinks"), True),
            (("network", "require_cve"), 1),
            (("judge", "enabled"), 0),
            (("judge", "enabled"), 1),
            (("gate", "allow_hard_exceptions"), True),
            (("gate", "allow_hard_exceptions"), 0),
        ]
        for path, value in cases:
            with self.subTest(path=path, value=value):
                self.write_json("policy.json", self.policy_set(path, value))
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_follow_symlinks_true_rejected(self):
        self.write_json(
            "policy.json", self.policy_set(("scan", "follow_symlinks"), True)
        )
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

    def test_policy_endpoint_tcp_rejected(self):
        for endpoint in (
            "tcp://127.0.0.1:9000",
            "http://127.0.0.1:9000",
            "https://judge.example/v1",
            "unix:///tmp/judge.sock",
            "unix:///Users/x/.audit-harness/run/judge.sock\n",
            "unix://Users/x/.audit-harness/run/judge.sock",
            "unix:///Users/x/.audit-harness/run/.sock",
            123,
            ["unix:///Users/x/.audit-harness/run/j.sock"],
        ):
            with self.subTest(endpoint=endpoint):
                self.write_json(
                    "policy.json", self.policy_set(("judge", "endpoint"), endpoint)
                )
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_endpoint_valid_unix_and_null(self):
        for endpoint in (
            None,
            "unix:///Users/tester/.audit-harness/run/judge.sock",
            "unix:///private/tmp/x/.audit-harness/run/j.sock",
            "unix:///a/.audit-harness/run/A_b-c.0.sock",
        ):
            with self.subTest(endpoint=endpoint):
                self.write_json(
                    "policy.json", self.policy_set(("judge", "endpoint"), endpoint)
                )
                doc = trust.load_policy(self.root)
                self.assertEqual(doc["judge"]["endpoint"], endpoint)

    def test_policy_endpoint_must_be_normalized_absolute(self):
        for endpoint in (
            "unix:///tmp/../.audit-harness/run/x.sock",
            "unix:///a/b/../../.audit-harness/run/x.sock",
            "unix:///a/./.audit-harness/run/x.sock",
            "unix:///tmp/./x/.audit-harness/run/x.sock",
            "unix:///tmp//x/.audit-harness/run/x.sock",
            "unix:///.audit-harness/run/x.sock",
            "unix:///tmp/x\x00/.audit-harness/run/x.sock",
            "unix:///tmp\\x/.audit-harness/run/x.sock",
            "unix:///tmp/\x01x/.audit-harness/run/x.sock",
            "unix:///tmp/x/.audit-harness/run/x.sock/..",
            "unix://relative/.audit-harness/run/x.sock",
            "unix:/.audit-harness/run/x.sock",
        ):
            with self.subTest(endpoint=endpoint):
                self.write_json(
                    "policy.json", self.policy_set(("judge", "endpoint"), endpoint)
                )
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_schema_version_strict(self):
        for value in (True, 2, "1", 1.0, None):
            with self.subTest(value=value):
                self.write_json("policy.json", self.policy_set(("schema_version",), value))
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_version_must_be_nonempty_string(self):
        for value in ("", 5, None, True, []):
            with self.subTest(value=value):
                self.write_json(
                    "policy.json", self.policy_set(("policy_version",), value)
                )
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_decode_depth_fixed_at_two(self):
        for value in (0, 1, 3, 12, True, False, 2.0, "2"):
            with self.subTest(value=value):
                self.write_json(
                    "policy.json", self.policy_set(("scan", "decode_depth"), value)
                )
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)
        self.write_json("policy.json", self.policy_set(("scan", "decode_depth"), 2))
        self.assertEqual(trust.load_policy(self.root)["scan"]["decode_depth"], 2)

    def test_policy_int_fields_reject_types_and_ranges(self):
        cases = [
            (("scan", "max_file_bytes"), 0),
            (("scan", "max_file_bytes"), 5242881),
            (("scan", "max_file_bytes"), True),
            (("scan", "max_file_bytes"), 1024.0),
            (("scan", "max_file_bytes"), "5242880"),
            (("scan", "max_total_bytes"), 0),
            (("scan", "max_total_bytes"), 268435457),
            (("scan", "max_total_bytes"), False),
            (("scan", "max_depth"), 0),
            (("scan", "max_depth"), 13),
            (("scan", "max_depth"), True),
            (("scan", "max_decoded_bytes"), 0),
            (("scan", "max_decoded_bytes"), 65537),
            (("scan", "max_decoded_bytes"), "65536"),
            (("scan", "max_decoded_total"), 0),
            (("scan", "max_decoded_total"), 262145),
            (("scan", "max_decoded_total"), 1.5),
            (("judge", "timeout_ms"), 99),
            (("judge", "timeout_ms"), 5001),
            (("judge", "timeout_ms"), True),
            (("gate", "cvss_block_x10"), -1),
            (("gate", "cvss_block_x10"), 101),
            (("gate", "cvss_block_x10"), False),
            (("audit", "user_dirs_depth"), 0),
            (("audit", "user_dirs_depth"), 13),
            (("audit", "user_dirs_depth"), True),
            (("audit", "max_seconds"), 9),
            (("audit", "max_seconds"), 301),
            (("audit", "max_seconds"), "300"),
            (("audit", "max_seconds"), 10.0),
        ]
        for path, value in cases:
            with self.subTest(path=path, value=value):
                self.write_json("policy.json", self.policy_set(path, value))
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

    def test_policy_int_fields_accept_boundaries(self):
        cases = [
            (("scan", "max_file_bytes"), 1),
            (("scan", "max_file_bytes"), 5242880),
            (("scan", "max_total_bytes"), 1),
            (("scan", "max_total_bytes"), 268435456),
            (("scan", "max_depth"), 1),
            (("scan", "max_depth"), 12),
            (("scan", "max_decoded_bytes"), 1),
            (("scan", "max_decoded_bytes"), 65536),
            (("scan", "max_decoded_total"), 1),
            (("scan", "max_decoded_total"), 262144),
            (("judge", "timeout_ms"), 100),
            (("judge", "timeout_ms"), 5000),
            (("gate", "cvss_block_x10"), 0),
            (("gate", "cvss_block_x10"), 100),
            (("audit", "user_dirs_depth"), 1),
            (("audit", "user_dirs_depth"), 12),
            (("audit", "max_seconds"), 10),
            (("audit", "max_seconds"), 300),
        ]
        for path, value in cases:
            with self.subTest(path=path, value=value):
                self.write_json("policy.json", self.policy_set(path, value))
                doc = trust.load_policy(self.root)
                target = doc
                for key in path[:-1]:
                    target = target[key]
                self.assertEqual(target[path[-1]], value)
                self.assertIs(type(target[path[-1]]), int)

    def test_policy_enums(self):
        cases = [
            (("network", "mode"), "TCP", ("OFF", "OSV_ONLY", "OSV_AND_REGISTRY")),
            (("network", "mode"), "off", ("OFF", "OSV_ONLY", "OSV_AND_REGISTRY")),
            (("network", "mode"), 1, ("OFF", "OSV_ONLY", "OSV_AND_REGISTRY")),
            (("gate", "unknown_license"), "ALLOW", ("GRAY", "HARD_BLOCK")),
            (("gate", "unknown_license"), "gray", ("GRAY", "HARD_BLOCK")),
            (("gate", "gray_without_judge"), "ALLOW", ("DENY", "ASK")),
            (("gate", "gray_without_judge"), "deny", ("DENY", "ASK")),
            (("gate", "gray_without_judge"), None, ("DENY", "ASK")),
        ]
        for path, value, _allowed in cases:
            with self.subTest(path=path, value=value):
                self.write_json("policy.json", self.policy_set(path, value))
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

        for path, allowed in (
            (("network", "mode"), ("OFF", "OSV_ONLY", "OSV_AND_REGISTRY")),
            (("gate", "unknown_license"), ("GRAY", "HARD_BLOCK")),
            (("gate", "gray_without_judge"), ("DENY", "ASK")),
        ):
            for value in allowed:
                with self.subTest(path=path, valid=value):
                    self.write_json("policy.json", self.policy_set(path, value))
                    doc = trust.load_policy(self.root)
                    target = doc
                    for key in path[:-1]:
                        target = target[key]
                    self.assertEqual(target[path[-1]], value)

    def test_policy_audit_arrays(self):
        self.write_json(
            "policy.json",
            self.policy_set(("audit", "roots"), ["~/x"] * 33),
        )
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

        self.write_json(
            "policy.json",
            self.policy_set(("audit", "user_dirs"), ["~/x"] * 33),
        )
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

        for path, value in (
            (("audit", "roots"), "~/projects"),
            (("audit", "roots"), [1]),
            (("audit", "roots"), [None]),
            (("audit", "user_dirs"), {"a": 1}),
            (("audit", "user_dirs"), [["~/Desktop"]]),
        ):
            with self.subTest(path=path, value=value):
                self.write_json("policy.json", self.policy_set(path, value))
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)

        # 32 items max: 32 accepted, empty accepted
        self.write_json(
            "policy.json",
            self.policy_set(("audit", "roots"), ["~/x"] * 32),
        )
        self.assertEqual(len(trust.load_policy(self.root)["audit"]["roots"]), 32)
        self.write_json("policy.json", self.policy_set(("audit", "user_dirs"), []))
        self.assertEqual(trust.load_policy(self.root)["audit"]["user_dirs"], [])

    def test_policy_file_mode_must_be_0600(self):
        self.write_json("policy.json", trust.DEFAULT_POLICY)
        for mode in (0o644, 0o640, 0o400, 0o700, 0o666):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.root / "policy.json", mode)
                with self.assertRaises(core.TrustError):
                    trust.load_policy(self.root)
        os.chmod(self.root / "policy.json", 0o600)
        trust.load_policy(self.root)

    def test_policy_file_symlink_raises(self):
        real = self.write_json(self.tmp / "real-policy.json", trust.DEFAULT_POLICY)
        os.symlink(real, self.root / "policy.json")
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

    def test_policy_file_broken_symlink_raises(self):
        os.symlink(self.tmp / "missing-policy.json", self.root / "policy.json")
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

    def test_policy_file_owner_mismatch_raises(self):
        self.write_json("policy.json", trust.DEFAULT_POLICY)
        fake_uid = os.getuid() + 1
        with mock.patch("aharness.trust.os.getuid", return_value=fake_uid):
            with self.assertRaises(core.TrustError):
                trust.load_policy(self.root)

    def test_policy_file_not_regular_raises(self):
        (self.root / "policy.json").mkdir(mode=0o700)
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

    def test_policy_root_symlink_rejected_by_load_policy(self):
        real = self.new_root("real-policy-root")
        link = self.tmp / "policy-link-root"
        os.symlink(real, link)
        with self.assertRaises(core.TrustError):
            trust.load_policy(link)


# ===========================================================================
# Allowlist
# ===========================================================================
class AllowlistTests(_TrustTestBase):
    def test_allowlist_absent_returns_builtin_empty(self):
        doc = trust.load_allowlist(self.root)
        self.assertEqual(
            doc, {"schema_version": 1, "allowlist_version": "builtin-empty", "entries": []}
        )
        doc["entries"].append({"x": 1})
        self.assertEqual(trust.DEFAULT_POLICY["schema_version"], 1)
        self.assertEqual(trust.load_allowlist(self.root)["entries"], [])

    def test_allowlist_valid_loads_with_registry(self):
        doc = allowlist_doc([make_entry()])
        self.write_json("allowlist.json", doc)
        with self.registry(REGISTRY):
            loaded = trust.load_allowlist(self.root)
        self.assertEqual(loaded, doc)

    def test_allowlist_hard_rule_rejected(self):
        doc = allowlist_doc(
            [
                make_entry(
                    rule_id="SEC-001",
                    rule_version="1.0",
                    parser_version="surface-text-1",
                )
            ]
        )
        self.write_json("allowlist.json", doc)
        with self.registry(REGISTRY):
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)

    def test_allowlist_unknown_rule_rejected(self):
        doc = allowlist_doc([make_entry(rule_id="AGT-999")])
        self.write_json("allowlist.json", doc)
        with self.registry(REGISTRY):
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)

    def test_allowlist_non_exceptionable_rule_rejected(self):
        registry = {
            "AGT-001": {
                "rule_version": "1.0",
                "parser_version": "surface-md-1",
                "hard": False,
                "exceptionable": False,
            }
        }
        self.write_json("allowlist.json", allowlist_doc([make_entry()]))
        with self.registry(registry):
            with self.assertRaises(core.TrustError) as cm:
                trust.load_allowlist(self.root)
        self.assertEqual(cm.exception.code, "allowlist_not_exceptionable")

        # A registry entry missing the exceptionable flag is not exceptionable.
        registry_no_flag = {
            "AGT-001": {
                "rule_version": "1.0",
                "parser_version": "surface-md-1",
                "hard": False,
            }
        }
        with self.registry(registry_no_flag):
            with self.assertRaises(core.TrustError) as cm2:
                trust.load_allowlist(self.root)
        self.assertEqual(cm2.exception.code, "allowlist_not_exceptionable")

    def test_allowlist_non_exceptionable_through_load_context(self):
        registry = {
            "AGT-001": {
                "rule_version": "1.0",
                "parser_version": "surface-md-1",
                "hard": False,
                "exceptionable": False,
            }
        }
        self.write_json("allowlist.json", allowlist_doc([make_entry()]))
        with self.registry(registry):
            with self.assertRaises(core.TrustError):
                trust.load_context(self.root)

    def test_allowlist_empty_registry_rejects_any_entry(self):
        doc = allowlist_doc([make_entry()])
        self.write_json("allowlist.json", doc)
        with self.registry({}):
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)

    def test_allowlist_version_mismatch_rejected(self):
        cases = [
            {"rule_version": "2.0"},
            {"parser_version": "surface-md-2"},
            {"rule_version": "1.0", "parser_version": "other"},
        ]
        for override in cases:
            with self.subTest(override=override):
                doc = allowlist_doc([make_entry(**override)])
                self.write_json("allowlist.json", doc)
                with self.registry(REGISTRY):
                    with self.assertRaises(core.TrustError):
                        trust.load_allowlist(self.root)

    def test_allowlist_duplicate_rejected(self):
        first = make_entry()
        second = copy.deepcopy(first)
        second["reason"] = "a different reason text"
        second["approved_by"] = "someone-else"
        doc = allowlist_doc([first, second])
        self.write_json("allowlist.json", doc)
        with self.registry(REGISTRY):
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)

    def test_allowlist_distinct_entries_allowed(self):
        doc = allowlist_doc(
            [
                make_entry(content_hash=HASH_A),
                make_entry(content_hash=HASH_C),
                make_entry(span_hash=HASH_C),
            ]
        )
        self.write_json("allowlist.json", doc)
        with self.registry(REGISTRY):
            self.assertEqual(trust.load_allowlist(self.root), doc)

    def test_allowlist_extra_entry_key_rejected(self):
        entry = make_entry()
        entry["note"] = "extra"
        self.write_json("allowlist.json", allowlist_doc([entry]))
        with self.registry(REGISTRY):
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)

    def test_allowlist_missing_entry_key_rejected(self):
        for key in (
            "rule_id",
            "rule_version",
            "parser_version",
            "content_hash",
            "span_hash",
            "reason",
            "approved_by",
            "created_at",
        ):
            with self.subTest(key=key):
                entry = make_entry()
                del entry[key]
                self.write_json("allowlist.json", allowlist_doc([entry]))
                with self.registry(REGISTRY):
                    with self.assertRaises(core.TrustError):
                        trust.load_allowlist(self.root)

    def test_allowlist_entry_field_types_and_formats(self):
        cases = [
            ("rule_id", "AGT-01"),
            ("rule_id", "BAD-001"),
            ("rule_id", "agt-001"),
            ("rule_id", 123),
            ("rule_id", None),
            ("content_hash", "sha256:abc"),
            ("content_hash", "sha256:" + "A" * 64),
            ("content_hash", "a" * 64),
            ("content_hash", 123),
            ("span_hash", "sha256:" + "g" * 64),
            ("span_hash", None),
            ("reason", "1234567"),
            ("reason", "x" * 241),
            ("reason", 123),
            ("reason", None),
            ("approved_by", 5),
            ("approved_by", None),
            ("rule_version", 1.0),
            ("rule_version", None),
            ("parser_version", 7),
            ("created_at", "2026-1-01T00:00:00Z"),
            ("created_at", "2026-01-01T00:00:00+00:00"),
            ("created_at", "2026-01-01 00:00:00Z"),
            ("created_at", "2026-01-01T00:00:00.000Z"),
            ("created_at", "2026-13-01T00:00:00Z"),
            ("created_at", "2026-02-30T00:00:00Z"),
            ("created_at", 1700000000),
            ("created_at", None),
            ("expires_at", "2999-12-31T23:59:59+00:00"),
            ("expires_at", "tomorrow"),
            ("expires_at", 1700000000),
            ("expires_at", None),
        ]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                self.write_json(
                    "allowlist.json", allowlist_doc([make_entry(**{field: value})])
                )
                with self.registry(REGISTRY):
                    with self.assertRaises(core.TrustError):
                        trust.load_allowlist(self.root)

    def test_allowlist_entry_field_valid_edges(self):
        for reason in ("12345678", "x" * 240):
            with self.subTest(reason_len=len(reason)):
                doc = allowlist_doc([make_entry(reason=reason)])
                self.write_json("allowlist.json", doc)
                with self.registry(REGISTRY):
                    self.assertEqual(trust.load_allowlist(self.root), doc)
        doc = allowlist_doc(
            [
                make_entry(
                    created_at="2024-02-29T12:34:56Z",
                    expires_at="2999-12-31T23:59:59Z",
                )
            ]
        )
        self.write_json("allowlist.json", doc)
        with self.registry(REGISTRY):
            self.assertEqual(trust.load_allowlist(self.root), doc)

    def test_allowlist_entry_not_object_rejected(self):
        for entry in ("string", 1, [], None):
            with self.subTest(entry=entry):
                self.write_json("allowlist.json", allowlist_doc([entry]))
                with self.registry(REGISTRY):
                    with self.assertRaises(core.TrustError):
                        trust.load_allowlist(self.root)

    def test_allowlist_top_level_schema(self):
        cases = [
            ("bad-json", None),
            ("non-object", []),
            ("null-doc", None),
            ("extra-key", {**allowlist_doc([]), "extra": 1}),
            ("schema-bool", {"schema_version": True, "allowlist_version": "v", "entries": []}),
            ("schema-2", {"schema_version": 2, "allowlist_version": "v", "entries": []}),
            ("version-int", {"schema_version": 1, "allowlist_version": 5, "entries": []}),
            ("version-none", {"schema_version": 1, "allowlist_version": None, "entries": []}),
            ("entries-str", {"schema_version": 1, "allowlist_version": "v", "entries": "x"}),
            ("entries-dict", {"schema_version": 1, "allowlist_version": "v", "entries": {}}),
            ("missing-version", {"schema_version": 1, "entries": []}),
            ("missing-entries", {"schema_version": 1, "allowlist_version": "v"}),
        ]
        for desc, doc in cases:
            with self.subTest(desc=desc):
                if desc == "bad-json":
                    self.write_file("allowlist.json", b"{not json")
                elif desc == "null-doc":
                    self.write_file("allowlist.json", b"null")
                else:
                    self.write_json("allowlist.json", doc)
                with self.registry(REGISTRY):
                    with self.assertRaises(core.TrustError):
                        trust.load_allowlist(self.root)

    def test_allowlist_entries_limit(self):
        def entries(count):
            return [
                make_entry(content_hash=f"sha256:{i:064x}", span_hash=HASH_B)
                for i in range(count)
            ]

        with self.registry(REGISTRY):
            self.write_json("allowlist.json", allowlist_doc(entries(1000)))
            loaded = trust.load_allowlist(self.root)
            self.assertEqual(len(loaded["entries"]), 1000)

            self.write_json("allowlist.json", allowlist_doc(entries(1001)))
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)

    def test_allowlist_file_mode_must_be_0600(self):
        self.write_json("allowlist.json", allowlist_doc([]))
        for mode in (0o644, 0o640, 0o400, 0o700):
            with self.subTest(mode=oct(mode)):
                os.chmod(self.root / "allowlist.json", mode)
                with self.registry(REGISTRY):
                    with self.assertRaises(core.TrustError):
                        trust.load_allowlist(self.root)
        os.chmod(self.root / "allowlist.json", 0o600)
        with self.registry(REGISTRY):
            trust.load_allowlist(self.root)

    def test_allowlist_symlink_raises(self):
        real = self.write_json(
            self.tmp / "real-allowlist.json", allowlist_doc([make_entry()])
        )
        os.symlink(real, self.root / "allowlist.json")
        with self.registry(REGISTRY):
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)

    def test_allowlist_owner_mismatch_raises(self):
        self.write_json("allowlist.json", allowlist_doc([]))
        fake_uid = os.getuid() + 1
        with self.registry(REGISTRY), mock.patch(
            "aharness.trust.os.getuid", return_value=fake_uid
        ):
            with self.assertRaises(core.TrustError):
                trust.load_allowlist(self.root)


# ===========================================================================
# match_exception
# ===========================================================================
class MatchExceptionTests(unittest.TestCase):
    # match_exception re-checks RULE_REGISTRY (defence in depth), so every
    # matching test runs with the registry patched in.
    def setUp(self):
        patcher = mock.patch.object(trust, "_rule_registry", return_value=REGISTRY)
        patcher.start()
        self.addCleanup(patcher.stop)

    @contextlib.contextmanager
    def registry(self, registry):
        with mock.patch.object(trust, "_rule_registry", return_value=registry):
            yield

    def test_match_exception_match(self):
        allow = allowlist_doc([make_entry()])
        self.assertTrue(trust.match_exception(allow, make_finding()))

    def test_match_exception_future_expiry_matches(self):
        allow = allowlist_doc([make_entry(expires_at="2999-12-31T23:59:59Z")])
        self.assertTrue(trust.match_exception(allow, make_finding()))

    def test_match_exception_field_mismatches(self):
        allow = allowlist_doc([make_entry()])
        cases = [
            {"rule_id": "AGT-002"},
            {"rule_version": "2.0"},
            {"parser_version": "surface-md-2"},
            {"content_hash": HASH_C},
            {"span_hash": HASH_C},
        ]
        for override in cases:
            with self.subTest(override=override):
                self.assertFalse(
                    trust.match_exception(allow, make_finding(**override))
                )

    def test_match_exception_hard_finding_never_excepted(self):
        allow = allowlist_doc([make_entry()])
        self.assertFalse(trust.match_exception(allow, make_finding(hard=True)))
        hard_entry = make_entry(
            rule_id="SEC-001", rule_version="1.0", parser_version="surface-text-1"
        )
        hard_finding = make_finding(
            rule_id="SEC-001",
            rule_version="1.0",
            parser_version="surface-text-1",
            hard=True,
        )
        self.assertFalse(
            trust.match_exception(allowlist_doc([hard_entry]), hard_finding)
        )

    def test_match_exception_expired_entry_ignored(self):
        allow = allowlist_doc([make_entry(expires_at="2000-01-01T00:00:00Z")])
        self.assertFalse(trust.match_exception(allow, make_finding()))
        # An expired duplicate must not shadow a live entry either.
        expired = make_entry(expires_at="2000-01-01T00:00:00Z")
        live = make_entry()
        allow = allowlist_doc([expired, live])
        self.assertTrue(trust.match_exception(allow, make_finding()))

    def test_match_exception_invalid_expiry_ignored(self):
        allow = allowlist_doc([make_entry(expires_at="not-a-time")])
        self.assertFalse(trust.match_exception(allow, make_finding()))

    def test_match_exception_missing_span_hash(self):
        allow = allowlist_doc([make_entry()])
        finding = make_finding()
        finding.evidence = {}
        self.assertFalse(trust.match_exception(allow, finding))

    def test_match_exception_empty_allowlist(self):
        self.assertFalse(trust.match_exception(allowlist_doc([]), make_finding()))
        self.assertFalse(trust.match_exception({}, make_finding()))
        self.assertFalse(trust.match_exception({"entries": "x"}, make_finding()))

    def test_match_exception_picks_second_entry(self):
        allow = allowlist_doc(
            [
                make_entry(content_hash=HASH_C),
                make_entry(content_hash=HASH_A, span_hash=HASH_B),
            ]
        )
        self.assertTrue(trust.match_exception(allow, make_finding()))

    def test_match_exception_empty_registry_rejects_everything(self):
        allow = allowlist_doc([make_entry()])
        with self.registry({}):
            self.assertFalse(trust.match_exception(allow, make_finding()))

    def test_match_exception_registry_missing_rule_rejects(self):
        # A forged allowlist entry for a rule unknown to the registry never matches.
        finding = make_finding(rule_id="AGT-999")
        allow = allowlist_doc([make_entry(rule_id="AGT-999")])
        self.assertFalse(trust.match_exception(allow, finding))

    def test_match_exception_registry_non_exceptionable_rule_rejects(self):
        registry = {
            "AGT-001": {
                "rule_version": "1.0",
                "parser_version": "surface-md-1",
                "hard": False,
                "exceptionable": False,
            }
        }
        allow = allowlist_doc([make_entry()])
        with self.registry(registry):
            self.assertFalse(trust.match_exception(allow, make_finding()))
        # Missing exceptionable flag is also not exceptionable.
        registry_no_flag = {
            "AGT-001": {
                "rule_version": "1.0",
                "parser_version": "surface-md-1",
                "hard": False,
            }
        }
        with self.registry(registry_no_flag):
            self.assertFalse(trust.match_exception(allow, make_finding()))

    def test_match_exception_registry_hard_rule_rejects_even_if_finding_lies(self):
        # Finding claims hard=False but the registry says the rule is hard.
        forged_entry = make_entry(
            rule_id="SEC-001", rule_version="1.0", parser_version="surface-text-1"
        )
        lying_finding = make_finding(
            rule_id="SEC-001",
            rule_version="1.0",
            parser_version="surface-text-1",
            hard=False,
        )
        allow = allowlist_doc([forged_entry])
        self.assertFalse(trust.match_exception(allow, lying_finding))

    def test_match_exception_registry_version_mismatch_rejects(self):
        # Registry says rule_version 1.0; entry+findings claim 2.0.
        finding = make_finding(rule_version="2.0")
        allow = allowlist_doc(
            [make_entry(rule_version="2.0", parser_version="surface-md-1")]
        )
        self.assertFalse(trust.match_exception(allow, finding))

    def test_match_exception_registry_parser_version_mismatch_rejects(self):
        finding = make_finding(parser_version="surface-md-2")
        allow = allowlist_doc(
            [make_entry(rule_version="1.0", parser_version="surface-md-2")]
        )
        self.assertFalse(trust.match_exception(allow, finding))


# ===========================================================================
# Cache
# ===========================================================================
class CacheTests(_TrustTestBase):
    PAYLOAD = {"lines": [1, 2, 3], "meta": {"ok": True}, "text": "hello"}

    def cache_path(self, root, kind, key_hex):
        split = trust._CACHE_KINDS[kind]
        return Path(root) / "cache" / split[0] / split[1] / f"{key_hex}.json"

    def read_doc(self, path):
        return json.loads(Path(path).read_text(encoding="utf-8"))

    def rewrite_doc(self, path, doc):
        Path(path).write_text(json.dumps(doc), encoding="utf-8")
        os.chmod(path, 0o600)

    def test_cache_roundtrip_scan_blob(self):
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        self.assertIsInstance(key, str)
        self.assertEqual(len(key), 64)
        self.assertRegex(key, r"^[0-9a-f]{64}$")
        expected_full = core.canonical_hash({"kind": "SCAN_BLOB", **CACHE_KM})
        self.assertEqual(key, expected_full.split(":", 1)[1])
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        self.assertTrue(path.is_file())
        self.assertEqual(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM), self.PAYLOAD)

        doc = self.read_doc(path)
        self.assertEqual(
            set(doc.keys()),
            {
                "schema_version",
                "kind",
                "key",
                "key_material",
                "created_at",
                "expires_at",
                "payload_hash",
                "payload",
            },
        )
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["kind"], "SCAN_BLOB")
        self.assertEqual(doc["key"], "sha256:" + key)
        self.assertEqual(doc["key_material"], CACHE_KM)
        self.assertEqual(doc["payload_hash"], core.canonical_hash(self.PAYLOAD))
        self.assertEqual(doc["payload"], self.PAYLOAD)
        self.assertIsNone(doc["expires_at"])
        self.assertRegex(doc["created_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

        self.assertEqual(stat_mode(self.root / "cache"), 0o700)
        self.assertEqual(stat_mode(self.root / "cache" / "scan"), 0o700)
        self.assertEqual(stat_mode(self.root / "cache" / "scan" / "v1"), 0o700)
        self.assertEqual(stat_mode(path), 0o600)
        self.assertEqual([p.name for p in path.parent.iterdir()], [f"{key}.json"])

    def test_cache_roundtrip_http_metadata_with_ttl(self):
        km = dict(CACHE_KM)
        km.update(
            {
                "ecosystem": "npm",
                "package": "left-pad",
                "version": "1.3.0",
                "url": "https://osv.dev/v1/query",
                "query_hash": "sha256:" + "9" * 64,
            }
        )
        payload = {"status": 200, "json": {"vulns": []}}
        key = trust.cache_put(
            self.root, "HTTP_METADATA", km, payload, ttl_seconds=3600
        )
        path = self.cache_path(self.root, "HTTP_METADATA", key)
        self.assertEqual(path, self.root / "cache" / "http" / "v1" / f"{key}.json")
        self.assertEqual(
            trust.cache_get(self.root, "HTTP_METADATA", km), payload
        )
        doc = self.read_doc(path)
        self.assertIsNotNone(doc["expires_at"])
        created = datetime.datetime.strptime(
            doc["created_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=datetime.timezone.utc)
        expires = datetime.datetime.strptime(
            doc["expires_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=datetime.timezone.utc)
        self.assertEqual((expires - created).total_seconds(), 3600)
        self.assertEqual(stat_mode(path), 0o600)

    def test_cache_key_is_deterministic_and_kind_scoped(self):
        km1 = dict(CACHE_KM)
        km2 = {key: CACHE_KM[key] for key in reversed(list(CACHE_KM))}
        key1 = trust.cache_put(self.root, "SCAN_BLOB", km1, self.PAYLOAD)
        key2 = trust.cache_put(self.root, "SCAN_BLOB", km2, self.PAYLOAD)
        self.assertEqual(key1, key2)
        km3 = dict(CACHE_KM)
        km3["parser_version"] = "surface-text-2"
        key3 = trust.cache_put(self.root, "SCAN_BLOB", km3, self.PAYLOAD)
        self.assertNotEqual(key1, key3)
        key4 = trust.cache_put(self.root, "HTTP_METADATA", km1, self.PAYLOAD)
        self.assertNotEqual(key1, key4)
        self.assertEqual(
            key1,
            core.canonical_hash({"kind": "SCAN_BLOB", **km1}).split(":", 1)[1],
        )
        self.assertEqual(
            key4,
            core.canonical_hash({"kind": "HTTP_METADATA", **km1}).split(":", 1)[1],
        )

    def test_cache_get_missing_returns_none(self):
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))
        trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        other = dict(CACHE_KM)
        other["content_hash"] = HASH_C
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", other))
        self.assertIsNone(trust.cache_get(self.root, "HTTP_METADATA", CACHE_KM))

    def test_cache_payload_tamper_returns_none(self):
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        doc = self.read_doc(path)
        doc["payload"]["text"] = "tampered"
        self.rewrite_doc(path, doc)
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))

    def test_cache_payload_hash_tamper_returns_none(self):
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        doc = self.read_doc(path)
        doc["payload_hash"] = core.canonical_hash({"other": 1})
        self.rewrite_doc(path, doc)
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))

    def test_cache_corrupt_json_returns_none(self):
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        self.write_file(path, b"{broken json")
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))
        self.write_file(path, b"\xff\xfe\x00binary")
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))

    def test_cache_schema_violations_return_none(self):
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        base = self.read_doc(path)

        def mut(fn):
            doc = copy.deepcopy(base)
            fn(doc)
            return doc

        cases = [
            ("extra-key", mut(lambda d: d.__setitem__("extra", 1))),
            ("missing-payload", mut(lambda d: d.pop("payload"))),
            ("schema-true", mut(lambda d: d.__setitem__("schema_version", True))),
            ("schema-2", mut(lambda d: d.__setitem__("schema_version", 2))),
            ("kind-mismatch", mut(lambda d: d.__setitem__("kind", "HTTP_METADATA"))),
            ("key-mismatch", mut(lambda d: d.__setitem__("key", "sha256:" + "0" * 64))),
            ("key-material-mismatch", mut(lambda d: d.__setitem__("key_material", {"other": 1}))),
            ("key-material-not-object", mut(lambda d: d.__setitem__("key_material", "x"))),
            ("created-at-bad", mut(lambda d: d.__setitem__("created_at", "yesterday"))),
            ("expires-at-bad", mut(lambda d: d.__setitem__("expires_at", "tomorrow"))),
            ("payload-hash-bad-format", mut(lambda d: d.__setitem__("payload_hash", "bad"))),
            ("payload-not-dict", mut(lambda d: d.__setitem__("payload", ["x"]))),
            ("payload-hash-mismatch", mut(lambda d: d.__setitem__(
                "payload_hash", core.canonical_hash({"different": True})
            ))),
        ]
        for desc, doc in cases:
            with self.subTest(desc=desc):
                self.rewrite_doc(path, doc)
                self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))

    def test_cache_expiry_returns_none(self):
        key = trust.cache_put(
            self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD, ttl_seconds=0
        )
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))

        key2 = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key2)
        doc = self.read_doc(path)
        doc["expires_at"] = "2000-01-01T00:00:00Z"
        self.rewrite_doc(path, doc)
        self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))

        doc["expires_at"] = "2999-12-31T23:59:59Z"
        self.rewrite_doc(path, doc)
        self.assertEqual(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM), self.PAYLOAD)
        self.assertEqual(key, key2)

    def test_cache_ttl_validation(self):
        for ttl in (-1, True, "60", 1.5, False):
            with self.subTest(ttl=ttl):
                with self.assertRaises(core.TrustError):
                    trust.cache_put(
                        self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD, ttl_seconds=ttl
                    )
        key = trust.cache_put(
            self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD, ttl_seconds=600
        )
        self.assertEqual(len(key), 64)

    def test_cache_unknown_kind_and_bad_material(self):
        with self.assertRaises(core.TrustError):
            trust.cache_get(self.root, "OTHER", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(self.root, "OTHER", CACHE_KM, self.PAYLOAD)
        with self.assertRaises(core.TrustError):
            trust.cache_get(self.root, "SCAN_BLOB", ["not", "a", "dict"])
        with self.assertRaises(core.TrustError):
            trust.cache_put(self.root, "SCAN_BLOB", ["not", "a", "dict"], self.PAYLOAD)
        with self.assertRaises(core.TrustError):
            trust.cache_get(self.root, "SCAN_BLOB", {"bad": {1, 2}})
        with self.assertRaises(core.TrustError):
            trust.cache_put(self.root, "SCAN_BLOB", {"bad": {1, 2}}, self.PAYLOAD)
        with self.assertRaises(core.TrustError):
            trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, ["not", "a", "dict"])
        with self.assertRaises(core.TrustError):
            trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, {"bad": object()})

    def test_cache_symlink_file_raises(self):
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        target = self.tmp / "real-cache-target.json"
        os.replace(path, target)
        os.symlink(target, path)
        with self.assertRaises(core.TrustError):
            trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        # Broken symlink at the cache file path is also a TrustError.
        os.unlink(path)
        os.symlink(self.tmp / "missing-cache-target.json", path)
        with self.assertRaises(core.TrustError):
            trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

    def test_cache_symlink_directories_raise(self):
        # (a) <root>/cache is a symlink
        root_a = self.new_root("root-a")
        ext_a = self.tmp / "ext-a"
        ext_a.mkdir(mode=0o700)
        os.chmod(ext_a, 0o700)
        os.symlink(ext_a, root_a / "cache")
        with self.assertRaises(core.TrustError):
            trust.cache_get(root_a, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(root_a, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

        # (b) <root>/cache/scan is a symlink
        root_b = self.new_root("root-b")
        (root_b / "cache").mkdir(mode=0o700)
        ext_b = self.tmp / "ext-b"
        (ext_b / "scan").mkdir(parents=True, mode=0o700)
        os.chmod(ext_b, 0o700)
        os.chmod(ext_b / "scan", 0o700)
        os.symlink(ext_b / "scan", root_b / "cache" / "scan")
        with self.assertRaises(core.TrustError):
            trust.cache_get(root_b, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(root_b, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

        # (c) <root>/cache/scan/v1 is a symlink
        root_c = self.new_root("root-c")
        (root_c / "cache" / "scan").mkdir(parents=True, mode=0o700)
        os.chmod(root_c / "cache", 0o700)
        os.chmod(root_c / "cache" / "scan", 0o700)
        ext_c = self.tmp / "ext-c"
        (ext_c / "v1").mkdir(parents=True, mode=0o700)
        os.chmod(ext_c, 0o700)
        os.chmod(ext_c / "v1", 0o700)
        os.symlink(ext_c / "v1", root_c / "cache" / "scan" / "v1")
        with self.assertRaises(core.TrustError):
            trust.cache_get(root_c, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(root_c, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

    def test_cache_modes_enforced(self):
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        v1_dir = path.parent
        kind_dir = v1_dir.parent
        cache_dir = kind_dir.parent

        # File mode must be exactly 0600.
        for mode in (0o644, 0o400, 0o700, 0o660):
            with self.subTest(file_mode=oct(mode)):
                os.chmod(path, mode)
                with self.assertRaises(core.TrustError):
                    trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM)
                with self.assertRaises(core.TrustError):
                    trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
                os.chmod(path, 0o600)

        for directory in (v1_dir, kind_dir, cache_dir):
            with self.subTest(directory=directory.name):
                os.chmod(directory, 0o755)
                with self.assertRaises(core.TrustError):
                    trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM)
                with self.assertRaises(core.TrustError):
                    trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
                os.chmod(directory, 0o700)
                self.assertEqual(
                    trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM), self.PAYLOAD
                )

    def test_cache_root_validation(self):
        missing = self.tmp / "missing-root"
        self.assertIsNone(trust.cache_get(missing, "SCAN_BLOB", CACHE_KM))
        with self.assertRaises(core.TrustError):
            trust.cache_put(missing, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

        bad_mode = self.new_root("bad-mode-root")
        os.chmod(bad_mode, 0o755)
        with self.assertRaises(core.TrustError):
            trust.cache_get(bad_mode, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(bad_mode, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

        real = self.new_root("real-root-for-link")
        link = self.tmp / "link-root-for-cache"
        os.symlink(real, link)
        with self.assertRaises(core.TrustError):
            trust.cache_get(link, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(link, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

        file_root = self.write_file(self.tmp / "file-root-for-cache", b"x", mode=0o600)
        with self.assertRaises(core.TrustError):
            trust.cache_get(file_root, "SCAN_BLOB", CACHE_KM)
        with self.assertRaises(core.TrustError):
            trust.cache_put(file_root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

        fake_uid = os.getuid() + 1
        fresh = self.new_root("owner-mismatch-root")
        with mock.patch("aharness.trust.os.getuid", return_value=fake_uid):
            with self.assertRaises(core.TrustError):
                trust.cache_get(fresh, "SCAN_BLOB", CACHE_KM)
            with self.assertRaises(core.TrustError):
                trust.cache_put(fresh, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)

    def test_cache_creates_missing_nested_directories(self):
        root = self.new_root("nested-root")
        (root / "cache").mkdir(mode=0o700)
        os.chmod(root / "cache", 0o700)
        self.assertIsNone(trust.cache_get(root, "SCAN_BLOB", CACHE_KM))
        key = trust.cache_put(root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(root, "SCAN_BLOB", key)
        self.assertTrue(path.is_file())
        self.assertEqual(stat_mode(path.parent), 0o700)
        self.assertEqual(stat_mode(path.parent.parent), 0o700)
        self.assertEqual(trust.cache_get(root, "SCAN_BLOB", CACHE_KM), self.PAYLOAD)

    def test_cache_overwrite_and_no_temp_leftovers(self):
        key1 = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, {"v": 1})
        key2 = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, {"v": 2})
        self.assertEqual(key1, key2)
        self.assertEqual(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM), {"v": 2})
        path = self.cache_path(self.root, "SCAN_BLOB", key1)
        self.assertEqual([p.name for p in path.parent.iterdir()], [f"{key1}.json"])
        self.assertEqual(stat_mode(path), 0o600)

    def test_cache_key_material_requires_six_contract_keys(self):
        # Every required key must be present and a non-empty string.
        for key in sorted(trust._CACHE_REQUIRED_KEY_MATERIAL):
            with self.subTest(missing=key):
                km = dict(CACHE_KM)
                del km[key]
                for kind in ("SCAN_BLOB", "HTTP_METADATA"):
                    with self.subTest(kind=kind, case="missing"):
                        with self.assertRaises(core.TrustError) as cm:
                            trust.cache_put(self.root, kind, km, self.PAYLOAD)
                        self.assertEqual(cm.exception.code, "cache_key_material")
                        with self.assertRaises(core.TrustError) as cm2:
                            trust.cache_get(self.root, kind, km)
                        self.assertEqual(cm2.exception.code, "cache_key_material")
        for key in sorted(trust._CACHE_REQUIRED_KEY_MATERIAL):
            for bad in ("", None, 1, [], {}, True):
                with self.subTest(key=key, bad=bad):
                    km = dict(CACHE_KM)
                    km[key] = bad
                    with self.assertRaises(core.TrustError) as cm:
                        trust.cache_put(self.root, "SCAN_BLOB", km, self.PAYLOAD)
                    self.assertEqual(cm.exception.code, "cache_key_material")
                    with self.assertRaises(core.TrustError):
                        trust.cache_get(self.root, "SCAN_BLOB", km)
        # The reported bypass material (unrelated key only) is refused.
        for kind in ("SCAN_BLOB", "HTTP_METADATA"):
            with self.subTest(kind=kind, case="unrelated"):
                with self.assertRaises(core.TrustError):
                    trust.cache_put(self.root, kind, {"unrelated": "x"}, self.PAYLOAD)
                with self.assertRaises(core.TrustError):
                    trust.cache_get(self.root, kind, {"unrelated": "x"})

    def test_cache_key_material_allows_extra_keys(self):
        km = dict(CACHE_KM)
        km["query_hash"] = "sha256:" + "f" * 64
        km["extra"] = "allowed"
        key = trust.cache_put(self.root, "SCAN_BLOB", km, self.PAYLOAD)
        self.assertEqual(len(key), 64)
        self.assertEqual(trust.cache_get(self.root, "SCAN_BLOB", km), self.PAYLOAD)
        http_km = dict(CACHE_KM)
        http_km["query_hash"] = "sha256:" + "e" * 64
        key_http = trust.cache_put(self.root, "HTTP_METADATA", http_km, self.PAYLOAD)
        self.assertEqual(
            trust.cache_get(self.root, "HTTP_METADATA", http_km), self.PAYLOAD
        )
        self.assertNotEqual(key, key_http)

    def test_cache_get_permission_error_raises_not_miss(self):
        import errno as _errno

        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, self.PAYLOAD)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        real_open = os.open

        for err in (_errno.EACCES, _errno.EPERM):
            with self.subTest(errno=err):

                def fake_open(target, flags, *args, _err=err, **kwargs):
                    if str(target) == str(path):
                        raise PermissionError(
                            _err, os.strerror(_err), str(target)
                        )
                    return real_open(target, flags, *args, **kwargs)

                with mock.patch.object(trust.os, "open", side_effect=fake_open):
                    with self.assertRaises(core.TrustError) as cm:
                        trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM)
                self.assertEqual(cm.exception.code, "cache_open")

        # ENOENT stays a normal cache miss.
        real_open2 = os.open

        def enoent_open(target, flags, *args, **kwargs):
            if str(target) == str(path):
                raise FileNotFoundError(_errno.ENOENT, "gone", str(target))
            return real_open2(target, flags, *args, **kwargs)

        with mock.patch.object(trust.os, "open", side_effect=enoent_open):
            self.assertIsNone(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM))

    def test_cache_unicode_payload_roundtrip(self):
        payload = {"text": "한글 – 대시", "emoji": "🔐", "nested": {"é": "ü"}}
        key = trust.cache_put(self.root, "SCAN_BLOB", CACHE_KM, payload)
        path = self.cache_path(self.root, "SCAN_BLOB", key)
        raw = path.read_bytes()
        self.assertIn("한글".encode("utf-8"), raw)
        self.assertEqual(trust.cache_get(self.root, "SCAN_BLOB", CACHE_KM), payload)


def stat_mode(path):
    import stat as _stat

    return _stat.S_IMODE(os.lstat(path).st_mode)


# ===========================================================================
# Install manifest
# ===========================================================================
class ManifestTests(_TrustTestBase):
    def manifest(self, files):
        return {"schema_version": 1, "files": files}

    def test_manifest_absent_passes(self):
        self.assertIsNone(trust.verify_install_manifest(self.root))
        self.assertIsNone(trust.verify_install_manifest(self.tmp / "no-such-root"))

    def test_manifest_empty_files_passes(self):
        self.write_json("install-manifest.json", self.manifest({}))
        self.assertIsNone(trust.verify_install_manifest(self.root))

    def test_manifest_valid_passes(self):
        a = self.write_file("lib/mod.py", b"print('hi')\n", mode=0o644)
        b = self.write_file("tool.sh", b"#!/bin/sh\necho ok\n", mode=0o755)
        c = self.write_file("nested/deep/data.txt", b"data", mode=0o644)
        self.write_file("unlisted.txt", b"extra", mode=0o644)
        files = {
            "lib/mod.py": core.sha256_bytes(a.read_bytes()),
            "tool.sh": core.sha256_bytes(b.read_bytes()),
            "nested/deep/data.txt": core.sha256_bytes(c.read_bytes()),
        }
        self.write_json("install-manifest.json", self.manifest(files))
        self.assertIsNone(trust.verify_install_manifest(self.root))

    def test_manifest_mismatch_raises(self):
        self.write_file("lib/mod.py", b"print('hi')\n", mode=0o644)
        files = {"lib/mod.py": core.sha256_bytes(b"something else")}
        self.write_json("install-manifest.json", self.manifest(files))
        with self.assertRaises(core.TrustError):
            trust.verify_install_manifest(self.root)

    def test_manifest_missing_file_raises(self):
        files = {"lib/absent.py": core.sha256_bytes(b"whatever")}
        self.write_json("install-manifest.json", self.manifest(files))
        with self.assertRaises(core.TrustError):
            trust.verify_install_manifest(self.root)

    def test_manifest_symlink_file_raises(self):
        target = self.write_file(self.tmp / "outside.py", b"outside", mode=0o644)
        os.symlink(target, self.root / "link.py")
        files = {"link.py": core.sha256_bytes(b"outside")}
        self.write_json("install-manifest.json", self.manifest(files))
        with self.assertRaises(core.TrustError):
            trust.verify_install_manifest(self.root)

    def test_manifest_symlink_parent_dir_raises(self):
        ext = self.tmp / "extdir"
        ext.mkdir(mode=0o700)
        self.write_file(ext / "mod.py", b"mod", mode=0o644)
        os.symlink(ext, self.root / "src")
        files = {"src/mod.py": core.sha256_bytes(b"mod")}
        self.write_json("install-manifest.json", self.manifest(files))
        with self.assertRaises(core.TrustError):
            trust.verify_install_manifest(self.root)

    def test_manifest_invalid_relative_paths_raise(self):
        outside = self.write_file(self.tmp / "outside.txt", b"outside", mode=0o644)
        self.write_file("tool.sh", b"tool", mode=0o755)
        self.write_file("lib/mod.py", b"mod", mode=0o644)
        cases = [
            ("../outside.txt", core.sha256_bytes(b"outside")),
            (str(outside), core.sha256_bytes(b"outside")),
            ("lib/../tool.sh", core.sha256_bytes(b"tool")),
            ("./tool.sh", core.sha256_bytes(b"tool")),
            ("lib//mod.py", core.sha256_bytes(b"mod")),
            ("lib/", core.sha256_bytes(b"x")),
            ("", core.sha256_bytes(b"x")),
        ]
        for rel, digest in cases:
            with self.subTest(rel=rel):
                self.write_json(
                    "install-manifest.json", self.manifest({rel: digest})
                )
                with self.assertRaises(core.TrustError):
                    trust.verify_install_manifest(self.root)

    def test_manifest_bad_schema_raises(self):
        cases = [
            ("missing-files", {"schema_version": 1}),
            ("extra-key", {"schema_version": 1, "files": {}, "extra": 1}),
            ("schema-true", {"schema_version": True, "files": {}}),
            ("schema-2", {"schema_version": 2, "files": {}}),
            ("schema-str", {"schema_version": "1", "files": {}}),
            ("files-list", {"schema_version": 1, "files": []}),
            ("files-str", {"schema_version": 1, "files": "x"}),
            ("digest-short", {"schema_version": 1, "files": {"a.txt": "sha256:abc"}}),
            ("digest-no-prefix", {"schema_version": 1, "files": {"a.txt": "a" * 64}}),
            ("digest-upper", {"schema_version": 1, "files": {"a.txt": "sha256:" + "A" * 64}}),
            ("digest-int", {"schema_version": 1, "files": {"a.txt": 123}}),
            ("digest-none", {"schema_version": 1, "files": {"a.txt": None}}),
            ("doc-list", []),
            ("doc-str", "x"),
            ("doc-int", 5),
            ("doc-null", None),
        ]
        for desc, doc in cases:
            with self.subTest(desc=desc):
                self.write_json("install-manifest.json", doc)
                with self.assertRaises(core.TrustError):
                    trust.verify_install_manifest(self.root)

    def test_manifest_malformed_json_raises(self):
        for raw in (b"{broken", b"", b"null", b"\xff\xfe"):
            with self.subTest(raw=raw):
                self.write_file("install-manifest.json", raw)
                with self.assertRaises(core.TrustError):
                    trust.verify_install_manifest(self.root)

    def test_manifest_symlink_manifest_raises(self):
        real = self.write_json(self.tmp / "real-manifest.json", self.manifest({}))
        os.symlink(real, self.root / "install-manifest.json")
        with self.assertRaises(core.TrustError):
            trust.verify_install_manifest(self.root)

    def test_manifest_listed_path_is_directory_raises(self):
        (self.root / "adir").mkdir(mode=0o700)
        self.write_json(
            "install-manifest.json", self.manifest({"adir": "sha256:" + "a" * 64})
        )
        with self.assertRaises(core.TrustError):
            trust.verify_install_manifest(self.root)

    def test_manifest_owner_mismatch_raises(self):
        self.write_json("install-manifest.json", self.manifest({}))
        fake_uid = os.getuid() + 1
        with mock.patch("aharness.trust.os.getuid", return_value=fake_uid):
            with self.assertRaises(core.TrustError):
                trust.verify_install_manifest(self.root)

    def test_manifest_root_symlink_rejected(self):
        real = self.new_root("real-manifest-root")
        self.write_json(real / "install-manifest.json", self.manifest({}))
        link = self.tmp / "manifest-link-root"
        os.symlink(real, link)
        with self.assertRaises(core.TrustError):
            trust.verify_install_manifest(link)

    # -- V-03: load_context runs the manifest check on startup ---------------
    def test_load_context_verifies_valid_manifest(self):
        mod = self.write_file("lib/mod.py", b"print('hi')\n", mode=0o644)
        self.write_json(
            "install-manifest.json",
            self.manifest({"lib/mod.py": core.sha256_bytes(mod.read_bytes())}),
        )
        ctx = trust.load_context(self.root)
        self.assertEqual(ctx.root, str(self.root))

    def test_load_context_mismatched_manifest_raises(self):
        self.write_file("lib/mod.py", b"print('hi')\n", mode=0o644)
        self.write_json(
            "install-manifest.json",
            self.manifest({"lib/mod.py": core.sha256_bytes(b"tampered")}),
        )
        with self.assertRaises(core.TrustError) as cm:
            trust.load_context(self.root)
        self.assertEqual(cm.exception.code, "manifest_mismatch")
        self.assertEqual(cm.exception.exit_code, core.ExitCode.TRUST_OR_USAGE)

    def test_load_context_manifest_missing_listed_file_raises(self):
        self.write_json(
            "install-manifest.json",
            self.manifest({"lib/absent.py": core.sha256_bytes(b"x")}),
        )
        with self.assertRaises(core.TrustError) as cm:
            trust.load_context(self.root)
        self.assertEqual(cm.exception.code, "manifest_missing")

    def test_load_context_manifest_symlink_raises(self):
        real = self.write_json(self.tmp / "real-manifest-2.json", self.manifest({}))
        os.symlink(real, self.root / "install-manifest.json")
        with self.assertRaises(core.TrustError):
            trust.load_context(self.root)

    def test_load_context_manifest_schema_error_raises(self):
        self.write_json("install-manifest.json", {"schema_version": 1})
        with self.assertRaises(core.TrustError):
            trust.load_context(self.root)


# ===========================================================================
# Invalid path strings (V-04): never leak ValueError / UnicodeEncodeError
# ===========================================================================
class InvalidPathTests(_TrustTestBase):
    BAD_PATHS = ("\x00", "/tmp/bad\x00root", "bad\ud800root")

    def test_load_context_bad_root_is_trust_error(self):
        for bad in self.BAD_PATHS:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(core.TrustError) as cm:
                    trust.load_context(bad)
                self.assertEqual(cm.exception.exit_code, core.ExitCode.TRUST_OR_USAGE)

    def test_load_policy_and_allowlist_bad_root_are_trust_errors(self):
        for bad in self.BAD_PATHS:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(core.TrustError):
                    trust.load_policy(bad)
                with self.assertRaises(core.TrustError):
                    trust.load_allowlist(bad)

    def test_verify_install_manifest_bad_root_is_trust_error(self):
        for bad in self.BAD_PATHS:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(core.TrustError):
                    trust.verify_install_manifest(bad)

    def test_cache_bad_root_is_trust_error(self):
        for bad in self.BAD_PATHS:
            with self.subTest(bad=repr(bad)):
                with self.assertRaises(core.TrustError):
                    trust.cache_get(bad, "SCAN_BLOB", CACHE_KM)
                with self.assertRaises(core.TrustError):
                    trust.cache_put(bad, "SCAN_BLOB", CACHE_KM, {"x": 1})


class SurrogateTextTests(_TrustTestBase):
    """V-12/V-13: lone surrogates in trust documents must be TrustError, never exit 7."""

    SUR = "\ud800"

    def test_policy_version_lone_surrogate_is_trust_error(self):
        self.write_json("policy.json", self.policy_set(["policy_version"], "v" + self.SUR))
        with self.assertRaises(core.TrustError) as cm:
            trust.load_context(self.root)
        self.assertEqual(cm.exception.exit_code, core.ExitCode.TRUST_OR_USAGE)

    def test_policy_nested_string_lone_surrogate_is_trust_error(self):
        self.write_json("policy.json", self.policy_set(["audit", "roots"], ["~/" + self.SUR]))
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

    def test_judge_endpoint_lone_surrogate_is_trust_error(self):
        ep = "unix:///" + self.SUR + "/.audit-harness/run/j.sock"
        self.write_json("policy.json", self.policy_set(["judge", "endpoint"], ep))
        with self.assertRaises(core.TrustError):
            trust.load_policy(self.root)

    def test_allowlist_version_lone_surrogate_is_trust_error(self):
        doc = allowlist_doc([])
        doc["allowlist_version"] = "v" + self.SUR
        self.write_json("allowlist.json", doc)
        with self.assertRaises(core.TrustError):
            trust.load_allowlist(self.root)

    def test_manifest_relpath_lone_surrogate_is_trust_error(self):
        self.write_file("aharness/core.py", b"x")
        manifest = {
            "schema_version": 1,
            "files": {self.SUR + "/core.py": "sha256:" + "0" * 64},
        }
        self.write_json("install-manifest.json", manifest)
        with self.assertRaises(core.TrustError) as cm:
            trust.verify_install_manifest(self.root)
        self.assertEqual(cm.exception.exit_code, core.ExitCode.TRUST_OR_USAGE)


if __name__ == "__main__":
    unittest.main()
