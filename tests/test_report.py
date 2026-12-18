"""Tests for aharness.report (M1)."""
from __future__ import annotations

import json
import unittest

from aharness import core, report

POLICY_HASH = "sha256:" + "d" * 64
ALLOWLIST_HASH = "sha256:" + "e" * 64

RESULT_KEYS = {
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

SUMMARY_KEYS = {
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

COVERAGE_KEYS = {"complete", "cve", "registry", "gaps"}


def make_result(**overrides):
    """Build a valid scan-result via the public API; overrides win."""
    params = dict(
        target="/tmp/demo",
        mode="SCAN",
        policy={"schema_version": 1},
        policy_hash=POLICY_HASH,
        allowlist_hash=ALLOWLIST_HASH,
        started_at="2026-12-18T01:00:00Z",
        finished_at="2026-12-18T01:00:01Z",
        verdict=core.Verdict.CLEAN,
        exit_code=0,
        complete=True,
        findings=[],
        errors=[],
        summary={"files_scanned": 3, "bytes_scanned": 100},
        coverage={},
    )
    params.update(overrides)
    return report.build_scan_result(**params)


class RunIdTests(unittest.TestCase):
    def test_run_id_format(self):
        run_id = report.new_run_id()
        self.assertRegex(run_id, r"^R-[0-9a-f]{16}$")
        self.assertIsNotNone(core.RUN_ID_RE.match(run_id))
        self.assertEqual(len(run_id), 18)

    def test_run_ids_are_unique(self):
        ids = {report.new_run_id() for _ in range(200)}
        self.assertEqual(len(ids), 200)


class ErrorEntryTests(unittest.TestCase):
    def test_basic_shape(self):
        exc = core.ScanError("boom", path="/tmp/x")
        entry = report.error_entry(exc)
        self.assertEqual(set(entry), {"stage", "code", "message", "path"})
        self.assertEqual(entry["stage"], "scan")
        self.assertEqual(entry["code"], "error")
        self.assertEqual(entry["message"], "boom")
        self.assertEqual(entry["path"], "/tmp/x")

    def test_no_path_key_when_absent(self):
        entry = report.error_entry(core.TrustError("nope"))
        self.assertEqual(set(entry), {"stage", "code", "message"})
        self.assertEqual(entry["stage"], "trust")

    def test_message_capped_at_240(self):
        exc = core.ScanError("a" * 500)
        entry = report.error_entry(exc)
        self.assertEqual(len(entry["message"]), 240)
        self.assertEqual(entry["message"], "a" * 240)

    def test_exact_240_message_untouched(self):
        exc = core.ScanError("b" * 240)
        self.assertEqual(report.error_entry(exc)["message"], "b" * 240)

    def test_message_escaped_no_raw_control_or_hidden(self):
        exc = core.ScanError("\x1b[31mboom\x1b[0m\u200b\u202emore")
        entry = report.error_entry(exc)
        msg = entry["message"]
        self.assertNotIn("\x1b", msg)
        self.assertNotIn("\u200b", msg)
        self.assertNotIn("\u202e", msg)
        self.assertIn("{U+001B}", msg)
        self.assertIn("{U+200B}", msg)
        self.assertIn("{U+202E}", msg)
        self.assertLessEqual(len(msg), 240)

    def test_escape_expansion_still_respects_240(self):
        exc = core.ScanError("\x1b" * 200)
        entry = report.error_entry(exc)
        self.assertLessEqual(len(entry["message"]), 240)
        self.assertNotIn("\x1b", entry["message"])

    def test_path_escaped(self):
        exc = core.ScanError("boom", path="/tmp/\x1b[2Jevil\u200b")
        entry = report.error_entry(exc)
        self.assertNotIn("\x1b", entry["path"])
        self.assertNotIn("\u200b", entry["path"])
        self.assertIn("{U+001B}", entry["path"])
        self.assertLessEqual(len(entry["path"]), core.MAX_PATH_CHARS)

    def test_entry_is_json_serializable(self):
        entry = report.error_entry(core.ScanError("x\x1b", path="/tmp/y"))
        json.loads(json.dumps(entry, ensure_ascii=True))

    def test_non_harness_error_rejected(self):
        with self.assertRaises(core.ReportError):
            report.error_entry(ValueError("not a harness error"))  # type: ignore[arg-type]


class BuildScanResultTests(unittest.TestCase):
    def test_required_keys_exact(self):
        doc = make_result()
        self.assertEqual(set(doc), RESULT_KEYS)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["kind"], "scan-result")
        self.assertEqual(doc["mode"], "SCAN")
        self.assertEqual(doc["target"], "/tmp/demo")
        self.assertEqual(doc["ruleset_version"], core.RULESET_VERSION)
        self.assertEqual(doc["policy_hash"], POLICY_HASH)
        self.assertEqual(doc["allowlist_hash"], ALLOWLIST_HASH)
        self.assertEqual(doc["started_at"], "2026-12-18T01:00:00Z")
        self.assertEqual(doc["finished_at"], "2026-12-18T01:00:01Z")
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["exit_code"], 0)
        self.assertIs(doc["complete"], True)
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["errors"], [])
        self.assertEqual(doc["judge"], {"used": False})

    def test_summary_defaults_merged_with_caller_values(self):
        doc = make_result(summary={"files_scanned": 7, "cache_hits": 2})
        summary = doc["summary"]
        self.assertEqual(set(summary), SUMMARY_KEYS)
        self.assertEqual(summary["files_scanned"], 7)
        self.assertEqual(summary["cache_hits"], 2)
        for key in SUMMARY_KEYS - {"files_scanned", "cache_hits"}:
            self.assertEqual(summary[key], 0, f"{key} should default to 0")

    def test_summary_full_caller_dict_preserved(self):
        given = {key: idx + 1 for idx, key in enumerate(sorted(SUMMARY_KEYS))}
        doc = make_result(summary=given)
        self.assertEqual(doc["summary"], given)

    def test_summary_unknown_key_rejected(self):
        with self.assertRaises(core.ReportError):
            make_result(summary={"extra": 1})
        with self.assertRaises(core.ReportError):
            make_result(summary={"Files_scanned": 1})

    def test_summary_bad_value_type_rejected(self):
        for bad in ("3", 1.5, True, None, [1]):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                make_result(summary={"files_scanned": bad})

    def test_coverage_defaults(self):
        doc = make_result(coverage={})
        self.assertEqual(set(doc["coverage"]), COVERAGE_KEYS)
        self.assertEqual(
            doc["coverage"],
            {"complete": True, "cve": "NOT_REQUESTED", "registry": "NOT_REQUESTED", "gaps": []},
        )

    def test_coverage_complete_follows_complete_argument(self):
        doc = make_result(verdict="ERROR", exit_code=4, complete=False, coverage={})
        self.assertIs(doc["coverage"]["complete"], False)
        self.assertIs(doc["complete"], False)

    def test_coverage_caller_dict_merged(self):
        doc = make_result(coverage={"cve": "COMPLETE", "gaps": ["unreadable_dir:/x"]})
        self.assertEqual(
            doc["coverage"],
            {
                "complete": True,
                "cve": "COMPLETE",
                "registry": "NOT_REQUESTED",
                "gaps": ["unreadable_dir:/x"],
            },
        )

    def test_coverage_caller_overrides_complete(self):
        doc = make_result(coverage={"complete": False, "registry": "ERROR"})
        self.assertIs(doc["coverage"]["complete"], False)
        self.assertEqual(doc["coverage"]["registry"], "ERROR")
        self.assertEqual(doc["coverage"]["cve"], "NOT_REQUESTED")
        self.assertEqual(doc["coverage"]["gaps"], [])

    def test_coverage_bad_values_rejected(self):
        for bad in (
            {"cve": "MAYBE"},
            {"registry": None},
            {"cve": 1},
            {"gaps": "not-a-list"},
            {"gaps": [1]},
            {"gaps": [None]},
            {"complete": 1},
            {"complete": "true"},
            {"extra": 1},
        ):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                make_result(coverage=bad)

    def test_coverage_gap_capped_at_240(self):
        doc = make_result(coverage={"gaps": ["g" * 300]})
        self.assertEqual(len(doc["coverage"]["gaps"][0]), 240)

    def test_verdict_enum_and_str_compatible(self):
        doc = make_result(verdict=core.Verdict.HARD_BLOCK, exit_code=1)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")
        self.assertIsInstance(doc["verdict"], str)
        doc = make_result(verdict="GRAY", exit_code=2)
        self.assertEqual(doc["verdict"], "GRAY")
        doc = make_result(verdict=core.Verdict.GRAY, exit_code=2)
        self.assertEqual(doc["verdict"], "GRAY")
        for code in (3, 4, 5, 6, 7):
            doc = make_result(verdict=core.Verdict.ERROR, exit_code=code, complete=False)
            self.assertEqual(doc["verdict"], "ERROR")
            self.assertEqual(doc["exit_code"], code)

    def test_invalid_verdict_rejected(self):
        for bad in ("BOGUS", "clean", "", None, 0, "CLEAN "):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                make_result(verdict=bad, exit_code=0)

    def test_exit_code_type_and_range_rejected(self):
        for bad in (-1, 8, 9, "0", None, True, False, 1.0):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                make_result(verdict="CLEAN", exit_code=bad)

    def test_inconsistent_verdict_exit_pairs_rejected(self):
        for verdict, code in (
            ("HARD_BLOCK", 0),
            ("CLEAN", 1),
            ("CLEAN", 7),
            ("GRAY", 0),
            ("GRAY", 1),
            ("ERROR", 0),
            ("ERROR", 1),
            ("ERROR", 2),
            ("HARD_BLOCK", 2),
        ):
            with self.subTest(verdict=verdict, code=code):
                with self.assertRaises(core.ReportError) as ctx:
                    make_result(verdict=verdict, exit_code=code)
                self.assertEqual(str(ctx.exception), "inconsistent verdict/exit_code")

    def test_invalid_mode_rejected(self):
        for bad in ("scan", "AUDIT", "", None, 1):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                make_result(mode=bad)
        doc = make_result(mode="PRE_TOOL_USE")
        self.assertEqual(doc["mode"], "PRE_TOOL_USE")

    def test_complete_must_be_bool(self):
        for bad in (1, 0, "true", None):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                make_result(complete=bad)

    def test_run_id_explicit_and_invalid(self):
        doc = make_result(run_id="R-0123456789abcdef")
        self.assertEqual(doc["run_id"], "R-0123456789abcdef")
        for bad in ("R-XYZ", "0123456789abcdef", "R-0123456789ABCDEF", "", 123):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                make_result(run_id=bad)

    def test_default_run_id_format(self):
        doc = make_result()
        self.assertRegex(doc["run_id"], r"^R-[0-9a-f]{16}$")

    def test_target_type_and_length(self):
        with self.assertRaises(core.ReportError):
            make_result(target=None)
        with self.assertRaises(core.ReportError):
            make_result(target=123)
        doc = make_result(target="/" + "x" * 2000)
        self.assertEqual(len(doc["target"]), core.MAX_PATH_CHARS)

    def test_findings_and_errors_copied(self):
        finding = {"finding_id": "F-" + "a" * 32, "rule_id": "WRM-001"}
        error = {"stage": "scan", "code": "missing", "message": "gone"}
        findings = [finding]
        errors = [error]
        doc = make_result(findings=findings, errors=errors)
        self.assertEqual(doc["findings"], [finding])
        self.assertEqual(doc["errors"], [error])
        findings.append({})
        errors.append({})
        self.assertEqual(len(doc["findings"]), 1)
        self.assertEqual(len(doc["errors"]), 1)
        with self.assertRaises(core.ReportError):
            make_result(findings=["nope"])
        with self.assertRaises(core.ReportError):
            make_result(errors=[1])

    def test_policy_must_be_mapping(self):
        with self.assertRaises(core.ReportError):
            make_result(policy=None)
        with self.assertRaises(core.ReportError):
            make_result(policy=["not", "a", "dict"])

    def test_required_string_fields_validated(self):
        for name in ("policy_hash", "allowlist_hash", "started_at", "finished_at", "ruleset_version"):
            for bad in ("", None, 5):
                with self.subTest(name=name, bad=bad), self.assertRaises(core.ReportError):
                    make_result(**{name: bad})

    def test_ruleset_version_override(self):
        doc = make_result(ruleset_version="2026.12.18+rules.test")
        self.assertEqual(doc["ruleset_version"], "2026.12.18+rules.test")


class RenderJsonTests(unittest.TestCase):
    def test_roundtrip_and_single_trailing_newline(self):
        doc = make_result(summary={"files_scanned": 2, "bytes_scanned": 42})
        out = report.render_json(doc)
        self.assertIsInstance(out, str)
        self.assertTrue(out.endswith("\n"))
        self.assertFalse(out.endswith("\n\n"))
        self.assertEqual(json.loads(out), doc)

    def test_compact_sorted_ascii(self):
        doc = make_result()
        out = report.render_json(doc)
        expected = json.dumps(doc, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        self.assertEqual(out, expected + "\n")
        self.assertTrue(out.isascii())
        keys = list(json.loads(out).keys())
        self.assertEqual(keys, sorted(keys))

    def test_non_ascii_and_control_are_ascii_escaped(self):
        doc = make_result(target="/tmp/\x1b[31m\u200b한글")
        out = report.render_json(doc)
        self.assertTrue(out.isascii())
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\u200b", out)
        self.assertNotIn("한글", out)
        self.assertIn("\\u001b", out)
        self.assertIn("\\u200b", out)
        self.assertEqual(json.loads(out), doc)

    def test_invalid_doc(self):
        with self.assertRaises(core.ReportError):
            report.render_json(["not", "a", "dict"])  # type: ignore[arg-type]
        with self.assertRaises(core.ReportError):
            report.render_json({"bad": object()})
        with self.assertRaises(core.ReportError):
            report.render_json({"bad": float("nan")})


class RenderTextTests(unittest.TestCase):
    def test_first_line_and_no_extra_lists_for_clean(self):
        doc = make_result(summary={"files_scanned": 12, "bytes_scanned": 34567})
        text = report.render_text(doc)
        lines = text.splitlines()
        self.assertEqual(len(lines), 1, lines)
        self.assertTrue(
            lines[0].startswith(
                "verdict=CLEAN exit=0 complete=true files=12 bytes=34567 findings=0 errors=0"
            ),
            lines[0],
        )
        self.assertIn("target=/tmp/demo", lines[0])
        self.assertTrue(text.endswith("\n"))
        self.assertFalse(text.endswith("\n\n"))

    def test_verdict_lines(self):
        doc = make_result(verdict="HARD_BLOCK", exit_code=1, summary={"findings": 1, "hard": 1})
        first = report.render_text(doc).splitlines()[0]
        self.assertTrue(first.startswith("verdict=HARD_BLOCK exit=1 complete=true"), first)
        self.assertIn("findings=1", first)

        doc = make_result(verdict="ERROR", exit_code=4, complete=False, summary={"errors": 2})
        first = report.render_text(doc).splitlines()[0]
        self.assertTrue(first.startswith("verdict=ERROR exit=4 complete=false"), first)
        self.assertIn("errors=2", first)

    def test_target_ansi_and_hidden_chars_escaped(self):
        doc = make_result(target="/tmp/\x1b[31m\u200bevil\u202e")
        text = report.render_text(doc)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u200b", text)
        self.assertNotIn("\u202e", text)
        self.assertIn("{U+001B}", text)
        self.assertIn("{U+200B}", text)
        self.assertIn("{U+202E}", text)
        # same check at the byte level
        raw = text.encode("utf-8")
        self.assertNotIn(b"\x1b", raw)
        self.assertNotIn("\u200b".encode("utf-8"), raw)

    def test_error_lines_escaped(self):
        err = report.error_entry(
            core.ScanError("\x1b[2Jhidden\u200bmsg", path="/tmp/\x1b[31mp", code="unreadable")
        )
        doc = make_result(
            verdict="ERROR",
            exit_code=4,
            complete=False,
            errors=[err],
            summary={"errors": 1},
        )
        text = report.render_text(doc)
        lines = text.splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertTrue(lines[1].startswith("error stage=scan code=unreadable"), lines[1])
        self.assertIn("message=", lines[1])
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u200b", text)
        self.assertIn("{U+001B}", text)
        self.assertIn("{U+200B}", text)

    def test_error_message_with_newline_stays_on_one_line(self):
        doc = make_result(
            verdict="ERROR",
            exit_code=4,
            complete=False,
            errors=[{"stage": "scan", "code": "missing", "message": "line1\nline2\r\nline3"}],
        )
        text = report.render_text(doc)
        self.assertEqual(len(text.splitlines()), 2, text.splitlines())
        self.assertNotIn("\n", text.splitlines()[1])
        self.assertIn("{U+000A}", text)
        self.assertIn("{U+000D}", text)

    def test_finding_lines_escaped(self):
        finding = {
            "schema_version": 1,
            "finding_id": "F-" + "b" * 32,
            "rule_id": "WRM-002",
            "rule_version": "1.0",
            "parser_version": "surface-json-1",
            "class": "WORM",
            "hard": True,
            "judgeable": False,
            "status": "OPEN",
            "provenance": "REPO_CONFIG",
            "content_hash": "sha256:" + "a" * 64,
            "span_hash": "sha256:" + "b" * 64,
            "path": ".claude/\x1b[31msettings\u200b.json",
            "span": {"start": 1, "end": 5, "line": 8},
            "evidence": {"escaped": "x", "truncated": False, "redactions": 0},
        }
        doc = make_result(findings=[finding], summary={"findings": 1, "hard": 1})
        text = report.render_text(doc)
        lines = text.splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertTrue(lines[1].startswith("finding id=F-" + "b" * 32), lines[1])
        self.assertIn("rule=WRM-002", lines[1])
        self.assertIn("hard=true", lines[1])
        self.assertIn("line=8", lines[1])
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u200b", text)
        self.assertIn("{U+001B}", text)
        self.assertIn("{U+200B}", text)

    def test_no_ansi_in_any_output(self):
        doc = make_result(
            target="\x1b]0;title\x07/tmp",
            verdict="ERROR",
            exit_code=4,
            complete=False,
            errors=[report.error_entry(core.ScanError("\x1b[31mred\x1b[0m", path="/tmp/\x1b"))],
            coverage={"gaps": ["x\x1b"]},
        )
        text = report.render_text(doc)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)
        self.assertNotIn("\x9b", text)

    def test_partial_doc_does_not_crash(self):
        text = report.render_text({"verdict": "CLEAN", "exit_code": 0, "complete": True})
        self.assertTrue(text.startswith("verdict=CLEAN exit=0 complete=true"), text)

    def test_non_mapping_rejected(self):
        with self.assertRaises(core.ReportError):
            report.render_text("nope")  # type: ignore[arg-type]


class ExitForTests(unittest.TestCase):
    def test_valid_mapping(self):
        cases = [
            ("CLEAN", 0, 0),
            ("HARD_BLOCK", 1, 1),
            ("GRAY", 2, 2),
            ("ERROR", 3, 3),
            ("ERROR", 4, 4),
            ("ERROR", 5, 5),
            ("ERROR", 6, 6),
            ("ERROR", 7, 7),
        ]
        for verdict, code, expected in cases:
            with self.subTest(verdict=verdict, code=code):
                result = report.exit_for(verdict, code)
                self.assertEqual(result, expected)
                self.assertIs(type(result), int)

    def test_accepts_core_verdict_enum(self):
        self.assertEqual(report.exit_for(core.Verdict.CLEAN, 0), 0)
        self.assertEqual(report.exit_for(core.Verdict.HARD_BLOCK, 1), 1)
        self.assertEqual(report.exit_for(core.Verdict.GRAY, 2), 2)
        self.assertEqual(report.exit_for(core.Verdict.ERROR, 4), 4)

    def test_inconsistent_pairs_raise_exact_message(self):
        cases = [
            ("HARD_BLOCK", 0),
            ("CLEAN", 1),
            ("CLEAN", 2),
            ("CLEAN", 3),
            ("CLEAN", 7),
            ("GRAY", 0),
            ("GRAY", 1),
            ("GRAY", 4),
            ("ERROR", 0),
            ("ERROR", 1),
            ("ERROR", 2),
            ("HARD_BLOCK", 4),
            (core.Verdict.ERROR, 0),
            (core.Verdict.CLEAN, 4),
        ]
        for verdict, code in cases:
            with self.subTest(verdict=verdict, code=code):
                with self.assertRaises(core.ReportError) as ctx:
                    report.exit_for(verdict, code)
                self.assertEqual(str(ctx.exception), "inconsistent verdict/exit_code")
                self.assertEqual(ctx.exception.exit_code, core.ExitCode.INTERNAL_OR_REPORT)
                self.assertEqual(ctx.exception.stage, "report")

    def test_invalid_exit_code_values(self):
        for bad in (-1, -5, 8, 9, 100, "0", None, True, False, 1.0, [0]):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                report.exit_for("CLEAN", bad)  # type: ignore[arg-type]

    def test_invalid_verdict_values(self):
        for bad in ("clean", "BOGUS", "", None, 0, "CLEAN ", 1):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                report.exit_for(bad, 0)  # type: ignore[arg-type]


class IntegrationTests(unittest.TestCase):
    def test_error_doc_end_to_end(self):
        errors = [
            report.error_entry(core.ScanError("cannot read \x1b[31m/x\x1b[0m", path="/tmp/x")),
            report.error_entry(core.ScanError("gone", path="/tmp/y", code="missing")),
        ]
        doc = make_result(
            target="/tmp/\x1b[1mrepo\u200b",
            verdict=core.Verdict.ERROR,
            exit_code=4,
            complete=False,
            errors=errors,
            summary={"files_scanned": 1, "bytes_scanned": 10, "errors": 2},
            coverage={"complete": False, "gaps": ["unreadable_dir:/tmp/x"]},
        )
        self.assertEqual(set(doc), RESULT_KEYS)
        self.assertEqual(len(doc["errors"]), 2)
        self.assertIs(doc["coverage"]["complete"], False)
        out_json = report.render_json(doc)
        self.assertEqual(json.loads(out_json), doc)
        out_text = report.render_text(doc)
        self.assertNotIn("\x1b", out_text)
        self.assertNotIn("\u200b", out_text)
        self.assertEqual(len(out_text.splitlines()), 3)
        self.assertEqual(report.exit_for(doc["verdict"], doc["exit_code"]), 4)

    def test_two_default_docs_get_distinct_run_ids(self):
        self.assertNotEqual(make_result()["run_id"], make_result()["run_id"])


if __name__ == "__main__":
    unittest.main()
