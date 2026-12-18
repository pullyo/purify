"""Tests for aharness.spdx (M2, W2-2)."""
from __future__ import annotations

import unittest

from aharness import spdx


class TestParseSuccess(unittest.TestCase):
    def test_single_id(self) -> None:
        node = spdx.parse_spdx_expression("MIT")
        self.assertEqual(node.op, "id")
        self.assertEqual(node.license_id, "MIT")
        self.assertEqual(node.exception, "")
        self.assertIsNone(node.left)
        self.assertIsNone(node.right)

    def test_id_case_preserved(self) -> None:
        node = spdx.parse_spdx_expression("mit")
        self.assertEqual(node.op, "id")
        self.assertEqual(node.license_id, "mit")

    def test_plus_and_licenseref(self) -> None:
        node = spdx.parse_spdx_expression("GPL-2.0+")
        self.assertEqual(node.op, "id")
        self.assertEqual(node.license_id, "GPL-2.0+")
        ref = spdx.parse_spdx_expression("LicenseRef-Custom-1.0")
        self.assertEqual(ref.license_id, "LicenseRef-Custom-1.0")

    def test_or_node(self) -> None:
        node = spdx.parse_spdx_expression("MIT OR Apache-2.0")
        self.assertEqual(node.op, "OR")
        self.assertEqual(node.left.op, "id")
        self.assertEqual(node.left.license_id, "MIT")
        self.assertEqual(node.right.license_id, "Apache-2.0")

    def test_and_binds_tighter_than_or(self) -> None:
        node = spdx.parse_spdx_expression("MIT OR Apache-2.0 AND GPL-3.0-only")
        self.assertEqual(node.op, "OR")
        self.assertEqual(node.left.license_id, "MIT")
        self.assertEqual(node.right.op, "AND")
        self.assertEqual(node.right.left.license_id, "Apache-2.0")
        self.assertEqual(node.right.right.license_id, "GPL-3.0-only")

    def test_parentheses_override_precedence(self) -> None:
        node = spdx.parse_spdx_expression("(MIT OR Apache-2.0) AND GPL-3.0-only")
        self.assertEqual(node.op, "AND")
        self.assertEqual(node.left.op, "OR")
        self.assertEqual(node.right.license_id, "GPL-3.0-only")

    def test_nested_parentheses(self) -> None:
        node = spdx.parse_spdx_expression("((MIT))")
        self.assertEqual(node.op, "id")
        self.assertEqual(node.license_id, "MIT")
        node2 = spdx.parse_spdx_expression("MIT AND (Apache-2.0 OR (GPL-2.0 AND ISC))")
        self.assertEqual(node2.op, "AND")
        self.assertEqual(node2.right.op, "OR")
        self.assertEqual(node2.right.right.op, "AND")

    def test_operators_case_insensitive(self) -> None:
        node = spdx.parse_spdx_expression("MIT and Apache-2.0 or GPL-3.0-only")
        self.assertEqual(node.op, "OR")
        self.assertEqual(node.left.op, "AND")
        self.assertEqual(node.left.left.license_id, "MIT")
        self.assertEqual(node.left.right.license_id, "Apache-2.0")
        self.assertEqual(node.right.license_id, "GPL-3.0-only")

    def test_with_node(self) -> None:
        node = spdx.parse_spdx_expression("Apache-2.0 WITH LLVM-exception")
        self.assertEqual(node.op, "WITH")
        self.assertEqual(node.license_id, "Apache-2.0")
        self.assertEqual(node.exception, "LLVM-exception")

    def test_with_case_insensitive_operator(self) -> None:
        node = spdx.parse_spdx_expression("GPL-2.0-only with Classpath-exception-2.0")
        self.assertEqual(node.op, "WITH")
        self.assertEqual(node.license_id, "GPL-2.0-only")
        self.assertEqual(node.exception, "Classpath-exception-2.0")

    def test_with_within_compound(self) -> None:
        node = spdx.parse_spdx_expression(
            "Apache-2.0 WITH LLVM-exception AND MIT"
        )
        self.assertEqual(node.op, "AND")
        self.assertEqual(node.left.op, "WITH")
        self.assertEqual(node.right.license_id, "MIT")

        node2 = spdx.parse_spdx_expression(
            "MIT OR GPL-2.0-only WITH Classpath-exception-2.0"
        )
        self.assertEqual(node2.op, "OR")
        self.assertEqual(node2.left.license_id, "MIT")
        self.assertEqual(node2.right.op, "WITH")
        self.assertEqual(node2.right.exception, "Classpath-exception-2.0")

    def test_whitespace_tolerance(self) -> None:
        node = spdx.parse_spdx_expression("  MIT\tOR\n Apache-2.0  ")
        self.assertEqual(node.op, "OR")
        self.assertEqual(node.left.license_id, "MIT")


class TestParseFailures(unittest.TestCase):
    def assertBad(self, expr) -> None:
        with self.assertRaises(spdx.SpdxError):
            spdx.parse_spdx_expression(expr)

    def test_empty(self) -> None:
        self.assertBad("")
        self.assertBad("   ")
        self.assertBad("\t\n")

    def test_missing_operand(self) -> None:
        self.assertBad("MIT AND")
        self.assertBad("AND MIT")
        self.assertBad("MIT OR")
        self.assertBad("OR MIT")
        self.assertBad("MIT AND OR Apache-2.0")
        self.assertBad("MIT OR OR Apache-2.0")
        self.assertBad("MIT AND AND MIT")
        self.assertBad("MIT Apache-2.0")

    def test_unbalanced_parentheses(self) -> None:
        self.assertBad("(MIT")
        self.assertBad("MIT)")
        self.assertBad("()")
        self.assertBad("(MIT OR Apache-2.0")
        self.assertBad("MIT OR (Apache-2.0))")
        self.assertBad("MIT OR (Apache-2.0")
        self.assertBad("((MIT)")
        self.assertBad("MIT (Apache-2.0)")
        self.assertBad("MIT AND (OR Apache-2.0)")
        self.assertBad("() MIT")

    def test_with_errors(self) -> None:
        self.assertBad("MIT WITH")
        self.assertBad("MIT WITH   ")
        self.assertBad("MIT with")
        self.assertBad("MIT WITH AND")
        self.assertBad("MIT WITH OR")
        self.assertBad("MIT WITH WITH")
        self.assertBad("MIT WITH (LLVM-exception)")
        self.assertBad("MIT WITH ()")
        self.assertBad("(MIT OR Apache-2.0) WITH LLVM-exception")
        self.assertBad("MIT WITH LLVM-exception WITH Other-exception")
        self.assertBad("WITH LLVM-exception")

    def test_invalid_characters(self) -> None:
        for expr in (
            "MIT@1.0",
            "MIT_1",
            "MIT/Apache-2.0",
            "MIT,Apache-2.0",
            "MIT;DROP",
            "LicenseRef-x:y",
            "\"MIT\"",
        ):
            with self.subTest(expr=expr):
                self.assertBad(expr)

    def test_non_string(self) -> None:
        self.assertBad(None)
        self.assertBad(123)


class TestLicenseIds(unittest.TestCase):
    def test_sorted_unique(self) -> None:
        node = spdx.parse_spdx_expression("MIT OR (Apache-2.0 AND MIT)")
        self.assertEqual(spdx.license_ids(node), ("Apache-2.0", "MIT"))

    def test_exception_not_included(self) -> None:
        node = spdx.parse_spdx_expression("GPL-2.0-only WITH Classpath-exception-2.0")
        self.assertEqual(spdx.license_ids(node), ("GPL-2.0-only",))

    def test_sorted_case_sensitive(self) -> None:
        node = spdx.parse_spdx_expression("Zlib AND 0BSD AND ISC")
        self.assertEqual(spdx.license_ids(node), ("0BSD", "ISC", "Zlib"))


class TestClassify(unittest.TestCase):
    def test_permissive(self) -> None:
        ids = [
            "MIT", "ISC", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0",
            "Unlicense", "CC0-1.0", "0BSD", "Zlib", "BSL-1.0", "Python-2.0",
            "PSF-2.0",
        ]
        for license_id in ids:
            with self.subTest(license_id=license_id):
                verdict = spdx.classify_license(license_id)
                self.assertEqual(verdict.spdx, license_id)
                self.assertEqual(verdict.licenses, (license_id,))
                self.assertEqual(verdict.families, ("permissive",))
                self.assertFalse(verdict.unknown)

    def test_weak_copyleft(self) -> None:
        ids = [
            "MPL-2.0", "EPL-2.0", "LGPL-2.0", "LGPL-2.0-only",
            "LGPL-2.0-or-later", "LGPL-2.1", "LGPL-2.1-only",
            "LGPL-2.1-or-later", "LGPL-3.0", "LGPL-3.0-only",
            "LGPL-3.0-or-later",
        ]
        for license_id in ids:
            with self.subTest(license_id=license_id):
                verdict = spdx.classify_license(license_id)
                self.assertEqual(verdict.families, ("weak_copyleft",))
                self.assertFalse(verdict.unknown)

    def test_strong_copyleft(self) -> None:
        ids = [
            "GPL-2.0", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0",
            "GPL-3.0-only", "GPL-3.0-or-later", "AGPL-3.0",
            "AGPL-3.0-only", "AGPL-3.0-or-later", "AGPL-1.0",
        ]
        for license_id in ids:
            with self.subTest(license_id=license_id):
                verdict = spdx.classify_license(license_id)
                self.assertEqual(verdict.families, ("strong_copyleft",))
                self.assertFalse(verdict.unknown)

    def test_plus_suffix_maps_to_or_later(self) -> None:
        verdict = spdx.classify_license("GPL-2.0+")
        self.assertEqual(verdict.families, ("strong_copyleft",))
        self.assertFalse(verdict.unknown)
        self.assertTrue(spdx.classify_license("LGPL-2.1+").families == ("weak_copyleft",))

    def test_mixed_families_sorted(self) -> None:
        verdict = spdx.classify_license("MIT OR GPL-3.0-only OR MPL-2.0")
        self.assertEqual(verdict.licenses, ("GPL-3.0-only", "MIT", "MPL-2.0"))
        self.assertEqual(
            verdict.families, ("permissive", "strong_copyleft", "weak_copyleft")
        )
        self.assertFalse(verdict.unknown)

    def test_unknown_id_makes_unknown(self) -> None:
        verdict = spdx.classify_license("MIT AND FooBar-1.0")
        self.assertTrue(verdict.unknown)
        self.assertEqual(verdict.families, ("permissive",))
        self.assertEqual(verdict.licenses, ("FooBar-1.0", "MIT"))

    def test_licenseref_is_unknown(self) -> None:
        verdict = spdx.classify_license("LicenseRef-Company-1.0")
        self.assertTrue(verdict.unknown)
        self.assertEqual(verdict.families, ())
        self.assertEqual(verdict.licenses, ("LicenseRef-Company-1.0",))

    def test_with_uses_base_family(self) -> None:
        verdict = spdx.classify_license("Apache-2.0 WITH LLVM-exception")
        self.assertEqual(verdict.licenses, ("Apache-2.0",))
        self.assertEqual(verdict.families, ("permissive",))
        self.assertFalse(verdict.unknown)

    def test_case_insensitive_ids(self) -> None:
        verdict = spdx.classify_license("mit or apache-2.0")
        self.assertEqual(verdict.families, ("permissive",))
        self.assertFalse(verdict.unknown)

    def test_none_and_empty(self) -> None:
        for expr in (None, "", "   "):
            with self.subTest(expr=expr):
                verdict = spdx.classify_license(expr)
                self.assertTrue(verdict.unknown)
                self.assertEqual(verdict.licenses, ())
                self.assertEqual(verdict.families, ())
                self.assertEqual(verdict.spdx, "" if expr is None else expr)

    def test_parse_error_degrades_to_unknown(self) -> None:
        verdict = spdx.classify_license("MIT AND")
        self.assertTrue(verdict.unknown)
        self.assertEqual(verdict.licenses, ())
        self.assertEqual(verdict.families, ())
        self.assertEqual(verdict.spdx, "MIT AND")


class TestEvaluate(unittest.TestCase):
    KEYS = {"spdx", "licenses", "families", "unknown", "allowed", "forbidden"}

    def test_known_not_forbidden(self) -> None:
        result = spdx.evaluate_license("MIT")
        self.assertEqual(set(result.keys()), self.KEYS)
        self.assertEqual(result, {
            "spdx": "MIT",
            "licenses": ("MIT",),
            "families": ("permissive",),
            "unknown": False,
            "allowed": True,
            "forbidden": False,
        })

    def test_forbidden_case_insensitive(self) -> None:
        result = spdx.evaluate_license("MIT", forbidden=["mit"])
        self.assertFalse(result["allowed"])
        self.assertTrue(result["forbidden"])
        self.assertFalse(result["unknown"])

    def test_unknown_allowed_none(self) -> None:
        result = spdx.evaluate_license("Weird-1.0")
        self.assertIsNone(result["allowed"])
        self.assertFalse(result["forbidden"])
        self.assertTrue(result["unknown"])

    def test_unknown_listed_as_forbidden(self) -> None:
        result = spdx.evaluate_license("Weird-1.0", forbidden=["weird-1.0"])
        self.assertFalse(result["allowed"])
        self.assertTrue(result["forbidden"])

    def test_with_forbidden_base(self) -> None:
        result = spdx.evaluate_license(
            "Apache-2.0 WITH LLVM-exception", forbidden=["Apache-2.0"]
        )
        self.assertFalse(result["allowed"])
        self.assertTrue(result["forbidden"])
        self.assertEqual(result["families"], ("permissive",))

    def test_with_allowed(self) -> None:
        result = spdx.evaluate_license("Apache-2.0 WITH LLVM-exception")
        self.assertTrue(result["allowed"])
        self.assertFalse(result["forbidden"])

    def test_and_semantics(self) -> None:
        self.assertEqual(spdx.evaluate_license("MIT AND Apache-2.0")["allowed"], True)
        r = spdx.evaluate_license("MIT AND GPL-3.0", forbidden=["gpl-3.0"])
        self.assertFalse(r["allowed"])
        self.assertTrue(r["forbidden"])
        r = spdx.evaluate_license("MIT AND Weird-1.0")
        self.assertIsNone(r["allowed"])
        self.assertFalse(r["forbidden"])
        # False dominates None.
        r = spdx.evaluate_license("Weird-1.0 AND MIT", forbidden=["MIT"])
        self.assertFalse(r["allowed"])
        self.assertTrue(r["forbidden"])
        # Both None.
        r = spdx.evaluate_license("Weird-1.0 AND Other-1.0")
        self.assertIsNone(r["allowed"])
        self.assertFalse(r["forbidden"])

    def test_or_semantics(self) -> None:
        r = spdx.evaluate_license("MIT OR GPL-3.0")
        self.assertTrue(r["allowed"])
        self.assertFalse(r["forbidden"])
        r = spdx.evaluate_license("MIT OR GPL-3.0", forbidden=["GPL-3.0"])
        self.assertTrue(r["allowed"])
        self.assertFalse(r["forbidden"])
        r = spdx.evaluate_license(
            "GPL-3.0 OR AGPL-3.0", forbidden=["GPL-3.0", "AGPL-3.0"]
        )
        self.assertFalse(r["allowed"])
        self.assertTrue(r["forbidden"])
        # True dominates None.
        r = spdx.evaluate_license("MIT OR Weird-1.0")
        self.assertTrue(r["allowed"])
        self.assertFalse(r["forbidden"])
        r = spdx.evaluate_license("GPL-3.0 OR Weird-1.0", forbidden=["GPL-3.0"])
        self.assertIsNone(r["allowed"])
        self.assertFalse(r["forbidden"])
        r = spdx.evaluate_license("Weird-1.0 OR Other-1.0")
        self.assertIsNone(r["allowed"])
        self.assertFalse(r["forbidden"])
        # A forbidden unknown id evaluates as False, so all branches forbidden
        # is False (not None) with forbidden=True.
        r = spdx.evaluate_license(
            "Weird-1.0 OR Other-1.0", forbidden=["Weird-1.0", "Other-1.0"]
        )
        self.assertIs(r["allowed"], False)
        self.assertTrue(r["forbidden"])

    def test_nested_expression(self) -> None:
        r = spdx.evaluate_license(
            "(MIT OR GPL-3.0-only) AND Apache-2.0", forbidden=["GPL-3.0-only"]
        )
        self.assertTrue(r["allowed"])
        self.assertFalse(r["forbidden"])
        r = spdx.evaluate_license(
            "MIT AND (GPL-3.0 OR AGPL-3.0)", forbidden=["GPL-3.0"]
        )
        self.assertTrue(r["allowed"])
        self.assertFalse(r["forbidden"])

    def test_plus_and_or_later_equivalent_in_forbidden(self) -> None:
        r = spdx.evaluate_license("GPL-2.0+", forbidden=["GPL-2.0-or-later"])
        self.assertFalse(r["allowed"])
        self.assertTrue(r["forbidden"])
        r = spdx.evaluate_license("GPL-2.0-or-later", forbidden=["GPL-2.0+"])
        self.assertFalse(r["allowed"])
        self.assertTrue(r["forbidden"])

    def test_parse_error_treated_unknown(self) -> None:
        r = spdx.evaluate_license("MIT AND")
        self.assertEqual(r["spdx"], "MIT AND")
        self.assertIsNone(r["allowed"])
        self.assertFalse(r["forbidden"])
        self.assertTrue(r["unknown"])
        self.assertEqual(r["licenses"], ())
        self.assertEqual(r["families"], ())

    def test_none_and_empty(self) -> None:
        for expr in (None, ""):
            with self.subTest(expr=expr):
                r = spdx.evaluate_license(expr, forbidden=["MIT"])
                self.assertEqual(r["spdx"], "")
                self.assertIsNone(r["allowed"])
                self.assertFalse(r["forbidden"])
                self.assertTrue(r["unknown"])
                self.assertEqual(r["licenses"], ())
                self.assertEqual(r["families"], ())


class TestRecursionSafety(unittest.TestCase):
    """V-03: deep/wide SPDX expressions must not leak RecursionError."""

    def test_deeply_nested_parentheses(self) -> None:
        import time
        expr = "(" * 250 + "MIT" + ")" * 250
        start = time.monotonic()
        node = spdx.parse_spdx_expression(expr)
        self.assertEqual(node.op, "id")
        self.assertEqual(node.license_id, "MIT")
        self.assertEqual(spdx.license_ids(node), ("MIT",))
        verdict = spdx.classify_license(expr)
        self.assertEqual(verdict.licenses, ("MIT",))
        self.assertEqual(verdict.families, ("permissive",))
        self.assertFalse(verdict.unknown)
        result = spdx.evaluate_license(expr)
        self.assertTrue(result["allowed"])
        self.assertFalse(result["forbidden"])
        self.assertLess(time.monotonic() - start, 1.0)

    def test_wide_or_expression(self) -> None:
        import time
        expr = " OR ".join(["MIT"] * 1100)
        start = time.monotonic()
        node = spdx.parse_spdx_expression(expr)
        self.assertEqual(spdx.license_ids(node), ("MIT",))
        verdict = spdx.classify_license(expr)
        self.assertEqual(verdict.families, ("permissive",))
        self.assertFalse(verdict.unknown)
        result = spdx.evaluate_license(expr)
        self.assertTrue(result["allowed"])
        self.assertFalse(result["forbidden"])
        self.assertLess(time.monotonic() - start, 1.0)

    def test_wide_and_expression_with_forbidden(self) -> None:
        import time
        expr = " AND ".join(["MIT"] * 1100)
        start = time.monotonic()
        node = spdx.parse_spdx_expression(expr)
        self.assertEqual(spdx.license_ids(node), ("MIT",))
        result = spdx.evaluate_license(expr, forbidden=["MIT"])
        self.assertFalse(result["allowed"])
        self.assertTrue(result["forbidden"])
        self.assertLess(time.monotonic() - start, 1.0)

    def test_wide_or_mixed_unknown_and_known(self) -> None:
        import time
        expr = " OR ".join(["Weird-1.0"] * 1099 + ["MIT"])
        start = time.monotonic()
        result = spdx.evaluate_license(expr)
        self.assertTrue(result["allowed"])
        self.assertTrue(result["unknown"])
        self.assertEqual(result["licenses"], ("MIT", "Weird-1.0"))
        self.assertLess(time.monotonic() - start, 1.0)

    def test_token_limit_is_spdx_error(self) -> None:
        expr = "MIT OR " * 50001 + "MIT"
        with self.assertRaises(spdx.SpdxError):
            spdx.parse_spdx_expression(expr)
        verdict = spdx.classify_license(expr)
        self.assertTrue(verdict.unknown)
        result = spdx.evaluate_license(expr)
        self.assertIsNone(result["allowed"])
        self.assertTrue(result["unknown"])

    def test_deep_unbalanced_raises_spdx_error_not_recursion(self) -> None:
        with self.assertRaises(spdx.SpdxError):
            spdx.parse_spdx_expression("(" * 500 + "MIT" + ")" * 499)


if __name__ == "__main__":
    unittest.main()
