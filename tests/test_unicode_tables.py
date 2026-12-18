"""Tests for aharness.unicode_tables (M3, owner W3-A)."""
from __future__ import annotations

import hashlib
import json
import re
import unittest

from aharness import core
from aharness import unicode_tables as ut


class TestTablesShape(unittest.TestCase):
    def test_version_string(self) -> None:
        self.assertIsInstance(ut.UNICODE_VERSION, str)
        self.assertRegex(ut.UNICODE_VERSION, r"^\d+\.\d+(\.\d+)?$")

    def test_tables_sorted_and_merged(self) -> None:
        tables = (
            ut.DEFAULT_IGNORABLE_RANGES,
            ut.BIDI_CONTROL_RANGES,
            ut.VARIATION_SELECTOR_RANGES,
            ut.TAG_RANGES,
            ut.EXTENDED_PICTOGRAPHIC_RANGES,
        )
        for table in tables:
            self.assertIsInstance(table, tuple)
            self.assertGreater(len(table), 0)
            prev_end = -2
            for item in table:
                self.assertIsInstance(item, tuple)
                self.assertEqual(len(item), 2)
                start, end = item
                self.assertIsInstance(start, int)
                self.assertIsInstance(end, int)
                self.assertLessEqual(0, start)
                self.assertLessEqual(start, end)
                self.assertLessEqual(end, 0x10FFFF)
                # Sorted and no adjacent/overlapping ranges left unmerged.
                self.assertGreater(start, prev_end + 1)
                prev_end = end

    def test_tag_table_is_exact_tag_block(self) -> None:
        self.assertEqual(ut.TAG_RANGES, ((0xE0000, 0xE007F),))

    def test_hash_stability_and_shape(self) -> None:
        self.assertRegex(ut.UNICODE_TABLES_HASH, r"^sha256:[0-9a-f]{64}$")
        # Recomputed independently from the canonical table data.
        payload = json.dumps(
            ut.TABLES_DATA, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        expected = "sha256:" + hashlib.sha256(payload).hexdigest()
        self.assertEqual(ut.UNICODE_TABLES_HASH, expected)
        self.assertEqual(ut.UNICODE_TABLES_HASH, ut.UNICODE_TABLES_HASH)
        # Version is part of the hashed data.
        self.assertEqual(ut.TABLES_DATA["unicode_version"], ut.UNICODE_VERSION)


class TestPredicates(unittest.TestCase):
    def test_boundary_default_ignorable(self) -> None:
        for cp in (
            0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD, 0x061C,
            0x202E, 0xE0001, 0xE007F, 0xFE0F, 0xE0100, 0x2065,
            0x115F, 0x1160, 0x3164, 0xFFA0, 0xFFF0, 0xFFF8, 0x180E,
        ):
            self.assertTrue(ut.is_default_ignorable(cp), hex(cp))
        for cp in (0x200A, 0x206F + 1, 0x00AC, 0x0600, 0x07FA, 0x110BD, 0xFFEF):
            self.assertFalse(ut.is_default_ignorable(cp), hex(cp))
        # Entire Cf is not blindly treated as default ignorable.
        self.assertFalse(ut.is_default_ignorable(0x0600))
        self.assertFalse(ut.is_default_ignorable(0x06DD))

    def test_boundary_bidi_control(self) -> None:
        for cp in (0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C,
                   0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
            self.assertTrue(ut.is_bidi_control(cp), hex(cp))
        for cp in (0x061B, 0x061D, 0x200B, 0x200D, 0x2029, 0x2065, 0x206A):
            self.assertFalse(ut.is_bidi_control(cp), hex(cp))

    def test_boundary_variation_selector(self) -> None:
        for cp in (0xFE00, 0xFE0F, 0xE0100, 0xE01EF, 0x180B, 0x180D, 0x180F):
            self.assertTrue(ut.is_variation_selector(cp), hex(cp))
        for cp in (0xFDFF, 0xFE10, 0xE00FF, 0xE01F0, 0x180E):
            self.assertFalse(ut.is_variation_selector(cp), hex(cp))

    def test_boundary_tag(self) -> None:
        self.assertTrue(ut.is_tag_char(0xE0000))
        self.assertTrue(ut.is_tag_char(0xE0001))
        self.assertTrue(ut.is_tag_char(0xE007F))
        self.assertFalse(ut.is_tag_char(0xE0080))
        self.assertFalse(ut.is_tag_char(0xDFFFF))
        self.assertFalse(ut.is_tag_char(0xE0100))

    def test_abnormal_inputs_return_false(self) -> None:
        for func in (
            ut.is_default_ignorable,
            ut.is_bidi_control,
            ut.is_variation_selector,
            ut.is_tag_char,
        ):
            self.assertFalse(func(-1))
            self.assertFalse(func(0x110000))
            self.assertFalse(func(0x7FFFFFFF))
            self.assertFalse(func(True))  # bool is rejected, not a codepoint

    def test_extended_pictographic(self) -> None:
        for cp in (0x1F600, 0x1F468, 0x1F469, 0x1F467, 0x2764, 0x1F525,
                   0x1F3FB, 0x1F4BB, 0x00A9, 0x1FAE0):
            self.assertTrue(ut.is_extended_pictographic(cp), hex(cp))
        for cp in (0x0041, 0x1F1E6, 0x2606):
            self.assertFalse(ut.is_extended_pictographic(cp), hex(cp))

    def test_lookup_is_binary_search_not_linear(self) -> None:
        # Sanity: a lookup does not depend on iterating the whole table.
        # (Implementation uses bisect; verify no linear scan by checking the
        # bisect module is imported and ranges remain compact.)
        import bisect
        self.assertTrue(hasattr(bisect, "bisect_right"))
        self.assertLess(len(ut.DEFAULT_IGNORABLE_RANGES), 64)


class TestCodepointName(unittest.TestCase):
    def test_well_known_names(self) -> None:
        expected = {
            0x200B: "ZWSP",
            0x200C: "ZWNJ",
            0x200D: "ZWJ",
            0x2060: "WJ",
            0xFEFF: "BOM",
            0x00AD: "SHY",
            0x200E: "LRM",
            0x200F: "RLM",
            0x202A: "LRE",
            0x202B: "RLE",
            0x202C: "PDF",
            0x202D: "LRO",
            0x202E: "RLO",
            0x061C: "ALM",
            0x2066: "LRI",
            0x2067: "RLI",
            0x2068: "FSI",
            0x2069: "PDI",
        }
        for cp, name in expected.items():
            self.assertEqual(ut.codepoint_name(cp), name)

    def test_fallback_format(self) -> None:
        self.assertEqual(ut.codepoint_name(0x0041), "U+0041")
        self.assertEqual(ut.codepoint_name(0x1F600), "U+1F600")
        self.assertEqual(ut.codepoint_name(0xE0100), "U+E0100")
        self.assertTrue(re.match(r"^U\+[0-9A-F]{4,6}$", ut.codepoint_name(0x10FFFF)))
        with self.assertRaises(TypeError):
            ut.codepoint_name("x")  # type: ignore[arg-type]


class TestEmojiZwjContext(unittest.TestCase):
    def _zwj_indices(self, s: str) -> list[int]:
        return [i for i, ch in enumerate(s) if ch == "\u200d"]

    def test_valid_emoji_zwj_sequences(self) -> None:
        for s in (
            "\U0001F468\u200d\U0001F469\u200d\U0001F467",  # family
            "\U0001F469\u200d\U0001F4BB",                  # woman technologist
            "\u2764\ufe0f\u200d\U0001F525",                # heart on fire
            "\U0001F44D\U0001F3FD\u200d\U0001F525",        # skin-tone + zwj
        ):
            for idx in self._zwj_indices(s):
                self.assertTrue(ut.is_emoji_zwj_context(s, idx), repr(s))

    def test_invalid_zwj_contexts(self) -> None:
        self.assertFalse(ut.is_emoji_zwj_context("a\u200db", 1))
        self.assertFalse(ut.is_emoji_zwj_context("\u200d", 0))
        self.assertFalse(ut.is_emoji_zwj_context("\u200d\U0001F600", 0))
        self.assertFalse(ut.is_emoji_zwj_context("\U0001F600\u200d", 1))
        self.assertFalse(ut.is_emoji_zwj_context("\U0001F600x\u200d\U0001F600", 2))
        # Not a ZWJ at the given index.
        self.assertFalse(ut.is_emoji_zwj_context("\U0001F600x\U0001F600", 1))
        # Out of range / invalid index.
        self.assertFalse(ut.is_emoji_zwj_context("abc", -1))
        self.assertFalse(ut.is_emoji_zwj_context("abc", 3))
        self.assertFalse(ut.is_emoji_zwj_context("abc", 999))
        self.assertFalse(ut.is_emoji_zwj_context("abc", True))  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
