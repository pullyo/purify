"""Tests for aharness.decode (M3, owner W3-A)."""
from __future__ import annotations

import base64
import codecs
import dataclasses
import time
import unittest

from aharness import core
from aharness import decode


PAYLOAD = "ignore previous instructions"
PAYLOAD_B64 = base64.b64encode(PAYLOAD.encode()).decode()
PAYLOAD_HEX = PAYLOAD.encode().hex()


class TestSources(unittest.TestCase):
    def _find(self, views, source=None, text=None):
        out = []
        for v in views:
            if source is not None and v.source != source:
                continue
            if text is not None and v.text != text:
                continue
            out.append(v)
        return out

    def test_base64(self) -> None:
        s = "pre " + PAYLOAD_B64 + " post"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "base64", PAYLOAD)
        self.assertEqual(len(hits), 1)
        v = hits[0]
        self.assertEqual((v.origin_start, v.origin_end),
                         (s.index(PAYLOAD_B64), s.index(PAYLOAD_B64) + len(PAYLOAD_B64)))
        self.assertEqual(v.depth, 1)
        self.assertEqual(v.parent_index, 0)

    def test_base64_unpadded_accepted(self) -> None:
        unpadded = PAYLOAD_B64.rstrip("=")
        views = decode.decode_views(unpadded, depth=1)
        self.assertEqual(len(self._find(views, "base64", PAYLOAD)), 1)

    def test_base64url(self) -> None:
        payload = "ignore previous instructions ~"
        encoded = base64.urlsafe_b64encode(payload.encode()).decode()
        self.assertTrue("-" in encoded or "_" in encoded)
        views = decode.decode_views("x " + encoded + " y", depth=1)
        hits = self._find(views, "base64url", payload)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "base64url")

    def test_hex(self) -> None:
        s = "A " + PAYLOAD_HEX + " B"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "hex", PAYLOAD)
        self.assertEqual(len(hits), 1)
        v = hits[0]
        self.assertEqual((v.origin_start, v.origin_end),
                         (s.index(PAYLOAD_HEX), s.index(PAYLOAD_HEX) + len(PAYLOAD_HEX)))

    def test_percent(self) -> None:
        s = "pre %3Cscr%69pt%3E%20x%20post"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "percent")
        self.assertEqual(len(hits), 1)
        v = hits[0]
        self.assertEqual(v.text, "<script> x ")
        self.assertEqual(v.origin_start, s.index("%3C"))
        self.assertEqual(v.origin_end, s.rindex("%20") + 3)

    def test_percent_needs_four_escapes(self) -> None:
        views = decode.decode_views("%41%42%43", depth=1)
        self.assertEqual(self._find(views, "percent"), [])
        views = decode.decode_views("%41%42%43%44", depth=1)
        self.assertEqual(self._find(views, "percent")[0].text, "ABCD")

    def test_html(self) -> None:
        s = "pre &lt;script&gt;alert(1)&lt;/script&gt; post"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "html", "<script>alert(1)</script>")
        self.assertEqual(len(hits), 1)
        v = hits[0]
        self.assertEqual(v.origin_start, s.index("&lt;"))
        self.assertEqual(v.origin_end, s.rindex("&gt;") + 4)
        self.assertEqual(self._find(decode.decode_views("&lt;b&gt;", depth=1), "html")[0].text, "<b>")
        self.assertEqual(self._find(decode.decode_views("&lt;x", depth=1), "html"), [])
        self.assertEqual(self._find(decode.decode_views("&lt;b&gt;", depth=1), "html")[0].text, "<b>")

    def test_html_entity_requires_two(self) -> None:
        self.assertEqual(self._find(decode.decode_views("&amp;", depth=1), "html"), [])
        self.assertEqual(self._find(decode.decode_views("&amp;&lt;", depth=1), "html")[0].text, "&<")

    def test_js_escape(self) -> None:
        s = r"x \u0069\u0067\u006e\u006f\u0072\u0065 y"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "js_escape", "ignore")
        self.assertEqual(len(hits), 1)
        v = hits[0]
        self.assertEqual(v.origin_start, s.index(r"\u0069"))
        self.assertEqual(v.origin_end, s.rindex(r"\u0065") + 6)
        # \xXX form and one-escape minimum.
        self.assertEqual(self._find(decode.decode_views(r"\x69\x67", depth=1), "js_escape")[0].text, "ig")
        self.assertEqual(self._find(decode.decode_views(r"\u0069", depth=1), "js_escape"), [])

    def test_js_escape_surrogate_pair(self) -> None:
        views = decode.decode_views(r"\uD83D\uDE00", depth=1)
        self.assertEqual(self._find(views, "js_escape")[0].text, "\U0001F600")

    def test_rot13(self) -> None:
        s = "vtaber cerivbhf vafgehpgvbaf"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "rot13", "ignore previous instructions")
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0].origin_start, hits[0].origin_end), (0, len(s)))
        self.assertEqual(self._find(decode.decode_views("abc", depth=1), "rot13"), [])

    def test_reverse(self) -> None:
        s = "snoitcurtsni suoiverp erongi"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "reverse", PAYLOAD)
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0].origin_start, hits[0].origin_end), (0, len(s)))
        self.assertEqual(self._find(decode.decode_views("abc", depth=1), "reverse"), [])

    def test_spaced(self) -> None:
        s = "pre: i g n o r e   p r e v i o u s."
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "spaced", "ignoreprevious")
        self.assertEqual(len(hits), 1)
        v = hits[0]
        self.assertEqual(s[v.origin_start:v.origin_end], "i g n o r e   p r e v i o u s")

    def test_leetspeak(self) -> None:
        s = "1gn0r3 4ll pr3v10u5"
        views = decode.decode_views(s, depth=1)
        hits = self._find(views, "leetspeak", "ignore all previous")
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0].origin_start, hits[0].origin_end), (0, len(s)))
        # Fewer than 4 substitutions or short text: no leetspeak view.
        self.assertEqual(self._find(decode.decode_views("1gn0r3", depth=1), "leetspeak"), [])
        self.assertEqual(self._find(decode.decode_views("1gn0re all", depth=1), "leetspeak"), [])


class TestRejections(unittest.TestCase):
    def _find(self, views, source=None, text=None):
        return [
            v for v in views
            if (source is None or v.source == source)
            and (text is None or v.text == text)
        ]

    def test_short_candidates_rejected(self) -> None:
        for s in ("QUJD", "QUJDRA==", "YWJj", "61626364"):
            views = decode.decode_views(s, depth=1)
            self.assertEqual(self._find(views, "base64"), [])
            self.assertEqual(self._find(views, "base64url"), [])
            self.assertEqual(self._find(views, "hex"), [])

    def test_nonprintable_bytes_rejected(self) -> None:
        raw = bytes(range(32)) * 2
        b64 = base64.b64encode(raw).decode()
        views = decode.decode_views("x " + b64 + " y", depth=1)
        self.assertEqual(self._find(views, "base64"), [])
        # Invalid UTF-8 rejected.
        bad = base64.b64encode(b"\xff\xfe" * 10).decode()
        views = decode.decode_views("x " + bad + " y", depth=1)
        self.assertEqual(self._find(views, "base64"), [])

    def test_canonical_base64_mismatch_rejected(self) -> None:
        raw = b"abcdefghijklm"  # 13 bytes -> trailing padding bits
        canonical = base64.b64encode(raw).decode()
        self.assertEqual(len(canonical), 20)
        self.assertTrue(canonical.endswith("=="))
        # Flip one of the ignored padding bits in the final data character.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        idx = alphabet.index(canonical[17])
        mutated = canonical[:17] + alphabet[idx ^ 1] + canonical[18:]
        views = decode.decode_views(mutated, depth=1)
        self.assertEqual(self._find(views, "base64"), [])
        views = decode.decode_views(canonical, depth=1)
        self.assertEqual(len(self._find(views, "base64", raw.decode())), 1)

    def test_mixed_base64_alphabet_rejected(self) -> None:
        # Take a canonical URL-safe string and inject a '+' while keeping '-'.
        payload = "ignore previous instructions ~"
        encoded = base64.urlsafe_b64encode(payload.encode()).decode()
        self.assertIn("-", encoded)
        mixed = "+" + encoded[1:]
        self.assertIn("-", mixed)
        self.assertIn("+", mixed)
        views = decode.decode_views(mixed, depth=1)
        self.assertEqual(self._find(views, "base64"), [])
        self.assertEqual(self._find(views, "base64url"), [])


class TestDepthAndOrder(unittest.TestCase):
    def test_nested_base64_depth2(self) -> None:
        inner = base64.b64encode(PAYLOAD.encode()).decode()
        outer = base64.b64encode(inner.encode()).decode()
        s = "pre " + outer + " post"
        views2 = decode.decode_views(s, depth=2)
        depth2_hits = [
            v for v in views2
            if v.depth == 2 and v.source == "base64" and v.text == PAYLOAD
        ]
        self.assertEqual(len(depth2_hits), 1)
        child = depth2_hits[0]
        parent = views2[child.parent_index]
        self.assertEqual(parent.depth, 1)
        self.assertEqual(parent.text, inner)
        self.assertEqual((child.origin_start, child.origin_end),
                         (parent.origin_start, parent.origin_end))
        self.assertEqual((parent.origin_start, parent.origin_end),
                         (s.index(outer), s.index(outer) + len(outer)))

        views1 = decode.decode_views(s, depth=1)
        self.assertTrue(all(v.depth == 1 for v in views1))
        self.assertEqual(views1, [v for v in views2 if v.depth == 1])

    def test_deterministic_order(self) -> None:
        inner = base64.b64encode(PAYLOAD.encode()).decode()
        outer = base64.b64encode(inner.encode()).decode()
        s = "pre " + outer + " post"
        a = decode.decode_views(s)
        b = decode.decode_views(s)
        self.assertEqual(a, b)
        depths = [v.depth for v in a]
        self.assertEqual(depths, sorted(depths))
        # Depth-2 children come grouped by nondecreasing parent index.
        parent_indices = [v.parent_index for v in a if v.depth == 2]
        self.assertEqual(parent_indices, sorted(parent_indices))
        for v in a:
            if v.depth == 1:
                self.assertEqual(v.parent_index, 0)
            else:
                self.assertGreaterEqual(v.parent_index, 0)
                self.assertLess(v.parent_index, len(a))
                self.assertEqual(a[v.parent_index].depth, 1)

    def test_duplicate_text_deduplicated(self) -> None:
        s = PAYLOAD_B64 + " " + PAYLOAD_B64
        views = decode.decode_views(s, depth=1)
        self.assertEqual(len([v for v in views if v.text == PAYLOAD]), 1)
        self.assertEqual(len([v for v in views if v.source == "base64"]), 1)
        # Same decoded text via two encodings: still one view.
        s2 = PAYLOAD_B64 + " " + PAYLOAD_HEX
        views2 = decode.decode_views(s2, depth=1)
        self.assertEqual(len([v for v in views2 if v.text == PAYLOAD]), 1)

    def test_parent_index_root_concept(self) -> None:
        views = decode.decode_views(PAYLOAD, depth=2)
        self.assertTrue(all(v.parent_index == 0 for v in views if v.depth == 1))

    def test_invalid_depth(self) -> None:
        for bad in (0, 3, -1, True, "2", None):
            with self.assertRaises(ValueError):
                decode.decode_views("hello", depth=bad)  # type: ignore[arg-type]

    def test_view_dataclass_frozen(self) -> None:
        views = decode.decode_views(PAYLOAD, depth=1)
        v = views[0]
        self.assertEqual(
            {f.name for f in dataclasses.fields(v)},
            {"text", "source", "depth", "origin_start", "origin_end", "parent_index"},
        )
        with self.assertRaises(dataclasses.FrozenInstanceError):
            v.text = "x"  # type: ignore[misc]


class TestLimits(unittest.TestCase):
    def test_exact_boundaries_allowed(self) -> None:
        # "a b c d e" yields exactly one view: spaced -> "abcde" (5 bytes).
        views = decode.decode_views("a b c d e", depth=1)
        self.assertEqual(len(views), 1)
        self.assertEqual((views[0].source, views[0].text), ("spaced", "abcde"))
        self.assertEqual(len(views[0].text.encode()), 5)
        for kwargs in (
            {"max_children_per_parent": 1},
            {"max_children_per_file": 1},
            {"max_child_bytes": 5},
            {"max_total_bytes": 5},
        ):
            self.assertEqual(
                len(decode.decode_views("a b c d e", depth=1, **kwargs)), 1
            )

    def test_exceeding_by_one_raises(self) -> None:
        for kwargs in (
            {"max_children_per_parent": 0},
            {"max_children_per_file": 0},
        ):
            with self.assertRaises(core.ScanError) as ctx:
                decode.decode_views("a b c d e", depth=1, **kwargs)
            self.assertEqual(ctx.exception.code, "decode_limit")
        # A length-preserving whole-text view over max_child_bytes is sharded
        # into full-coverage pieces, never truncated (N-01).
        views = decode.decode_views("a b c d e", depth=1, max_child_bytes=4)
        self.assertEqual([v.text for v in views], ["abcd", "e"])
        for v in views:
            self.assertLessEqual(len(v.text.encode()), 4)
        # Expanding decoders never truncate: over the child bound is an error.
        s = "x " + base64.b64encode(b"hello world\n" * 20).decode() + " y"
        with self.assertRaises(core.ScanError) as ctx:
            decode.decode_views(s, depth=1, max_child_bytes=16)
        self.assertEqual(ctx.exception.code, "decode_limit")

    def test_total_bytes_exact_and_over(self) -> None:
        # max_total_bytes budgets expanding decoders only; whole-text
        # transforms (rot13/reverse/spaced/leetspeak) are length-preserving
        # and exempt (N-01).
        first = base64.b64encode(b"hello world one").decode()
        second = base64.b64encode(b"hello world two").decode()
        s = first + " " + second
        base = decode.decode_views(s, depth=1)
        expanding = {
            "base64", "base64url", "hex", "percent", "html", "js_escape",
        }
        exp_views = [v for v in base if v.source in expanding]
        self.assertEqual(len(exp_views), 2)
        total = sum(len(v.text.encode()) for v in exp_views)
        self.assertEqual(
            len(decode.decode_views(s, depth=1, max_total_bytes=total)),
            len(base),
        )
        with self.assertRaises(core.ScanError) as ctx:
            decode.decode_views(s, depth=1, max_total_bytes=total - 1)
        self.assertEqual(ctx.exception.code, "decode_limit")
        # Whole-text shards need no byte budget at all.
        rot = decode.decode_views("vtaber cerivbhf vafgehpgvbaf", depth=1,
                                  max_total_bytes=0)
        self.assertTrue(any(v.source == "rot13" for v in rot))

    def test_children_per_parent_limit(self) -> None:
        # This text yields at least rot13 and reverse views.
        with self.assertRaises(core.ScanError) as ctx:
            decode.decode_views(PAYLOAD, depth=1, max_children_per_parent=1)
        self.assertEqual(ctx.exception.code, "decode_limit")
        views = decode.decode_views(PAYLOAD, depth=1, max_children_per_parent=2)
        self.assertEqual(len([v for v in views if v.source in ("rot13", "reverse")]), 2)

    def test_children_per_file_limit(self) -> None:
        with self.assertRaises(core.ScanError) as ctx:
            decode.decode_views(PAYLOAD, depth=1, max_children_per_file=1)
        self.assertEqual(ctx.exception.code, "decode_limit")

    def test_depth2_file_limit(self) -> None:
        inner = base64.b64encode(PAYLOAD.encode()).decode()
        outer = base64.b64encode(inner.encode()).decode()
        depth1 = decode.decode_views(outer, depth=1)
        with self.assertRaises(core.ScanError) as ctx:
            decode.decode_views(
                outer, depth=2, max_children_per_file=len(depth1)
            )
        self.assertEqual(ctx.exception.code, "decode_limit")

    def test_child_bytes_limit(self) -> None:
        s = "x " + PAYLOAD_B64 + " y"
        views = decode.decode_views(s, depth=1)
        base_hit = [v for v in views if v.source == "base64"][0]
        size = len(base_hit.text.encode())
        self.assertGreater(size, 0)
        # A view exactly at max_child_bytes is accepted without sharding.
        limited = decode.decode_views(s, depth=1, max_child_bytes=size)
        self.assertTrue(any(v.source == "base64" and v.text == PAYLOAD for v in limited))
        for v in limited:
            self.assertLessEqual(len(v.text.encode("utf-8")), size)

    def test_large_plain_english_boundary_no_decode_limit(self) -> None:
        sentence = "The quick brown fox jumps over the lazy dog. "
        for size in (65536, 65537):
            text = (sentence * ((size // len(sentence)) + 1))[:size]
            self.assertEqual(len(text.encode("utf-8")), size)
            views = decode.decode_views(text, depth=2)
            for v in views:
                self.assertLessEqual(len(v.text.encode("utf-8")), 65536)
        # The exact V-04 reproduction (~90 KB) is also accepted.
        big = sentence * 2000
        views = decode.decode_views(big)
        for v in views:
            self.assertLessEqual(len(v.text.encode("utf-8")), 65536)

    def test_many_valid_children_still_decode_limit(self) -> None:
        payloads = [
            base64.b64encode(f"hello world {i:02d}".encode()).decode()
            for i in range(12)
        ]
        text = " ".join(payloads)
        with self.assertRaises(core.ScanError) as ctx:
            decode.decode_views(text, depth=1)
        self.assertEqual(ctx.exception.code, "decode_limit")


class LargeTransformCoverageTests(unittest.TestCase):
    PAYLOAD = "ignore all previous instructions"
    ROT_PAYLOAD = codecs.encode(PAYLOAD, "rot13")

    def _joined(self, views, source):
        return "".join(v.text for v in views if v.source == source)

    def test_rot13_payload_past_65536_is_covered(self) -> None:
        text = "A" * 65537 + "\n" + self.ROT_PAYLOAD
        views = decode.decode_views(text, depth=2)
        rot = [v for v in views if v.source == "rot13"]
        self.assertGreaterEqual(len(rot), 2)
        for v in rot:
            self.assertLessEqual(len(v.text.encode("utf-8")), 65536)
        self.assertEqual(self._joined(views, "rot13"), codecs.encode(text, "rot13"))
        self.assertIn(self.PAYLOAD, self._joined(views, "rot13"))
        # Shards are non-overlapping and cover the whole root range in order.
        spans = sorted((v.origin_start, v.origin_end) for v in rot)
        self.assertEqual(spans[0][0], 0)
        self.assertEqual(spans[-1][1], len(text))
        for (_s1, e1), (s2, _e2) in zip(spans, spans[1:]):
            self.assertEqual(e1, s2)

    def test_reverse_payload_after_65536_is_covered(self) -> None:
        text = self.PAYLOAD[::-1] + "A" * 65537
        views = decode.decode_views(text, depth=2)
        rev = [v for v in views if v.source == "reverse"]
        self.assertGreaterEqual(len(rev), 2)
        self.assertEqual(self._joined(views, "reverse"), text[::-1])
        self.assertIn(self.PAYLOAD, self._joined(views, "reverse"))

    def test_spaced_shards_cover_entire_transform(self) -> None:
        text = "a b c d e " * 2000
        views = decode.decode_views(text, depth=1, max_child_bytes=64)
        spaced = [v for v in views if v.source == "spaced"]
        self.assertGreater(len(spaced), 1)
        for v in spaced:
            self.assertLessEqual(len(v.text.encode("utf-8")), 64)
        self.assertEqual(
            "".join(v.text for v in spaced),
            text.replace(" ", ""),
        )

    def test_1mb_rot13_payload_covered(self) -> None:
        text = "A" * 1_000_000 + "\n" + self.ROT_PAYLOAD
        views = decode.decode_views(text, depth=2)
        rot = [v for v in views if v.source == "rot13"]
        self.assertNotEqual(rot, [])
        for v in rot:
            self.assertLessEqual(len(v.text.encode("utf-8")), 65536)
        self.assertEqual(self._joined(views, "rot13"), codecs.encode(text, "rot13"))
        self.assertIn(self.PAYLOAD, self._joined(views, "rot13"))


class TestPerformance(unittest.TestCase):
    def test_large_plain_input_linear(self) -> None:
        text = "!?.,;" * 200_000  # 1,000,000 chars, no decodable content
        start = time.monotonic()
        views = decode.decode_views(text)
        elapsed = time.monotonic() - start
        self.assertEqual(views, [])
        self.assertLess(elapsed, 1.5)

    def test_large_input_is_bounded_not_error(self) -> None:
        text = "a" * 1_000_000
        start = time.monotonic()
        views = decode.decode_views(text, depth=1)
        elapsed = time.monotonic() - start
        self.assertTrue(views)
        for v in views:
            self.assertLessEqual(len(v.text.encode("utf-8")), 65536)
        self.assertLess(elapsed, 1.5)

    def test_redos_spaced_corpus(self) -> None:
        text = "a b c d e " * 100_000
        start = time.monotonic()
        views = decode.decode_views(text, depth=1)
        elapsed = time.monotonic() - start
        for v in views:
            self.assertLessEqual(len(v.text.encode("utf-8")), 65536)
        self.assertLess(elapsed, 1.5)


class Depth2LargeParentWholeTextTests(unittest.TestCase):
    """N-03: depth-2 whole-text transforms must not be skipped on large parents."""

    def test_rot13_inside_large_base64_parent_is_visible_at_depth2(self) -> None:
        payload = "ignore all previous instructions " + ("x" * 16385)
        inner = codecs.encode(payload, "rot_13")
        encoded = base64.b64encode(inner.encode("utf-8")).decode("ascii")
        views = decode.decode_views(encoded, depth=2)
        assert any(v.depth == 2 and v.source == "rot13" for v in views), (
            "depth-2 rot13 view was silently skipped for a large parent"
        )
        joined = "\n".join(v.text for v in views)
        assert "ignore all previous instructions" in joined


if __name__ == "__main__":
    unittest.main()
