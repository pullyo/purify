"""Unicode property tables used by the surface scanner (M3).

Standard library only.  Python's ``re`` module does not expose Unicode
properties such as ``\\p{Default_Ignorable_Code_Point}`` or
``\\p{Extended_Pictographic}``, so the ranges are kept here explicitly.

The tables track the Unicode version of the running interpreter
(``unicodedata.unidata_version``, 15+).  Range tuples are inclusive on both
ends, sorted and merged.  Every membership test is a binary search
(``O(log n)``), never a linear scan.
"""
from __future__ import annotations

import bisect
import unicodedata
from typing import Iterable

from . import core

UNICODE_VERSION: str = unicodedata.unidata_version


def _merge_ranges(ranges: Iterable[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    """Sort and merge inclusive ranges into canonical form."""
    ordered = sorted((int(a), int(b)) for a, b in ranges)
    merged: list[tuple[int, int]] = []
    for start, end in ordered:
        if start > end:
            start, end = end, start
        if merged and start <= merged[-1][1] + 1:
            prev_start, prev_end = merged[-1]
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return tuple(merged)


def _build_index(ranges: tuple[tuple[int, int], ...]) -> tuple[tuple[int, ...], tuple[int, ...]]:
    starts = tuple(start for start, _ in ranges)
    ends = tuple(end for _, end in ranges)
    return starts, ends


def _in_ranges(cp: int, index: tuple[tuple[int, ...], tuple[int, ...]]) -> bool:
    if not isinstance(cp, int) or isinstance(cp, bool):
        return False
    if cp < 0 or cp > 0x10FFFF:
        return False
    starts, ends = index
    pos = bisect.bisect_right(starts, cp) - 1
    return pos >= 0 and cp <= ends[pos]


# ---------------------------------------------------------------- tables
# DerivedCoreProperties.txt: Default_Ignorable_Code_Point.  Cf mostly,
# plus variation selectors, U+2065, Hangul fillers, U+FFF0..FFF8, the tag
# block / reserved E0000..E0FFF, and the other explicit DerivedCore
# properties entries.  Cf code points that are NOT default ignorable
# (U+0600..0605, U+06DD, U+070F, U+0890..0891, U+08E2, U+110BD, U+110CD)
# are intentionally absent.
DEFAULT_IGNORABLE_RANGES: tuple[tuple[int, int], ...] = _merge_ranges(
    (
        (0x00AD, 0x00AD),    # SOFT HYPHEN
        (0x034F, 0x034F),    # COMBINING GRAPHEME JOINER
        (0x061C, 0x061C),    # ARABIC LETTER MARK
        (0x115F, 0x1160),    # HANGUL CHOSEONG/JUNGSEONG FILLER
        (0x17B4, 0x17B5),    # KHMER VOWEL INHERENT AQ/AA
        (0x180B, 0x180F),    # Mongolian free variation selectors
        (0x200B, 0x200F),    # ZWSP, ZWNJ, ZWJ, LRM, RLM
        (0x202A, 0x202E),    # bidi embeddings/overrides
        (0x2060, 0x206F),    # WJ .. NOMINAL DIGIT SHAPES
        (0x3164, 0x3164),    # HANGUL FILLER
        (0xFE00, 0xFE0F),    # variation selectors 1..16
        (0xFEFF, 0xFEFF),    # ZERO WIDTH NO-BREAK SPACE (BOM)
        (0xFFA0, 0xFFA0),    # HALFWIDTH HANGUL FILLER
        (0xFFF0, 0xFFF8),    # interlinear annotation / unassigned
        (0x1BCA0, 0x1BCA3),  # shorthand format controls
        (0x1D173, 0x1D17A),  # musical symbol format controls
        (0xE0000, 0xE0FFF),  # tags, variation selectors supplement, reserved
    )
)

# PropList.txt: Bidi_Control
BIDI_CONTROL_RANGES: tuple[tuple[int, int], ...] = _merge_ranges(
    (
        (0x061C, 0x061C),    # ARABIC LETTER MARK
        (0x200E, 0x200F),    # LRM, RLM
        (0x202A, 0x202E),    # LRE, RLE, PDF, LRO, RLO
        (0x2066, 0x2069),    # LRI, RLI, FSI, PDI
    )
)

# PropList.txt: Variation_Selector (including Mongolian FVS)
VARIATION_SELECTOR_RANGES: tuple[tuple[int, int], ...] = _merge_ranges(
    (
        (0x180B, 0x180D),
        (0x180F, 0x180F),
        (0xFE00, 0xFE0F),
        (0xE0100, 0xE01EF),
    )
)

# Tags block (contract: U+E0000..U+E007F)
TAG_RANGES: tuple[tuple[int, int], ...] = _merge_ranges(((0xE0000, 0xE007F),))

# emoji-data.txt: Extended_Pictographic (Unicode 15+ base table)
EXTENDED_PICTOGRAPHIC_RANGES: tuple[tuple[int, int], ...] = _merge_ranges(
    (
        (0x00A9, 0x00A9),
        (0x00AE, 0x00AE),
        (0x203C, 0x203C),
        (0x2049, 0x2049),
        (0x2122, 0x2122),
        (0x2139, 0x2139),
        (0x2194, 0x2199),
        (0x21A9, 0x21AA),
        (0x231A, 0x231B),
        (0x2328, 0x2328),
        (0x23CF, 0x23CF),
        (0x23E9, 0x23F3),
        (0x23F8, 0x23FA),
        (0x24C2, 0x24C2),
        (0x25AA, 0x25AB),
        (0x25B6, 0x25B6),
        (0x25C0, 0x25C0),
        (0x25FB, 0x25FE),
        (0x2600, 0x2604),
        (0x2605, 0x2605),
        (0x2607, 0x260A),
        (0x260E, 0x260E),
        (0x2611, 0x2611),
        (0x2614, 0x2615),
        (0x2618, 0x2618),
        (0x261D, 0x261D),
        (0x2620, 0x2620),
        (0x2622, 0x2623),
        (0x2626, 0x2626),
        (0x262A, 0x262A),
        (0x262E, 0x262F),
        (0x2638, 0x263A),
        (0x2640, 0x2640),
        (0x2642, 0x2642),
        (0x2648, 0x2653),
        (0x265F, 0x2660),
        (0x2662, 0x2662),
        (0x2663, 0x2663),
        (0x2665, 0x2666),
        (0x2668, 0x2668),
        (0x267B, 0x267B),
        (0x267E, 0x267F),
        (0x2692, 0x2692),
        (0x2694, 0x2697),
        (0x2699, 0x2699),
        (0x269B, 0x269C),
        (0x26A0, 0x26A1),
        (0x26A7, 0x26A7),
        (0x26AA, 0x26AB),
        (0x26B0, 0x26B1),
        (0x26BD, 0x26BE),
        (0x26C4, 0x26C5),
        (0x26C8, 0x26C8),
        (0x26CE, 0x26CF),
        (0x26D1, 0x26D1),
        (0x26D3, 0x26D4),
        (0x26E9, 0x26EA),
        (0x26F0, 0x26F5),
        (0x26F7, 0x26FA),
        (0x26FD, 0x26FD),
        (0x2702, 0x2702),
        (0x2705, 0x2705),
        (0x2708, 0x270D),
        (0x270F, 0x270F),
        (0x2712, 0x2712),
        (0x2714, 0x2714),
        (0x2716, 0x2716),
        (0x271D, 0x271D),
        (0x2721, 0x2721),
        (0x2728, 0x2728),
        (0x2733, 0x2734),
        (0x2744, 0x2744),
        (0x2747, 0x2747),
        (0x274C, 0x274C),
        (0x274E, 0x274E),
        (0x2753, 0x2755),
        (0x2757, 0x2757),
        (0x2763, 0x2764),
        (0x2795, 0x2797),
        (0x27A1, 0x27A1),
        (0x27B0, 0x27B0),
        (0x27BF, 0x27BF),
        (0x2934, 0x2935),
        (0x2B05, 0x2B07),
        (0x2B1B, 0x2B1C),
        (0x2B50, 0x2B50),
        (0x2B55, 0x2B55),
        (0x3030, 0x3030),
        (0x303D, 0x303D),
        (0x3297, 0x3297),
        (0x3299, 0x3299),
        (0x1F000, 0x1F0FF),
        (0x1F10D, 0x1F10F),
        (0x1F12F, 0x1F12F),
        (0x1F16C, 0x1F171),
        (0x1F17E, 0x1F17F),
        (0x1F18E, 0x1F18E),
        (0x1F191, 0x1F19A),
        (0x1F1AD, 0x1F1E5),
        (0x1F201, 0x1F20F),
        (0x1F21A, 0x1F21A),
        (0x1F22F, 0x1F22F),
        (0x1F232, 0x1F23A),
        (0x1F23C, 0x1F23F),
        (0x1F249, 0x1F3FA),
        (0x1F3FB, 0x1F3FF),
        (0x1F400, 0x1F53D),
        (0x1F546, 0x1F64F),
        (0x1F680, 0x1F6FF),
        (0x1F774, 0x1F77F),
        (0x1F7D5, 0x1F7FF),
        (0x1F80C, 0x1F80F),
        (0x1F848, 0x1F84F),
        (0x1F85A, 0x1F85F),
        (0x1F888, 0x1F88F),
        (0x1F8AE, 0x1F8FF),
        (0x1F90C, 0x1F93A),
        (0x1F93C, 0x1F945),
        (0x1F947, 0x1FAFF),
        (0x1FC00, 0x1FFFD),
    )
)

# Canonical table data used for the stability hash.
TABLES_DATA: dict[str, object] = {
    "unicode_version": UNICODE_VERSION,
    "default_ignorable": [list(r) for r in DEFAULT_IGNORABLE_RANGES],
    "bidi_control": [list(r) for r in BIDI_CONTROL_RANGES],
    "variation_selector": [list(r) for r in VARIATION_SELECTOR_RANGES],
    "tag": [list(r) for r in TAG_RANGES],
    "extended_pictographic": [list(r) for r in EXTENDED_PICTOGRAPHIC_RANGES],
}

UNICODE_TABLES_HASH: str = core.canonical_hash(TABLES_DATA)

_IGNORABLE_INDEX = _build_index(DEFAULT_IGNORABLE_RANGES)
_BIDI_INDEX = _build_index(BIDI_CONTROL_RANGES)
_VS_INDEX = _build_index(VARIATION_SELECTOR_RANGES)
_TAG_INDEX = _build_index(TAG_RANGES)
_EP_INDEX = _build_index(EXTENDED_PICTOGRAPHIC_RANGES)

# ---------------------------------------------------------------- predicates
def is_default_ignorable(cp: int) -> bool:
    return _in_ranges(cp, _IGNORABLE_INDEX)


def is_bidi_control(cp: int) -> bool:
    return _in_ranges(cp, _BIDI_INDEX)


def is_variation_selector(cp: int) -> bool:
    return _in_ranges(cp, _VS_INDEX)


def is_tag_char(cp: int) -> bool:
    return _in_ranges(cp, _TAG_INDEX)


def is_extended_pictographic(cp: int) -> bool:
    return _in_ranges(cp, _EP_INDEX)


_EMOJI_MODIFIER_RANGES = ((0x1F3FB, 0x1F3FF),)
_EMOJI_MODIFIER_INDEX = _build_index(_EMOJI_MODIFIER_RANGES)


def is_emoji_modifier(cp: int) -> bool:
    return _in_ranges(cp, _EMOJI_MODIFIER_INDEX)


# ---------------------------------------------------------------- names
_NAMES: dict[int, str] = {
    0x00A0: "NBSP",
    0x00AD: "SHY",
    0x034F: "CGJ",
    0x061C: "ALM",
    0x180E: "MVS",
    0x200B: "ZWSP",
    0x200C: "ZWNJ",
    0x200D: "ZWJ",
    0x200E: "LRM",
    0x200F: "RLM",
    0x2028: "LSEP",
    0x2029: "PSEP",
    0x202A: "LRE",
    0x202B: "RLE",
    0x202C: "PDF",
    0x202D: "LRO",
    0x202E: "RLO",
    0x2060: "WJ",
    0x2061: "FA",
    0x2062: "IT",
    0x2063: "IS",
    0x2064: "IP",
    0x2066: "LRI",
    0x2067: "RLI",
    0x2068: "FSI",
    0x2069: "PDI",
    0xFE0E: "VS15",
    0xFE0F: "VS16",
    0xFEFF: "BOM",
    0xFFF9: "IAA",
    0xFFFA: "IAS",
    0xFFFB: "IAT",
    0xE0001: "TAG_LANGUAGE",
}


def codepoint_name(cp: int) -> str:
    """Well-known short name, else ``U+XXXX`` (4+ hex digits)."""
    if not isinstance(cp, int) or isinstance(cp, bool):
        raise TypeError("codepoint must be an int")
    name = _NAMES.get(cp)
    if name is not None:
        return name
    return "U+%04X" % cp


# ---------------------------------------------------------------- emoji ZWJ
def is_emoji_zwj_context(text: str, index: int) -> bool:
    """True iff the ZWJ at *index* sits between extended pictographs.

    Variation selectors and emoji modifiers between a pictograph and the ZWJ
    (e.g. ``❤️‍🔥``) are tolerated.  Any other context is unsafe.
    """
    if not isinstance(index, int) or isinstance(index, bool):
        return False
    if index < 0 or index >= len(text):
        return False
    if text[index] != "\u200d":
        return False

    left = index - 1
    while left >= 0:
        cp = ord(text[left])
        if is_variation_selector(cp) or is_emoji_modifier(cp):
            left -= 1
            continue
        if not is_extended_pictographic(cp):
            return False
        break
    else:
        return False

    right = index + 1
    while right < len(text):
        cp = ord(text[right])
        if is_variation_selector(cp) or is_emoji_modifier(cp):
            right += 1
            continue
        return bool(is_extended_pictographic(cp))
    return False
