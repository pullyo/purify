"""Bounded multi-layer decoding of untrusted text (M3).

Standard library only.  ``decode_views`` is a pure, deterministic function:
it returns decoded views for valid encoded material, up to a fixed depth-2
tree, and raises ``core.ScanError(code="decode_limit")`` instead of
truncating when any configured bound would be exceeded.

Design notes
------------
* Every candidate decoder validates its output: successful decode, UTF-8
  (where bytes are involved), minimum length, and at least 85% printable
  (printable or whitespace) characters.
* Base64 / Base64URL candidates additionally must re-encode canonically
  (same alphabet; padding may be omitted only when the input omitted it).
* All regexes are simple, bounded or single-character-class repetitions and
  are driven by ``finditer`` so a ~1 MB input stays linear.
* Ordering is deterministic: depth-1 views first, then depth-2 views grouped
  by parent list index.  Within a parent, candidates sort by origin offset,
  then decoder source rank, then origin end, then text.
* ``parent_index`` for depth-1 views is ``0`` (the root text's conceptual
  index); depth-2 views carry the 0-based returned-list index of their
  depth-1 parent.

Large-text bound policy (V-04 / N-01)
-------------------------------------
``max_child_bytes`` / ``max_total_bytes`` bound materialized view bytes.
Whole-text transforms (``rot13``, ``reverse``, ``leetspeak``, ``spaced``) on
a normal large file would otherwise turn every large source file into a
``decode_limit`` error.  Therefore:

* Length-preserving whole-text transforms are **never truncated**.  A
  transform whose UTF-8 output exceeds ``max_child_bytes`` is split into
  non-overlapping, character-aligned shards of at most ``max_child_bytes``
  bytes each that cover the entire transformed text; each shard's origin
  offsets map back to the corresponding root span.  No part of the
  transformed text is skipped, so a payload placed past 64 KiB is still
  scanned.
* Because these transforms are length-preserving (no byte amplification),
  their shard bytes are exempt from the ``max_total_bytes`` budget (which
  exists to bound expanding decoders: base64/hex/percent/html/js_escape).
  Each transformed output still counts as one logical child against the
  candidate fan-out bounds (``max_children_per_parent`` /
  ``max_children_per_file``), independent of how many shards it needs.
* Expanding decoders never truncate either: an output whose UTF-8 encoding
  exceeds ``max_child_bytes`` raises ``ScanError(code="decode_limit")``.
  A truncated view is never accepted as CLEAN evidence; callers
  (``rules.scan_blob``) attach the blob path to the error.
* Whole-text transforms are re-applied at depth 2 to every parent view,
  regardless of parent size (sharding covers the full text, so a large
  parent is never a silently skipped candidate); they are skipped only on
  their own whole-text children (a transform of a transform reproduces the
  root/shards and would exhaust the byte budget).  Other decoders
  (base64/hex/...) also run on those children.
* The *candidate-count* bounds (``max_children_per_parent``,
  ``max_children_per_file``) and the *total expanded bytes* bound
  (``max_total_bytes`` across expanding views) still raise
  ``ScanError(code="decode_limit")`` when many valid candidates exceed
  them; those are genuine decode fan-out limits, not one large normal
  file.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import html
import re
import string
import urllib.parse
from dataclasses import dataclass

from . import core

SOURCE_ORDER: tuple[str, ...] = (
    "base64",
    "base64url",
    "hex",
    "percent",
    "html",
    "js_escape",
    "rot13",
    "reverse",
    "spaced",
    "leetspeak",
)
_SOURCE_RANK = {name: i for i, name in enumerate(SOURCE_ORDER)}


@dataclass(frozen=True)
class DecodedView:
    text: str
    source: str
    depth: int
    origin_start: int
    origin_end: int
    parent_index: int


# ---------------------------------------------------------------- validation
def _valid_text(text: str, min_len: int = 1) -> bool:
    """Non-empty, surrogate-free, and >=85% printable/whitespace."""
    n = len(text)
    if n < min_len or n == 0:
        return False
    good = 0
    for ch in text:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            return False
        if ch.isprintable() or ch.isspace():
            good += 1
    return good * 100 >= 85 * n


def _hash_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()


# ---------------------------------------------------------------- regexes
_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_=-])"
)
_HEX_RE = re.compile(
    r"(?<![0-9A-Za-z])(?:[0-9A-Fa-f]{2}){8,}(?![0-9A-Za-z])"
)
_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_NONSPACE_RE = re.compile(r"\S+")
_HTML_ENTITY_RE = re.compile(
    r"&#[0-9]{1,8};|&#[xX][0-9A-Fa-f]{1,8};"
    r"|&(?:lt|gt|amp|quot|colon|nbsp|sol|bsol);"
)
_JS_ESCAPE_RE = re.compile(r"\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}")
_SPACED_RE = re.compile(r"(?:\b[A-Za-z]\s+){4,}[A-Za-z]\b")
_WHITESPACE_RE = re.compile(r"\s+")

_ROT13_TABLE = str.maketrans(
    string.ascii_lowercase + string.ascii_uppercase,
    string.ascii_lowercase[13:] + string.ascii_lowercase[:13]
    + string.ascii_uppercase[13:] + string.ascii_uppercase[:13],
)
# Standard leetspeak folding used by the contract (0->o, 1->i, 3->e,
# 4->a, 5->s, 7->t, @->a).
_LEET_TABLE = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
    }
)
_LEET_CHARS = frozenset("013457@")


# ---------------------------------------------------------------- decoders
def _b64_candidates(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for match in _B64_RE.finditer(text):
        run = match.group(0)
        if not run:
            continue
        has_url = ("-" in run) or ("_" in run)
        has_std = ("+" in run) or ("/" in run)
        if has_url and has_std:
            continue
        variants = ("base64url",) if has_url else ("base64",)
        for variant in variants:
            if variant == "base64url":
                translated = run.replace("-", "+").replace("_", "/")
                canonical = base64.urlsafe_b64encode
            else:
                translated = run
                canonical = base64.b64encode
            if len(translated) % 4 == 1:
                continue
            padded = translated + "=" * ((-len(translated)) % 4)
            try:
                raw = base64.b64decode(padded, validate=True)
            except (binascii.Error, ValueError):
                continue
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if len(decoded) < 8:
                continue
            if not _valid_text(decoded, 8):
                continue
            canon = canonical(raw).decode("ascii")
            if run != canon and not ("=" not in run and run == canon.rstrip("=")):
                continue
            out.append((match.start(), match.end(), variant, decoded))
    return out


def _hex_candidates(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for match in _HEX_RE.finditer(text):
        run = match.group(0)
        try:
            raw = bytes.fromhex(run)
        except ValueError:
            continue
        try:
            decoded = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if len(decoded) < 8:
            continue
        if not _valid_text(decoded, 8):
            continue
        if run.lower() != raw.hex():
            continue
        out.append((match.start(), match.end(), "hex", decoded))
    return out


def _percent_candidates(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for token_match in _NONSPACE_RE.finditer(text):
        token = token_match.group(0)
        base = token_match.start()
        first = -1
        last = -1
        count = 0
        for esc in _PERCENT_RE.finditer(token):
            if first < 0:
                first = esc.start()
            last = esc.end()
            count += 1
        if count < 4:
            continue
        start = base + first
        end = base + last
        segment = text[start:end]
        try:
            decoded = urllib.parse.unquote(segment, errors="strict")
        except (UnicodeDecodeError, ValueError):
            continue
        if decoded == segment or not _valid_text(decoded):
            continue
        out.append((start, end, "percent", decoded))
    return out


def _html_candidates(text: str) -> list[tuple[int, int, str, str]]:
    first = -1
    last = -1
    count = 0
    for match in _HTML_ENTITY_RE.finditer(text):
        if first < 0:
            first = match.start()
        last = match.end()
        count += 1
    if count < 2:
        return []
    segment = text[first:last]
    decoded = html.unescape(segment)
    if decoded == segment or not _valid_text(decoded):
        return []
    return [(first, last, "html", decoded)]


def _decode_js_segment(segment: str) -> str | None:
    matches = list(_JS_ESCAPE_RE.finditer(segment))
    out: list[str] = []
    pos = 0
    i = 0
    while i < len(matches):
        match = matches[i]
        out.append(segment[pos:match.start()])
        token = match.group(0)
        cp = int(token[2:], 16)
        end = match.end()
        if 0xD800 <= cp <= 0xDBFF:
            if (
                i + 1 < len(matches)
                and matches[i + 1].start() == end
                and matches[i + 1].group(0).startswith("\\u")
            ):
                cp2 = int(matches[i + 1].group(0)[2:], 16)
                if 0xDC00 <= cp2 <= 0xDFFF:
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (cp2 - 0xDC00)
                    i += 1
                    end = matches[i].end()
                else:
                    return None
            else:
                return None
        elif 0xDC00 <= cp <= 0xDFFF:
            return None
        out.append(chr(cp))
        pos = end
        i += 1
    out.append(segment[pos:])
    return "".join(out)


def _js_escape_candidates(text: str) -> list[tuple[int, int, str, str]]:
    first = -1
    last = -1
    count = 0
    for match in _JS_ESCAPE_RE.finditer(text):
        if first < 0:
            first = match.start()
        last = match.end()
        count += 1
    if count < 2:
        return []
    segment = text[first:last]
    decoded = _decode_js_segment(segment)
    if decoded is None or decoded == segment or not _valid_text(decoded):
        return []
    return [(first, last, "js_escape", decoded)]


def _ascii_alpha_count(text: str) -> int:
    return sum(
        1
        for ch in text
        if ("a" <= ch <= "z") or ("A" <= ch <= "Z")
    )


def _rot13_candidates(text: str) -> list[tuple[int, int, str, str]]:
    if _ascii_alpha_count(text) < 8:
        return []
    decoded = text.translate(_ROT13_TABLE)
    if decoded == text or not _valid_text(decoded, 8):
        return []
    return [(0, len(text), "rot13", decoded)]


def _reverse_candidates(text: str) -> list[tuple[int, int, str, str]]:
    if len(text) < 16 or _ascii_alpha_count(text) < 8:
        return []
    decoded = text[::-1]
    if decoded == text or not _valid_text(decoded, 16):
        return []
    return [(0, len(text), "reverse", decoded)]


def _spaced_candidates(text: str) -> list[tuple[int, int, str, str]]:
    out: list[tuple[int, int, str, str]] = []
    for match in _SPACED_RE.finditer(text):
        segment = match.group(0)
        decoded = _WHITESPACE_RE.sub("", segment)
        if decoded == segment or not _valid_text(decoded):
            continue
        out.append((match.start(), match.end(), "spaced", decoded))
    return out


def _leetspeak_candidates(text: str) -> list[tuple[int, int, str, str]]:
    if len(text) < 8:
        return []
    substitutions = sum(1 for ch in text if ch in _LEET_CHARS)
    if substitutions < 4:
        return []
    decoded = text.translate(_LEET_TABLE)
    if decoded == text or not _valid_text(decoded, 8):
        return []
    return [(0, len(text), "leetspeak", decoded)]


def _generate_candidates(text: str) -> list[tuple[int, int, str, str]]:
    candidates: list[tuple[int, int, str, str]] = []
    candidates.extend(_b64_candidates(text))
    candidates.extend(_hex_candidates(text))
    candidates.extend(_percent_candidates(text))
    candidates.extend(_html_candidates(text))
    candidates.extend(_js_escape_candidates(text))
    candidates.extend(_rot13_candidates(text))
    candidates.extend(_reverse_candidates(text))
    candidates.extend(_spaced_candidates(text))
    candidates.extend(_leetspeak_candidates(text))
    candidates.sort(
        key=lambda c: (c[0], _SOURCE_RANK[c[2]], c[1], c[3])
    )
    return candidates


# ---------------------------------------------------------------- public API
def _check_nonneg_int(name: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative int")
    return value


def _decode_limit(message: str) -> core.ScanError:
    return core.ScanError(message, code="decode_limit")


_WHOLE_TEXT_SOURCES = frozenset({"rot13", "reverse", "leetspeak", "spaced"})


def _split_utf8_chunks(text: str, max_bytes: int) -> list[str]:
    """Split *text* into non-overlapping char-aligned UTF-8 chunks.

    Every chunk encodes to at most *max_bytes* bytes and the chunks together
    cover the whole of *text* in order.
    """
    if not text:
        return []
    if max_bytes <= 0:
        raise _decode_limit("max_child_bytes cannot hold a non-empty view")
    if text.isascii():
        return [text[i:i + max_bytes] for i in range(0, len(text), max_bytes)]
    chunks: list[str] = []
    start = 0
    size = 0
    for idx, ch in enumerate(text):
        char_bytes = len(ch.encode("utf-8", "surrogatepass"))
        if char_bytes > max_bytes:
            raise _decode_limit(
                "single character exceeds max_child_bytes "
                f"({char_bytes} > {max_bytes})"
            )
        if size + char_bytes > max_bytes:
            chunks.append(text[start:idx])
            start = idx
            size = 0
        size += char_bytes
    if start < len(text):
        chunks.append(text[start:])
    return chunks


def _shard_candidate(
    source: str,
    origin_start: int,
    origin_end: int,
    decoded: str,
    parent_text: str,
    max_bytes: int,
) -> list[tuple[int, int, str]]:
    """Return ``(origin_start, origin_end, chunk)`` shards for a transform.

    Whole-text transforms are length-preserving (or length-shrinking for
    ``spaced``) and are never truncated: every character of *decoded* is
    placed in exactly one shard, and each shard maps back to the root chars
    it came from.
    """
    chunks = _split_utf8_chunks(decoded, max_bytes)
    if len(chunks) <= 1:
        return [(origin_start, origin_end, decoded)] if decoded else []
    segment = parent_text[origin_start:origin_end]
    if source == "spaced":
        mapping = [idx for idx, ch in enumerate(segment) if not ch.isspace()]
        if len(mapping) != len(decoded):
            # Fallback: cannot map 1:1; cover the whole segment per shard.
            return [(origin_start, origin_end, chunk) for chunk in chunks]
        out: list[tuple[int, int, str]] = []
        pos = 0
        for chunk in chunks:
            endpos = pos + len(chunk)
            o_start = origin_start + mapping[pos]
            o_end = origin_start + mapping[endpos - 1] + 1
            out.append((o_start, o_end, chunk))
            pos = endpos
        return out
    if source == "reverse":
        seg_len = origin_end - origin_start
        if seg_len != len(decoded):
            return [(origin_start, origin_end, chunk) for chunk in chunks]
        out = []
        pos = 0
        for chunk in chunks:
            endpos = pos + len(chunk)
            # decoded[pos:endpos] is segment reversed at the tail.
            o_start = origin_start + (seg_len - endpos)
            o_end = origin_start + (seg_len - pos)
            out.append((o_start, o_end, chunk))
            pos = endpos
        return out
    # rot13 / leetspeak: character-for-character mapping.
    out = []
    pos = 0
    for chunk in chunks:
        endpos = pos + len(chunk)
        out.append((origin_start + pos, origin_start + endpos, chunk))
        pos = endpos
    return out


def decode_views(
    text: str,
    *,
    depth: int = 2,
    max_children_per_parent: int = 8,
    max_children_per_file: int = 32,
    max_child_bytes: int = 65536,
    max_total_bytes: int = 262144,
) -> list[DecodedView]:
    """Return deterministic decoded views of *text* (root excluded)."""
    if isinstance(depth, bool) or depth not in (1, 2):
        raise ValueError("depth must be 1 or 2")
    max_children_per_parent = _check_nonneg_int(
        "max_children_per_parent", max_children_per_parent
    )
    max_children_per_file = _check_nonneg_int(
        "max_children_per_file", max_children_per_file
    )
    max_child_bytes = _check_nonneg_int("max_child_bytes", max_child_bytes)
    max_total_bytes = _check_nonneg_int("max_total_bytes", max_total_bytes)

    seen: set[str] = {_hash_text(text)}
    views: list[DecodedView] = []
    total_bytes = 0
    accepted_total = 0

    def accept(
        parent_text: str,
        *,
        child_depth: int,
        parent_index: int,
        origin_override: tuple[int, int] | None,
        parent_source: str | None = None,
    ) -> None:
        nonlocal total_bytes, accepted_total
        accepted_children = 0
        for origin_start, origin_end, source, decoded in _generate_candidates(
            parent_text
        ):
            if (
                child_depth >= 2
                and source in _WHOLE_TEXT_SOURCES
                and parent_source in _WHOLE_TEXT_SOURCES
            ):
                continue
            if source in _WHOLE_TEXT_SOURCES:
                # Length-preserving whole-text transform: shard to cover the
                # whole text instead of truncating; exempt from the expanding
                # decoder byte budget but still one logical child.
                shards: list[tuple[int, int, str, str]] = []
                for s_start, s_end, chunk in _shard_candidate(
                    source, origin_start, origin_end, decoded,
                    parent_text, max_child_bytes,
                ):
                    data = chunk.encode("utf-8")
                    digest = hashlib.sha256(data).hexdigest()
                    if digest in seen:
                        continue
                    shards.append((s_start, s_end, chunk, digest))
                if not shards:
                    continue
                if accepted_children + 1 > max_children_per_parent:
                    raise _decode_limit(
                        "decoded children per parent exceed "
                        f"max_children_per_parent ({max_children_per_parent})"
                    )
                if accepted_total + 1 > max_children_per_file:
                    raise _decode_limit(
                        "decoded views exceed max_children_per_file "
                        f"({max_children_per_file})"
                    )
                if origin_override is None:
                    o_start, o_end = origin_start, origin_end
                else:
                    o_start, o_end = origin_override
                for s_start, s_end, chunk, digest in shards:
                    seen.add(digest)
                    if origin_override is None:
                        shard_o_start, shard_o_end = s_start, s_end
                    else:
                        shard_o_start, shard_o_end = o_start, o_end
                    views.append(
                        DecodedView(
                            text=chunk,
                            source=source,
                            depth=child_depth,
                            origin_start=shard_o_start,
                            origin_end=shard_o_end,
                            parent_index=parent_index,
                        )
                    )
                accepted_children += 1
                accepted_total += 1
                continue
            data = decoded.encode("utf-8")
            if len(data) > max_child_bytes:
                raise _decode_limit(
                    "decoded view exceeds max_child_bytes "
                    f"({len(data)} > {max_child_bytes})"
                )
            digest = hashlib.sha256(data).hexdigest()
            if digest in seen:
                continue
            if accepted_children + 1 > max_children_per_parent:
                raise _decode_limit(
                    "decoded children per parent exceed "
                    f"max_children_per_parent ({max_children_per_parent})"
                )
            if accepted_total + 1 > max_children_per_file:
                raise _decode_limit(
                    "decoded views exceed max_children_per_file "
                    f"({max_children_per_file})"
                )
            if total_bytes + len(data) > max_total_bytes:
                raise _decode_limit(
                    "decoded views exceed max_total_bytes "
                    f"({total_bytes + len(data)} > {max_total_bytes})"
                )
            seen.add(digest)
            if origin_override is None:
                o_start, o_end = origin_start, origin_end
            else:
                o_start, o_end = origin_override
            views.append(
                DecodedView(
                    text=decoded,
                    source=source,
                    depth=child_depth,
                    origin_start=o_start,
                    origin_end=o_end,
                    parent_index=parent_index,
                )
            )
            total_bytes += len(data)
            accepted_children += 1
            accepted_total += 1

    # Depth 1: children of the root text.  parent_index 0 is the root concept.
    accept(
        text,
        child_depth=1,
        parent_index=0,
        origin_override=None,
    )

    if depth >= 2:
        depth1_count = len(views)
        for parent_index in range(depth1_count):
            parent = views[parent_index]
            accept(
                parent.text,
                child_depth=2,
                parent_index=parent_index,
                origin_override=(parent.origin_start, parent.origin_end),
                parent_source=parent.source,
            )

    return views
