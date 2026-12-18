"""SPDX license expression parsing, classification and 3-valued evaluation.

Standard library only.  Implements the W2-2 contract in CONTRACT-M2.md:

* ``parse_spdx_expression`` parses a SPDX 2.x license expression into a small
  AST (``id`` / ``AND`` / ``OR`` / ``WITH`` nodes).  Operators are
  case-insensitive; every malformed expression raises :class:`SpdxError`.
* ``license_ids`` returns the sorted unique license identifiers in the tree
  (WITH exceptions are not licenses).
* ``classify_license`` derives ids, normalized license families and an
  ``unknown`` flag; parse failures degrade gracefully to ``unknown=True``.
* ``evaluate_license`` performs a three-valued (True/False/None) evaluation
  against a forbid list, letting callers represent "unknown" distinctly.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

_ID_RE = re.compile(r"[A-Za-z0-9.+-]+")
_OPERATORS = frozenset({"and", "or", "with"})


class SpdxError(ValueError):
    """Raised when an SPDX expression cannot be parsed."""


@dataclass
class SpdxNode:
    """One node of a parsed SPDX expression tree."""

    op: str  # "id" | "AND" | "OR" | "WITH"
    license_id: str = ""
    exception: str = ""
    left: "SpdxNode | None" = None
    right: "SpdxNode | None" = None


@dataclass
class LicenseVerdict:
    """Classification result for one license expression."""

    spdx: str
    licenses: tuple[str, ...]
    families: tuple[str, ...]
    unknown: bool


# --------------------------------------------------------------------------- #
# License family table (keys are lowercase-normalised identifiers)
# --------------------------------------------------------------------------- #
_PERMISSIVE = (
    "MIT",
    "ISC",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "Apache-2.0",
    "Unlicense",
    "CC0-1.0",
    "0BSD",
    "Zlib",
    "BSL-1.0",
    "Python-2.0",
    "PSF-2.0",
)
_WEAK_COPYLEFT = (
    "MPL-2.0",
    "EPL-2.0",
    "LGPL-2.0",
    "LGPL-2.0-only",
    "LGPL-2.0-or-later",
    "LGPL-2.1",
    "LGPL-2.1-only",
    "LGPL-2.1-or-later",
    "LGPL-3.0",
    "LGPL-3.0-only",
    "LGPL-3.0-or-later",
)
_STRONG_COPYLEFT = (
    "GPL-2.0",
    "GPL-2.0-only",
    "GPL-2.0-or-later",
    "GPL-3.0",
    "GPL-3.0-only",
    "GPL-3.0-or-later",
    "AGPL-3.0",
    "AGPL-3.0-only",
    "AGPL-3.0-or-later",
    "AGPL-1.0",
)

LICENSE_FAMILIES: dict[str, str] = {}
for _id in _PERMISSIVE:
    LICENSE_FAMILIES[_id.lower()] = "permissive"
for _id in _WEAK_COPYLEFT:
    LICENSE_FAMILIES[_id.lower()] = "weak_copyleft"
for _id in _STRONG_COPYLEFT:
    LICENSE_FAMILIES[_id.lower()] = "strong_copyleft"
del _id


def _normalize_id(license_id: str) -> str:
    """Lowercase and treat a trailing ``+`` as ``-or-later``."""
    low = license_id.strip().lower()
    if low.endswith("+") and len(low) > 1:
        low = low[:-1] + "-or-later"
    return low


def _family_of(license_id: str) -> str | None:
    return LICENSE_FAMILIES.get(_normalize_id(license_id))


# --------------------------------------------------------------------------- #
# Tokenizer + parser
# --------------------------------------------------------------------------- #
def _tokenize(expr: str) -> list[str]:
    tokens: list[str] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
            continue
        if ch in "()":
            tokens.append(ch)
            i += 1
            continue
        j = i
        while j < n and not expr[j].isspace() and expr[j] not in "()":
            j += 1
        tok = expr[i:j]
        if _ID_RE.fullmatch(tok) is None:
            raise SpdxError(f"invalid token in SPDX expression: {tok!r}")
        tokens.append(tok)
        i = j
    return tokens


def _is_operator(token: str) -> bool:
    return token.lower() in _OPERATORS


# Deterministic resource bound: longer token streams are rejected with
# SpdxError instead of exhausting memory.  Parsing/traversal are iterative, so
# nesting depth and operand count are otherwise unbounded (no RecursionError).
_MAX_TOKENS = 100_000

_PRECEDENCE = {"OR": 1, "AND": 2}


def _apply_operator(ops: list[str], values: list[SpdxNode]) -> None:
    op = ops.pop()
    if len(values) < 2:
        raise SpdxError(f"operator {op!r} is missing an operand")
    right = values.pop()
    left = values.pop()
    values.append(SpdxNode(op=op, left=left, right=right))


def parse_spdx_expression(expr: str) -> SpdxNode:
    """Parse *expr* into a :class:`SpdxNode` tree or raise :class:`SpdxError`.

    Implemented as an iterative shunting-yard parser (left-associative AND/OR,
    OR < AND precedence, WITH folded onto the preceding single identifier), so
    deeply nested or very wide expressions cannot trigger ``RecursionError``.
    """
    if not isinstance(expr, str):
        raise SpdxError("SPDX expression must be a string")
    tokens = _tokenize(expr)
    if not tokens:
        raise SpdxError("empty SPDX expression")
    if len(tokens) > _MAX_TOKENS:
        raise SpdxError(
            f"SPDX expression has too many tokens ({len(tokens)} > {_MAX_TOKENS})"
        )

    values: list[SpdxNode] = []
    ops: list[str] = []
    expect_operand = True
    i = 0
    n = len(tokens)
    while i < n:
        token = tokens[i]
        low = token.lower()
        if token == "(":
            if not expect_operand:
                raise SpdxError("missing operator before '(' in SPDX expression")
            ops.append(token)
            i += 1
            continue
        if token == ")":
            if expect_operand:
                raise SpdxError("unbalanced parentheses in SPDX expression")
            while ops and ops[-1] != "(":
                _apply_operator(ops, values)
            if not ops:
                raise SpdxError("unbalanced parentheses in SPDX expression")
            ops.pop()
            i += 1
            continue
        if low == "with":
            if expect_operand:
                raise SpdxError("unexpected operator in SPDX expression: 'WITH'")
            i += 1
            if i >= n:
                raise SpdxError("WITH requires an exception identifier")
            exception = tokens[i]
            if exception in ("(", ")") or _is_operator(exception):
                raise SpdxError(f"invalid exception after WITH: {exception!r}")
            if not values:
                raise SpdxError("WITH must follow a single license identifier")
            left = values.pop()
            if left.op != "id":
                raise SpdxError("WITH must follow a single license identifier")
            values.append(
                SpdxNode(op="WITH", license_id=left.license_id, exception=exception)
            )
            i += 1
            continue
        if low in ("and", "or"):
            if expect_operand:
                raise SpdxError(f"unexpected operator in SPDX expression: {token!r}")
            prec = _PRECEDENCE[low.upper()]
            while ops and ops[-1] != "(" and _PRECEDENCE[ops[-1]] >= prec:
                _apply_operator(ops, values)
            ops.append(low.upper())
            expect_operand = True
            i += 1
            continue
        # Identifier token.
        if not expect_operand:
            raise SpdxError(
                f"missing operator before token in SPDX expression: {token!r}"
            )
        values.append(SpdxNode(op="id", license_id=token))
        expect_operand = False
        i += 1

    if expect_operand:
        raise SpdxError("unexpected end of SPDX expression")
    while ops:
        op = ops.pop()
        if op == "(":
            raise SpdxError("unbalanced parentheses in SPDX expression")
        ops.append(op)
        _apply_operator(ops, values)
    if len(values) != 1:
        raise SpdxError("malformed SPDX expression")
    return values[0]


def license_ids(node: SpdxNode) -> tuple[str, ...]:
    """Sorted unique license identifiers in *node* (exceptions excluded)."""
    found: set[str] = set()
    stack: list[SpdxNode] = [node]
    while stack:
        current = stack.pop()
        if current.op in ("id", "WITH"):
            if current.license_id:
                found.add(current.license_id)
        if current.left is not None:
            stack.append(current.left)
        if current.right is not None:
            stack.append(current.right)
    return tuple(sorted(found))


# --------------------------------------------------------------------------- #
# Classification
# --------------------------------------------------------------------------- #
def classify_license(expr: str | None) -> LicenseVerdict:
    """Classify *expr*; malformed/empty input yields ``unknown=True``."""
    if not isinstance(expr, str):
        return LicenseVerdict(spdx="", licenses=(), families=(), unknown=True)
    if expr.strip() == "":
        return LicenseVerdict(spdx=expr, licenses=(), families=(), unknown=True)
    try:
        tree = parse_spdx_expression(expr)
    except SpdxError:
        return LicenseVerdict(spdx=expr, licenses=(), families=(), unknown=True)
    ids = license_ids(tree)
    families: set[str] = set()
    unknown = False
    if not ids:
        unknown = True
    for license_id in ids:
        family = _family_of(license_id)
        if family is None:
            unknown = True
        else:
            families.add(family)
    return LicenseVerdict(
        spdx=expr,
        licenses=ids,
        families=tuple(sorted(families)),
        unknown=unknown,
    )


# --------------------------------------------------------------------------- #
# Three-valued evaluation
# --------------------------------------------------------------------------- #
def _eval_leaf(node: SpdxNode, forbidden: frozenset[str]) -> tuple[bool | None, bool]:
    normalized = _normalize_id(node.license_id)
    if normalized in forbidden:
        return False, True
    if _family_of(node.license_id) is not None:
        return True, False
    return None, False


def _combine(
    op: str,
    left: tuple[bool | None, bool],
    right: tuple[bool | None, bool],
) -> tuple[bool | None, bool]:
    left_allowed, left_forbidden = left
    right_allowed, right_forbidden = right
    if op == "AND":
        if left_allowed is False or right_allowed is False:
            allowed: bool | None = False
        elif left_allowed is None or right_allowed is None:
            allowed = None
        else:
            allowed = True
        return allowed, left_forbidden or right_forbidden
    if left_allowed is True or right_allowed is True:
        allowed = True
    elif left_allowed is None or right_allowed is None:
        allowed = None
    else:
        allowed = False
    return allowed, left_forbidden and right_forbidden


def _eval_node(node: SpdxNode, forbidden: frozenset[str]) -> tuple[bool | None, bool]:
    """Return (allowed, forbidden) for *node* without recursion."""
    results: list[tuple[bool | None, bool]] = []
    stack: list[tuple[SpdxNode, bool]] = [(node, False)]
    while stack:
        current, visited = stack.pop()
        if current.op in ("id", "WITH"):
            results.append(_eval_leaf(current, forbidden))
        elif current.op in ("AND", "OR"):
            if visited:
                right = results.pop() if results else (None, False)
                left = results.pop() if results else (None, False)
                results.append(_combine(current.op, left, right))
            else:
                stack.append((current, True))
                if current.right is not None:
                    stack.append((current.right, False))
                if current.left is not None:
                    stack.append((current.left, False))
        else:
            results.append((None, False))
    return results[-1] if results else (None, False)


def evaluate_license(
    expr: str | None, *, forbidden: Iterable[str] = ()
) -> dict:
    """Evaluate *expr* with three-valued logic against *forbidden* ids."""
    verdict = classify_license(expr)
    forbidden_set = frozenset(
        _normalize_id(item) for item in forbidden if isinstance(item, str) and item.strip()
    )
    spdx_text = expr if isinstance(expr, str) else ""

    tree: SpdxNode | None = None
    if isinstance(expr, str) and expr.strip() != "":
        try:
            tree = parse_spdx_expression(expr)
        except SpdxError:
            tree = None

    if tree is None:
        allowed: bool | None = None
        is_forbidden = False
    else:
        allowed, is_forbidden = _eval_node(tree, forbidden_set)

    return {
        "spdx": spdx_text,
        "licenses": verdict.licenses,
        "families": verdict.families,
        "unknown": verdict.unknown,
        "allowed": allowed,
        "forbidden": is_forbidden,
    }


__all__ = [
    "SpdxError",
    "SpdxNode",
    "LicenseVerdict",
    "LICENSE_FAMILIES",
    "parse_spdx_expression",
    "license_ids",
    "classify_license",
    "evaluate_license",
]
