"""Cross-file correlation for audit-harness (M3, W3-C).

Only **explicit reference edges** are used: a finding whose matched text
mentions a repository path token (``./x.sh``, ``scripts/y.py``,
``.claude/hooks/z.sh``) is connected to the finding whose ``path`` is that
referenced file.  No "same directory" or statistical combination is done.

``correlate`` turns an edge whose two endpoints are both gray,
judgeable findings into one ``XFILE-001`` finding (``hard=False``,
``judgeable=True``, ``related`` = both finding ids).  Cycles and self edges
are skipped by construction.

Documented bounds / safety rules
--------------------------------
* ``MAX_REF_TOKENS_PER_FINDING = 16``: at most 16 distinct path tokens are
  read per finding (first-seen order, each <= 128 chars).
* ``MAX_EDGES = 256``: edges are sorted deterministically and truncated to
  this bound.
* ``MAX_FINDINGS_CONSIDERED = MAX_EDGES * 8 = 2048``: only the first 2048
  findings (input order) are considered as edge endpoints.
* ``MAX_XFILE_FINDINGS = 256``: at most this many XFILE findings per call.
* ``MAX_SPAN_EXTRACT_BYTES = 4096``: at most 4 KiB of a blob span is read for
  path tokens.
* Self edges, same-file pairs (both findings share the same ``path``),
  XFILE-001 endpoints and edges whose endpoints are not both gray + judgeable
  are ignored; one XFILE finding is produced per unordered cross-file pair of
  findings (deterministic first relation wins).
* An XFILE finding's ``span_hash`` is computed from the referencing
  (``from``) finding's raw span bytes in its blob:
  ``span_hash("XFILE-001", raw[from.span.start:from.span.end])`` (callers pass
  ``blobs=``); its ``content_hash``, ``path`` and ``span`` come from the
  referencing (``from``) side.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from . import core
from . import input as input_mod

RELATIONS = frozenset(
    {"SECRET_TO_NET", "INSTRUCTION_TO_EXEC", "DECODE_TO_EXEC", "CONFIG_TO_SCRIPT"}
)

MAX_REF_TOKENS_PER_FINDING = 16
MAX_TOKEN_CHARS = 128
MAX_EDGES = 256
MAX_FINDINGS_CONSIDERED = MAX_EDGES * 8
MAX_XFILE_FINDINGS = 256
MAX_SPAN_EXTRACT_BYTES = 4096

_FILE_EXT = r"(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd)"
_FILE_TOKEN = r"[A-Za-z0-9_][A-Za-z0-9_.-]*\." + _FILE_EXT
_DIR_SEG = r"\.?[A-Za-z0-9_][A-Za-z0-9_.-]*"
_REF_RE = re.compile(
    r"(?<![\w/.-])(?:"
    r"(?:\.{1,2}/)(?:" + _DIR_SEG + r"/)*" + _FILE_TOKEN
    + r"|(?:" + _DIR_SEG + r"/)+" + _FILE_TOKEN + r")\b"
)


@dataclass(frozen=True)
class Edge:
    from_finding: str
    to_finding: str
    relation: str


def finding_identity(finding: core.Finding) -> str:
    """The same id ``core.Finding.as_dict()`` derives for this finding."""
    shash = finding.evidence.get("span_hash") or core.span_hash(finding.rule_id, b"")
    return core.finding_id(finding.rule_id, finding.content_hash, shash, finding.provenance)


def _norm_ref(path: str) -> str:
    p = str(path).replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    while "//" in p:
        p = p.replace("//", "/")
    if p.startswith("/"):
        p = p.lstrip("/")
    return p.rstrip("/")


def _basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def extract_reference_tokens(text: str, *, limit: int = MAX_REF_TOKENS_PER_FINDING) -> list[str]:
    """Extract normalized repository path tokens from text (bounded, ordered)."""
    tokens: list[str] = []
    seen: set[str] = set()
    for match in _REF_RE.finditer(text):
        token = _norm_ref(match.group(0))
        if not token or len(token) > MAX_TOKEN_CHARS:
            continue
        if ".." in token.split("/"):
            continue
        if token in seen:
            continue
        seen.add(token)
        tokens.append(token)
        if len(tokens) >= max(0, limit):
            break
    return tokens


def _finding_texts(finding: core.Finding, blobs: dict[str, core.Blob] | None) -> list[str]:
    texts: list[str] = []
    escaped = finding.evidence.get("escaped")
    if isinstance(escaped, str) and escaped:
        texts.append(escaped)
    if blobs:
        blob = blobs.get(finding.path)
        if blob is None:
            for candidate in blobs.values():
                if candidate.display_path == finding.path:
                    blob = candidate
                    break
        if blob is not None:
            start = max(0, min(int(finding.span.start), len(blob.raw)))
            end = max(start, min(int(finding.span.end), len(blob.raw)))
            end = min(end, start + MAX_SPAN_EXTRACT_BYTES)
            if end > start:
                texts.append(blob.raw[start:end].decode("utf-8", "replace"))
    return texts


def _relation_for(source: core.Finding) -> str:
    cls = str(source.finding_class or "").upper()
    rule = str(source.rule_id or "")
    if cls == "SECRET" or cls == "EXFIL" or rule.startswith(("SEC-", "EXF-")):
        return "SECRET_TO_NET"
    if cls == "DECODE" or rule.startswith("DEC-"):
        return "DECODE_TO_EXEC"
    if cls == "INSTRUCTION" or rule.startswith("AGT-"):
        return "INSTRUCTION_TO_EXEC"
    return "CONFIG_TO_SCRIPT"


def build_edges(
    findings: list[core.Finding],
    blobs: dict[str, core.Blob] | None = None,
) -> list[Edge]:
    """Build explicit reference edges between findings."""
    usable: list[tuple[str, core.Finding]] = []
    for finding in findings[:MAX_FINDINGS_CONSIDERED]:
        if not isinstance(finding, core.Finding):
            continue
        if finding.rule_id == "XFILE-001":
            continue
        fid = finding_identity(finding)
        usable.append((fid, finding))

    by_basename: dict[str, list[tuple[str, str]]] = {}
    for fid, finding in usable:
        norm = _norm_ref(finding.path)
        if not norm:
            continue
        by_basename.setdefault(_basename(norm), []).append((norm, fid))

    edges: set[tuple[str, str, str]] = set()
    for src_id, src in usable:
        src_norm = _norm_ref(src.path)
        tokens: list[str] = []
        seen_tokens: set[str] = set()
        for text in _finding_texts(src, blobs):
            for token in extract_reference_tokens(text):
                if token in seen_tokens:
                    continue
                seen_tokens.add(token)
                tokens.append(token)
        if not tokens:
            continue
        relation = _relation_for(src)
        if relation not in RELATIONS:
            continue
        for token in tokens:
            candidates = by_basename.get(_basename(token), ())
            for norm, dst_id in candidates:
                if dst_id == src_id:
                    continue
                if norm == src_norm:
                    continue  # cross-file edges only: same-file pair is not XFILE
                if not (
                    norm == token
                    or norm.endswith("/" + token)
                    or token.endswith("/" + norm)
                ):
                    continue
                edges.add((src_id, dst_id, relation))

    ordered = sorted(edges)
    if len(ordered) > MAX_EDGES:
        ordered = ordered[:MAX_EDGES]
    return [Edge(from_finding=a, to_finding=b, relation=r) for a, b, r in ordered]


def _is_gray_judgeable(finding: core.Finding) -> bool:
    if finding.hard:
        return False
    if finding.status != "OPEN":
        return False
    return bool(finding.judgeable)


def _source_span_bytes(
    source: core.Finding, blobs: dict[str, core.Blob] | None
) -> bytes:
    """Raw bytes of the referencing finding's span (contract §5.1)."""
    if blobs:
        blob = blobs.get(source.path)
        if blob is None:
            for candidate in blobs.values():
                if getattr(candidate, "display_path", None) == source.path:
                    blob = candidate
                    break
        if blob is not None:
            raw = blob.raw
            start = max(0, min(int(source.span.start), len(raw)))
            end = max(start, min(int(source.span.end), len(raw)))
            return bytes(raw[start:end])
    # No blob supplied: raw bytes cannot be recovered.  Use a deterministic
    # descriptor of the referenced span so findings remain stable and bound
    # to the from-side span (callers such as cli always pass blobs).
    return f"{source.path}:{source.span.start}:{source.span.end}".encode("utf-8")


def _build_xfile(
    source: core.Finding,
    target: core.Finding,
    relation: str,
    source_id: str,
    target_id: str,
    blobs: dict[str, core.Blob] | None = None,
) -> core.Finding:
    from . import semantic as _semantic  # lazy: metadata lives in rules via semantic

    meta = _semantic._rule_meta("XFILE-001")
    span_bytes = _source_span_bytes(source, blobs)
    pair_shash = core.span_hash("XFILE-001", span_bytes)
    text = (
        f"{source.rule_id} -> {target.rule_id} [{relation}] "
        f"{source.path} -> {target.path}"
    )
    evidence = input_mod.escape_untrusted(text, limit=core.MAX_EVIDENCE_CHARS)
    evidence["span_hash"] = pair_shash
    return core.Finding(
        rule_id="XFILE-001",
        rule_version=str(meta["rule_version"]),
        parser_version=str(meta["parser_version"]),
        finding_class=str(meta["class"]),
        hard=False,
        judgeable=True,
        provenance=source.provenance,
        path=str(source.path)[: core.MAX_PATH_CHARS],
        content_hash=source.content_hash,
        span=core.Span(source.span.start, source.span.end, source.span.line),
        evidence=evidence,
        status="OPEN",
        related=[source_id, target_id],
    )


def correlate(
    findings: list[core.Finding],
    edges: list[Edge],
    blobs: dict[str, core.Blob] | None = None,
) -> list[core.Finding]:
    """Produce XFILE-001 findings for explicitly linked gray judgeable pairs.

    Only cross-file pairs are eligible: findings that share the same ``path``
    (including self pairs) never produce XFILE-001.
    """
    by_id: dict[str, core.Finding] = {}
    for finding in findings:
        if not isinstance(finding, core.Finding):
            continue
        fid = finding_identity(finding)
        if fid not in by_id:
            by_id[fid] = finding

    out: list[core.Finding] = []
    seen_pairs: set[tuple[str, str]] = set()
    ordered_edges = sorted(
        (e for e in edges if isinstance(e, Edge)),
        key=lambda e: (e.from_finding, e.to_finding, e.relation),
    )
    for edge in ordered_edges:
        if not isinstance(edge, Edge):
            continue
        if edge.relation not in RELATIONS:
            continue
        if edge.from_finding == edge.to_finding:
            continue
        source = by_id.get(edge.from_finding)
        target = by_id.get(edge.to_finding)
        if source is None or target is None:
            continue
        if source.rule_id == "XFILE-001" or target.rule_id == "XFILE-001":
            continue
        if _norm_ref(source.path) == _norm_ref(target.path):
            continue  # cross-file correlation only; same-file pair excluded
        if not (_is_gray_judgeable(source) and _is_gray_judgeable(target)):
            continue
        pair = tuple(sorted((edge.from_finding, edge.to_finding)))
        if pair in seen_pairs:
            continue
        if len(out) >= MAX_XFILE_FINDINGS:
            break
        seen_pairs.add(pair)
        out.append(
            _build_xfile(
                source,
                target,
                edge.relation,
                edge.from_finding,
                edge.to_finding,
                blobs,
            )
        )
    out.sort(key=lambda f: (f.path, f.span.start, f.span.end, f.rule_id, str(f.evidence.get("span_hash", ""))))
    return out
