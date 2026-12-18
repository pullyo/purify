"""Core types, constants and helpers for audit-harness (M1).

Standard library only. Owned by the parent (orchestrator) and shared by every
module; module workers must not edit this file.
"""
from __future__ import annotations

import hashlib
import json
import re
import subprocess  # noqa: F401  (never imported at runtime; guards inspect audit events)
import time
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Any, Iterable

SCHEMA_VERSION = 1
HARNESS_VERSION = "0.1.0-m1"
RULESET_VERSION = "2026.12.18+rules.m1"
MAX_EVIDENCE_CHARS = 240
MAX_PATH_CHARS = 1024


# ---------------------------------------------------------------- exit codes
class ExitCode(IntEnum):
    CLEAN = 0
    HARD_BLOCK = 1
    GRAY_UNRESOLVED = 2
    TRUST_OR_USAGE = 3
    SCAN_OR_COVERAGE = 4
    ONLINE_DATA = 5
    JUDGE_FAILURE = 6
    INTERNAL_OR_REPORT = 7


class Verdict(str, Enum):
    CLEAN = "CLEAN"
    HARD_BLOCK = "HARD_BLOCK"
    GRAY = "GRAY"
    ERROR = "ERROR"


# ---------------------------------------------------------------- errors
class HarnessError(Exception):
    """Base class: every error carries the exit code and stage it maps to."""

    exit_code: ExitCode = ExitCode.INTERNAL_OR_REPORT
    stage: str = "internal"

    def __init__(self, message: str, *, path: str | None = None, code: str = "error") -> None:
        super().__init__(message)
        self.message = str(message)
        self.path = path
        self.code = code

    def as_error_entry(self) -> dict[str, Any]:
        entry: dict[str, Any] = {"stage": self.stage, "code": self.code, "message": self.message[:240]}
        if self.path is not None:
            entry["path"] = self.path[:MAX_PATH_CHARS]
        return entry


class TrustError(HarnessError):
    exit_code = ExitCode.TRUST_OR_USAGE
    stage = "trust"


class UsageError(HarnessError):
    exit_code = ExitCode.TRUST_OR_USAGE
    stage = "usage"


class ScanError(HarnessError):
    exit_code = ExitCode.SCAN_OR_COVERAGE
    stage = "scan"


class OnlineError(HarnessError):
    exit_code = ExitCode.ONLINE_DATA
    stage = "online"


class JudgeError(HarnessError):
    exit_code = ExitCode.JUDGE_FAILURE
    stage = "judge"


class ReportError(HarnessError):
    exit_code = ExitCode.INTERNAL_OR_REPORT
    stage = "report"


# ---------------------------------------------------------------- provenance
class Provenance(str, Enum):
    REPO_INSTRUCTION = "REPO_INSTRUCTION"
    REPO_CONFIG = "REPO_CONFIG"
    REPO_CODE = "REPO_CODE"
    REPO_DOC = "REPO_DOC"
    AUDIT_AGENT_HOME = "AUDIT_AGENT_HOME"
    AUDIT_PROJECT = "AUDIT_PROJECT"
    PRETOOL = "PRETOOL"


# ---------------------------------------------------------------- identifiers
RULE_ID_RE = re.compile(r"^(UNI|DEC|AGT|ACT|EXF|SEC|MCP|LNK|WRM|DEP|LIC|VULN|XFILE)-[0-9]{3}$")
FINDING_ID_RE = re.compile(r"^F-[0-9a-f]{32}$")
SHA256_REF_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
RUN_ID_RE = re.compile(r"^R-[0-9a-f]{16}$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")


def sha256_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def canonical_json(obj: Any) -> str:
    """Deterministic compact JSON used for hashing and cache keys."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_hash(obj: Any) -> str:
    return sha256_text(canonical_json(obj))


def now_rfc3339() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def span_hash(rule_id: str, raw_span: bytes) -> str:
    return sha256_bytes(b"span-v1\x00" + rule_id.encode("utf-8") + b"\x00" + raw_span)


def finding_id(rule_id: str, content_hash: str, shash: str, provenance: str) -> str:
    digest = hashlib.sha256(
        f"{rule_id}\x00{content_hash}\x00{shash}\x00{provenance}".encode("utf-8")
    ).hexdigest()[:32]
    return "F-" + digest


# ---------------------------------------------------------------- dataclasses
@dataclass(frozen=True)
class Span:
    start: int
    end: int
    line: int

    def as_dict(self) -> dict[str, int]:
        return {"start": self.start, "end": self.end, "line": self.line}


@dataclass
class Finding:
    rule_id: str
    rule_version: str
    parser_version: str
    finding_class: str
    hard: bool
    judgeable: bool
    provenance: str
    path: str
    content_hash: str
    span: Span
    evidence: dict[str, Any]
    status: str = "OPEN"
    related: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        fid = finding_id(self.rule_id, self.content_hash, span_hash(self.rule_id, b"") if not self.evidence.get("span_hash") else self.evidence["span_hash"], self.provenance)
        doc: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "finding_id": fid,
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "parser_version": self.parser_version,
            "class": self.finding_class,
            "hard": bool(self.hard),
            "judgeable": bool(self.judgeable),
            "status": self.status,
            "provenance": self.provenance,
            "content_hash": self.content_hash,
            "span_hash": self.evidence.get("span_hash", ""),
            "path": self.path[:MAX_PATH_CHARS],
            "span": self.span.as_dict(),
            "evidence": {
                "escaped": str(self.evidence.get("escaped", ""))[:MAX_EVIDENCE_CHARS],
                "truncated": bool(self.evidence.get("truncated", False)),
                "redactions": int(self.evidence.get("redactions", 0)),
            },
        }
        if self.related:
            doc["related"] = list(self.related[:16])
        return doc


@dataclass
class Entry:
    """One discovered filesystem entry (candidate file to read)."""

    path: str            # absolute filesystem path (as walked, raw bytes decoded)
    display_path: str    # NFC-normalized path for output (may be relative for scan)
    provenance: str
    root: str


@dataclass
class Blob:
    """One safely-read file: raw bytes plus the hash and line index."""

    path: str
    display_path: str
    raw: bytes
    content_hash: str
    line_starts: list[int]
    provenance: str

    @property
    def size(self) -> int:
        return len(self.raw)

    def line_of(self, offset: int) -> int:
        """1-based line number for a raw byte offset."""
        lo, hi = 0, len(self.line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self.line_starts[mid] <= offset:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1


@dataclass
class Context:
    """Verified trust context; everything the scan is allowed to trust."""

    root: str
    policy: dict[str, Any]
    policy_hash: str
    allowlist: dict[str, Any]
    allowlist_hash: str


# ---------------------------------------------------------------- packages (M2)
@dataclass
class Observation:
    """One package observation read from a manifest or lockfile."""

    ecosystem: str            # npm | pip | go | cargo | composer | gem
    name: str                 # raw declared name (before normalisation)
    version: str              # declared range or resolved concrete version
    manifest: str             # display path of the manifest/lockfile
    direct: bool = True       # declared in a manifest (False for lock-only transitive)
    exact: bool = False       # True when the version is a concrete resolved pin
    source_type: str = "registry"   # registry | git | url | path | workspace | unknown
    public: bool = True       # False when not a public-registry dependency
    license: str = ""
    kind: str = "manifest"    # manifest | lock

    def as_dict(self) -> dict[str, Any]:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "version": self.version,
            "manifest": self.manifest,
            "direct": bool(self.direct),
            "exact": bool(self.exact),
            "source_type": self.source_type,
            "public": bool(self.public),
            "license": self.license,
            "kind": self.kind,
        }


@dataclass
class Dependency:
    """Merged, deterministic view of one (ecosystem, normalised name) dependency."""

    name: str                 # normalised name
    ecosystem: str
    manifest: str             # manifest/lock display path that supplied the chosen version
    version: str              # display version (concrete when exact_version is set)
    direct: bool
    exact_version: str | None # set ONLY when exactly one concrete version is established
    resolved: list[str]       # every concrete version observed, sorted
    license: str
    public: bool
    source_type: str
    observations: list[dict[str, Any]]   # Observation.as_dict() entries

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "ecosystem": self.ecosystem,
            "manifest": self.manifest,
            "version": self.version,
            "direct": bool(self.direct),
            "exact_version": self.exact_version,
            "resolved": list(self.resolved),
            "license": self.license,
            "public": bool(self.public),
            "source_type": self.source_type,
            "observations": list(self.observations),
        }
