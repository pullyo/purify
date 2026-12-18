"""Report construction and rendering for audit-harness (M1).

Owns the ``scan-result`` document (design doc §5.2), the JSON and human text
renderers, and the verdict/exit-code consistency gate.  Every untrusted string
that reaches the text renderer goes through
``aharness.input.escape_untrusted`` once, at the render boundary.

Standard library only.
"""
from __future__ import annotations

import json
import secrets
from collections.abc import Mapping
from typing import Any

from . import core
from .input import escape_untrusted

__all__ = [
    "new_run_id",
    "error_entry",
    "build_scan_result",
    "build_audit_report",
    "render_json",
    "render_text",
    "exit_for",
]

_MESSAGE_LIMIT = core.MAX_EVIDENCE_CHARS  # 240
_PATH_LIMIT = core.MAX_PATH_CHARS  # 1024

_MODES = frozenset({"SCAN", "PRE_TOOL_USE"})

_SUMMARY_KEYS = (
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
)

_COVERAGE_DEFAULTS: dict[str, Any] = {
    "complete": True,
    "cve": "NOT_REQUESTED",
    "registry": "NOT_REQUESTED",
    "gaps": [],
}
_COVERAGE_KEYS = frozenset(_COVERAGE_DEFAULTS)
_COVERAGE_STATUSES = frozenset({"NOT_REQUESTED", "COMPLETE", "CACHED", "ERROR"})

# Optional judge block (M5): ``{"used", "verdict", "request_hash"}``.  The
# default when no judge mapping is supplied stays the M1 shape ``{"used": False}``.
_JUDGE_KEYS = frozenset({"used", "verdict", "request_hash"})
_JUDGE_VERDICTS = frozenset({"ALLOW", "BLOCK", "ABSTAIN"})

# verdict <-> exit code partition: 0/1/2 are the non-error verdicts, 3..7 are
# error exits (trust/usage, scan/coverage, online, judge, internal/report).
_CONSISTENT_EXITS: dict[str, frozenset[int]] = {
    core.Verdict.CLEAN.value: frozenset({int(core.ExitCode.CLEAN)}),
    core.Verdict.HARD_BLOCK.value: frozenset({int(core.ExitCode.HARD_BLOCK)}),
    core.Verdict.GRAY.value: frozenset({int(core.ExitCode.GRAY_UNRESOLVED)}),
    core.Verdict.ERROR.value: frozenset(
        {
            int(core.ExitCode.TRUST_OR_USAGE),
            int(core.ExitCode.SCAN_OR_COVERAGE),
            int(core.ExitCode.ONLINE_DATA),
            int(core.ExitCode.JUDGE_FAILURE),
            int(core.ExitCode.INTERNAL_OR_REPORT),
        }
    ),
}


# ---------------------------------------------------------------- helpers
def _is_int(value: Any) -> bool:
    """True for real ints only (bool is an int subclass and is rejected)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_verdict(verdict: core.Verdict | str) -> str:
    if isinstance(verdict, core.Verdict):
        return verdict.value
    if isinstance(verdict, str) and verdict in _CONSISTENT_EXITS:
        return str(verdict)
    raise core.ReportError("invalid verdict")


def _safe(value: Any, limit: int = _MESSAGE_LIMIT) -> str:
    """Escape one untrusted display string (single escaping path)."""
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    return str(escape_untrusted(value, limit=limit)["escaped"])


def _count(value: Any) -> str:
    return str(value) if _is_int(value) else "0"


# ---------------------------------------------------------------- identifiers
def new_run_id() -> str:
    """Return a fresh run id: ``R-`` followed by 16 lowercase hex digits."""
    return "R-" + secrets.token_hex(8)


# ---------------------------------------------------------------- error entry
def error_entry(exc: core.HarnessError) -> dict[str, Any]:
    """Serialize a HarnessError with an escaped, 240-char-capped message."""
    if not isinstance(exc, core.HarnessError):
        raise core.ReportError("error_entry requires a HarnessError")
    base = exc.as_error_entry()
    entry: dict[str, Any] = {
        "stage": _safe(base.get("stage", ""), 64),
        "code": _safe(base.get("code", ""), 64),
        "message": _safe(exc.message, _MESSAGE_LIMIT),
    }
    raw_path = base.get("path")
    if raw_path is not None:
        entry["path"] = _safe(raw_path, _PATH_LIMIT)
    return entry


# ---------------------------------------------------------------- scan-result
def _merge_summary(summary: Mapping[str, Any] | None) -> dict[str, int]:
    if summary is None:
        summary = {}
    if not isinstance(summary, Mapping):
        raise core.ReportError("summary must be a mapping")
    unknown = sorted(str(k) for k in summary if k not in _SUMMARY_KEYS)
    if unknown:
        raise core.ReportError("unknown summary key(s): " + ", ".join(unknown))
    merged: dict[str, int] = {key: 0 for key in _SUMMARY_KEYS}
    for key in _SUMMARY_KEYS:
        if key in summary:
            value = summary[key]
            if not _is_int(value):
                raise core.ReportError(f"summary.{key} must be an integer")
            merged[key] = int(value)
    return merged


def _merge_coverage(coverage: Mapping[str, Any] | None, complete: bool) -> dict[str, Any]:
    if coverage is None:
        coverage = {}
    if not isinstance(coverage, Mapping):
        raise core.ReportError("coverage must be a mapping")
    unknown = sorted(str(k) for k in coverage if k not in _COVERAGE_KEYS)
    if unknown:
        raise core.ReportError("unknown coverage key(s): " + ", ".join(unknown))
    merged: dict[str, Any] = {
        "complete": complete,
        "cve": _COVERAGE_DEFAULTS["cve"],
        "registry": _COVERAGE_DEFAULTS["registry"],
        "gaps": [],
    }
    if "complete" in coverage:
        value = coverage["complete"]
        if not isinstance(value, bool):
            raise core.ReportError("coverage.complete must be a bool")
        merged["complete"] = value
    for key in ("cve", "registry"):
        if key in coverage:
            value = coverage[key]
            if not isinstance(value, str) or value not in _COVERAGE_STATUSES:
                raise core.ReportError(f"coverage.{key} must be one of {sorted(_COVERAGE_STATUSES)}")
            merged[key] = value
    if "gaps" in coverage:
        gaps = coverage["gaps"]
        if not isinstance(gaps, (list, tuple)):
            raise core.ReportError("coverage.gaps must be a list")
        merged_gaps: list[str] = []
        for gap in gaps:
            if not isinstance(gap, str):
                raise core.ReportError("coverage.gaps items must be strings")
            # schema: items maxLength 240; escape is applied at render time.
            merged_gaps.append(gap[:_MESSAGE_LIMIT])
        merged["gaps"] = merged_gaps
    return merged


def _merge_judge(judge: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate the optional judge block; ``None`` keeps the default shape."""
    if judge is None:
        return {"used": False}
    if not isinstance(judge, Mapping):
        raise core.ReportError("judge must be a mapping")
    unknown = sorted(str(k) for k in judge if k not in _JUDGE_KEYS)
    if unknown:
        raise core.ReportError("unknown judge key(s): " + ", ".join(unknown))
    used = judge.get("used", False)
    if not isinstance(used, bool):
        raise core.ReportError("judge.used must be a bool")
    verdict = judge.get("verdict")
    if verdict is not None:
        if not isinstance(verdict, str) or verdict not in _JUDGE_VERDICTS:
            raise core.ReportError(
                "judge.verdict must be one of " + ", ".join(sorted(_JUDGE_VERDICTS))
            )
    request_hash = judge.get("request_hash")
    if request_hash is not None and not isinstance(request_hash, str):
        raise core.ReportError("judge.request_hash must be a string or null")
    return {"used": used, "verdict": verdict, "request_hash": request_hash}


def _copy_object_list(items: Any, name: str) -> list[dict[str, Any]]:
    if not isinstance(items, (list, tuple)):
        raise core.ReportError(f"{name} must be a list")
    out: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise core.ReportError(f"{name} items must be objects")
        out.append(dict(item))
    return out


def build_scan_result(
    *,
    target: str,
    mode: str,
    policy: dict,
    policy_hash: str,
    allowlist_hash: str,
    started_at: str,
    finished_at: str,
    verdict: core.Verdict | str,
    exit_code: int,
    complete: bool,
    findings: list[dict],
    errors: list[dict],
    summary: dict,
    coverage: dict,
    ruleset_version: str = core.RULESET_VERSION,
    run_id: str | None = None,
    judge: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble the ``scan-result`` document (design §5.2).

    Only the schema's keys are emitted; no extras.  ``summary`` and ``coverage``
    are merged over the documented defaults (caller values win).  ``policy`` is
    the verified policy mapping the scan ran under; it is validated but not
    echoed into the document (policy identity travels as ``policy_hash``).
    """
    if not isinstance(policy, Mapping):
        raise core.ReportError("policy must be a mapping")
    if not isinstance(mode, str) or mode not in _MODES:
        raise core.ReportError("invalid mode")
    if not isinstance(target, str):
        raise core.ReportError("target must be a string")
    for name, value in (
        ("policy_hash", policy_hash),
        ("allowlist_hash", allowlist_hash),
        ("started_at", started_at),
        ("finished_at", finished_at),
        ("ruleset_version", ruleset_version),
    ):
        if not isinstance(value, str) or not value:
            raise core.ReportError(f"{name} must be a non-empty string")

    verdict_value = _normalize_verdict(verdict)
    code = exit_for(verdict_value, exit_code)

    if not isinstance(complete, bool):
        raise core.ReportError("complete must be a bool")

    if run_id is None:
        run_id = new_run_id()
    elif not isinstance(run_id, str) or core.RUN_ID_RE.match(run_id) is None:
        raise core.ReportError("invalid run_id")

    merged_summary = _merge_summary(summary)
    merged_coverage = _merge_coverage(coverage, complete)
    merged_judge = _merge_judge(judge)
    doc_findings = _copy_object_list(findings, "findings")
    doc_errors = _copy_object_list(errors, "errors")

    return {
        "schema_version": core.SCHEMA_VERSION,
        "kind": "scan-result",
        "run_id": run_id,
        "mode": mode,
        "target": target[: core.MAX_PATH_CHARS],
        "ruleset_version": ruleset_version,
        "policy_hash": policy_hash,
        "allowlist_hash": allowlist_hash,
        "started_at": started_at,
        "finished_at": finished_at,
        "verdict": verdict_value,
        "exit_code": code,
        "complete": complete,
        "summary": merged_summary,
        "coverage": merged_coverage,
        "findings": doc_findings,
        "errors": doc_errors,
        "judge": merged_judge,
    }


def build_audit_report(
    *, audit_id: str, platform: str, ruleset_version: str, policy_hash: str,
    allowlist_hash: str, started_at: str, finished_at: str, verdict,
    exit_code: int, complete: bool, roots: list[dict], summary: dict,
    coverage: dict, findings: list[dict], errors: list[dict],
    metadata_only: list[dict], filesystem: dict,
) -> dict[str, Any]:
    # Assemble the offline M6 audit report without a network/judge block.
    verdict_value = _normalize_verdict(verdict)
    code = exit_for(verdict_value, exit_code)
    keys = (*_SUMMARY_KEYS, "dirs_visited", "files_seen", "metadata_only", "skipped")
    return {
        "schema_version": core.SCHEMA_VERSION, "kind": "audit-report",
        "audit_id": audit_id, "platform": platform, "ruleset_version": ruleset_version,
        "policy_hash": policy_hash, "allowlist_hash": allowlist_hash,
        "started_at": started_at, "finished_at": finished_at, "verdict": verdict_value,
        "exit_code": code, "complete": complete, "roots": _copy_object_list(roots, "roots"),
        "summary": {key: summary.get(key, 0) for key in keys}, "coverage": dict(coverage),
        "findings": _copy_object_list(findings, "findings"),
        "errors": _copy_object_list(errors, "errors"),
        "metadata_only": _copy_object_list(metadata_only, "metadata_only"),
        "filesystem": dict(filesystem),
    }


# ---------------------------------------------------------------- rendering
def render_json(doc: dict) -> str:
    """Compact, key-sorted, ASCII-only JSON with a single trailing newline."""
    if not isinstance(doc, Mapping):
        raise core.ReportError("document must be an object")
    if not isinstance(doc, dict):
        doc = dict(doc)
    try:
        text = json.dumps(
            doc,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise core.ReportError(f"unserializable report document: {exc}") from exc
    return text + "\n"


def render_text(doc: dict) -> str:
    """Human summary: one ``verdict=...`` line plus optional findings/errors.

    Untrusted fields (target, paths, messages, ...) pass through
    ``escape_untrusted`` so no raw control, ANSI or hidden characters leave
    this renderer.
    """
    if not isinstance(doc, Mapping):
        raise core.ReportError("document must be an object")

    summary = doc.get("summary")
    if not isinstance(summary, Mapping):
        summary = {}

    verdict = _safe(doc.get("verdict", ""), 64)
    raw_exit = doc.get("exit_code", "")
    exit_text = _count(raw_exit) if _is_int(raw_exit) else _safe(raw_exit, 16)
    complete_text = "true" if doc.get("complete") is True else "false"

    lines: list[str] = [
        (
            f"verdict={verdict} exit={exit_text} complete={complete_text} "
            f"files={_count(summary.get('files_scanned'))} "
            f"bytes={_count(summary.get('bytes_scanned'))} "
            f"findings={_count(summary.get('findings'))} "
            f"errors={_count(summary.get('errors'))} "
            f"target={_safe(doc.get('target', ''), _MESSAGE_LIMIT)}"
        )
    ]

    if doc.get("kind") == "audit-report":
        lines.append(
            f"audit dirs={_count(summary.get('dirs_visited'))} "
            f"skipped={_count(summary.get('skipped'))} "
            f"metadata_only={_count(summary.get('metadata_only'))}"
        )

    # M5 judge summary: only verdict/request_hash, never the judge rationale
    # (untrusted), escaped like every other display string.
    judge = doc.get("judge")
    if isinstance(judge, Mapping) and judge.get("used") is True:
        lines.append(
            "judge "
            f"used=true "
            f"verdict={_safe(judge.get('verdict', ''), 64)} "
            f"request_hash={_safe(judge.get('request_hash', ''), 128)}"
        )

    advisory = doc.get("advisory")
    if isinstance(advisory, Mapping):
        state = _safe(advisory.get("status", ""), 40)
        opinion = _safe(advisory.get("verdict") or "none", 24)
        count = _count(advisory.get("reviewed"))
        model = _safe(advisory.get("model", ""), 128)
        extra = ""
        if "requests" in advisory:
            reason = _safe(advisory.get("reason") or "none", 40)
            cached = "yes" if advisory.get("cache_hit") is True else "no"
            extra = f", reason={reason}, requests={_count(advisory.get('requests'))}, cache={cached}"
        lines.append(f"Model advice ({model}): {opinion} ({state}, {count} excerpts{extra}). Scan verdict unchanged.")

    findings = doc.get("findings")
    if isinstance(findings, (list, tuple)):
        for finding in findings:
            if not isinstance(finding, Mapping):
                lines.append("finding " + _safe(finding, _MESSAGE_LIMIT))
                continue
            span = finding.get("span")
            line_no = span.get("line") if isinstance(span, Mapping) else None
            lines.append(
                "finding "
                f"id={_safe(finding.get('finding_id', ''), 64)} "
                f"rule={_safe(finding.get('rule_id', ''), 64)} "
                f"hard={'true' if finding.get('hard') is True else 'false'} "
                f"status={_safe(finding.get('status', ''), 64)} "
                f"path={_safe(finding.get('path', ''), _MESSAGE_LIMIT)} "
                f"line={_count(line_no)}"
            )

    errors = doc.get("errors")
    if isinstance(errors, (list, tuple)):
        for error in errors:
            if not isinstance(error, Mapping):
                lines.append("error " + _safe(error, _MESSAGE_LIMIT))
                continue
            parts = [
                "error",
                f"stage={_safe(error.get('stage', ''), 64)}",
                f"code={_safe(error.get('code', ''), 64)}",
            ]
            if error.get("path") is not None:
                parts.append(f"path={_safe(error.get('path'), _MESSAGE_LIMIT)}")
            parts.append(f"message={_safe(error.get('message', ''), _MESSAGE_LIMIT)}")
            lines.append(" ".join(parts))

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- exit gate
def exit_for(verdict: str, exit_code: int) -> int:
    """Validate ``verdict``/``exit_code`` consistency and return the code.

    Consistent pairs: CLEAN<->0, HARD_BLOCK<->1, GRAY<->2, ERROR<->{3,4,5,6,7}.
    Anything else raises ``core.ReportError``.
    """
    verdict_value = _normalize_verdict(verdict)
    if not _is_int(exit_code) or not 0 <= exit_code <= 7:
        raise core.ReportError("invalid exit_code")
    code = int(exit_code)
    if code not in _CONSISTENT_EXITS[verdict_value]:
        raise core.ReportError("inconsistent verdict/exit_code")
    return code
