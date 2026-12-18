"""Fail-closed gate for text about to be inserted into a system prompt."""
from __future__ import annotations

import os

from . import core, rules, trust
from .input import normalize_display_path, read_blob

MAX_INSTRUCTION_BYTES = 256 * 1024
_AGENTS_NAMES = {"agents.md", "agents.override.md"}


def check_instruction(path: str, *, trust_root=None):
    """Return verdict, validated immutable snapshot, findings, and safe error codes.

    Only a CLEAN verdict carries content. Unlike a general scan, startup
    instruction files do not use project-derived settings or gray exceptions.
    """
    try:
        ctx = trust.load_context(trust_root)
    except core.TrustError as exc:
        if exc.code != "root_missing":
            return core.Verdict.ERROR, None, [], ["invalid_trusted_policy"]
        limit = MAX_INSTRUCTION_BYTES
    else:
        limit = min(ctx.policy["scan"]["max_file_bytes"], MAX_INSTRUCTION_BYTES)

    absolute = os.path.abspath(os.fspath(path))
    original = normalize_display_path(absolute)
    # Both common names are project instructions, not ordinary documentation.
    display = "AGENTS.md" if os.path.basename(absolute).lower() in _AGENTS_NAMES else original
    entry = core.Entry(path=absolute, display_path=display,
                       provenance=core.Provenance.REPO_INSTRUCTION.value, root=absolute)
    try:
        blob = read_blob(entry, max_file_bytes=limit)
        blob.raw.decode("utf-8", errors="strict")
        if b"\x00" in blob.raw:
            return core.Verdict.ERROR, None, [], ["invalid_instruction_text"]
        findings, errors = rules.scan_blob_lenient(blob)
    except UnicodeError:
        return core.Verdict.ERROR, None, [], ["invalid_instruction_text"]
    except core.ScanError as exc:
        return core.Verdict.ERROR, None, [], [exc.code]
    codes = [error.code for error in errors]
    if any(finding.hard for finding in findings):
        return core.Verdict.HARD_BLOCK, None, findings, codes
    if codes:
        return core.Verdict.ERROR, None, findings, codes
    if findings:
        return core.Verdict.GRAY, None, findings, []
    return core.Verdict.CLEAN, blob.raw, [], []
