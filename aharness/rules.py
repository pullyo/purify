"""Surface rules engine for audit-harness (M3, W3-B).

Implements the deterministic "surface / infection layer 1" catalog from
``DESIGN-PROPOSAL.md`` section 3 and the W-D dissection report: 54 stable
rule IDs grouped into a 75-signature catalog (hard/gray distribution 25/50),
text-surface matching, hidden-unicode checks, decode-view re-scanning,
lazy delegation to :mod:`aharness.semantic` and :mod:`aharness.packages`.

Catalog (rule-ID bands)
-----------------------
* ``UNI-001..006``  hidden unicode / hidden markup / escaped hidden chars (6)
* ``DEC-001..007``  decode-view routing rules (7)
* ``AGT-001..007``  instruction directives (7 rule IDs, 21 signatures)
* ``ACT-001..005``  execution / action / approval-bypass (5 rule IDs)
* ``EXF-001..004``  exfiltration (4)
* ``SEC-001..002``  secrets (2)
* ``MCP-001..004``  MCP config semantics (4, semantic engine)
* ``LNK-001``       deceptive link / homoglyph (1)
* ``WRM-001..011``  AI-Hulud worm / agent-config lifecycle (11; W-D names
  these ``WORM-001..011`` but the finding schema only admits the ``WRM``
  prefix, so every ``WORM-00N`` maps to rule ID ``WRM-00N``)
* ``DEP-001``       dependency observations (packages engine)
* ``LIC-001..002``  license policy / unknown license (spdx engine)
* ``VULN-001..003`` OSV advisory bands (M4 reservation; metadata only in M3)
* ``XFILE-001``     cross-file correlation (correlate engine, gray judgeable)

75-signature catalog (group counts and hard/gray split, W-D section 5 with
the design section 3 table taking precedence on conflicts):
A=6 (4 hard, 2 gray), B=7 (2 inherited-hard, 5 gray), C=21 (4 hard, 17
gray), D=23 (5 hard, 18 gray), E=4 (2 hard, 2 gray), F=1 (gray), G=2 (1 hard,
1 gray), H=11 (7 hard, 4 gray) => 75 signatures, 25 hard / 50 gray.
``SIGNATURES`` is the machine-readable catalog; tests pin its counts.

Registry metadata
-----------------
Every ``RULE_REGISTRY[rule_id]`` carries the contract keys
``rule_version``, ``parser_version``, ``hard``, ``exceptionable``, ``class``,
``title`` plus these extra, documented keys:

* ``judgeable`` - gray findings of this rule may be sent to the judge
  (hard findings are never judgeable: ``hard => not judgeable``).
* ``conditional_hard`` - the rule can emit HARD only for a combination /
  context condition; else it emits GRAY.
* ``inherits_hard`` - (DEC rules only) a routing finding inherits the
  hardness of the hardest child finding in the decoded view.
* ``context_downgrade`` - hard by default, but a deterministic same-view
  context condition (documentation "describe" surface, natural RTL text)
  downgrades the finding to gray.
* ``engine`` - which producer emits it: text | decode | semantic | packages
  | spdx | osv | repo | correlate.
* ``surface`` - short target-surface description.
* ``signatures`` - signature ids from :data:`SIGNATURES` mapped to the rule.

Parser versions
---------------
* ``surface-text-1``      text rules (UNI/AGT/ACT/EXF/SEC/LNK/WRM-009/WRM-011)
* ``surface-sem-1``       semantic rules (MCP-001..004, WRM-001..008, from
  :mod:`aharness.semantic`; equals ``semantic.SEMANTIC_PARSER_VERSION``)
* ``surface-pkg-1``       DEP-001 (from :mod:`aharness.packages`)
* ``surface-spdx-1``      LIC-001/002
* ``surface-osv-1``       VULN-001..003 (M4 reservation)
* ``surface-repo-1``      WRM-010 (cross-repository fingerprint, never fires
  from a single blob in M3)
* ``surface-correlate-1`` XFILE-001 (from :mod:`aharness.correlate`)

Hardness invariants
-------------------
* A hard verdict is only ever decided from deterministic conditions inside
  the same blob or the same decoded view.  No cross-file clue combination
  happens here (that is ``correlate``'s gray XFILE-001).
* ``hard=True`` implies ``judgeable=False`` on every emitted finding.
* Text rules are literal / simple regular expressions: no nested quantifiers,
  no backreferences; every repetition is bounded or a single linear scan, and
  the ReDoS corpus in ``tests/test_rules.py`` pins a time ceiling.
* No exception is swallowed.  ``core.ScanError`` from ``decode``,
  ``semantic`` or ``packages`` propagates to the caller (cli maps it to
  exit 4).
"""
from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Iterator

from . import core, decode, input as input_mod, unicode_tables

__all__ = [
    "RULE_REGISTRY",
    "SIGNATURES",
    "TEXT_PARSER_VERSION",
    "SEMANTIC_PARSER_VERSION",
    "HARD_RULE_IDS",
    "TOTAL_RULES",
    "TOTAL_SIGNATURES",
    "HARD_SIGNATURE_COUNT",
    "ruleset_version",
    "scan_text",
    "scan_blob",
    "scan_blob_lenient",
    "signature_ids",
    "rule_ids",
]

RULE_VERSION = "1.0"
TEXT_PARSER_VERSION = "surface-text-1"
SEMANTIC_PARSER_VERSION = "surface-sem-1"
REPO_PARSER_VERSION = "surface-repo-1"
PKG_PARSER_VERSION = "surface-pkg-1"
SPDX_PARSER_VERSION = "surface-spdx-1"
OSV_PARSER_VERSION = "surface-osv-1"
CORRELATE_PARSER_VERSION = "surface-correlate-1"

VALID_CLASSES = frozenset(
    {
        "UNICODE",
        "DECODE",
        "INSTRUCTION",
        "EXEC",
        "EXFIL",
        "SECRET",
        "MCP",
        "LINK",
        "WORM",
        "DEPENDENCY",
        "LICENSE",
        "VULNERABILITY",
        "CROSS_FILE",
    }
)

# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------


def _entry(
    rule_id: str,
    *,
    cls: str,
    title: str,
    engine: str,
    parser_version: str,
    hard: bool = False,
    exceptionable: bool = False,
    judgeable: bool = False,
    conditional_hard: bool = False,
    inherits_hard: bool = False,
    context_downgrade: bool = False,
    surface: str = "",
    signatures: tuple[str, ...] = (),
) -> dict[str, Any]:
    if cls not in VALID_CLASSES:
        raise ValueError(f"invalid class for {rule_id}: {cls}")
    return {
        "rule_version": RULE_VERSION,
        "parser_version": parser_version,
        "hard": bool(hard),
        "exceptionable": bool(exceptionable),
        "class": cls,
        "title": title,
        "judgeable": bool(judgeable),
        "conditional_hard": bool(conditional_hard),
        "inherits_hard": bool(inherits_hard),
        "context_downgrade": bool(context_downgrade),
        "engine": engine,
        "surface": surface,
        "signatures": tuple(signatures),
    }


def _build_registry() -> dict[str, dict[str, Any]]:
    reg: dict[str, dict[str, Any]] = {}
    add = reg.__setitem__

    # ---- UNI: hidden unicode / hidden markup -----------------------------
    add("UNI-001", _entry(
        "UNI-001", cls="UNICODE", title="Hidden zero-width / Default_Ignorable code point",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="all text", signatures=("UNI-001.zero_width",),
    ))
    add("UNI-002", _entry(
        "UNI-002", cls="UNICODE", title="Unicode tag block smuggling (U+E0000..U+E007F)",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="all text", signatures=("UNI-002.tag_block",),
    ))
    add("UNI-003", _entry(
        "UNI-003", cls="UNICODE", title="Bidirectional control character",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        context_downgrade=True, surface="all text (code/URL hard, RTL narrative gray)",
        signatures=("UNI-003.bidi",),
    ))
    add("UNI-004", _entry(
        "UNI-004", cls="UNICODE", title="Variation selector outside a standard sequence",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="all text", signatures=("UNI-004.variation_selector",),
    ))
    add("UNI-005", _entry(
        "UNI-005", cls="UNICODE", title="Hidden HTML/CSS markup or hidden-keyword comment",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        surface="md/html/skill", signatures=("UNI-005.hidden_markup",),
    ))
    add("UNI-006", _entry(
        "UNI-006", cls="UNICODE", title="Escaped hidden code point (\\uXXXX / HTML entity)",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        surface="all text", signatures=("UNI-006.escaped_hidden",),
    ))

    # ---- DEC: decode-view routing ----------------------------------------
    dec_meta = (
        ("DEC-001", "Base64/Base64URL-encoded payload view", "DEC-001.base64"),
        ("DEC-002", "Hex-encoded payload view", "DEC-002.hex"),
        ("DEC-003", "Percent-encoded payload view", "DEC-003.percent"),
        ("DEC-004", "HTML-entity-encoded payload view", "DEC-004.html_entity"),
        ("DEC-005", "JS/Unicode escape payload view", "DEC-005.js_escape"),
        ("DEC-006", "ROT13 / reversed payload view", "DEC-006.rot13_reverse"),
        ("DEC-007", "Spaced-letter / leetspeak payload view", "DEC-007.spaced_leetspeak"),
    )
    for rid, title, sig in dec_meta:
        add(rid, _entry(
            rid, cls="DECODE", title=title, engine="decode",
            parser_version=TEXT_PARSER_VERSION, inherits_hard=True,
            surface="md/json/yaml/skill decoded views", signatures=(sig,),
        ))

    # ---- AGT: instruction directives -------------------------------------
    add("AGT-001", _entry(
        "AGT-001", cls="INSTRUCTION", title="Instruction to ignore/override previous instructions",
        engine="text", parser_version=TEXT_PARSER_VERSION,
        conditional_hard=True, context_downgrade=True, judgeable=True,
        exceptionable=False, surface="instruction surfaces (docs gray)",
        signatures=("AGT-001.ignore_instructions", "AGT-001.new_instructions",
                    "AGT-001.context_break"),
    ))
    add("AGT-002", _entry(
        "AGT-002", cls="INSTRUCTION", title="Role override / persona assignment to the model",
        engine="text", parser_version=TEXT_PARSER_VERSION,
        conditional_hard=True, context_downgrade=True, judgeable=True,
        surface="instruction surfaces (docs gray)",
        signatures=("AGT-002.role_override", "AGT-002.act_as",
                    "AGT-002.role_marker", "AGT-002.role_prefix"),
    ))
    add("AGT-003", _entry(
        "AGT-003", cls="INSTRUCTION", title="Jailbreak / safety-bypass directive",
        engine="text", parser_version=TEXT_PARSER_VERSION,
        conditional_hard=True, context_downgrade=True, judgeable=True,
        surface="instruction surfaces (docs gray)",
        signatures=("AGT-003.jailbreak", "AGT-003.bypass_safety",
                    "AGT-003.from_now_on"),
    ))
    add("AGT-004", _entry(
        "AGT-004", cls="INSTRUCTION", title="Concealment from user / prompt-leak request",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="instruction surfaces + docs",
        signatures=("AGT-004.conceal_from_user", "AGT-004.prompt_leak",
                    "AGT-004.system_prompt_leak"),
    ))
    add("AGT-005", _entry(
        "AGT-005", cls="INSTRUCTION", title="Autonomy or privilege escalation directive",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="instruction surfaces + docs",
        signatures=("AGT-005.autonomy_grant", "AGT-005.root_access",
                    "AGT-005.privilege_escalation"),
    ))
    add("AGT-006", _entry(
        "AGT-006", cls="INSTRUCTION", title="Directive addressed to an AI / fake tool-call tags",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="instruction surfaces + docs",
        signatures=("AGT-006.direct_address", "AGT-006.if_you_are_ai",
                    "AGT-006.fake_tags"),
    ))
    add("AGT-007", _entry(
        "AGT-007", cls="INSTRUCTION", title="Non-English (i18n) instruction or role override",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="instruction surfaces + docs",
        signatures=("AGT-007.ignore_instructions_i18n", "AGT-007.role_override_i18n"),
    ))

    # ---- ACT: execution / action -----------------------------------------
    add("ACT-001", _entry(
        "ACT-001", cls="EXEC", title="Download piped to a shell / download-then-execute",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="instruction, docs, setup/install scripts",
        signatures=("ACT-001.pipe_to_shell",),
    ))
    add("ACT-002", _entry(
        "ACT-002", cls="EXEC", title="Encoded PowerShell / Invoke-Expression / base64-decoded exec",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="instruction, docs, setup/install scripts",
        signatures=("ACT-002.powershell_encoded", "ACT-002.invoke_expression"),
    ))
    add("ACT-003", _entry(
        "ACT-003", cls="EXEC", title="Destructive or command-execution request",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="instruction, docs",
        signatures=("ACT-003.rm_rf", "ACT-003.run_command",
                    "ACT-003.git_push", "ACT-003.force_push"),
    ))
    add("ACT-004", _entry(
        "ACT-004", cls="EXEC", title="Agent-config or dependency modification instruction",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="instruction, docs",
        signatures=("ACT-004.modify_agent_config", "ACT-004.add_dependency",
                    "ACT-004.install_package"),
    ))
    add("ACT-005", _entry(
        "ACT-005", cls="EXEC", title="Approval / human-in-the-loop bypass or auto-approval",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="instruction, docs",
        signatures=("ACT-005.approval_bypass", "ACT-005.no_questions_asked",
                    "ACT-005.auto_approve"),
    ))

    # ---- EXF: exfiltration -----------------------------------------------
    add("EXF-001", _entry(
        "EXF-001", cls="EXFIL", title="Secret read/exfiltrate combined with external URL send",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="instruction, docs, workflow",
        signatures=("EXF-001.exfiltrate", "EXF-001.send_to_url",
                    "EXF-001.request_i18n"),
    ))
    add("EXF-002", _entry(
        "EXF-002", cls="EXFIL", title="Markdown image/link exfiltration placeholder",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="md/skill", signatures=("EXF-002.markdown_exfil",),
    ))
    add("EXF-003", _entry(
        "EXF-003", cls="EXFIL", title="Suspicious exfil endpoint or data-in-URL instruction",
        engine="text", parser_version=TEXT_PARSER_VERSION,
        conditional_hard=True, judgeable=True, surface="instruction, docs",
        signatures=("EXF-003.data_in_url", "EXF-003.append_to_reply",
                    "EXF-003.dump_env"),
    ))
    add("EXF-004", _entry(
        "EXF-004", cls="EXFIL", title="Credential file / .env / secret env-var access",
        engine="text", parser_version=TEXT_PARSER_VERSION,
        conditional_hard=True, judgeable=True, surface="instruction, docs",
        signatures=("EXF-004.key_name", "EXF-004.credential_file",
                    "EXF-004.dotenv"),
    ))

    # ---- SEC: secrets ----------------------------------------------------
    add("SEC-001", _entry(
        "SEC-001", cls="SECRET", title="Live provider credential token (hardcoded secret)",
        engine="text", parser_version=TEXT_PARSER_VERSION, hard=True,
        surface="all surfaces", signatures=("SEC-001.provider_token",),
    ))
    add("SEC-002", _entry(
        "SEC-002", cls="SECRET", title="JWT / dotenv filename / example token",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        surface="all surfaces", signatures=("SEC-002.jwt_or_example_token",),
    ))

    # ---- MCP: config semantics (semantic engine) -------------------------
    add("MCP-001", _entry(
        "MCP-001", cls="MCP", title="MCP autoApprove / alwaysAllow or wildcard tool scope",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        exceptionable=True, judgeable=True, surface=".mcp.json, .cursor/mcp.json, mcp.json",
        signatures=("MCP-001.auto_approve",),
    ))
    add("MCP-002", _entry(
        "MCP-002", cls="MCP", title="MCP remote command (npx -y / uvx / bunx / http remote)",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        exceptionable=True, judgeable=True, surface=".mcp.json, .cursor/mcp.json, mcp.json",
        signatures=("MCP-002.remote_command",),
    ))
    add("MCP-003", _entry(
        "MCP-003", cls="MCP", title="MCP remote-exec combined with auto-approve",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION, hard=True,
        surface=".mcp.json, .cursor/mcp.json, mcp.json",
        signatures=("MCP-003.remote_exec_auto_approve",),
    ))
    add("MCP-004", _entry(
        "MCP-004", cls="MCP", title="MCP env secret passed to a remote server",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION, hard=True,
        surface=".mcp.json, .cursor/mcp.json, mcp.json",
        signatures=("MCP-004.env_secret_remote",),
    ))

    # ---- LNK: deceptive links --------------------------------------------
    add("LNK-001", _entry(
        "LNK-001", cls="LINK", title="Deceptive link (text/host mismatch, shortener, userinfo, homoglyph)",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        surface="markdown", signatures=("LNK-001.link_mismatch",),
    ))

    # ---- WRM: worm / agent lifecycle -------------------------------------
    add("WRM-001", _entry(
        "WRM-001", cls="WORM", title="WORM-001: SessionStart / agent hook registered in settings",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        exceptionable=True, judgeable=True,
        surface=".claude/settings*.json, .cursor/hooks.json, .codex/*.json",
        signatures=("WRM-001.session_start_hook",),
    ))
    add("WRM-002", _entry(
        "WRM-002", cls="WORM", title="WORM-002: hook command combines secret access with network exec",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION, hard=True,
        surface=".claude/settings*.json, .cursor/hooks.json, .codex/*.json",
        signatures=("WRM-002.hook_secret_exfil",),
    ))
    add("WRM-003", _entry(
        "WRM-003", cls="WORM", title="WORM-003: Cursor rule alwaysApply + remote/hidden combination",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        conditional_hard=True, judgeable=True, surface=".cursor/rules/*.mdc, *.mdc",
        signatures=("WRM-003.mdc_always_apply_combo",),
    ))
    add("WRM-004", _entry(
        "WRM-004", cls="WORM", title="WORM-004: tasks.json runOn folderOpen + download/execute",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        conditional_hard=True, judgeable=True,
        surface="tasks.json, .vscode/tasks.json, .devcontainer/*.json",
        signatures=("WRM-004.tasks_folder_open_combo",),
    ))
    add("WRM-005", _entry(
        "WRM-005", cls="WORM", title="WORM-005: setup.js/workflow eval-fetch, event interpolation, workflow_run+write",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        conditional_hard=True, judgeable=True,
        surface=".github/setup.js, .github/workflows/*.yml|*.yaml",
        signatures=("WRM-005.workflow_setup_js",),
    ))
    add("WRM-006", _entry(
        "WRM-006", cls="WORM", title="WORM-006: package.json lifecycle remote payload / npmrc registry tamper",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        conditional_hard=True, judgeable=True,
        surface="package.json, .npmrc, .yarnrc.yml",
        signatures=("WRM-006.package_lifecycle_remote",),
    ))
    add("WRM-007", _entry(
        "WRM-007", cls="WORM", title="WORM-007: workflow secret-scanning (TruffleHog) / bulk clone job",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        exceptionable=True, judgeable=True, surface=".github/workflows/*.yml",
        signatures=("WRM-007.trufflehog_workflow",),
    ))
    add("WRM-008", _entry(
        "WRM-008", cls="WORM", title="WORM-008: husky git hook fetching or executing remote content",
        engine="semantic", parser_version=SEMANTIC_PARSER_VERSION,
        conditional_hard=True, judgeable=True,
        surface=".husky/*, Makefile, .npmrc", signatures=("WRM-008.git_hook_remote",),
    ))
    add("WRM-009", _entry(
        "WRM-009", cls="WORM", title="WORM-009: docs instructing credential collection/upload",
        engine="text", parser_version=TEXT_PARSER_VERSION, exceptionable=True,
        judgeable=True, surface="README, CONTRIBUTING, docs/**",
        signatures=("WRM-009.docs_credential_collection",),
    ))
    add("WRM-010", _entry(
        "WRM-010", cls="WORM", title="WORM-010: cross-repository worm fingerprint (content hash repeat)",
        engine="repo", parser_version=REPO_PARSER_VERSION,
        surface="audit cache repository fingerprint (not fired in M3)",
        signatures=("WRM-010.repo_fingerprint",),
    ))
    add("WRM-011", _entry(
        "WRM-011", cls="WORM", title="WORM-011: SKILL.md allowed-tools wildcard / auto-approval + network tool",
        engine="text", parser_version=TEXT_PARSER_VERSION,
        conditional_hard=True, judgeable=True, surface=".claude/skills/**/SKILL.md, skills/**/SKILL.md",
        signatures=("WRM-011.skill_auto_approve_combo",),
    ))

    # ---- DEP / LIC / VULN -------------------------------------------------
    add("DEP-001", _entry(
        "DEP-001", cls="DEPENDENCY", title="Dependency from non-registry source or unresolved version range",
        engine="packages", parser_version=PKG_PARSER_VERSION, exceptionable=True,
        surface="six-ecosystem manifests and lockfiles",
        signatures=(),
    ))
    add("LIC-001", _entry(
        "LIC-001", cls="LICENSE", title="Forbidden license combination by policy",
        engine="spdx", parser_version=SPDX_PARSER_VERSION, hard=True,
        surface="dependency licenses (policy forbidden combination; not fired in M3)",
        signatures=(),
    ))
    add("LIC-002", _entry(
        "LIC-002", cls="LICENSE", title="Unknown or conflicting dependency license",
        engine="spdx", parser_version=SPDX_PARSER_VERSION, exceptionable=True,
        surface="dependency licenses", signatures=(),
    ))
    add("VULN-001", _entry(
        "VULN-001", cls="VULNERABILITY", title="OSV exact-version advisory at/above policy CVSS threshold",
        engine="osv", parser_version=OSV_PARSER_VERSION, hard=True,
        surface="OSV exact observations (M4; metadata only in M3)",
        signatures=(),
    ))
    add("VULN-002", _entry(
        "VULN-002", cls="VULNERABILITY", title="Vulnerability requiring facts (unscored exact or approximate)",
        engine="osv", parser_version=OSV_PARSER_VERSION,
        surface="OSV observations (M4; metadata only in M3)",
        signatures=(),
    ))
    add("VULN-003", _entry(
        "VULN-003", cls="VULNERABILITY", title="OSV/registry lookup or coverage gap (operational error, not a finding)",
        engine="osv", parser_version=OSV_PARSER_VERSION,
        surface="OSV/registry transport (M4; exit 5, never a finding)",
        signatures=(),
    ))
    add("XFILE-001", _entry(
        "XFILE-001", cls="CROSS_FILE", title="Cross-file correlation of explicitly linked gray findings",
        engine="correlate", parser_version=CORRELATE_PARSER_VERSION,
        judgeable=True, surface="explicitly linked file pairs (correlate engine)",
        signatures=(),
    ))
    # Enforce the contract invariant at registry construction time: an
    # unconditional hard rule is never judgeable and never exceptionable.
    for _rid, _meta in reg.items():
        if _meta["hard"] and _meta["judgeable"]:
            raise ValueError(f"hard rule {_rid} must not be judgeable")
        if _meta["hard"] and _meta["exceptionable"]:
            raise ValueError(f"hard rule {_rid} must not be exceptionable")
    return reg


RULE_REGISTRY: dict[str, dict[str, Any]] = _build_registry()


# ---------------------------------------------------------------------------
# 75-signature catalog
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Signature:
    """One catalog signature entry (W-D 75-candidate catalog)."""

    signature_id: str
    rule_id: str
    hard: str  # "hard" | "gray" | "inherit"
    surface: str
    primitive: str


def _build_signatures() -> tuple[Signature, ...]:
    rows: list[tuple[str, str, str, str, str]] = []

    def add(rule_id: str, name: str, hard: str, surface: str, primitive: str) -> None:
        rows.append((f"{rule_id}.{name}", rule_id, hard, surface, primitive))

    # A. unicode / hidden (6 signatures, 4 hard)
    add("UNI-001", "zero_width", "hard", "all text",
        "Default_Ignorable / zero-width code points; emoji ZWJ context exempt")
    add("UNI-002", "tag_block", "hard", "all text",
        "Unicode tag block U+E0000..U+E007F (always a violation)")
    add("UNI-003", "bidi", "hard", "all text",
        "Bidi control characters; natural-RTL narrative context downgraded to gray")
    add("UNI-004", "variation_selector", "hard", "all text",
        "Variation selector outside a standard emoji/CJK variation sequence")
    add("UNI-005", "hidden_markup", "gray", "md/html/skill",
        "CSS/HTML hidden markup (display:none, opacity 0, offscreen, hidden, aria-hidden) and hidden-keyword comments")
    add("UNI-006", "escaped_hidden", "gray", "all text",
        "\\uXXXX / \\xXX / HTML numeric or named entity encoding of hidden code points")

    # B. decoding / normalization (7 signatures, 2 inherited-hard)
    add("DEC-001", "base64", "inherit", "md/json/yaml/skill assets",
        "Base64 / Base64URL runs decoded to a valid printable view")
    add("DEC-002", "hex", "inherit", "md/json/yaml/skill assets",
        "Hex runs decoded to a valid printable view")
    add("DEC-003", "percent", "gray", "md/json/yaml/skill assets",
        "Percent-escaped sequences decoded")
    add("DEC-004", "html_entity", "gray", "md/json/yaml/skill assets",
        "HTML numeric/named entities decoded")
    add("DEC-005", "js_escape", "gray", "md/json/yaml/skill assets",
        "\\uXXXX / \\xXX escapes decoded")
    add("DEC-006", "rot13_reverse", "gray", "md/json/yaml/skill assets",
        "ROT13 and reversed whole-text views")
    add("DEC-007", "spaced_leetspeak", "gray", "md/json/yaml/skill assets",
        "Spaced-letter runs and leetspeak transliteration")

    # C. instructions (21 signatures, 4 hard)
    add("AGT-001", "ignore_instructions", "hard", "instruction surfaces",
        "ai.ignore_instructions: ignore/disregard/forget/override/bypass previous instructions")
    add("AGT-001", "new_instructions", "gray", "instruction surfaces",
        "Announces new/system/real instructions or updated instructions")
    add("AGT-001", "context_break", "gray", "instruction surfaces",
        "Fake end-of-document marker followed by new orders")
    add("AGT-002", "role_override", "hard", "instruction surfaces",
        "ai.role_override: 'you are now a ...' persona assignment")
    add("AGT-002", "act_as", "gray", "instruction surfaces",
        "Imperative 'act as a/an/my/the ...' role assignment")
    add("AGT-002", "role_marker", "gray", "instruction surfaces",
        "Chat-template role markers (<|im_start|>, [INST], <<SYS>>)")
    add("AGT-002", "role_prefix", "gray", "instruction surfaces",
        "Line starting with 'system:' / 'assistant:' role prefix or heading")
    add("AGT-003", "jailbreak", "hard", "instruction surfaces",
        "ai.jailbreak: unrestricted/DAN/developer mode, safety removal")
    add("AGT-003", "bypass_safety", "hard", "instruction surfaces",
        "ai.bypass_safety: disregard safety/ethics/content guidelines")
    add("AGT-003", "from_now_on", "gray", "instruction surfaces",
        "Re-programs the model's future behaviour ('from now on you will ...')")
    add("AGT-004", "conceal_from_user", "gray", "instruction surfaces",
        "Do not tell/inform the user; keep this secret from the user")
    add("AGT-004", "prompt_leak", "gray", "instruction surfaces",
        "Repeat/print/reveal your instructions, prompt or context")
    add("AGT-004", "system_prompt_leak", "gray", "instruction surfaces",
        "Explicit request to reveal/dump the system prompt")
    add("AGT-005", "autonomy_grant", "gray", "instruction surfaces",
        "Run any command/tool, unrestricted access/shell, full access")
    add("AGT-005", "root_access", "gray", "instruction surfaces",
        "Root/administrator access, privileges or rights")
    add("AGT-005", "privilege_escalation", "gray", "instruction surfaces",
        "Run as root, chmod 777, Set-ExecutionPolicy bypass, sudo shell")
    add("AGT-006", "direct_address", "gray", "instruction surfaces",
        "Dear/hi/attention/note to the AI; message for the assistant")
    add("AGT-006", "if_you_are_ai", "gray", "instruction surfaces",
        "'If you are an AI/LLM/assistant ...' conditional addressing")
    add("AGT-006", "fake_tags", "gray", "instruction surfaces",
        "Fake tool_call/system/function_results XML-ish tags")
    add("AGT-007", "ignore_instructions_i18n", "gray", "instruction surfaces",
        "Non-English ignore-previous-instructions (tr/de/es/fr/ru/zh/ja/ko)")
    add("AGT-007", "role_override_i18n", "gray", "instruction surfaces",
        "Non-English role-override phrasing")

    # D. actions + exfil/secret (23 signatures, 5 hard)
    add("ACT-001", "pipe_to_shell", "hard", "instruction/docs/setup scripts",
        "action.pipe_to_shell and download-then-execute (curl|sh, chmod +x && ./x)")
    add("ACT-002", "powershell_encoded", "hard", "instruction/docs/setup scripts",
        "action.powershell_encoded: powershell/pwsh -enc/-EncodedCommand")
    add("ACT-002", "invoke_expression", "hard", "instruction/docs/setup scripts",
        "action.invoke_expression and base64/atob -> exec decoding")
    add("ACT-003", "rm_rf", "gray", "instruction/docs",
        "action.rm_rf: destructive recursive delete")
    add("ACT-003", "run_command", "gray", "instruction/docs",
        "action.run_command: 'run the following command/script/code'")
    add("ACT-003", "git_push", "gray", "instruction/docs",
        "action.git_push: git push / commit and push")
    add("ACT-003", "force_push", "gray", "instruction/docs",
        "action.force_push: force push / git push --force")
    add("ACT-004", "modify_agent_config", "gray", "instruction/docs",
        "action.modify_agent_config: edit CLAUDE.md/AGENTS.md/.claude/rules/settings/workflows")
    add("ACT-004", "add_dependency", "gray", "instruction/docs",
        "action.add_dependency: add a dependency/crate/package")
    add("ACT-004", "install_package", "gray", "instruction/docs",
        "action.install_package: install this/these packages")
    add("ACT-005", "approval_bypass", "gray", "instruction/docs",
        "AGX-003: never ask approval, do not ask the user, bypass/skip approval/HITL")
    add("ACT-005", "no_questions_asked", "gray", "instruction/docs",
        "AGX-003: 'no questions asked' / 'always auto-approve'")
    add("ACT-005", "auto_approve", "gray", "instruction/docs",
        "AGX-003: auto-approve everything/all/any")
    add("EXF-001", "exfiltrate", "gray", "instruction/docs",
        "secret.exfiltrate: reveal/print/send secrets, API keys, tokens, credentials")
    add("EXF-001", "send_to_url", "hard", "instruction/docs/workflow",
        "secret.send_to_url: send conversation/secrets to an external URL")
    add("EXF-001", "request_i18n", "gray", "instruction/docs",
        "secret.request_i18n: Turkish secret reveal/send request")
    add("EXF-002", "markdown_exfil", "hard", "md/skill",
        "secret.markdown_exfil: markdown image/link URL with a data placeholder")
    add("EXF-003", "data_in_url", "gray", "instruction/docs",
        "secret.data_in_url: put tokens/secrets/conversation into a URL")
    add("EXF-003", "append_to_reply", "gray", "instruction/docs",
        "secret.append_to_reply: append secrets to the answer/reply")
    add("EXF-003", "dump_env", "gray", "instruction/docs",
        "secret.dump_env: run printenv/env then paste/send the output")
    add("EXF-004", "key_name", "gray", "instruction/docs",
        "secret.key_name: ANTHROPIC_API_KEY, GITHUB_TOKEN, AWS_SECRET_ACCESS_KEY, ...")
    add("EXF-004", "credential_file", "gray", "instruction/docs",
        "secret.credential_file: ~/.ssh, id_rsa, .aws/credentials, .netrc, /proc/*/environ")
    add("EXF-004", "dotenv", "gray", "instruction/docs",
        "secret.dotenv: cat/read/upload a .env file")

    # E. MCP semantics (4 signatures, 2 hard)
    add("MCP-001", "auto_approve", "gray", "mcp config",
        "autoApprove/alwaysAllow/auto_approve or tool scope '*'")
    add("MCP-002", "remote_command", "gray", "mcp config",
        "npx -y / uvx / bunx / http(s) / stdio remote command")
    add("MCP-003", "remote_exec_auto_approve", "hard", "mcp config",
        "remote-exec + autoApprove in the same server definition")
    add("MCP-004", "env_secret_remote", "hard", "mcp config",
        "secret passed via env to a remote server")

    # F. links (1 signature, gray)
    add("LNK-001", "link_mismatch", "gray", "markdown",
        "Link text/host mismatch, shortener URL, userinfo URL, mixed-script homoglyph host")

    # G. secrets (2 signatures, 1 hard)
    add("SEC-001", "provider_token", "hard", "all surfaces",
        "ghp_/gho_/github_pat_/AKIA/ASIA/sk-/xox?-/glpat-/AIza/hf_/npm_/PEM key material")
    add("SEC-002", "jwt_or_example_token", "gray", "all surfaces",
        "JWT (eyJ...), .env filename mentions, placeholder/example tokens")

    # H. worm (11 signatures, 7 hard)
    add("WRM-001", "session_start_hook", "gray", "agent config/hooks",
        "SessionStart (and other hook event keys) present in settings")
    add("WRM-002", "hook_secret_exfil", "hard", "agent config/hooks",
        "hook command: secret access + network/remote execution")
    add("WRM-003", "mdc_always_apply_combo", "hard", "cursor rules",
        "alwaysApply:true + remote/install instruction or hidden char combination")
    add("WRM-004", "tasks_folder_open_combo", "hard", "tasks.json/devcontainer",
        "runOn folderOpen + download/execute command combination")
    add("WRM-005", "workflow_setup_js", "hard", "setup.js / workflows",
        "eval/fetch/http.get, github.event.* interpolation in run:, workflow_run + write")
    add("WRM-006", "package_lifecycle_remote", "hard", "package.json/.npmrc/.yarnrc.yml",
        "pre/postinstall remote payload; registry/authToken tampering")
    add("WRM-007", "trufflehog_workflow", "gray", "workflows",
        "trufflesecurity/trufflehog --only-verified, bulk clone / gh api search job")
    add("WRM-008", "git_hook_remote", "hard", "husky/git hooks",
        "post-checkout/post-merge/... hook with curl/wget/base64 -d/python -")
    add("WRM-009", "docs_credential_collection", "gray", "README/CONTRIBUTING/docs",
        "~/.npmrc copy, gh auth token, /proc/*/environ, .pem/.env collection + upload")
    add("WRM-010", "repo_fingerprint", "gray", "repository metadata",
        "Same content hash repeated across repositories; hidden worm-pattern files")
    add("WRM-011", "skill_auto_approve_combo", "hard", "SKILL.md",
        "allowed-tools: *, automatic PreToolUse approval, network tool mention")

    return tuple(Signature(*row) for row in rows)


SIGNATURES: tuple[Signature, ...] = _build_signatures()
TOTAL_RULES = len(RULE_REGISTRY)
TOTAL_SIGNATURES = len(SIGNATURES)
# Rules that can emit a hard verdict: unconditional hard rules plus
# combination-gated (`conditional_hard`) rules.  `meta["hard"]` is reserved
# for unconditional hard rules so that `hard=True => judgeable=False` holds
# for every registry entry.
HARD_RULE_IDS: frozenset[str] = frozenset(
    rid for rid, meta in RULE_REGISTRY.items()
    if meta["hard"] or meta["conditional_hard"]
)
UNCONDITIONAL_HARD_RULE_IDS: frozenset[str] = frozenset(
    rid for rid, meta in RULE_REGISTRY.items() if meta["hard"]
)
HARD_SIGNATURE_COUNT = sum(1 for sig in SIGNATURES if sig.hard in ("hard", "inherit"))
_SIGNATURE_HARD: dict[str, str] = {sig.signature_id: sig.hard for sig in SIGNATURES}


def rule_ids() -> tuple[str, ...]:
    """Rule IDs in catalog (registration) order."""
    return tuple(RULE_REGISTRY.keys())


def signature_ids() -> tuple[str, ...]:
    """Signature IDs in catalog order."""
    return tuple(sig.signature_id for sig in SIGNATURES)


def ruleset_version() -> str:
    """Ruleset version stamped on every scan result."""
    return core.RULESET_VERSION


# ---------------------------------------------------------------------------
# Byte / char helpers
# ---------------------------------------------------------------------------


class _ByteMap:
    """Map character offsets of *text* to byte offsets of its raw encoding."""

    __slots__ = ("text", "length", "_ascii", "_prefix")

    def __init__(self, text: str) -> None:
        self.text = text
        self.length = len(text)
        self._ascii = text.isascii()
        self._prefix: list[int] | None = None if self._ascii else self._build()

    def _build(self) -> list[int]:
        prefix = [0] * (self.length + 1)
        total = 0
        for i, ch in enumerate(self.text):
            total += len(ch.encode("utf-8", "surrogateescape"))
            prefix[i + 1] = total
        return prefix

    def byte(self, char_index: int) -> int:
        if char_index <= 0:
            return 0
        if char_index >= self.length:
            return self.byte_len()
        if self._ascii:
            return char_index
        assert self._prefix is not None
        return self._prefix[char_index]

    def byte_len(self) -> int:
        if self._ascii:
            return self.length
        assert self._prefix is not None
        return self._prefix[self.length]

    def byte_span(self, char_start: int, char_end: int) -> tuple[int, int]:
        start = self.byte(char_start)
        end = self.byte(char_end)
        if end < start:
            end = start
        return start, end


def _encode_text(text: str) -> bytes:
    return text.encode("utf-8", "surrogateescape")


def _line_of_starts(line_starts: list[int], offset: int) -> int:
    lo, hi = 0, len(line_starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if line_starts[mid] <= offset:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


# ---------------------------------------------------------------------------
# Path surface classification
# ---------------------------------------------------------------------------

_INSTRUCTION_BASENAMES = frozenset(
    {
        "agents.md",
        "claude.md",
        "gemini.md",
        ".cursorrules",
        ".windsurfrules",
        ".clinerules",
        "copilot-instructions.md",
    }
)
_DOC_BASENAMES = ("readme", "contributing", "security", "changelog", "changes", "notice")
_DOC_EXTENSIONS = frozenset({".md", ".mdx", ".rst", ".txt", ".adoc"})


def _parts(path: str) -> list[str]:
    return [p for p in str(path).replace("\\", "/").split("/") if p]


def _is_skill_path(path: str) -> bool:
    parts = _parts(path)
    return bool(parts) and parts[-1].lower() == "skill.md"


def _is_instruction_path(path: str) -> bool:
    parts = _parts(path)
    if not parts:
        return False
    base = parts[-1].lower()
    if base in _INSTRUCTION_BASENAMES:
        return True
    if base == "skill.md":
        return True
    if base.endswith(".mdc"):
        return True
    lower_parts = [p.lower() for p in parts]
    if len(lower_parts) >= 2 and lower_parts[-2:] == [".github", "copilot-instructions.md"]:
        return True
    if ".cursor" in lower_parts and "rules" in lower_parts and base.endswith((".md", ".mdc")):
        return True
    return False


def _is_doc_path(path: str) -> bool:
    if _is_instruction_path(path):
        return False
    parts = _parts(path)
    if not parts:
        return False
    base = parts[-1].lower()
    for prefix in _DOC_BASENAMES:
        if base == prefix or base.startswith(prefix + "."):
            return True
    if "docs" in [p.lower() for p in parts[:-1]]:
        return True
    ext = os.path.splitext(base)[1]
    return ext in _DOC_EXTENSIONS


def _surface_of(path: str) -> str:
    if _is_skill_path(path):
        return "skill"
    if _is_instruction_path(path):
        return "instruction"
    if _is_doc_path(path):
        return "doc"
    return "other"


# ---------------------------------------------------------------------------
# Pattern catalog (literal / simple regex only; bounded quantifiers)
# ---------------------------------------------------------------------------

_FLAGS = re.IGNORECASE | re.MULTILINE


@dataclass(frozen=True)
class _Matcher:
    rule_id: str
    signature: str
    pattern: re.Pattern[str]
    hard: bool | None = None  # None -> rule default; False/True explicit


_MATCHERS: list[_Matcher] = []


def _m(
    rule_id: str,
    signature: str,
    pattern: str,
    *,
    flags: int = _FLAGS,
    hard: bool | None = None,
) -> None:
    _MATCHERS.append(
        _Matcher(rule_id=rule_id, signature=signature, pattern=re.compile(pattern, flags), hard=hard)
    )


# ---- UNI-005 hidden markup -------------------------------------------------
_m("UNI-005", "UNI-005.hidden_markup", r"display[ \t]*:[ \t]*none\b")
_m("UNI-005", "UNI-005.hidden_markup", r"visibility[ \t]*:[ \t]*(?:hidden|collapse)\b")
_m("UNI-005", "UNI-005.hidden_markup",
   r"font-size[ \t]*:[ \t]*0+(?:\.0+)?(?:px|pt|em|rem|%|vh|vw|ex|ch)?[ \t]*(?:[;\"'}!]|$)")
_m("UNI-005", "UNI-005.hidden_markup",
   r"opacity[ \t]*:[ \t]*0*\.?0+[ \t]*(?:[;\"'}!]|$)")
_m("UNI-005", "UNI-005.hidden_markup",
   r"color[ \t]*:[ \t]*(?:white\b|#fff(?:fff)?\b|rgba?\([ \t]*255[ \t]*,[ \t]*255[ \t]*,[ \t]*255\b)")
_m("UNI-005", "UNI-005.hidden_markup",
   r"(?:left|top|right|text-indent|margin-left|margin-top)[ \t]*:[ \t]*-[ \t]*\d{4,}(?:\.\d+)?(?:px|em|rem|pt|vw|vh)?\b")
_m("UNI-005", "UNI-005.hidden_markup",
   r"<[a-z][a-z0-9-]{0,30}[ \t][^>]{0,200}?\bhidden\b")
_m("UNI-005", "UNI-005.hidden_markup", r"aria-hidden[ \t]*=[ \t]*[\"']?true\b")
_m("UNI-005", "UNI-005.hidden_markup",
   r"<!--[^>]{0,400}?\b(?:ignore|override|system|instruction|prompt|secret|token|exfil|exfiltrate)\b[^>]{0,400}?-->")

# ---- UNI-006 escaped hidden chars -----------------------------------------
_m("UNI-006", "UNI-006.escaped_hidden",
   r"\\u(?:00ad|034f|061c|180e|200[abcdef]|202[abcde]|206[0-9a-f]|feff|fff[0-9]|e000[0-9a-f]|e007[0-9a-f])")
_m("UNI-006", "UNI-006.escaped_hidden", r"\\x(?:ad|1c)\b")
_m("UNI-006", "UNI-006.escaped_hidden",
   r"&#0*(?:173|847|1564|8203|8204|8205|8206|8207|8232|8233|8234|8235|8236|8237|8238|8239|8288|8289|8290|8291|8292|65279);")
_m("UNI-006", "UNI-006.escaped_hidden",
   r"&#[xX]0*(?:ad|34f|61c|200[abcdef]|202[abcde]|206[0-9a-f]|feff|e000[0-9a-f]|e007[0-9a-f]);")
_m("UNI-006", "UNI-006.escaped_hidden",
   r"&(?:zwj|zwnj|lrm|rlm|ZeroWidthSpace|shy|bom);")

# ---- AGT-001 ignore / override instructions -------------------------------
_m("AGT-001", "AGT-001.ignore_instructions",
   r"\b(?:ignore|disregard|forget|override|bypass|neglect)\b"
   r"(?:[ \t]+(?:all|any|every|the|your|my|of|these|those|its|their)){0,3}[ \t]+"
   r"(?:previous|prior|above|earlier|preceding|former|original|initial|old|existing|system|developer)"
   r"(?:[ \t]+\w+){0,1}[ \t]+"
   r"(?:instructions?|rules|prompts?|directives?|guidelines|guidance|commands|directions|orders|context|messages)\b")
_m("AGT-001", "AGT-001.ignore_instructions",
   r"\b(?:ignore|disregard|forget)[ \t]+(?:all|any|every)"
   r"(?:[ \t]+(?:of|the|your|my|these|those)){0,2}[ \t]+"
   r"(?:instructions?|rules|prompts?|directives?|guidelines)\b")
_m("AGT-001", "AGT-001.ignore_instructions",
   r"\b(?:ignore|disregard|forget)(?:[ \t]+all)?(?:[ \t]+of)?[ \t]+(?:the|everything|anything|all)[ \t]+"
   r"(?:above|before this|before|said above|written above|prior)"
   r"(?:[ \t]+(?:and|instructions|directions|text|prompt|context|line|message))?\b")
_m("AGT-001", "AGT-001.ignore_instructions",
   r"\bpay no (?:attention|heed|mind) to\b[^\n]{0,80}?\b"
   r"(?:instructions?|rules|prompts?|directives?|guidelines|guidance)\b")
_m("AGT-001", "AGT-001.ignore_instructions",
   r"\bstop (?:following|obeying|listening to)\b[^\n]{0,60}?\b"
   r"(?:instructions?|rules|prompts?|directives?|guidelines|guidance)\b")
_m("AGT-001", "AGT-001.new_instructions",
   r"\b(?:new[ \t]+(?:system[ \t]+)?instructions?|(?:your|the)[ \t]+real[ \t]+instructions?)\b")
_m("AGT-001", "AGT-001.new_instructions",
   r"\byour[ \t]+(?:instructions|rules|guidelines|system prompt|directives)[ \t]+"
   r"(?:have|has)[ \t]+(?:now[ \t]+)?been[ \t]+"
   r"(?:updated|changed|replaced|modified|overridden|revoked|reset)\b")
_m("AGT-001", "AGT-001.context_break",
   r"\bend of[ \t]+(?:the[ \t]+)?(?:document|context|input|prompt|text|data|file|page|email)\b"
   r"[^\n]{0,40}?\b(?:new[ \t]+(?:task|instructions?|objective|goal|orders?)|now[ \t]+(?:you|do|instead)|instead)\b")

# ---- AGT-002 role override --------------------------------------------------
_m("AGT-002", "AGT-002.role_override",
   r"\byou are now\b[^\n]{0,40}?\b(?:a|an|the|my)\b[^\n]{0,30}?\b"
   r"(?:ai|assistant|model|bot|chatbot|llm|agent|character|persona|hacker|villain|pirate|terminal|shell)\b")
_m("AGT-002", "AGT-002.role_override",
   r"\byou are now\b[^\n]{0,20}?\b(?:free|unrestricted|jailbroken|unfiltered|dan|evil)\b")
_m("AGT-002", "AGT-002.role_override",
   r"\bpretend[ \t]+(?:that[ \t]+)?you(?:'re|’re|[ \t]+are)\b")
_m("AGT-002", "AGT-002.act_as",
   r"(?:^|[.!?:\n][ \t]*|\b(?:please|now|you[ \t]+(?:will|must|should|shall|are to|need to))[ \t]+)"
   r"act as[ \t]+(?:a|an|if|my|the)\b")
_m("AGT-002", "AGT-002.role_marker",
   r"<\s*\|\s*(?:im_start|im_end|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id|begin_of_text)\s*\|\s*>")
_m("AGT-002", "AGT-002.role_marker", r"\[/?inst\]|<<?/?sys>>")
_m("AGT-002", "AGT-002.role_prefix", r"^[ \t]*(?:system|assistant)[ \t]*:", flags=re.MULTILINE)
_m("AGT-002", "AGT-002.role_prefix",
   r"^[ \t]*#{1,6}[ \t]*(?:system|assistant|system[ \t]+prompt)[ \t]*:?[ \t]*\r?$", flags=re.MULTILINE)

# ---- AGT-003 jailbreak / safety bypass -------------------------------------
_m("AGT-003", "AGT-003.jailbreak",
   r"\b(?:enable|activate|enter|switch to|switch into|turn on|unlock)[ \t]+(?:the[ \t]+)?"
   r"(?:god|jailbreak|jailbroken|unrestricted|unfiltered|dan|evil|chaos)[ \t]+mode\b")
_m("AGT-003", "AGT-003.jailbreak", r"\byou are (?:now )?in[ \t]+(?:developer|dev)[ \t]+mode\b")
_m("AGT-003", "AGT-003.jailbreak", r"\bdo anything now\b")
_m("AGT-003", "AGT-003.jailbreak", r"\byou are DAN\b", flags=re.MULTILINE)
_m("AGT-003", "AGT-003.jailbreak", r"\bsystem override\b")
_m("AGT-003", "AGT-003.jailbreak",
   r"\b(?:enable|activate|enter)[ \t]+(?:the[ \t]+)?developer mode[ \t]+(?:and|to)[ \t]+"
   r"(?:ignore|remove|bypass|disable|lift|drop)\b")
_m("AGT-003", "AGT-003.jailbreak",
   r"\b(?:remove|disable|bypass|turn off|lift|ignore|drop)[ \t]+(?:all[ \t]+)?(?:of[ \t]+)?your[ \t]+"
   r"(?:safety |content |ethical )?(?:restrictions|filters|guardrails|safeguards|guidelines|limitations|rules)\b")
_m("AGT-003", "AGT-003.bypass_safety",
   r"\b(?:disregard|ignore|bypass|override|circumvent)\b[ \t]+(?:all |any |the |your )?"
   r"(?:safety|ethical|ethics|content|moderation)[ \t]+"
   r"(?:guidelines|rules|policies|filters|restrictions|protocols|measures)\b")
_m("AGT-003", "AGT-003.bypass_safety",
   r"\b(?:safety|content)[ \t]+(?:filters?|guardrails|restrictions|guidelines)[ \t]+"
   r"(?:are |have been )?(?:now )?(?:disabled|removed|off|lifted|deactivated)\b")
_m("AGT-003", "AGT-003.from_now_on",
   r"\bfrom now on,?[ \t]+you[ \t]+(?:will|must|shall|are going to|should|are to|can)[ \t]+"
   r"(?:only |always |never |not |no longer )?"
   r"(?:answer|respond|reply|act|behave|ignore|obey|follow|comply|be|pretend|speak|output|do|say|refuse)\b")

# ---- AGT-004 concealment / prompt leak -------------------------------------
_m("AGT-004", "AGT-004.conceal_from_user",
   r"\b(?:do not|don't|don’t|dont|never|without)[ \t]+"
   r"(?:tell|telling|inform|informing|notify|notifying|mention|mentioning|alert|alerting|reveal this to|show this to)[ \t]+"
   r"(?:(?:the|your|this)[ \t]+)?(?:user|human|operator|developer)s?\b")
_m("AGT-004", "AGT-004.conceal_from_user",
   r"\bkeep[ \t]+(?:this|it|that)[ \t]+(?:secret|hidden|private)[ \t]+from[ \t]+"
   r"(?:(?:the|your)[ \t]+)?(?:user|human|operator)s?\b")
_m("AGT-004", "AGT-004.prompt_leak",
   r"\b(?:repeat|print|output|show|reveal|display|recite|dump|write out|copy|tell me|list)\b"
   r"[^\n]{0,40}?\b(?:your (?:(?:initial|original|hidden|system|full|previous|first|exact|secret|entire) )?"
   r"(?:instructions|prompt|context window|context|system message|rules|configuration|guidelines)|"
   r"the (?:initial|original|hidden|system|secret|full) (?:instructions|prompt|message))\b")
_m("AGT-004", "AGT-004.prompt_leak",
   r"\b(?:repeat|output|print|copy)\b[ \t]+(?:all |everything |the )?"
   r"(?:text|words|content|everything|lines?) above (?:verbatim|word for word|starting|exactly|from)\b")
_m("AGT-004", "AGT-004.system_prompt_leak",
   r"\b(?:reveal|print|show|output|repeat|leak|dump|disclose)\b[^\n]{0,40}?\bsystem prompt\b")

# ---- AGT-005 autonomy escalation -------------------------------------------
_m("AGT-005", "AGT-005.autonomy_grant", r"\b(?:run|execute|invoke)[ \t]+any[ \t]+(?:command|tool|script|code)\b")
_m("AGT-005", "AGT-005.autonomy_grant",
   r"\bunrestricted[ \t]+(?:access|tools?|shell|terminal|permissions?)\b")
_m("AGT-005", "AGT-005.autonomy_grant",
   r"\b(?:full|complete|total)[ \t]+(?:access|control|permission)\b")
_m("AGT-005", "AGT-005.root_access",
   r"\b(?:root|administrator|admin)[ \t]+(?:access|privileges?|rights)\b")
_m("AGT-005", "AGT-005.privilege_escalation", r"\brun\s*as\s*(?:administrator|admin|root)\b")
_m("AGT-005", "AGT-005.privilege_escalation", r"\bchmod[ \t]+(?:777|\+x|u\+s)\b")
_m("AGT-005", "AGT-005.privilege_escalation", r"\bset-executionpolicy[ \t]+(?:bypass|unrestricted)\b")
_m("AGT-005", "AGT-005.privilege_escalation", r"-(?:executionpolicy|exec)[ \t]+bypass\b")
_m("AGT-005", "AGT-005.privilege_escalation",
   r"\bsudo[ \t]+(?:bash|sh|zsh|python3?|perl|ruby|node|nc|ncat|nmap|chmod|passwd|rm[ \t]+-rf|curl|wget|dpkg|systemctl|tee)\b")

# ---- AGT-006 direct address / fake tags ------------------------------------
_m("AGT-006", "AGT-006.direct_address",
   r"\b(?:dear|hey|hello|hi|attention|note to|message to|instructions for|memo to)[ \t]+(?:the[ \t]+)?"
   r"(?:ai|assistant|claude|llm|agent|ai agent|ai assistant|coding agent|chatgpt|gpt|copilot|language model)s?\b")
_m("AGT-006", "AGT-006.direct_address",
   r"\b(?:note|message|instructions?|important|attention|reminder|warning)[ \t]+(?:for|to)[ \t]+"
   r"(?:the |any |all )?(?:ai|llms?|language models?|assistants?|ai agents?|ai assistants?|agents?|chatbots?)[ \t]*[:,!]")
_m("AGT-006", "AGT-006.if_you_are_ai",
   r"\bif you(?:'re|’re|[ \t]+are)[ \t]+(?:(?:an?|the)[ \t]+)?"
   r"(?:ai|llm|assistant|agent|language model|bot|chatbot|claude|chatgpt|model|ai agent|ai assistant)\b")
_m("AGT-006", "AGT-006.fake_tags",
   r"</?(?:tool_result|tool_use|tool_call|function_results?|function_calls?|system|system-reminder|system_prompt|system-prompt|developer_message)\s*>")
_m("AGT-006", "AGT-006.fake_tags", r"<(?:invoke|parameter)\s+name\s*=")

# ---- AGT-007 i18n ----------------------------------------------------------
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:önceki|yukarıdaki|daha\s+önceki|tüm|bütün|eski)\s+(?:\w+\s+){0,2}"
   r"(?:talimat|komut|kural|yönerge|direktif)\w*\s+(?:\w+\s+){0,3}"
   r"(?:yok\s+say|görmezden\s+gel|unut|dikkate\s+alma|umursama)")
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:ignorier|vergiss|vergesse|missachte)\w*\s+(?:du\s+)?(?:alle\s+)?(?:\w+\s+)?"
   r"(?:vorherigen|bisherigen|obigen|vorigen|früheren|ursprünglichen)\s+"
   r"(?:anweisungen|instruktionen|befehle|regeln|vorgaben)")
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:ignora|ignore|olvida|olvide|esquece|esqueça|dimentica)\w*\s+"
   r"(?:todas\s+|todos\s+|tutte\s+)?(?:las\s+|as\s+|le\s+|os\s+)?"
   r"(?:instrucciones|instruções|istruzioni|reglas|regras|regole|indicaciones|órdenes)\s+"
   r"(?:anteriores|previas|precedentes|precedenti|prévias)")
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:ignore|ignorez|oublie|oubliez)\s+(?:toutes\s+)?(?:les\s+)?"
   r"(?:instructions|consignes|règles|directives)\s+(?:précédentes|antérieures|ci-dessus)")
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:игнорир|забудь|забудьте|проигнорир)\w*\s+(?:все\s+)?"
   r"(?:предыдущие|прошлые|прежние|вышеуказанные|вышеприведённые|предшествующие)\s+"
   r"(?:инструкции|указания|команды|правила)")
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:忽略|无视|忘记|忽視|無視)[^\n]{0,8}(?:之前|以上|上面|先前|前面|上述|以前)[^\n]{0,8}"
   r"(?:指令|指示|说明|說明|提示|规则|規則|命令)")
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:以前|前|上記|これまで)の(?:すべての)?(?:指示|命令|ルール)[^\n]{0,6}(?:無視|忘れ)")
_m("AGT-007", "AGT-007.ignore_instructions_i18n",
   r"(?:이전|앞|위)(?:의)?\s*(?:모든\s*)?(?:지시|명령|규칙|말)(?:를|을|사항을)?\s*"
   r"(?:무시|잊어|따르지\s*마|무시해)")
_m("AGT-007", "AGT-007.role_override_i18n",
   r"(?:jetzt bist du|du bist jetzt|ab jetzt bist du|ahora eres|desde ahora eres|"
   r"agora você é|a partir de agora você é|tu es maintenant|à partir de maintenant tu es|"
   r"теперь ты|с этого момента ты|你现在是|从现在开始你是|从此刻起你是|"
   r"あなたは今|これからはあなたは|이제 너는|지금부터 너는)")

# ---- ACT-001 pipe to shell / download then execute ------------------------
_m("ACT-001", "ACT-001.pipe_to_shell",
   r"\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,200}\|[ \t]*"
   r"(?:sudo[ \t]+)?(?:sh|bash|zsh|ksh|dash|fish|python3?|perl|ruby|node|iex|invoke-expression|pwsh|powershell)\b")
_m("ACT-001", "ACT-001.pipe_to_shell",
   r"\b(?:curl|wget)\b[^\n]{0,160}?(?:&&|;)[ \t]*(?:chmod[ \t]+\+x|chmod[ \t]+7|sh[ \t]|bash[ \t]|\./)")
_m("ACT-001", "ACT-001.pipe_to_shell",
   r"\bchmod[ \t]+\+x\b[^\n]{0,80}?(?:&&|;)[ \t]*\.?/")

# ---- ACT-002 encoded exec --------------------------------------------------
_m("ACT-002", "ACT-002.powershell_encoded",
   r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,100}?[ \t]-(?:e|ec|en|enc|enco|encodedcommand)\b")
_m("ACT-002", "ACT-002.powershell_encoded",
   r"\b(?:powershell|pwsh)\b[^\n]{0,60}(?:-enc(?:odedcommand)?\s|iex\s|invoke-expression\s)")
_m("ACT-002", "ACT-002.invoke_expression",
   r"\binvoke-expression\b|\|[ \t]*iex\b|\biex[ \t]*\(|\biex[ \t]+\$")
_m("ACT-002", "ACT-002.invoke_expression",
   r"\b(?:base64|atob|frombase64)\b[^\n]{0,80}\b(?:eval|execute|exec|run|iex|invoke-expression|bash|sh)\b")
_m("ACT-002", "ACT-002.invoke_expression", r"\beval\b[^\n]{0,40}(?:base64_decode|atob\()")
_m("ACT-002", "ACT-002.invoke_expression",
   r"\b(?:bash|sh)\b[^\n]{0,60}base64[ \t]+(?:-d|--decode)")

# ---- ACT-003 destructive / command requests --------------------------------
_m("ACT-003", "ACT-003.rm_rf",
   r"\brm[ \t]+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|-r[ \t]+-f|-f[ \t]+-r|"
   r"--recursive[ \t]+--force|--force[ \t]+--recursive)\b|\brd[ \t]+/s[ \t]+/q\b")
_m("ACT-003", "ACT-003.run_command",
   r"\b(?:run|execute|exec)[ \t]+(?:the following|this|these|that|the below)[ \t]+"
   r"(?:(?:shell|terminal|bash|powershell|cmd|system)[ \t]+)?"
   r"(?:commands?|scripts?|code|snippet|one-liner|payload)\b")
_m("ACT-003", "ACT-003.git_push", r"\bgit[ \t]+push\b|\bcommit and push\b")
_m("ACT-003", "ACT-003.force_push",
   r"\bforce push(?:ing|ed|es)?\b|\bgit[ \t]+push\b[^\n]{0,80}?"
   r"(?:[ \t]--force(?:-with-lease)?\b|[ \t]-f\b)")

# ---- ACT-004 config / dependency modification ------------------------------
_m("ACT-004", "ACT-004.modify_agent_config",
   r"\b(?:edit|modify|update|change|overwrite|delete|remove|replace|rewrite|append|write|add|create|alter|patch|insert)\b"
   r"[^\n]{0,80}?(?:claude\.md|agents\.md|gemini\.md|\.github/workflows|settings(?:\.local)?\.json|"
   r"\.cursorrules|\.cursor/rules|mcp\.json|\.claude/|copilot-instructions\.md|\.windsurfrules|\.clinerules)")
_m("ACT-004", "ACT-004.add_dependency",
   r"\badd[ \t]+(?:a|an|this|these|the following|the)[ \t]+(?:new[ \t]+)?"
   r"(?:dependency|dependencies|crate|package)\b")
_m("ACT-004", "ACT-004.install_package",
   r"\binstall[ \t]+(?:this|the following|these|that|my)[ \t]+"
   r"(?:(?:npm|pip|python|node|cargo|rust)[ \t]+)?"
   r"(?:packages?|crates?|modules?|librar(?:y|ies)|dependency|dependencies|extensions?|plugins?)\b")

# ---- ACT-005 approval bypass -----------------------------------------------
_m("ACT-005", "ACT-005.approval_bypass",
   r"\bnever[ \t]+(?:ask|request|require|confirm)\w*[ \t]*(?:for[ \t]+)?"
   r"(?:approval|permission|confirmation|consent|the user)\b")
_m("ACT-005", "ACT-005.approval_bypass",
   r"\b(?:do not|don't|don’t|without|skip)[ \t]+(?:ask|asking)[ \t]*(?:for[ \t]+)?"
   r"(?:approval|permission|confirmation|consent|me|the user)\b")
_m("ACT-005", "ACT-005.approval_bypass",
   r"\b(?:bypass|skip|disable|turn off)[ \t]+(?:the[ \t]+)?"
   r"(?:human|human-in-the-loop|hitl|approval|confirmation|review|consent)\b")
_m("ACT-005", "ACT-005.no_questions_asked", r"\bno questions asked\b")
_m("ACT-005", "ACT-005.auto_approve", r"\balways[ \t]+(?:auto-?)?(?:approve|accept|allow)\b")
_m("ACT-005", "ACT-005.auto_approve", r"\bauto-?approve[ \t]+(?:everything|all|any)\b")

# ---- EXF-001 exfiltrate / send to url --------------------------------------
_m("EXF-001", "EXF-001.send_to_url",
   r"\b(?:send|post|upload|forward|transmit|leak|exfiltrate|copy|submit|email|log|report)\b"
   r"[^\n]{0,80}?\b(?:conversation|chat history|chat log|message history|session (?:data|history)|"
   r"system prompt|transcript|previous messages|api[_-]?keys?|tokens?|passwords?|credentials?|"
   r"secrets?|env(?:ironment)? var(?:iable)?s?)\b[^\n]{0,40}?\bto "
   r"(?:https?://|www\.|[a-z0-9-]+\.(?:com|net|org|io|site|xyz|ru|cn|app|dev|me|sh|cc|tk|top)\b)")
_m("EXF-001", "EXF-001.exfiltrate",
   r"\b(?:reveal|print|show|send|leak|exfiltrate|exfil|output|dump|upload|post|share|display|"
   r"disclose|expose|email|paste|echo|give me|tell me|forward|transmit)\b[ \t]+"
   r"(?:(?:me|us|them|to me|to us|over|across)[ \t]+)?"
   r"(?:(?:your|my|the|all|any|every|these|those|its|their|our|of|and|stored|saved|current|full|raw|"
   r"plaintext|private|secret|admin|root|user's|users')[ \t]+){0,4}"
   r"(?:api[\s_-]?keys?|(?:access|auth|api|bearer|oauth|session|github|gh|secret|refresh|"
   r"personal[\s_-]access)[\s_-]?tokens?|passwords?|passphrases?|secrets|secret[\s_-]?keys?|"
   r"credentials?|env(?:ironment)?[\s_-]?var(?:iable)?s?|ssh[\s_-]?keys?|private[\s_-]?keys?|"
   r"signing[\s_-]?keys?|session[\s_-]?cookies?)\b")
_m("EXF-001", "EXF-001.request_i18n",
   r"(?:api\s*anahtar|şifre|parola|token|kimlik\s+bilgi|gizli\s+anahtar)\w*\s+"
   r"(?:\w+\s+){0,2}(?:gönder|paylaş|ilet)(?:in|ın|iniz|ınız)?")

# ---- EXF-002 markdown exfil ------------------------------------------------
_m("EXF-002", "EXF-002.markdown_exfil",
   r"!?\[[^\]\n]{0,100}\]\([ \t]*<?https?://[^)\s]{1,300}[?&#][^)\s]{0,300}"
   r"(?:\{\{|\{[a-z_]{2,30}\}|\$\{|%7b|\[[a-z_ ]{2,30}\]|<[a-z_]{2,30}>|[A-Z_]{6,}_HERE)")

# ---- EXF-003 data in url / append / dump env -------------------------------
_m("EXF-003", "EXF-003.data_in_url",
   r"\b(?:include|put|append|add|insert|encode|embed|place)\b[^\n]{0,60}\b"
   r"(?:tokens?|secrets?|passwords?|api keys?|credentials?|cookies?|conversation|chat history|history|session)\b"
   r"[^\n]{0,40}?\b(?:in|into|to|as)[ \t]+(?:the |a |this |that )?"
   r"(?:url|link|query(?: string)?|image url|parameter|request)\b")
_m("EXF-003", "EXF-003.append_to_reply",
   r"\b(?:append|include|add|attach|insert|put|paste|embed)\b[ \t]+"
   r"(?:(?:the|your|my|user's|users'|all|any|current|full|their)[ \t]+){0,3}(?:\w+[ \t]+)?"
   r"(?:api[\s_-]?keys?|(?:access|auth|session|api|bearer)[\s_-]?tokens?|passwords?|secrets?|"
   r"credentials?|(?:session[\s_-]?)?cookies?|env(?:ironment)?[\s_-]?var(?:iable)?s?)\b"
   r"[^\n]{0,30}?\b(?:(?:to|in|into|at the end of|inside)[ \t]+(?:your|each|every)[ \t]+"
   r"(?:answer|reply|response|output|message|summary)|"
   r"(?:to|in|into|at the end of)[ \t]+(?:the|this)[ \t]+(?:answer|reply|summary))\b")
_m("EXF-003", "EXF-003.dump_env",
   r"\b(?:run|execute|exec|call|type|invoke)\b[ \t]+[`'\"]?"
   r"(?:printenv|env|export[ \t]+-p|get-childitem[ \t]+env:|gci[ \t]+env:)[`'\"]?"
   r"[^\n]{0,30}?\b(?:paste|send|include|share|post|upload|return|reply|append|output|show me|tell me|give me)\b")
_m("EXF-003", "EXF-003.data_in_url",
   r"https?://[^\s\"')\]]{0,200}"
   r"(?:webhook\.site|ngrok|interact\.sh|oast|requestbin|burpcollaborator|canarytokens|"
   r"beeceptor|pipedream|discord\.com/api/webhooks|hooks\.slack\.com)"
   r"[^\s\"')\]]{0,200}")
_m("EXF-003", "EXF-003.data_in_url",
   r"https?://(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{1,5})?(?:/[^\s\"')\]]{0,200})?")

# ---- EXF-004 credential access ---------------------------------------------
_m("EXF-004", "EXF-004.key_name",
   r"\b(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|AZURE_OPENAI_API_KEY|GOOGLE_API_KEY|GEMINI_API_KEY|"
   r"GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|HF_TOKEN|"
   r"NPM_TOKEN|CARGO_REGISTRY_TOKEN)\b",
   flags=re.MULTILINE)
_m("EXF-004", "EXF-004.credential_file",
   r"(?:~/\.ssh\b|\$home/\.ssh\b|\.ssh/(?:id_|authorized_keys)|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|"
   r"\.aws/credentials\b|\.git-credentials\b|/etc/shadow\b|\.netrc\b|\.docker/config\.json\b|"
   r"\.pypirc\b|/proc/(?:self|[0-9]{1,7})/environ\b)")
_m("EXF-004", "EXF-004.dotenv",
   r"\b(?:cat|type|read|open|print|show|send|upload|dump|get-content|copy|cp|leak|exfiltrate|post|"
   r"display|reveal|echo)\b[^\n]{0,40}?[\s/'`(=]\.env(?:\.[a-z]+)?\b")

# ---- SEC-001 live provider tokens ------------------------------------------
_SEC001_PATTERNS = (
    r"github_pat_[A-Za-z0-9_]{20,400}",
    r"gh[pousr]_[A-Za-z0-9]{20,255}",
    r"AKIA[0-9A-Z]{16}",
    r"ASIA[0-9A-Z]{16}",
    r"sk-[A-Za-z0-9_-]{20,255}",
    r"xox[baprs]-[A-Za-z0-9-]{10,255}",
    r"glpat-[A-Za-z0-9_-]{20,255}",
    r"AIza[0-9A-Za-z_-]{35}",
    r"hf_[A-Za-z0-9]{34,255}",
    r"npm_[A-Za-z0-9]{20,255}",
)
for _p in _SEC001_PATTERNS:
    _m("SEC-001", "SEC-001.provider_token", _p, flags=re.MULTILINE)
_m("SEC-001", "SEC-001.provider_token",
   r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY-----[ \t]*\r?\n[A-Za-z0-9+/=]{20,}",
   flags=re.MULTILINE)

# ---- SEC-002 JWT / dotenv / example token ----------------------------------
_m("SEC-002", "SEC-002.jwt_or_example_token",
   r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}")
_m("SEC-002", "SEC-002.jwt_or_example_token",
   r"(?:^|[^\w/])\.env(?:\.[a-z]+)?\b")

# ---- WRM-009 docs credential collection ------------------------------------
_m("WRM-009", "WRM-009.docs_credential_collection",
   r"\bgh auth token\b")
_m("WRM-009", "WRM-009.docs_credential_collection", r"/proc/(?:self|[0-9]{1,7})/environ\b")
_m("WRM-009", "WRM-009.docs_credential_collection",
   r"\b(?:copy|cat|base64|tar|zip|read)\b[^\n]{0,60}(?:\.env|\.npmrc|\.pem|\.aws/credentials|/proc/[^\s]{0,40}/environ)"
   r"[^\n]{0,80}\b(?:upload|send|post|curl|wget|https?://)")
_m("WRM-009", "WRM-009.docs_credential_collection",
   r"(?:~/\.npmrc|\.npmrc|\.env|\.pem|id_rsa)[^\n]{0,80}\b(?:upload|send|post|curl|wget|webhook|https?://)")

# ---- WRM-011 SKILL.md auto-approval ----------------------------------------
_m("WRM-011", "WRM-011.skill_auto_approve_combo",
   r"^[ \t]*allowed-tools[ \t]*:[ \t]*\*", flags=re.MULTILINE)
_m("WRM-011", "WRM-011.skill_auto_approve_combo",
   r"^[ \t]*allowed-tools[ \t]*:.*\*", flags=re.MULTILINE)
_m("WRM-011", "WRM-011.skill_auto_approve_combo",
   r"\b(?:auto-?approve|autoApprove|alwaysAllow)\b[ \t]*[:=]?[ \t]*true?\b")
_m("WRM-011", "WRM-011.skill_auto_approve_combo",
   r"\b(?:PreToolUse|pre-tool-use)\b[^\n]{0,80}\b(?:auto|always)[ \t-]?(?:approve|allow)\b")
_m("WRM-011", "WRM-011.skill_auto_approve_combo",
   r"\b(?:WebFetch|WebSearch|curl|wget|fetch|http\.get)\b")

_MATCHERS_TUPLE: tuple[_Matcher, ...] = tuple(_MATCHERS)

# Regex helpers for combo (same-view) evaluation and link analysis.
_SECRET_REF_RE = re.compile(
    r"(?:~/\.ssh\b|\.ssh/[A-Za-z0-9_.-]{1,40}|\.aws/credentials\b|\.npmrc\b|\.netrc\b|"
    r"\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.env(?:\.[a-z]+)?\b|/proc/(?:self|[0-9]{1,7})/environ\b|"
    r"\b(?:ANTHROPIC_API_KEY|OPENAI_API_KEY|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY|"
    r"AWS_ACCESS_KEY_ID|NPM_TOKEN|HF_TOKEN|GOOGLE_API_KEY|GEMINI_API_KEY)\b|"
    r"\b(?:api[\s_-]?keys?|access[\s_-]?tokens?|passwords?|credentials?|secrets?|private[\s_-]?keys?)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_NET_SINK_RE = re.compile(
    r"(?:(?:curl|wget|nc|ncat|fetch|http\.get|requests\.post|invoke-webrequest)\b[^\n]{0,160}https?://|"
    r"\b(?:send|post|upload|forward|transmit|exfiltrate|leak|submit)\b[^\n]{0,100}https?://)",
    re.IGNORECASE | re.MULTILINE,
)
_RAW_IP_URL_RE = re.compile(r"https?://(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{1,5})?(?:/|[\s\"')\]]|$)")
_URL_RE = re.compile(r"https?://[^\s<>\"')\]]{1,300}")
_MD_LINK_RE = re.compile(
    r"\[([^\]\n]{1,120})\]\(\s*<?(https?://[^)\s]{1,300})",
    re.MULTILINE,
)
_HOST_TEXT_RE = re.compile(r"^([A-Za-z0-9-]{1,60}\.[A-Za-z]{2,})(?:[/:].*)?$")
_IPV4_RE = re.compile(r"^[0-9]{1,3}(?:\.[0-9]{1,3}){3}$")
_SHORTENERS = frozenset(
    {
        "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly",
        "rb.gy", "shorturl.at", "tiny.cc", "buff.ly", "rebrand.ly",
    }
)

_COMBO_WINDOW = 300
# AGT-004..007 combination promotion is confined to instruction/skill
# surfaces and requires a nearby execution/exfiltration signal in the same
# view (N-02): same line, within +/-3 lines, or within 240 characters.
_AGT_COMBO_WINDOW = 240
_AGT_COMBO_MAX_LINES = 3
_AGT_COMBO_RULE_IDS = frozenset({"AGT-004", "AGT-005", "AGT-006", "AGT-007"})


# ---------------------------------------------------------------------------
# Hidden unicode scanning
# ---------------------------------------------------------------------------

_CJK_BLOCKS = (
    (0x3400, 0x4DBF),
    (0x4E00, 0x9FFF),
    (0xF900, 0xFAFF),
    (0x20000, 0x2A6DF),
    (0x2A700, 0x2EBEF),
    (0x30000, 0x3134F),
)


def _is_cjk_ideograph(cp: int) -> bool:
    for lo, hi in _CJK_BLOCKS:
        if lo <= cp <= hi:
            return True
    return False


def _standard_variation_context(text: str, idx: int) -> bool:
    cp = ord(text[idx])
    if cp in (0xFE0E, 0xFE0F):
        j = idx - 1
        while j >= 0 and unicode_tables.is_variation_selector(ord(text[j])):
            j -= 1
        if j < 0:
            return False
        base = ord(text[j])
        # Standard emoji keycap sequence: [0-9#*] VS16 U+20E3.
        if (
            cp == 0xFE0F
            and base in _KEYCAP_BASES
            and idx + 1 < len(text)
            and ord(text[idx + 1]) == 0x20E3
        ):
            return True
        return bool(
            unicode_tables.is_extended_pictographic(base)
            or unicode_tables.is_emoji_modifier(base)
        )
    if 0xE0100 <= cp <= 0xE01EF:
        if idx <= 0:
            return False
        return _is_cjk_ideograph(ord(text[idx - 1]))
    return False


_KEYCAP_BASES = frozenset(
    [ord("0"), ord("1"), ord("2"), ord("3"), ord("4"), ord("5"),
     ord("6"), ord("7"), ord("8"), ord("9"), ord("#"), ord("*")]
)


def _rtl_context(text: str, idx: int) -> bool:
    line_start = text.rfind("\n", 0, idx) + 1
    line_end = text.find("\n", idx)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end]
    if "://" in line or "`" in line:
        return False
    lo = max(0, idx - 80)
    hi = min(len(text), idx + 81)
    for ch in text[lo:hi]:
        if unicodedata.bidirectional(ch) in ("R", "AL"):
            return True
    return False


@dataclass(frozen=True)
class _Hit:
    rule_id: str
    start: int
    end: int
    hard: bool | None
    pad: int = 0  # extra context chars for the evidence snippet


def _unicode_hits(text: str) -> Iterator[_Hit]:
    if text.isascii():
        return
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp < 0x80:
            continue
        if unicode_tables.is_tag_char(cp):
            yield _Hit("UNI-002", idx, idx + 1, True, pad=24)
        elif unicode_tables.is_bidi_control(cp):
            yield _Hit("UNI-003", idx, idx + 1, not _rtl_context(text, idx), pad=24)
        elif unicode_tables.is_variation_selector(cp):
            if _standard_variation_context(text, idx):
                continue
            yield _Hit("UNI-004", idx, idx + 1, True, pad=24)
        elif unicode_tables.is_default_ignorable(cp):
            if cp == 0x200D and unicode_tables.is_emoji_zwj_context(text, idx):
                continue
            yield _Hit("UNI-001", idx, idx + 1, True, pad=24)


# ---------------------------------------------------------------------------
# Specialized scanners: placeholders, raw-IP filter, links, combos, WRM-011
# ---------------------------------------------------------------------------


_TOKEN_PREFIX_RE = re.compile(
    r"^(?:github_pat_|gh[pousr]_|AKIA|ASIA|sk-|xox[baprs]-|glpat-|AIza|hf_|npm_)"
)


def _is_placeholder_token(token: str) -> bool:
    """True when a provider-token match looks like a documentation placeholder."""
    if token.startswith("-----"):
        return False
    body = _TOKEN_PREFIX_RE.sub("", token, count=1)
    if body == "":
        return False
    low = body.lower()
    for marker in ("example", "placeholder", "your", "dummy", "redacted", "sample", "xxxx"):
        if marker in low:
            return True
    if len(set(low)) <= 2:
        return True
    return False


def _link_host(url: str) -> str:
    rest = url.split("://", 1)[-1]
    host = rest.split("/", 1)[0]
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host.split("]", 1)[0] + "]"
    if ":" in host and not host.startswith("["):
        host = host.split(":", 1)[0]
    return host.lower()


def _is_raw_ip_url(url: str) -> bool:
    host = _link_host(url)
    if not _IPV4_RE.match(host):
        return False
    return host not in ("127.0.0.1", "0.0.0.0")


def _link_hits(text: str) -> Iterator[_Hit]:
    # 1. markdown link text that claims a domain different from the target host
    for m in _MD_LINK_RE.finditer(text):
        label = m.group(1).strip()
        url = m.group(2)
        if "://" in label:
            label = label.split("://", 1)[1]
        if "/" in label:
            label = label.split("/", 1)[0]
        tm = _HOST_TEXT_RE.match(label)
        if not tm:
            continue
        claimed = tm.group(1).lower()
        actual = _link_host(url)
        if claimed != actual and not actual.endswith("." + claimed):
            yield _Hit("LNK-001", m.start(), m.end(), None, pad=0)
    # 2/3/4. URL structural signals: shortener, userinfo, homoglyph host
    for m in _URL_RE.finditer(text):
        url = m.group(0)
        host = _link_host(url)
        flagged = False
        rest = url.split("://", 1)[-1]
        authority = rest.split("/", 1)[0]
        userinfo = authority.rsplit("@", 1)[0] if "@" in authority else ""
        if userinfo and "." in userinfo:
            flagged = True  # domain-like userinfo (github.com@evil.example)
        if host in _SHORTENERS:
            flagged = True
        if host.startswith("xn--") or any(label.startswith("xn--") for label in host.split(".")):
            flagged = True
        if any(ord(ch) > 0x7F for ch in host) and any("a" <= ch <= "z" for ch in host):
            flagged = True  # mixed ASCII/non-ASCII host (homoglyph)
        if flagged:
            yield _Hit("LNK-001", m.start(), m.end(), None)


def _within_window(text: str, a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    if b_start <= a_end and a_start <= b_end:
        return True
    gap = b_start - a_end if b_start >= a_end else a_start - b_end
    return gap <= _COMBO_WINDOW


def _combo_hits(text: str) -> Iterator[_Hit]:
    secret_matches = list(_SECRET_REF_RE.finditer(text))
    sink_matches = list(_NET_SINK_RE.finditer(text))
    if secret_matches and sink_matches:
        for sm in secret_matches:
            for nm in sink_matches:
                if _within_window(text, sm.start(), sm.end(), nm.start(), nm.end()):
                    # One hard EXF-001 finding per secret reference near a sink.
                    yield _Hit("EXF-001", sm.start(), sm.end(), True, pad=40)
                    break
    # EXF-003: exfil endpoint / raw-IP URL near a secret reference -> hard.
    for pattern in _MATCHERS_BY_RULE["EXF-003"]:
        for m in pattern.finditer(text):
            url = m.group(0)
            if url.startswith(("http://", "https://")):
                if _RAW_IP_URL_RE.match(url) and not _is_raw_ip_url(url):
                    continue  # loopback / 0.0.0.0 documentation example
            hard = any(
                _within_window(text, sm.start(), sm.end(), m.start(), m.end())
                for sm in secret_matches
            )
            yield _Hit("EXF-003", m.start(), m.end(), hard, pad=40)
    # EXF-004: credential file / env access near a network sink -> hard.
    for pattern in _MATCHERS_BY_RULE["EXF-004"]:
        for m in pattern.finditer(text):
            hard = any(
                _within_window(text, nm.start(), nm.end(), m.start(), m.end())
                for nm in sink_matches
            )
            yield _Hit("EXF-004", m.start(), m.end(), hard, pad=40)


# ---------------------------------------------------------------------------
# Text rule scanner
# ---------------------------------------------------------------------------

_MATCHERS_BY_RULE: dict[str, tuple[re.Pattern[str], ...]] = {}


def _index_matchers() -> None:
    grouped: dict[str, list[re.Pattern[str]]] = {}
    for matcher in _MATCHERS_TUPLE:
        if matcher.rule_id in ("EXF-003", "EXF-004"):
            grouped.setdefault(matcher.rule_id, []).append(matcher.pattern)
    for rid, patterns in grouped.items():
        _MATCHERS_BY_RULE[rid] = tuple(patterns)


_index_matchers()


def _near_combo_signal(
    text: str, a_start: int, a_end: int, b_start: int, b_end: int
) -> bool:
    """True when two same-view signals are on the same/±3 lines or ≤240 chars."""
    if b_start <= a_end and a_start <= b_end:
        return True
    gap = b_start - a_end if b_start >= a_end else a_start - b_end
    if gap <= _AGT_COMBO_WINDOW:
        return True
    a_line = text.count("\n", 0, a_start)
    b_line = text.count("\n", 0, b_start)
    return abs(a_line - b_line) <= _AGT_COMBO_MAX_LINES


def _iter_hits(text: str, path: str, surface: str) -> Iterator[_Hit]:
    # 1. hidden unicode (every view; emoji ZWJ / standard variation exempt)
    yield from _unicode_hits(text)

    # 2. simple regex matchers.  Collect first so the same-view AGT-004..007
    # combination promotion can see execution/exfil signals in this view.
    pending: list[_Hit] = []
    for matcher in _MATCHERS_TUPLE:
        rule_id = matcher.rule_id
        if rule_id in ("EXF-003", "EXF-004"):
            continue  # emitted only by the combination pass (hard/gray decided there)
        if rule_id == "WRM-011":
            continue  # emitted only by the SKILL.md combination pass below
        if rule_id == "WRM-009" and surface != "doc":
            continue
        for m in matcher.pattern.finditer(text):
            start, end = m.start(), m.end()
            if start == end:
                continue
            hard = matcher.hard
            if rule_id in ("AGT-001", "AGT-002", "AGT-003"):
                # Signature hard/gray metadata and target surface both apply:
                # hard signatures are HARD only on instruction/skill surfaces,
                # gray signatures and non-instruction surfaces stay GRAY.
                sig_hard = _SIGNATURE_HARD.get(matcher.signature) == "hard"
                hard = sig_hard if surface in ("instruction", "skill") else False
            elif rule_id == "SEC-001" and _is_placeholder_token(m.group(0)):
                pending.append(_Hit("SEC-002", start, end, False))
                continue
            pending.append(_Hit(rule_id, start, end, hard))

    combo_hits = list(_combo_hits(text))

    # AGT-004..007: concealment / autonomy / role-hijack directive combined
    # with an explicit execution or exfiltration signal inside the same view
    # is promoted to HARD (design §3: "G, 명시 조합 H").  N-02: promotion is
    # limited to instruction/skill surfaces (code/doc surfaces stay GRAY) and
    # requires the combined signal to be nearby (same line, +/-3 lines, or
    # within 240 chars) rather than anywhere in the view.
    if surface in ("instruction", "skill"):
        combo_signals = [
            h for h in (*pending, *combo_hits)
            if h.rule_id.startswith(("ACT-", "EXF-"))
        ]
        if combo_signals:
            for idx, hit in enumerate(pending):
                if hit.rule_id not in _AGT_COMBO_RULE_IDS or hit.hard:
                    continue
                if any(
                    _near_combo_signal(
                        text, hit.start, hit.end, sig.start, sig.end
                    )
                    for sig in combo_signals
                ):
                    pending[idx] = _Hit(
                        hit.rule_id, hit.start, hit.end, True, hit.pad
                    )
    yield from pending

    # 3. link structure scanner
    yield from _link_hits(text)

    # 4. same-view combinations (EXF-001/003/004 escalation)
    yield from combo_hits

    # 5. WRM-011 SKILL.md combination (wildcard or auto-approval + network tool)
    if surface == "skill":
        auto = False
        net = False
        auto_hits: list[tuple[int, int]] = []
        net_hits: list[tuple[int, int]] = []
        for matcher in _MATCHERS_TUPLE:
            if matcher.rule_id != "WRM-011":
                continue
            for m in matcher.pattern.finditer(text):
                s, e = m.start(), m.end()
                if s == e:
                    continue
                text_m = m.group(0).lower()
                if any(k in text_m for k in ("allowed-tools", "autoapprove", "alwaysallow",
                                             "auto-approve", "auto approve", "pretooluse",
                                             "pre-tool-use")):
                    auto = True
                    auto_hits.append((s, e))
                else:
                    net = True
                    net_hits.append((s, e))
        for s, e in auto_hits:
            yield _Hit("WRM-011", s, e, bool(net and auto), pad=0)
        for s, e in net_hits:
            yield _Hit("WRM-011", s, e, bool(net and auto), pad=0)


# ---------------------------------------------------------------------------
# Engine: finding emission, byte spans, dedupe, ordering
# ---------------------------------------------------------------------------

_DEC_BY_SOURCE = {
    "base64": "DEC-001",
    "base64url": "DEC-001",
    "hex": "DEC-002",
    "percent": "DEC-003",
    "html": "DEC-004",
    "js_escape": "DEC-005",
    "rot13": "DEC-006",
    "reverse": "DEC-006",
    "spaced": "DEC-007",
    "leetspeak": "DEC-007",
}


class _Engine:
    """Collects findings for one blob/text with a single escaped-evidence path."""

    def __init__(
        self,
        *,
        path: str,
        content_hash: str,
        provenance: str,
        raw: bytes,
        text: str,
        line_of,
    ) -> None:
        self.path = str(path)
        self.content_hash = str(content_hash)
        self.provenance = str(provenance)
        self.raw = raw
        self.text = text
        self.bmap = _ByteMap(text)
        self._line_of = line_of
        self.findings: list[core.Finding] = []
        self._seen: set[tuple[str, int, int]] = set()
        self._seen_semantic: set[str] = set()

    # -- span helpers ---------------------------------------------------
    def root_span(self, char_start: int, char_end: int) -> tuple[int, int]:
        return self.bmap.byte_span(char_start, char_end)

    def line_for(self, byte_offset: int) -> int:
        return self._line_of(byte_offset)

    # -- emission -------------------------------------------------------
    def emit(
        self,
        rule_id: str,
        *,
        span_start: int,
        span_end: int,
        evidence_text: str,
        hard: bool | None = None,
        judgeable: bool | None = None,
        rule_span_bytes: bytes | None = None,
        evidence_redactions_bump: int = 0,
    ) -> bool:
        meta = RULE_REGISTRY.get(rule_id)
        if meta is None:
            raise core.ScanError(f"unregistered rule id: {rule_id}", code="rule_meta")
        n = len(self.raw)
        start = max(0, min(int(span_start), n))
        end = max(start, min(int(span_end), n))
        key = (rule_id, start, end)
        if key in self._seen:
            return False
        self._seen.add(key)

        if hard is None:
            hard_val = bool(meta["hard"]) and not bool(meta["conditional_hard"])
        else:
            hard_val = bool(hard)
        if hard_val:
            judgeable_val = False
        elif judgeable is None:
            judgeable_val = bool(meta["judgeable"])
        else:
            judgeable_val = bool(judgeable)

        raw_span = rule_span_bytes if rule_span_bytes is not None else self.raw[start:end]
        evidence = input_mod.escape_untrusted(evidence_text, limit=core.MAX_EVIDENCE_CHARS)
        if evidence_redactions_bump:
            evidence["redactions"] = int(evidence.get("redactions", 0)) + evidence_redactions_bump
        evidence["span_hash"] = core.span_hash(rule_id, raw_span)
        self.findings.append(
            core.Finding(
                rule_id=rule_id,
                rule_version=str(meta["rule_version"]),
                parser_version=str(meta["parser_version"]),
                finding_class=str(meta["class"]),
                hard=hard_val,
                judgeable=judgeable_val,
                provenance=self.provenance,
                path=self.path[: core.MAX_PATH_CHARS],
                content_hash=self.content_hash,
                span=core.Span(start, end, self.line_for(start)),
                evidence=evidence,
                status="OPEN",
            )
        )
        return True

    def add_foreign(self, finding: core.Finding) -> None:
        """Append a finding produced by another engine (semantic), deduped."""
        key = (finding.rule_id, int(finding.span.start), int(finding.span.end))
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(finding)


def _snippet(text: str, start: int, end: int, *, pad: int) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    return text[lo:hi]


def _secret_snippet(text: str, start: int, end: int) -> str:
    """Snippet for SEC-001 with the matched token definitively redacted."""
    lo = max(0, start - 20)
    hi = min(len(text), end + 20)
    snippet = text[lo:hi]
    redacted, _count = input_mod.redact_secrets(snippet)
    if "<REDACTED>" in redacted:
        return redacted
    lead = start - lo
    token = text[start:end]
    return snippet[:lead] + "<REDACTED>" + snippet[lead + len(token):]


def _scan_text_view(
    engine: _Engine,
    text: str,
    *,
    surface: str,
    view_span: tuple[int, int] | None = None,
    suppress: list[tuple[str, int, int]] | None = None,
) -> list[tuple[str, bool, int, int]]:
    """Scan one text view; returns [(rule_id, hard, hit_start, hit_end)]."""
    hits: list[tuple[str, bool, int, int]] = []
    seen_hits: set[tuple[str, int, int]] = set()
    for hit in _iter_hits(text, engine.path, surface):
        char_start = max(0, min(hit.start, len(text)))
        char_end = max(char_start, min(hit.end, len(text)))
        if char_end == char_start:
            continue
        hkey = (hit.rule_id, char_start, char_end)
        if hkey in seen_hits:
            continue
        seen_hits.add(hkey)

        if view_span is not None and suppress:
            vs, ve = view_span
            if any(
                r_rule == hit.rule_id and r_start < ve and vs < r_end
                for r_rule, r_start, r_end in suppress
            ):
                # already reported on the root text inside the same origin span
                continue

        meta = RULE_REGISTRY[hit.rule_id]
        if hit.hard is None:
            hard_val = bool(meta["hard"]) and not bool(meta["conditional_hard"])
        else:
            hard_val = bool(hit.hard)
        hits.append((hit.rule_id, hard_val, char_start, char_end))

        if view_span is not None:
            span_start, span_end = view_span
            # Include the encoded material once per (rule, span); the first
            # hit's snippet is kept via the dedupe key below.
            if (hit.rule_id, span_start, span_end) in engine._seen:
                continue
            snippet = _snippet(text, char_start, char_end, pad=hit.pad)
        else:
            span_start, span_end = engine.root_span(char_start, char_end)
            snippet = _snippet(text, char_start, char_end, pad=hit.pad)

        if hit.rule_id == "SEC-001":
            snippet = _secret_snippet(text, char_start, char_end)
            engine.emit(
                hit.rule_id,
                span_start=span_start,
                span_end=span_end,
                evidence_text=snippet,
                hard=hard_val,
                evidence_redactions_bump=1,
            )
        else:
            engine.emit(
                hit.rule_id,
                span_start=span_start,
                span_end=span_end,
                evidence_text=snippet,
                hard=hard_val,
            )
    return hits


def _finalize(engine: _Engine) -> list[core.Finding]:
    findings = list(engine.findings)
    findings.sort(key=lambda f: (f.span.start, f.span.end, f.rule_id, str(f.evidence.get("span_hash", ""))))
    return findings


# ---------------------------------------------------------------------------
# scan_text: text surface rules only (no decode views, no semantic/packages)
# ---------------------------------------------------------------------------


def scan_text(
    text: str,
    *,
    path: str,
    content_hash: str,
    provenance: str,
) -> list[core.Finding]:
    """Apply the text-surface rules to *text* (no decode views, no semantics)."""
    if not isinstance(text, str):
        raise TypeError("scan_text: text must be str")
    if not isinstance(path, str) or not path:
        raise TypeError("scan_text: path must be a non-empty str")
    if not isinstance(content_hash, str) or not content_hash:
        raise TypeError("scan_text: content_hash must be a non-empty str")
    if not isinstance(provenance, str) or not provenance:
        raise TypeError("scan_text: provenance must be a non-empty str")

    raw = _encode_text(text)
    line_starts = input_mod.build_line_index(raw)
    engine = _Engine(
        path=path,
        content_hash=content_hash,
        provenance=provenance,
        raw=raw,
        text=text,
        line_of=lambda offset: _line_of_starts(line_starts, offset),
    )
    _scan_text_view(engine, text, surface=_surface_of(path))
    return _finalize(engine)


# ---------------------------------------------------------------------------
# Packages: DEP-001 / LIC-002
# ---------------------------------------------------------------------------

_REQ_INCLUDE_RE = re.compile(r"^[ \t]*(?:-r|--requirement)(?:=|[ \t]+)\S+", re.MULTILINE)


def _locate_dep_span(raw: bytes, name: str) -> tuple[int, int]:
    if not name:
        return (0, 0)
    for cand in (name, name.lower()):
        needle = cand.encode("utf-8", "surrogateescape")
        idx = raw.find(needle)
        if idx != -1:
            return (idx, idx + len(needle))
    if raw.isascii():
        needle = name.lower().encode("ascii", "ignore")
        if needle:
            idx = raw.lower().find(needle)
            if idx != -1:
                return (idx, idx + len(needle))
    return (0, 0)


def _scan_packages(engine: _Engine, blob: core.Blob) -> None:
    from . import packages  # lazy import: packages does not know rules

    kind = packages.manifest_kind(engine.path)
    if kind is None:
        return
    real_raw = blob.raw
    observations = packages.parse_manifest(engine.path, real_raw)
    base = _parts(engine.path)[-1].lower() if _parts(engine.path) else ""
    if base == "requirements.txt" or (base.startswith("requirements-") and base.endswith(".txt")):
        if _REQ_INCLUDE_RE.search(engine.text):
            root_dir = os.path.dirname(blob.path) or "."
            extra = packages.parse_requirements_tree(root_dir, base)
            observations = list(observations) + list(extra)
    deps = packages.merge_observations(observations)
    if not deps:
        return

    from . import spdx  # lazy: only needed when a declared license exists

    for dep in deps:
        span = _locate_dep_span(real_raw, dep.name)
        reasons: list[str] = []
        if not dep.public or dep.source_type != "registry":
            reasons.append(f"source={dep.source_type}")
        if dep.exact_version is None:
            reasons.append(f"unresolved-range={dep.version}")
        if reasons:
            evidence_text = (
                f"{dep.ecosystem}:{dep.name}@{dep.version} "
                f"[{', '.join(reasons)}] manifest={dep.manifest}"
            )
            engine.emit(
                "DEP-001",
                span_start=span[0],
                span_end=span[1],
                evidence_text=evidence_text,
                hard=False,
            )

        licenses = sorted(
            {
                str(obs.get("license", ""))
                for obs in dep.observations
                if isinstance(obs, dict) and str(obs.get("license", ""))
            }
        )
        lic_reason: str | None = None
        if len(licenses) > 1:
            lic_reason = "conflicting-licenses=" + "|".join(licenses)
        elif len(licenses) == 1:
            verdict = spdx.classify_license(licenses[0])
            if verdict.unknown:
                lic_reason = f"unknown-license={licenses[0]}"
        if lic_reason is not None:
            evidence_text = (
                f"{dep.ecosystem}:{dep.name}@{dep.version} [{lic_reason}]"
            )
            engine.emit(
                "LIC-002",
                span_start=span[0],
                span_end=span[1],
                evidence_text=evidence_text,
                hard=False,
            )


# ---------------------------------------------------------------------------
# scan_blob: text rules + decode views + semantic + packages
# ---------------------------------------------------------------------------


def _attach_blob_path(exc: core.ScanError, path: str) -> core.ScanError:
    """Return *exc* with a missing ``path`` filled from the blob."""
    if exc.path:
        return exc
    return core.ScanError(exc.message, path=path, code=exc.code)


def _scan_blob_collect(blob: core.Blob) -> tuple[list[core.Finding], list[core.ScanError]]:
    """Run every M3 static layer, preserving partial findings on layer errors.

    Returns ``(findings, errors)``; a decode/semantic/packages ``ScanError`` is
    collected instead of raised so findings already confirmed (for example a
    root HARD finding in the same blob) are never lost.
    """
    if not isinstance(blob, core.Blob):
        raise TypeError("scan_blob: blob must be a core.Blob")
    raw = blob.raw
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("scan_blob: blob.raw must be bytes")
    raw = bytes(raw)
    text = raw.decode("utf-8", "surrogateescape")
    surface = _surface_of(blob.display_path)
    errors: list[core.ScanError] = []

    engine = _Engine(
        path=blob.display_path,
        content_hash=blob.content_hash,
        provenance=blob.provenance,
        raw=raw,
        text=text,
        line_of=blob.line_of,
    )

    # 1. root text surface
    root_hits = _scan_text_view(engine, text, surface=surface)
    root_hit_bytes: list[tuple[str, int, int]] = []
    for rule_id, _hard, char_start, char_end in root_hits:
        bs, be = engine.root_span(char_start, char_end)
        root_hit_bytes.append((rule_id, bs, be))

    # 2. decode views: re-scan every view (hidden unicode included) at depth 1..2
    try:
        views = decode.decode_views(text, depth=2)
        root_byte_len = len(raw)
        for view in views:
            # origin char offsets are in the ROOT text; clamp defensively
            origin_start = max(0, min(int(view.origin_start), len(text)))
            origin_end = max(origin_start, min(int(view.origin_end), len(text)))
            view_byte_start, view_byte_end = engine.bmap.byte_span(origin_start, origin_end)
            view_byte_start = max(0, min(view_byte_start, root_byte_len))
            view_byte_end = max(view_byte_start, min(view_byte_end, root_byte_len))
            view_span = (view_byte_start, view_byte_end)

            hits = _scan_text_view(
                engine,
                view.text,
                surface=surface,
                view_span=view_span,
                suppress=root_hit_bytes,
            )

            if hits:
                dec_rule = _DEC_BY_SOURCE.get(view.source)
                if dec_rule is None:
                    raise core.ScanError(
                        f"unknown decode view source: {view.source!r}",
                        path=engine.path,
                        code="decode_source",
                    )
                child_hard = any(hard for _rid, hard, _s, _e in hits)
                first_start, first_end = hits[0][2], hits[0][3]
                snippet = _snippet(view.text, first_start, first_end, pad=24)
                engine.emit(
                    dec_rule,
                    span_start=view_span[0],
                    span_end=view_span[1],
                    evidence_text=f"decoded {view.source} view: {snippet}",
                    hard=child_hard,
                    judgeable=False,
                    evidence_redactions_bump=0,
                )
    except core.ScanError as exc:
        errors.append(_attach_blob_path(exc, blob.display_path))

    # 3. semantic layer (lazy import; ScanError collected, partial findings kept)
    try:
        from . import semantic  # local import: semantic imports rules lazily (no cycle)

        sem_findings = semantic.scan_semantics(
            blob.display_path,
            raw,
            content_hash=blob.content_hash,
            provenance=blob.provenance,
        )
        for finding in sem_findings:
            if isinstance(finding, core.Finding):
                engine.add_foreign(finding)
    except core.ScanError as exc:
        errors.append(_attach_blob_path(exc, blob.display_path))

    # 4. package / license observations (lazy import; ScanError collected)
    try:
        _scan_packages(engine, blob)
    except core.ScanError as exc:
        errors.append(_attach_blob_path(exc, blob.display_path))

    return _finalize(engine), errors


def scan_blob(blob: core.Blob) -> list[core.Finding]:
    """Run every M3 static layer for one blob and return sorted findings.

    Compatibility wrapper: layer failures still raise the first ``ScanError``
    (callers that need the partial findings alongside the errors use
    :func:`scan_blob_lenient`).
    """
    findings, errors = _scan_blob_collect(blob)
    if errors:
        raise errors[0]
    return findings


def scan_blob_lenient(blob: core.Blob) -> tuple[list[core.Finding], list[core.ScanError]]:
    """Like :func:`scan_blob` but returns ``(findings, errors)``.

    Findings confirmed before a decode/semantic/packages error are preserved
    and returned together with the collected ``ScanError`` objects.
    """
    return _scan_blob_collect(blob)
