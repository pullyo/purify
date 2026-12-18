"""Trust boundary for audit-harness (M1).

Owns verification of the trust root, strict policy/allowlist loading, the
content-hash exception matcher, the atomic cache and the install manifest.
Standard library only; depends on ``aharness.core``.

Design notes (see CONTRACT.md, trust.py section):

* Every trust artifact is checked with ``os.lstat`` before it is opened, then
  opened with ``O_NOFOLLOW`` and re-checked with ``fstat``.  Symlinks are never
  accepted.
* Policy and allowlist documents are validated strictly: every object rejects
  unknown keys, booleans are checked with ``isinstance(x, bool)`` so integers
  are never accepted where a boolean is required.
* Cache misses, corrupted cache documents and expired entries are *not*
  errors (they return ``None``); permission, ownership, mode and symlink
  problems are ``core.TrustError``.
"""
from __future__ import annotations

import copy
import datetime as _dt
import errno
import hashlib
import json
import os
import pwd
import re
import stat
import time
from pathlib import Path
from typing import Any

from . import core

TRUST_DIR_NAME = ".audit-harness"

# ---------------------------------------------------------------------------
# Built-in defaults (exact values from CONTRACT.md)
# ---------------------------------------------------------------------------
DEFAULT_POLICY: dict[str, Any] = {
    "schema_version": 1,
    "policy_version": "builtin-m1",
    "scan": {
        "max_file_bytes": 5242880,
        "max_total_bytes": 268435456,
        "max_depth": 12,
        "decode_depth": 2,
        "max_decoded_bytes": 65536,
        "max_decoded_total": 262144,
        "follow_symlinks": False,
    },
    "network": {"mode": "OFF", "require_cve": False},
    "judge": {"enabled": False, "endpoint": None, "timeout_ms": 5000},
    "gate": {
        "cvss_block_x10": 70,
        "unknown_license": "GRAY",
        "allow_hard_exceptions": False,
        "gray_without_judge": "DENY",
    },
    "audit": {
        "roots": ["~/.omh", "~/.claude", "~/.codex", "~/.hermes", "~/projects"],
        "user_dirs": ["~/Desktop", "~/Documents", "~/Downloads"],
        "user_dirs_depth": 3,
        "max_seconds": 300,
    },
}

_DEFAULT_ALLOWLIST_VERSION = "builtin-empty"

DEFAULT_ALLOWLIST: dict[str, Any] = {
    "schema_version": 1,
    "allowlist_version": _DEFAULT_ALLOWLIST_VERSION,
    "entries": [],
}

# ---------------------------------------------------------------------------
# Internal constants
# ---------------------------------------------------------------------------
_MAX_POLICY_BYTES = 1 << 20        # policy/allowlist files are small
_MAX_ALLOWLIST_BYTES = 4 << 20
_MAX_MANIFEST_BYTES = 4 << 20
_MAX_CACHE_DOC_BYTES = 16 << 20    # cache payloads: generous bound
_MAX_ALLOWLIST_ENTRIES = 1000

_UNIX_ENDPOINT_RE = re.compile(
    r"^unix:///.*/\.audit-harness/run/[A-Za-z0-9._-]+\.sock$"
)
_RFC3339_RE = re.compile(r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")

_MISSING = object()

# --- policy schema ---------------------------------------------------------
_POLICY_TOP_KEYS = frozenset(
    ("schema_version", "policy_version", "scan", "network", "judge", "gate", "audit")
)
_SCAN_KEYS = frozenset(
    (
        "max_file_bytes",
        "max_total_bytes",
        "max_depth",
        "decode_depth",
        "max_decoded_bytes",
        "max_decoded_total",
        "follow_symlinks",
    )
)
_NETWORK_KEYS = frozenset(("mode", "require_cve"))
_JUDGE_KEYS = frozenset(("enabled", "endpoint", "timeout_ms"))
_GATE_KEYS = frozenset(
    ("cvss_block_x10", "unknown_license", "allow_hard_exceptions", "gray_without_judge")
)
_AUDIT_KEYS = frozenset(("roots", "user_dirs", "user_dirs_depth", "max_seconds"))

_NETWORK_MODES = frozenset(("OFF", "OSV_ONLY", "OSV_AND_REGISTRY"))
_UNKNOWN_LICENSE_MODES = frozenset(("GRAY", "HARD_BLOCK"))
_GRAY_WITHOUT_JUDGE_MODES = frozenset(("DENY", "ASK"))

# --- allowlist schema ------------------------------------------------------
_ALLOWLIST_TOP_KEYS = frozenset(("schema_version", "allowlist_version", "entries"))
_ALLOWLIST_ENTRY_REQUIRED = frozenset(
    (
        "rule_id",
        "rule_version",
        "parser_version",
        "content_hash",
        "span_hash",
        "reason",
        "approved_by",
        "created_at",
    )
)
_ALLOWLIST_ENTRY_OPTIONAL = frozenset(("expires_at",))

# --- cache schema ----------------------------------------------------------
_CACHE_KINDS: dict[str, tuple[str, str]] = {
    "SCAN_BLOB": ("scan", "v1"),
    "HTTP_METADATA": ("http", "v1"),
    "JUDGE_ADVICE": ("judge-advice", "v1"),
}
_CACHE_DOC_KEYS = frozenset(
    (
        "schema_version",
        "kind",
        "key",
        "key_material",
        "created_at",
        "expires_at",
        "payload_hash",
        "payload",
    )
)
# CONTRACT.md requires these six keys in every cache key_material, each a
# non-empty string.  HTTP_METADATA may add keys such as ``query_hash``; the six
# contract keys stay mandatory for every kind (or M2 could reuse cache entries
# across policy/allowlist/ruleset boundaries).
_CACHE_REQUIRED_KEY_MATERIAL = frozenset(
    (
        "content_hash",
        "ruleset_version",
        "policy_hash",
        "allowlist_hash",
        "provenance",
        "parser_version",
    )
)

# --- manifest schema -------------------------------------------------------
_MANIFEST_KEYS = frozenset(("schema_version", "files"))


# ---------------------------------------------------------------------------
# Small validation helpers
# ---------------------------------------------------------------------------
def _is_strict_int(value: Any) -> bool:
    """True only for real ints; bool (and float/str) are rejected."""
    return isinstance(value, int) and not isinstance(value, bool)


def _text_ok(value: Any) -> bool:
    """True only for str values that encode to UTF-8 (rejects lone surrogates)."""
    if not isinstance(value, str):
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _matches(regex: re.Pattern[str], value: Any) -> bool:
    """Full-string regex match (rejects trailing newline tricks)."""
    return _text_ok(value) and regex.fullmatch(value) is not None


def _valid_unix_endpoint(value: Any) -> bool:
    """Validate ``unix:///<normalized absolute path>/.audit-harness/run/<name>.sock``.

    Only a normalized absolute Unix path is accepted: ``..``, ``.`` and empty
    (``//``) path segments are rejected, as are backslashes, NUL and any other
    control character.  See DESIGN-PROPOSAL.md (normalized path promise).
    """
    if not isinstance(value, str):
        return False
    if not _text_ok(value):
        return False
    if _UNIX_ENDPOINT_RE.fullmatch(value) is None:
        return False
    if "\\" in value or "\x00" in value:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    path = value[len("unix://") :]
    if not path.startswith("/"):
        return False
    for part in path.split("/")[1:]:
        if part in ("", ".", ".."):
            return False
    return True


def _check_keys(
    obj: dict[str, Any],
    required: frozenset[str],
    optional: frozenset[str],
    label: str,
    *,
    code: str,
) -> None:
    allowed = required | optional
    unknown = sorted(str(k) for k in obj.keys() if k not in allowed)
    if unknown:
        raise core.TrustError(
            f"{label}: unknown key(s): {', '.join(unknown)}", code=code
        )
    missing = sorted(k for k in required if k not in obj)
    if missing:
        raise core.TrustError(
            f"{label}: missing key(s): {', '.join(missing)}", code=code
        )


def _expect_object(value: Any, path: str, label: str, *, code: str) -> None:
    if not isinstance(value, dict):
        raise core.TrustError(f"{label}: {path} must be an object", code=code)


def _expect_bool(value: Any, path: str, label: str, *, code: str) -> None:
    if not isinstance(value, bool):
        raise core.TrustError(f"{label}: {path} must be a boolean", code=code)


def _expect_int_range(
    value: Any, lo: int, hi: int, path: str, label: str, *, code: str
) -> None:
    if not _is_strict_int(value):
        raise core.TrustError(f"{label}: {path} must be an integer", code=code)
    if not (lo <= value <= hi):
        raise core.TrustError(
            f"{label}: {path} must be in {lo}..{hi}", code=code
        )


def _expect_enum(
    value: Any, allowed: frozenset[str], path: str, label: str, *, code: str
) -> None:
    if not (isinstance(value, str) and value in allowed):
        raise core.TrustError(
            f"{label}: {path} must be one of {sorted(allowed)}", code=code
        )


def _expect_str(value: Any, path: str, label: str, *, code: str) -> None:
    if not isinstance(value, str):
        raise core.TrustError(f"{label}: {path} must be a string", code=code)
    if not _text_ok(value):
        raise core.TrustError(
            f"{label}: {path} must be UTF-8 encodable text", code=code
        )


def _parse_rfc3339(value: Any) -> float | None:
    """Parse the strict ``%Y-%m-%dT%H:%M:%SZ`` UTC form; None if invalid."""
    if not isinstance(value, str):
        return None
    if _RFC3339_RE.match(value) is None:
        return None
    try:
        dt = _dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=_dt.timezone.utc
        )
    except ValueError:
        return None
    return dt.timestamp()


def _as_path(root: Any) -> Path:
    if isinstance(root, Path):
        return root
    try:
        return Path(root)
    except TypeError as exc:
        raise core.TrustError(f"invalid path: {exc}", code="trust_path")


# ---------------------------------------------------------------------------
# Trust root
# ---------------------------------------------------------------------------
def default_trust_root() -> Path:
    """Fixed trust root: ``pwd.getpwuid(os.getuid()).pw_dir / ".audit-harness"``.

    Never consults environment variables or the current working directory and
    never creates anything.
    """
    uid = os.getuid()
    try:
        home = pwd.getpwuid(uid).pw_dir
        if not isinstance(home, str) or home == "":
            raise ValueError("empty pw_dir")
        return Path(home) / TRUST_DIR_NAME
    except core.TrustError:
        raise
    except Exception as exc:  # KeyError, OSError, ValueError, ...
        raise core.TrustError(
            f"cannot resolve home directory for uid {uid}: {exc}", code="trust_root"
        )


def _verify_trust_root(root: Path) -> None:
    """Strict trust-root checks used by ``load_context``: 0700, owner, no symlink."""
    root_path = _as_path(root)
    try:
        st = os.lstat(root_path)
    except FileNotFoundError:
        raise core.TrustError(
            f"trust root does not exist: {root_path}",
            path=str(root_path),
            code="root_missing",
        )
    except ValueError as exc:
        # Embedded NUL / lone surrogate: never leak ValueError out of trust.
        raise core.TrustError(
            f"invalid trust root path: {exc}",
            path=str(root_path),
            code="root_path",
        )
    except OSError as exc:
        raise core.TrustError(
            f"cannot stat trust root: {exc}",
            path=str(root_path),
            code="root_stat",
        )
    if stat.S_ISLNK(st.st_mode):
        raise core.TrustError(
            f"trust root must not be a symlink: {root_path}",
            path=str(root_path),
            code="root_symlink",
        )
    if not stat.S_ISDIR(st.st_mode):
        raise core.TrustError(
            f"trust root is not a directory: {root_path}",
            path=str(root_path),
            code="root_not_dir",
        )
    if st.st_uid != os.getuid():
        raise core.TrustError(
            f"trust root owner mismatch: {root_path}",
            path=str(root_path),
            code="root_owner",
        )
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise core.TrustError(
            f"trust root mode must be 0700: {root_path}",
            path=str(root_path),
            code="root_mode",
        )


def _check_root_shallow(root: Path, *, code: str, label: str) -> bool:
    """Reject a symlink/non-directory root; return False when root is absent."""
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return False
    except ValueError as exc:
        raise core.TrustError(
            f"{label}: invalid trust root path: {exc}",
            path=str(root),
            code=f"{code}_root_path",
        )
    except OSError as exc:
        raise core.TrustError(
            f"{label}: cannot stat trust root: {exc}",
            path=str(root),
            code=f"{code}_root_stat",
        )
    if stat.S_ISLNK(st.st_mode):
        raise core.TrustError(
            f"{label}: trust root must not be a symlink: {root}",
            path=str(root),
            code=f"{code}_root_symlink",
        )
    if not stat.S_ISDIR(st.st_mode):
        raise core.TrustError(
            f"{label}: trust root is not a directory: {root}",
            path=str(root),
            code=f"{code}_root_not_dir",
        )
    return True


# ---------------------------------------------------------------------------
# Secure JSON document loader (policy / allowlist / manifest)
# ---------------------------------------------------------------------------
def _load_json_doc(
    path: Path,
    *,
    label: str,
    code: str,
    max_bytes: int,
    required_mode: int | None = 0o600,
) -> Any:
    """Load a trust JSON document.  Returns ``_MISSING`` when the file is absent."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return _MISSING
    except ValueError as exc:
        raise core.TrustError(
            f"{label}: invalid path: {exc}", path=str(path), code=f"{code}_path"
        )
    except OSError as exc:
        raise core.TrustError(
            f"{label}: cannot stat: {exc}", path=str(path), code=f"{code}_stat"
        )
    if stat.S_ISLNK(st.st_mode):
        raise core.TrustError(
            f"{label}: symlink not allowed: {path}",
            path=str(path),
            code=f"{code}_symlink",
        )
    if not stat.S_ISREG(st.st_mode):
        raise core.TrustError(
            f"{label}: not a regular file: {path}",
            path=str(path),
            code=f"{code}_not_regular",
        )
    if st.st_uid != os.getuid():
        raise core.TrustError(
            f"{label}: owner mismatch: {path}", path=str(path), code=f"{code}_owner"
        )
    if required_mode is not None and stat.S_IMODE(st.st_mode) != required_mode:
        raise core.TrustError(
            f"{label}: mode must be {required_mode:04o}: {path}",
            path=str(path),
            code=f"{code}_mode",
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except ValueError as exc:
        raise core.TrustError(
            f"{label}: invalid path: {exc}", path=str(path), code=f"{code}_path"
        )
    except OSError as exc:
        raise core.TrustError(
            f"{label}: cannot open: {exc}", path=str(path), code=f"{code}_open"
        )
    try:
        try:
            fst = os.fstat(fd)
        except OSError as exc:
            raise core.TrustError(
                f"{label}: cannot stat open file: {exc}",
                path=str(path),
                code=f"{code}_stat",
            )
        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
            raise core.TrustError(
                f"{label}: not a regular file: {path}",
                path=str(path),
                code=f"{code}_not_regular",
            )
        if fst.st_uid != os.getuid():
            raise core.TrustError(
                f"{label}: owner mismatch: {path}",
                path=str(path),
                code=f"{code}_owner",
            )
        if required_mode is not None and stat.S_IMODE(fst.st_mode) != required_mode:
            raise core.TrustError(
                f"{label}: mode must be {required_mode:04o}: {path}",
                path=str(path),
                code=f"{code}_mode",
            )
        if fst.st_size > max_bytes:
            raise core.TrustError(
                f"{label}: file too large: {path}",
                path=str(path),
                code=f"{code}_too_large",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise core.TrustError(
                    f"{label}: file too large: {path}",
                    path=str(path),
                    code=f"{code}_too_large",
                )
            chunks.append(chunk)
    finally:
        os.close(fd)

    raw = b"".join(chunks)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise core.TrustError(
            f"{label}: not valid UTF-8: {exc}",
            path=str(path),
            code=f"{code}_encoding",
        )
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise core.TrustError(
            f"{label}: invalid JSON: {exc}", path=str(path), code=f"{code}_json"
        )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------
def _validate_policy_doc(doc: Any) -> None:
    label = "policy.json"
    code = "policy_schema"
    if not isinstance(doc, dict):
        raise core.TrustError(f"{label}: document must be a JSON object", code=code)
    _check_keys(doc, _POLICY_TOP_KEYS, frozenset(), label, code=code)

    if not (_is_strict_int(doc["schema_version"]) and doc["schema_version"] == 1):
        raise core.TrustError(f"{label}: schema_version must be integer 1", code=code)
    pv = doc["policy_version"]
    if not (isinstance(pv, str) and pv != "" and _text_ok(pv)):
        raise core.TrustError(
            f"{label}: policy_version must be a non-empty string", code=code
        )

    scan = doc["scan"]
    _expect_object(scan, "scan", label, code=code)
    _check_keys(scan, _SCAN_KEYS, frozenset(), f"{label}: scan", code=code)
    _expect_int_range(
        scan["max_file_bytes"], 1, 5242880, "scan.max_file_bytes", label, code=code
    )
    _expect_int_range(
        scan["max_total_bytes"], 1, 268435456, "scan.max_total_bytes", label, code=code
    )
    _expect_int_range(scan["max_depth"], 1, 12, "scan.max_depth", label, code=code)
    _expect_int_range(scan["decode_depth"], 2, 2, "scan.decode_depth", label, code=code)
    _expect_int_range(
        scan["max_decoded_bytes"], 1, 65536, "scan.max_decoded_bytes", label, code=code
    )
    _expect_int_range(
        scan["max_decoded_total"],
        1,
        262144,
        "scan.max_decoded_total",
        label,
        code=code,
    )
    if not (isinstance(scan["follow_symlinks"], bool) and scan["follow_symlinks"] is False):
        raise core.TrustError(f"{label}: scan.follow_symlinks must be false", code=code)

    network = doc["network"]
    _expect_object(network, "network", label, code=code)
    _check_keys(network, _NETWORK_KEYS, frozenset(), f"{label}: network", code=code)
    _expect_enum(network["mode"], _NETWORK_MODES, "network.mode", label, code=code)
    _expect_bool(network["require_cve"], "network.require_cve", label, code=code)

    judge = doc["judge"]
    _expect_object(judge, "judge", label, code=code)
    _check_keys(judge, _JUDGE_KEYS, frozenset({"api"}), f"{label}: judge", code=code)
    _expect_bool(judge["enabled"], "judge.enabled", label, code=code)
    if "api" in judge:
        from .api_judge import validate_config
        try:
            validate_config(judge["api"])
        except (ValueError, TypeError) as exc:
            raise core.TrustError(f"{label}: invalid judge.api: {exc}", code=code) from None
    endpoint = judge["endpoint"]
    if endpoint is not None:
        if not _valid_unix_endpoint(endpoint):
            raise core.TrustError(
                f"{label}: judge.endpoint must be null or a normalized unix:/// absolute path "
                "ending in /.audit-harness/run/<name>.sock (no '..' or empty segments)",
                code=code,
            )
    _expect_int_range(
        judge["timeout_ms"], 100, 5000, "judge.timeout_ms", label, code=code
    )

    gate = doc["gate"]
    _expect_object(gate, "gate", label, code=code)
    _check_keys(gate, _GATE_KEYS, frozenset(), f"{label}: gate", code=code)
    _expect_int_range(
        gate["cvss_block_x10"], 0, 100, "gate.cvss_block_x10", label, code=code
    )
    _expect_enum(
        gate["unknown_license"],
        _UNKNOWN_LICENSE_MODES,
        "gate.unknown_license",
        label,
        code=code,
    )
    if not (
        isinstance(gate["allow_hard_exceptions"], bool)
        and gate["allow_hard_exceptions"] is False
    ):
        raise core.TrustError(
            f"{label}: gate.allow_hard_exceptions must be false", code=code
        )
    _expect_enum(
        gate["gray_without_judge"],
        _GRAY_WITHOUT_JUDGE_MODES,
        "gate.gray_without_judge",
        label,
        code=code,
    )

    audit = doc["audit"]
    _expect_object(audit, "audit", label, code=code)
    _check_keys(audit, _AUDIT_KEYS, frozenset(), f"{label}: audit", code=code)
    for name in ("roots", "user_dirs"):
        arr = audit[name]
        if not isinstance(arr, list):
            raise core.TrustError(f"{label}: audit.{name} must be an array", code=code)
        if len(arr) > 32:
            raise core.TrustError(
                f"{label}: audit.{name} must have at most 32 items", code=code
            )
        for idx, item in enumerate(arr):
            if not _text_ok(item):
                raise core.TrustError(
                    f"{label}: audit.{name}[{idx}] must be a string", code=code
                )
    _expect_int_range(
        audit["user_dirs_depth"], 1, 12, "audit.user_dirs_depth", label, code=code
    )
    _expect_int_range(
        audit["max_seconds"], 10, 300, "audit.max_seconds", label, code=code
    )


def load_policy(root: Path) -> dict:
    """Load ``<root>/policy.json``; return a deep copy of DEFAULT_POLICY if absent."""
    root_path = _as_path(root)
    if not _check_root_shallow(root_path, code="policy", label="policy.json"):
        return copy.deepcopy(DEFAULT_POLICY)
    doc = _load_json_doc(
        root_path / "policy.json",
        label="policy.json",
        code="policy",
        max_bytes=_MAX_POLICY_BYTES,
        required_mode=0o600,
    )
    if doc is _MISSING:
        return copy.deepcopy(DEFAULT_POLICY)
    _validate_policy_doc(doc)
    return doc


# ---------------------------------------------------------------------------
# Allowlist
# ---------------------------------------------------------------------------
def _rule_registry() -> dict[str, Any]:
    """Lazily resolve ``aharness.rules.RULE_REGISTRY`` (empty when unavailable)."""
    try:
        from . import rules as rules_module  # noqa: PLC0415 (lazy by contract)
    except Exception:
        return {}
    registry = getattr(rules_module, "RULE_REGISTRY", None)
    if isinstance(registry, dict):
        return registry
    return {}


def _validate_allowlist_doc(doc: Any) -> None:
    label = "allowlist.json"
    code = "allowlist_schema"
    if not isinstance(doc, dict):
        raise core.TrustError(f"{label}: document must be a JSON object", code=code)
    _check_keys(doc, _ALLOWLIST_TOP_KEYS, frozenset(), label, code=code)

    if not (_is_strict_int(doc["schema_version"]) and doc["schema_version"] == 1):
        raise core.TrustError(f"{label}: schema_version must be integer 1", code=code)
    if not _text_ok(doc["allowlist_version"]):
        raise core.TrustError(f"{label}: allowlist_version must be a string", code=code)

    entries = doc["entries"]
    if not isinstance(entries, list):
        raise core.TrustError(f"{label}: entries must be an array", code=code)
    if len(entries) > _MAX_ALLOWLIST_ENTRIES:
        raise core.TrustError(
            f"{label}: entries must have at most {_MAX_ALLOWLIST_ENTRIES} items",
            code=code,
        )

    registry = _rule_registry()
    seen: set[tuple[str, str, str, str, str]] = set()
    for idx, entry in enumerate(entries):
        where = f"{label}: entries[{idx}]"
        if not isinstance(entry, dict):
            raise core.TrustError(f"{where}: must be an object", code=code)
        _check_keys(
            entry, _ALLOWLIST_ENTRY_REQUIRED, _ALLOWLIST_ENTRY_OPTIONAL, where, code=code
        )

        rule_id = entry["rule_id"]
        if not _matches(core.RULE_ID_RE, rule_id):
            raise core.TrustError(f"{where}: invalid rule_id: {rule_id!r}", code=code)
        for field in ("rule_version", "parser_version", "approved_by"):
            if not _text_ok(entry[field]):
                raise core.TrustError(f"{where}: {field} must be a string", code=code)
        for field in ("content_hash", "span_hash"):
            if not _matches(core.SHA256_REF_RE, entry[field]):
                raise core.TrustError(
                    f"{where}: {field} must match sha256:<64 lowercase hex>", code=code
                )
        reason = entry["reason"]
        if not _text_ok(reason):
            raise core.TrustError(f"{where}: reason must be a string", code=code)
        if not (8 <= len(reason) <= 240):
            raise core.TrustError(
                f"{where}: reason length must be 8..240 characters", code=code
            )
        if _parse_rfc3339(entry["created_at"]) is None:
            raise core.TrustError(
                f"{where}: created_at must be UTC %Y-%m-%dT%H:%M:%SZ", code=code
            )
        if "expires_at" in entry and _parse_rfc3339(entry["expires_at"]) is None:
            raise core.TrustError(
                f"{where}: expires_at must be UTC %Y-%m-%dT%H:%M:%SZ", code=code
            )

        meta = registry.get(rule_id) if isinstance(registry, dict) else None
        if not isinstance(meta, dict):
            raise core.TrustError(
                f"{where}: unknown rule_id: {rule_id}",
                code="allowlist_unknown_rule",
            )
        if meta.get("hard"):
            raise core.TrustError(
                f"{where}: hard rule {rule_id} cannot be excepted",
                code="allowlist_hard_rule",
            )
        if meta.get("exceptionable") is not True:
            raise core.TrustError(
                f"{where}: rule {rule_id} is not exceptionable",
                code="allowlist_not_exceptionable",
            )
        if (
            entry["rule_version"] != meta.get("rule_version")
            or entry["parser_version"] != meta.get("parser_version")
        ):
            raise core.TrustError(
                f"{where}: rule_version/parser_version do not match RULE_REGISTRY",
                code="allowlist_version_mismatch",
            )

        dup_key = (
            entry["rule_id"],
            entry["rule_version"],
            entry["parser_version"],
            entry["content_hash"],
            entry["span_hash"],
        )
        if dup_key in seen:
            raise core.TrustError(
                f"{where}: duplicate exception for {rule_id}", code="allowlist_duplicate"
            )
        seen.add(dup_key)


def load_allowlist(root: Path) -> dict:
    """Load ``<root>/allowlist.json``; return the builtin empty list if absent."""
    root_path = _as_path(root)
    if not _check_root_shallow(root_path, code="allowlist", label="allowlist.json"):
        return copy.deepcopy(DEFAULT_ALLOWLIST)
    doc = _load_json_doc(
        root_path / "allowlist.json",
        label="allowlist.json",
        code="allowlist",
        max_bytes=_MAX_ALLOWLIST_BYTES,
        required_mode=0o600,
    )
    if doc is _MISSING:
        return copy.deepcopy(DEFAULT_ALLOWLIST)
    _validate_allowlist_doc(doc)
    return doc


# ---------------------------------------------------------------------------
# Context and exception matching
# ---------------------------------------------------------------------------
def load_context(root: str | Path | None = None) -> core.Context:
    """Verify the trust root and load policy + allowlist into a Context."""
    if root is None:
        root_obj = default_trust_root()
        root_str = str(root_obj)
    else:
        root_obj = _as_path(root)
        root_str = str(root)

    _verify_trust_root(root_obj)
    verify_install_manifest(root_obj)
    policy = load_policy(root_obj)
    allowlist = load_allowlist(root_obj)
    try:
        policy_hash = core.canonical_hash(policy)
        allowlist_hash = core.canonical_hash(allowlist)
    except UnicodeEncodeError as exc:
        raise core.TrustError(
            "policy/allowlist contains text that cannot be encoded as UTF-8",
            code="trust_document_text",
        ) from exc
    return core.Context(
        root=root_str,
        policy=policy,
        policy_hash=policy_hash,
        allowlist=allowlist,
        allowlist_hash=allowlist_hash,
    )


def _entry_expired(entry: dict[str, Any], now_ts: float) -> bool:
    expires = entry.get("expires_at")
    if expires is None:
        return False
    ts = _parse_rfc3339(expires)
    if ts is None:
        # Unparseable expiry is never trusted: treat as expired.
        return True
    return ts <= now_ts


def match_exception(allowlist: dict, finding: core.Finding) -> bool:
    """True only when a non-hard finding exactly matches a live allowlist entry.

    Defence in depth: the rule registry is re-checked here (not only at load
    time) so a forged allowlist entry or a mislabelled ``hard=False`` finding
    for a hard / non-exceptionable / unknown rule can never be excepted.
    """
    if getattr(finding, "hard", False):
        return False
    if not isinstance(allowlist, dict):
        return False
    entries = allowlist.get("entries")
    if not isinstance(entries, list):
        return False

    evidence = getattr(finding, "evidence", None)
    span_hash = evidence.get("span_hash", "") if isinstance(evidence, dict) else ""
    rule_id = getattr(finding, "rule_id", None)
    rule_version = getattr(finding, "rule_version", None)
    parser_version = getattr(finding, "parser_version", None)
    content_hash = getattr(finding, "content_hash", None)

    registry = _rule_registry()
    meta = registry.get(rule_id) if isinstance(registry, dict) else None
    if not isinstance(meta, dict):
        return False
    if meta.get("hard"):
        return False
    if meta.get("exceptionable") is not True:
        return False
    if (
        meta.get("rule_version") != rule_version
        or meta.get("parser_version") != parser_version
    ):
        return False

    now_ts = time.time()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        if (
            entry.get("rule_id") != rule_id
            or entry.get("rule_version") != rule_version
            or entry.get("parser_version") != parser_version
            or entry.get("content_hash") != content_hash
            or entry.get("span_hash") != span_hash
        ):
            continue
        if _entry_expired(entry, now_ts):
            continue
        return True
    return False


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------
def _validate_cache_key_material(key_material: dict) -> None:
    """Require the six contract keys as non-empty strings (fail-closed)."""
    for name in sorted(_CACHE_REQUIRED_KEY_MATERIAL):
        if name not in key_material:
            raise core.TrustError(
                f"cache: key_material missing required key: {name}",
                code="cache_key_material",
            )
        value = key_material[name]
        if not isinstance(value, str) or value == "":
            raise core.TrustError(
                f"cache: key_material.{name} must be a non-empty string",
                code="cache_key_material",
            )


def _derive_cache_key(kind: str, key_material: dict) -> tuple[str, str]:
    """Return (``sha256:<hex>``, ``<hex>``) for the cache key."""
    if not isinstance(kind, str) or kind not in _CACHE_KINDS:
        raise core.TrustError(f"cache: unknown kind: {kind!r}", code="cache_kind")
    if not isinstance(key_material, dict):
        raise core.TrustError(
            "cache: key_material must be an object", code="cache_key_material"
        )
    _validate_cache_key_material(key_material)
    try:
        full_key = core.canonical_hash({"kind": kind, **key_material})
    except (TypeError, ValueError, RecursionError) as exc:
        raise core.TrustError(
            f"cache: key_material is not JSON-serializable: {exc}",
            code="cache_key_material",
        )
    if not _matches(core.SHA256_REF_RE, full_key):
        raise core.TrustError(
            "cache: derived key is malformed", code="cache_key_material"
        )
    return full_key, full_key[len("sha256:") :]


def _check_dir_component(
    path: Path, *, create: bool, label: str, code: str
) -> bool:
    """Validate one cache directory component; create it 0700 if missing.

    Returns False only when the component is missing and ``create`` is False.
    """
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            return False
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        except ValueError as exc:
            raise core.TrustError(
                f"{label}: invalid path {path}: {exc}",
                path=str(path),
                code=f"{code}_path",
            )
        except OSError as exc:
            raise core.TrustError(
                f"{label}: cannot create directory {path}: {exc}",
                path=str(path),
                code=f"{code}_mkdir",
            )
        try:
            st = os.lstat(path)
        except ValueError as exc:
            raise core.TrustError(
                f"{label}: invalid path {path}: {exc}",
                path=str(path),
                code=f"{code}_path",
            )
        except OSError as exc:
            raise core.TrustError(
                f"{label}: cannot stat directory {path}: {exc}",
                path=str(path),
                code=f"{code}_stat",
            )
    except ValueError as exc:
        raise core.TrustError(
            f"{label}: invalid path {path}: {exc}", path=str(path), code=f"{code}_path"
        )
    except OSError as exc:
        raise core.TrustError(
            f"{label}: cannot stat {path}: {exc}", path=str(path), code=f"{code}_stat"
        )
    if stat.S_ISLNK(st.st_mode):
        raise core.TrustError(
            f"{label}: symlink path component rejected: {path}",
            path=str(path),
            code=f"{code}_symlink",
        )
    if not stat.S_ISDIR(st.st_mode):
        raise core.TrustError(
            f"{label}: not a directory: {path}", path=str(path), code=f"{code}_not_dir"
        )
    if st.st_uid != os.getuid():
        raise core.TrustError(
            f"{label}: directory owner mismatch: {path}",
            path=str(path),
            code=f"{code}_owner",
        )
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise core.TrustError(
            f"{label}: directory mode must be 0700: {path}",
            path=str(path),
            code=f"{code}_dir_mode",
        )
    return True


def _ensure_cache_dirs(root_path: Path, kind: str, *, create: bool) -> Path | None:
    """Validate/create ``<root>/cache/<split>`` and return the v1 directory."""
    code = "cache_path"
    label = "cache"
    if not _check_dir_component(root_path, create=False, label=label, code=code):
        if create:
            raise core.TrustError(
                f"cache: trust root does not exist: {root_path}",
                path=str(root_path),
                code="cache_root_missing",
            )
        return None
    base = root_path / "cache"
    kind_dir = base / _CACHE_KINDS[kind][0]
    v1_dir = kind_dir / _CACHE_KINDS[kind][1]
    for comp in (base, kind_dir, v1_dir):
        if not _check_dir_component(comp, create=create, label=label, code=code):
            return None
    return v1_dir


def _check_cache_file(path: Path) -> os.stat_result | None:
    """Strict lstat of a cache file; None if missing, TrustError if unsafe."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    except ValueError as exc:
        raise core.TrustError(
            f"cache: invalid path: {exc}", path=str(path), code="cache_path"
        )
    except OSError as exc:
        raise core.TrustError(
            f"cache: cannot stat cache file: {exc}", path=str(path), code="cache_stat"
        )
    if stat.S_ISLNK(st.st_mode):
        raise core.TrustError(
            f"cache: symlink cache file rejected: {path}",
            path=str(path),
            code="cache_symlink",
        )
    if not stat.S_ISREG(st.st_mode):
        raise core.TrustError(
            f"cache: cache entry is not a regular file: {path}",
            path=str(path),
            code="cache_not_regular",
        )
    if st.st_uid != os.getuid():
        raise core.TrustError(
            f"cache: cache file owner mismatch: {path}",
            path=str(path),
            code="cache_owner",
        )
    if stat.S_IMODE(st.st_mode) != 0o600:
        raise core.TrustError(
            f"cache: cache file mode must be 0600: {path}",
            path=str(path),
            code="cache_file_mode",
        )
    return st


def _read_cache_bytes(path: Path) -> bytes | None:
    """Read a cache file without following symlinks; None only for a real miss.

    ``ENOENT`` is the only miss.  Permission problems (``EACCES``/``EPERM``),
    symlinks and any other I/O failure raise ``TrustError`` so a damaged or
    unreadable cache can never be hidden behind a silent re-scan.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except ValueError as exc:
        raise core.TrustError(
            f"cache: invalid path: {exc}", path=str(path), code="cache_path"
        )
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        if exc.errno == errno.ELOOP:
            raise core.TrustError(
                f"cache: symlink cache file rejected: {path}",
                path=str(path),
                code="cache_symlink",
            )
        raise core.TrustError(
            f"cache: cannot open cache file: {exc}",
            path=str(path),
            code="cache_open",
        )
    try:
        try:
            fst = os.fstat(fd)
        except OSError as exc:
            raise core.TrustError(
                f"cache: cannot stat open cache file: {exc}",
                path=str(path),
                code="cache_stat",
            )
        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
            raise core.TrustError(
                f"cache: cache entry is not a regular file: {path}",
                path=str(path),
                code="cache_not_regular",
            )
        if fst.st_uid != os.getuid():
            raise core.TrustError(
                f"cache: cache file owner mismatch: {path}",
                path=str(path),
                code="cache_owner",
            )
        if stat.S_IMODE(fst.st_mode) != 0o600:
            raise core.TrustError(
                f"cache: cache file mode must be 0600: {path}",
                path=str(path),
                code="cache_file_mode",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(fd, 65536)
            except OSError as exc:
                raise core.TrustError(
                    f"cache: cannot read cache file: {exc}",
                    path=str(path),
                    code="cache_read",
                )
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_CACHE_DOC_BYTES:
                return None
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _decode_cache_doc(raw: bytes) -> Any:
    try:
        text = raw.decode("utf-8")
        return json.loads(text)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _cache_doc_matches(
    doc: Any, kind: str, full_key: str, key_material: dict
) -> bool:
    """Strict document schema + payload_hash check.  Invalid means cache miss."""
    if not isinstance(doc, dict):
        return False
    if frozenset(doc.keys()) != _CACHE_DOC_KEYS:
        return False
    if not (_is_strict_int(doc["schema_version"]) and doc["schema_version"] == 1):
        return False
    if doc["kind"] != kind:
        return False
    if not isinstance(doc["key"], str) or doc["key"] != full_key:
        return False
    stored_material = doc["key_material"]
    if not isinstance(stored_material, dict):
        return False
    if stored_material != key_material:
        return False
    if _parse_rfc3339(doc["created_at"]) is None:
        return False
    expires_at = doc["expires_at"]
    if expires_at is not None and _parse_rfc3339(expires_at) is None:
        return False
    payload_hash = doc["payload_hash"]
    if not _matches(core.SHA256_REF_RE, payload_hash):
        return False
    payload = doc["payload"]
    if not isinstance(payload, dict):
        return False
    try:
        actual = core.canonical_hash(payload)
    except (TypeError, ValueError, RecursionError):
        return False
    return actual == payload_hash


def _cache_doc_expired(doc: dict[str, Any], now_ts: float) -> bool:
    expires_at = doc.get("expires_at")
    if expires_at is None:
        return False
    ts = _parse_rfc3339(expires_at)
    if ts is None:
        return True
    return ts <= now_ts


def cache_get(root: Path, kind: str, key_material: dict) -> dict | None:
    """Return the cached payload for (kind, key_material), or None on a miss."""
    full_key, key_hex = _derive_cache_key(kind, key_material)
    root_path = _as_path(root)
    v1_dir = _ensure_cache_dirs(root_path, kind, create=False)
    if v1_dir is None:
        return None
    path = v1_dir / f"{key_hex}.json"
    if _check_cache_file(path) is None:
        return None
    raw = _read_cache_bytes(path)
    if raw is None:
        return None
    doc = _decode_cache_doc(raw)
    if doc is None:
        return None
    if not _cache_doc_matches(doc, kind, full_key, key_material):
        return None
    if _cache_doc_expired(doc, time.time()):
        return None
    return doc["payload"]


def cache_put(
    root: Path,
    kind: str,
    key_material: dict,
    payload: dict,
    *,
    ttl_seconds: int | None = None,
) -> str:
    """Atomically store a cache document (0600, tmp + os.replace).  Returns the hex key."""
    full_key, key_hex = _derive_cache_key(kind, key_material)
    if not isinstance(payload, dict):
        raise core.TrustError("cache: payload must be an object", code="cache_payload")
    try:
        payload_hash = core.canonical_hash(payload)
    except (TypeError, ValueError, RecursionError) as exc:
        raise core.TrustError(
            f"cache: payload is not JSON-serializable: {exc}", code="cache_payload"
        )
    if ttl_seconds is not None:
        if not _is_strict_int(ttl_seconds) or ttl_seconds < 0:
            raise core.TrustError(
                "cache: ttl_seconds must be a non-negative integer or None",
                code="cache_ttl",
            )

    root_path = _as_path(root)
    v1_dir = _ensure_cache_dirs(root_path, kind, create=True)
    if v1_dir is None:  # pragma: no cover - create=True either raises or returns a path
        raise core.TrustError("cache: cache directory unavailable", code="cache_path")

    now_ts = time.time()
    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts))
    expires_at = None
    if ttl_seconds is not None:
        expires_at = time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_ts + ttl_seconds)
        )

    doc = {
        "schema_version": 1,
        "kind": kind,
        "key": full_key,
        "key_material": copy.deepcopy(key_material),
        "created_at": created_at,
        "expires_at": expires_at,
        "payload_hash": payload_hash,
        "payload": copy.deepcopy(payload),
    }
    try:
        data = core.canonical_json(doc).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as exc:
        raise core.TrustError(
            f"cache: document is not JSON-serializable: {exc}", code="cache_payload"
        )

    final_path = v1_dir / f"{key_hex}.json"
    _check_cache_file(final_path)  # refuse symlink / wrong mode / wrong owner targets

    name = final_path.name
    tmp_path = v1_dir / f".{name}.tmp-{os.getpid()}"
    _clear_stale_tmp(tmp_path)

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(tmp_path, flags, 0o600)
    except OSError as exc:
        raise core.TrustError(
            f"cache: cannot create temp file: {exc}",
            path=str(tmp_path),
            code="cache_tmp",
        )
    write_error: OSError | None = None
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write while writing cache document")
            view = view[written:]
        os.fsync(fd)
    except OSError as exc:
        write_error = exc
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if write_error is not None:
        _unlink_quiet(tmp_path)
        raise core.TrustError(
            f"cache: cannot write temp file: {write_error}",
            path=str(tmp_path),
            code="cache_write",
        )

    try:
        tst = os.lstat(tmp_path)
    except OSError as exc:
        _unlink_quiet(tmp_path)
        raise core.TrustError(
            f"cache: cannot verify temp file: {exc}",
            path=str(tmp_path),
            code="cache_tmp",
        )
    if (
        stat.S_ISLNK(tst.st_mode)
        or not stat.S_ISREG(tst.st_mode)
        or tst.st_uid != os.getuid()
        or stat.S_IMODE(tst.st_mode) != 0o600
    ):
        _unlink_quiet(tmp_path)
        raise core.TrustError(
            f"cache: temp file failed verification: {tmp_path}",
            path=str(tmp_path),
            code="cache_tmp",
        )

    try:
        os.replace(tmp_path, final_path)
    except OSError as exc:
        _unlink_quiet(tmp_path)
        raise core.TrustError(
            f"cache: cannot install cache file: {exc}",
            path=str(final_path),
            code="cache_replace",
        )

    _check_cache_file(final_path)
    return key_hex


def _clear_stale_tmp(tmp_path: Path) -> None:
    try:
        tst = os.lstat(tmp_path)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise core.TrustError(
            f"cache: cannot stat temp file: {exc}",
            path=str(tmp_path),
            code="cache_tmp",
        )
    if stat.S_ISLNK(tst.st_mode) or not stat.S_ISREG(tst.st_mode):
        raise core.TrustError(
            f"cache: unsafe temp path: {tmp_path}", path=str(tmp_path), code="cache_tmp"
        )
    if tst.st_uid != os.getuid():
        raise core.TrustError(
            f"cache: temp file owner mismatch: {tmp_path}",
            path=str(tmp_path),
            code="cache_tmp",
        )
    try:
        os.unlink(tmp_path)
    except OSError as exc:
        raise core.TrustError(
            f"cache: cannot remove stale temp file: {exc}",
            path=str(tmp_path),
            code="cache_tmp",
        )


def _unlink_quiet(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Install manifest
# ---------------------------------------------------------------------------
def _valid_manifest_relpath(rel: Any) -> bool:
    if not isinstance(rel, str) or rel == "" or len(rel) > core.MAX_PATH_CHARS:
        return False
    if not _text_ok(rel):
        return False
    if "\x00" in rel or rel.startswith("/"):
        return False
    for part in rel.split("/"):
        if part in ("", ".", ".."):
            return False
    return True


def _sha256_file_nofollow(path: Path, *, rel: str) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise core.TrustError(
            f"install-manifest.json: cannot open {rel!r}: {exc}",
            path=rel,
            code="manifest_open",
        )
    try:
        try:
            fst = os.fstat(fd)
        except OSError as exc:
            raise core.TrustError(
                f"install-manifest.json: cannot stat {rel!r}: {exc}",
                path=rel,
                code="manifest_stat",
            )
        if not stat.S_ISREG(fst.st_mode):
            raise core.TrustError(
                f"install-manifest.json: listed path is not a regular file: {rel!r}",
                path=rel,
                code="manifest_not_regular",
            )
        digest = hashlib.sha256()
        while True:
            try:
                chunk = os.read(fd, 65536)
            except OSError as exc:
                raise core.TrustError(
                    f"install-manifest.json: cannot read {rel!r}: {exc}",
                    path=rel,
                    code="manifest_read",
                )
            if not chunk:
                break
            digest.update(chunk)
        return "sha256:" + digest.hexdigest()
    finally:
        os.close(fd)


def _verify_manifest_file(root_path: Path, rel: str, expected: str) -> None:
    parts = rel.split("/")
    current = root_path
    for part in parts[:-1]:
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            raise core.TrustError(
                f"install-manifest.json: missing directory for {rel!r}",
                path=rel,
                code="manifest_missing",
            )
        except OSError as exc:
            raise core.TrustError(
                f"install-manifest.json: cannot stat directory for {rel!r}: {exc}",
                path=rel,
                code="manifest_stat",
            )
        if stat.S_ISLNK(st.st_mode):
            raise core.TrustError(
                f"install-manifest.json: symlink directory rejected for {rel!r}",
                path=rel,
                code="manifest_symlink",
            )
        if not stat.S_ISDIR(st.st_mode):
            raise core.TrustError(
                f"install-manifest.json: parent component is not a directory for {rel!r}",
                path=rel,
                code="manifest_parent",
            )

    target = current / parts[-1]
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        raise core.TrustError(
            f"install-manifest.json: listed file is missing: {rel!r}",
            path=rel,
            code="manifest_missing",
        )
    except OSError as exc:
        raise core.TrustError(
            f"install-manifest.json: cannot stat {rel!r}: {exc}",
            path=rel,
            code="manifest_stat",
        )
    if stat.S_ISLNK(st.st_mode):
        raise core.TrustError(
            f"install-manifest.json: symlink rejected for {rel!r}",
            path=rel,
            code="manifest_symlink",
        )
    if not stat.S_ISREG(st.st_mode):
        raise core.TrustError(
            f"install-manifest.json: listed path is not a regular file: {rel!r}",
            path=rel,
            code="manifest_not_regular",
        )

    actual = _sha256_file_nofollow(target, rel=rel)
    if actual != expected:
        raise core.TrustError(
            f"install-manifest.json: sha256 mismatch for {rel!r}",
            path=rel,
            code="manifest_mismatch",
        )


def verify_install_manifest(root: Path) -> None:
    """Verify ``<root>/install-manifest.json`` when present; missing manifest passes."""
    root_path = _as_path(root)
    if not _check_root_shallow(root_path, code="manifest", label="install-manifest.json"):
        return
    manifest_path = root_path / "install-manifest.json"
    doc = _load_json_doc(
        manifest_path,
        label="install-manifest.json",
        code="manifest",
        max_bytes=_MAX_MANIFEST_BYTES,
        required_mode=None,
    )
    if doc is _MISSING:
        return
    label = "install-manifest.json"
    code = "manifest_schema"
    if not isinstance(doc, dict):
        raise core.TrustError(f"{label}: document must be a JSON object", code=code)
    _check_keys(doc, _MANIFEST_KEYS, frozenset(), label, code=code)
    if not (_is_strict_int(doc["schema_version"]) and doc["schema_version"] == 1):
        raise core.TrustError(f"{label}: schema_version must be integer 1", code=code)
    files = doc["files"]
    if not isinstance(files, dict):
        raise core.TrustError(f"{label}: files must be an object", code=code)

    validated: list[tuple[str, str]] = []
    for rel, digest in files.items():
        if not _valid_manifest_relpath(rel):
            raise core.TrustError(
                f"{label}: invalid relative path: {rel!r}", path=str(rel), code="manifest_path"
            )
        if not _matches(core.SHA256_REF_RE, digest):
            raise core.TrustError(
                f"{label}: invalid sha256 for {rel!r}",
                path=str(rel),
                code="manifest_schema",
            )
        validated.append((rel, digest))

    for rel, digest in validated:
        _verify_manifest_file(root_path, rel, digest)


__all__ = [
    "TRUST_DIR_NAME",
    "DEFAULT_POLICY",
    "default_trust_root",
    "load_policy",
    "load_allowlist",
    "load_context",
    "match_exception",
    "cache_get",
    "cache_put",
    "verify_install_manifest",
]
