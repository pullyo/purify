"""Layer-2 unprivileged judge client for audit-harness (M5).

This module builds the bounded ``judge-request`` document (DESIGN-PROPOSAL
section 5.7), validates the ``judge-verdict`` document strictly, and performs
exactly one AF_UNIX request/response round trip.

Trust boundary rules enforced here
----------------------------------
* The request carries only redacted/escaped evidence (``escaped_text`` copied
  from ``Finding.evidence["escaped"]``; the original file is never re-read) and
  never a raw secret, whole file, policy body or tool description.
* Every failure is :class:`aharness.core.JudgeError` (exit 6) except caller
  programmer errors (``ValueError``) and the non-finite / bad-JSON cases which
  are also ``JudgeError``.  Nothing is swallowed.
* The verdict is parsed as strict JSON: no Markdown fence, no trailing data
  after the single framing newline, no duplicate keys, no ``NaN``/``Infinity``,
  no extra or missing keys, bounded size, bounded list lengths.
* The socket is created per call, used once and always closed in ``finally``;
  there is no retry.  No process is spawned and no file is opened for reading.

Documented choices (where the contract leaves room)
---------------------------------------------------
* ``build_request`` selects ``judgeable and not hard and status == "OPEN"``
  findings in input order; more than 20 selected findings raise
  ``JudgeError(code="judge_batch_limit")`` (never a silent truncation).
* Excerpts are taken from the first (at most) 4 selected findings that have a
  non-empty ``evidence["escaped"]``; an excerpt longer than 2048 characters is
  cut to 2048 characters and marked ``truncated=True``.  ``surface`` comes from
  ``evidence["surface"]`` when present, otherwise ``"text"``.
* Edges: entries that are not dicts, lack string ``from``/``to``/``relation``,
  use an unknown relation, are self edges, or whose endpoints are not both in
  the request are ignored; exact duplicate edges are collapsed; at most the
  first 16 valid edges are kept (documented truncation, never an error).
* Serialization is canonical JSON (sorted keys, compact separators,
  ``ensure_ascii=False``) so the bytes sent are deterministic and
  ``core.sha256_bytes(request_bytes) == core.canonical_hash(request)``.
* Endpoints must be ``unix://`` + a normalized absolute path: no ``..``/``.``/
  empty segments, no backslash, no NUL or other control characters.
"""
from __future__ import annotations

import dataclasses
import json
import math
import re
import secrets
import socket
import time
from dataclasses import dataclass
from typing import Any, Iterable

from . import core

# ---------------------------------------------------------------- constants
JUDGE_REQUEST_SCHEMA_VERSION = 1
MAX_REQUEST_BYTES = 16 * 1024
MAX_RESPONSE_BYTES = 2048
MAX_OUTPUT_BYTES = 2048
MAX_JUDGE_FINDINGS = 20
MAX_EXCERPTS = 4
MAX_EXCERPT_CHARS = 2048
MAX_EDGES = 16
MAX_RATIONALE_CHARS = 240
MAX_VERDICT_FINDING_IDS = 32
MAX_JUDGE_PATH_CHARS = 512
MAX_SURFACE_CHARS = 64
MAX_POLICY_HASH_CHARS = 200
MAX_TIMEOUT_MS = 5000
MAX_TIMEOUT_SECONDS = MAX_TIMEOUT_MS / 1000.0

VERDICTS: frozenset[str] = frozenset({"ALLOW", "BLOCK", "ABSTAIN"})
RELATIONS: frozenset[str] = frozenset(
    {"SECRET_TO_NET", "INSTRUCTION_TO_EXEC", "DECODE_TO_EXEC", "CONFIG_TO_SCRIPT"}
)
REQUEST_ID_RE = re.compile(r"^J-[0-9a-f]{32}$")

REQUEST_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "request_id",
        "ruleset_version",
        "policy_hash",
        "findings",
        "excerpts",
        "edges",
        "max_output_bytes",
    }
)
REQUEST_FINDING_KEYS: frozenset[str] = frozenset(
    {
        "finding_id",
        "rule_id",
        "hard",
        "judgeable",
        "content_hash",
        "span_hash",
        "provenance",
        "path",
    }
)
EXCERPT_KEYS: frozenset[str] = frozenset(
    {"content_hash", "span_hash", "surface", "escaped_text", "truncated"}
)
EDGE_KEYS: frozenset[str] = frozenset({"from", "to", "relation"})
VERDICT_KEYS: frozenset[str] = frozenset(
    {"schema_version", "request_id", "verdict", "finding_ids", "rationale"}
)

_READ_CHUNK = 4096
# After the framing newline, probe briefly for dribbled trailing bytes.
_TRAILING_PROBE_SECONDS = 0.01
_UTF8 = "utf-8"


# ---------------------------------------------------------------- outcome
@dataclass(frozen=True)
class JudgeOutcome:
    """One validated judge verdict."""

    verdict: str
    finding_ids: tuple[str, ...]
    rationale: str
    request_hash: str
    raw_verdict: str | None = None


# ---------------------------------------------------------------- errors
def _error(message: str, code: str, *, path: str | None = None) -> core.JudgeError:
    return core.JudgeError(message, path=path, code=code)


# ---------------------------------------------------------------- ids
def new_request_id() -> str:
    """A fresh request id: ``J-`` + 32 lowercase hex characters."""
    return "J-" + secrets.token_hex(16)


def _valid_request_id(value: Any) -> bool:
    return isinstance(value, str) and REQUEST_ID_RE.fullmatch(value) is not None


# ---------------------------------------------------------------- request
def _secret_free_text(value: Any) -> str:
    """Coerce an evidence field to text without re-reading any source file."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return str(value)


def _finding_span_hash(finding: core.Finding) -> str:
    """The finding's span hash (same fallback rule as ``Finding.as_dict``)."""
    evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
    stored = evidence.get("span_hash")
    if isinstance(stored, str) and stored:
        return stored
    return core.span_hash(finding.rule_id, b"")


def _select_findings(findings: Iterable[core.Finding]) -> list[core.Finding]:
    if isinstance(findings, (str, bytes, bytearray)) or not isinstance(
        findings, (list, tuple)
    ):
        raise ValueError("findings must be a list of core.Finding")
    selected: list[core.Finding] = []
    for finding in findings:
        if not isinstance(finding, core.Finding):
            raise ValueError("findings must contain core.Finding instances")
        if finding.hard or not finding.judgeable or finding.status != "OPEN":
            continue
        selected.append(finding)
    return selected


def _filter_edges(edges: Any, allowed_ids: set[str]) -> list[dict[str, str]]:
    """Keep only well-formed edges between request findings (max 16)."""
    if edges is None:
        return []
    if isinstance(edges, (str, bytes, bytearray)) or not isinstance(edges, (list, tuple)):
        raise ValueError("edges must be a list of dicts")
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in edges:
        if not isinstance(item, dict):
            continue
        src = item.get("from")
        dst = item.get("to")
        relation = item.get("relation")
        if not (isinstance(src, str) and isinstance(dst, str) and isinstance(relation, str)):
            continue
        if relation not in RELATIONS:
            continue
        if src == dst or src not in allowed_ids or dst not in allowed_ids:
            continue
        key = (src, dst, relation)
        if key in seen:
            continue
        seen.add(key)
        out.append({"from": src, "to": dst, "relation": relation})
        if len(out) >= MAX_EDGES:
            break
    return out


def build_request(
    findings: list[core.Finding],
    *,
    request_id: str | None = None,
    edges: list[dict] | None = None,
    policy_hash: str = "",
) -> dict:
    """Build the bounded judge request (schema ``ah:judge-request:1``).

    Only ``judgeable and not hard and status == "OPEN"`` findings are included.
    No eligible finding raises ``ValueError`` (a caller bug: the CLI must not
    call the judge then); more than 20 eligible findings raise
    :class:`core.JudgeError` rather than silently dropping any.
    """
    selected = _select_findings(findings)
    if not selected:
        raise ValueError("nothing to judge")
    if len(selected) > MAX_JUDGE_FINDINGS:
        raise _error(
            f"judge_batch_limit: too many judgeable findings: {len(selected)} > {MAX_JUDGE_FINDINGS}",
            "judge_batch_limit",
        )
    if request_id is None:
        request_id = new_request_id()
    elif not _valid_request_id(request_id):
        raise _error(
            "request_id must match ^J-[0-9a-f]{32}$", "judge_bad_request_id"
        )
    if not isinstance(policy_hash, str):
        raise ValueError("policy_hash must be a str")
    if len(policy_hash) > MAX_POLICY_HASH_CHARS or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F for ch in policy_hash
    ):
        raise ValueError("policy_hash must be <=200 chars without control characters")

    req_findings: list[dict[str, Any]] = []
    excerpts: list[dict[str, Any]] = []
    ids: set[str] = set()
    for finding in selected:
        doc = finding.as_dict()
        fid = str(doc["finding_id"])
        ids.add(fid)
        req_findings.append(
            {
                "finding_id": fid,
                "rule_id": str(finding.rule_id),
                "hard": False,
                "judgeable": True,
                "content_hash": str(finding.content_hash),
                "span_hash": _finding_span_hash(finding),
                "provenance": str(finding.provenance),
                "path": str(finding.path)[:MAX_JUDGE_PATH_CHARS],
            }
        )
        if len(excerpts) >= MAX_EXCERPTS:
            continue
        evidence = finding.evidence if isinstance(finding.evidence, dict) else {}
        escaped = _secret_free_text(evidence.get("escaped", ""))
        if not escaped:
            continue
        truncated = bool(evidence.get("truncated", False))
        if len(escaped) > MAX_EXCERPT_CHARS:
            escaped = escaped[:MAX_EXCERPT_CHARS]
            truncated = True
        surface = evidence.get("surface")
        if not isinstance(surface, str) or not surface:
            surface = "text"
        excerpts.append(
            {
                "content_hash": str(finding.content_hash),
                "span_hash": _finding_span_hash(finding),
                "surface": surface[:MAX_SURFACE_CHARS],
                "escaped_text": escaped,
                "truncated": truncated,
            }
        )

    request = {
        "schema_version": JUDGE_REQUEST_SCHEMA_VERSION,
        "request_id": request_id,
        "ruleset_version": core.RULESET_VERSION,
        "policy_hash": policy_hash,
        "findings": req_findings,
        "excerpts": excerpts,
        "edges": _filter_edges(edges, ids),
        "max_output_bytes": MAX_OUTPUT_BYTES,
    }
    _encode_request(request)  # enforces the 16 KiB serialized bound
    return request


def _encode_request(request: dict) -> bytes:
    """Canonical compact JSON bytes of *request*, bounded to 16 KiB."""
    if not isinstance(request, dict):
        raise _error("judge request must be an object", "judge_bad_request")
    try:
        text = json.dumps(
            request,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise _error(
            f"judge request is not canonical JSON: {exc}", "judge_bad_request"
        ) from None
    try:
        data = text.encode(_UTF8)
    except UnicodeEncodeError:
        raise _error(
            "judge request contains text that is not encodable as UTF-8",
            "judge_bad_request",
        ) from None
    if len(data) > MAX_REQUEST_BYTES:
        raise _error(
            f"judge_request_too_large: judge request exceeds {MAX_REQUEST_BYTES} bytes ({len(data)})",
            "judge_request_too_large",
        )
    return data


# ---------------------------------------------------------------- verdict
def _reject_constant(token: str) -> Any:
    raise _error(f"judge verdict: non-finite JSON constant {token!r}", "judge_nonfinite")


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise _error(f"judge verdict: duplicate JSON key {key!r}", "judge_duplicate_key")
        obj[key] = value
    return obj


def _parse_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise _error("judge verdict: non-finite number", "judge_nonfinite")
    return value


def _strict_json(text: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_constant,
            parse_float=_parse_float,
        )
    except core.JudgeError:
        raise
    except json.JSONDecodeError as exc:
        raise _error(f"judge verdict is not strict JSON: {exc.msg}", "judge_bad_json") from None
    except RecursionError:
        raise _error("judge verdict JSON is nested too deeply", "judge_bad_json") from None
    except ValueError as exc:
        raise _error(f"judge verdict is not strict JSON: {exc}", "judge_bad_json") from None


def _check_utf8(value: str, label: str, code: str) -> None:
    try:
        value.encode(_UTF8)
    except UnicodeEncodeError:
        raise _error(f"judge verdict: {label} is not valid Unicode", code) from None


def validate_verdict(
    raw: bytes | str,
    *,
    request_id: str,
    finding_ids: set[str] | list[str],
) -> JudgeOutcome:
    """Strictly validate one judge verdict JSON document.

    *raw* is ``bytes`` or ``str`` (strict UTF-8), at most 2048 bytes.  Any
    violation raises :class:`core.JudgeError`.  ``request_hash`` is left empty
    here; :func:`request_verdict` fills it with the hash of the request bytes.
    """
    if not isinstance(request_id, str):
        raise _error("validate_verdict: request_id must be a str", "judge_bad_verdict")
    if isinstance(finding_ids, (str, bytes, bytearray)):
        raise _error("validate_verdict: finding_ids must be a set or list of str", "judge_bad_verdict")
    try:
        allowed = {fid for fid in finding_ids}
    except TypeError:
        raise _error("validate_verdict: finding_ids must be iterable", "judge_bad_verdict") from None
    if not all(isinstance(fid, str) for fid in allowed):
        raise _error("validate_verdict: finding_ids must be str", "judge_bad_verdict")

    if isinstance(raw, str):
        try:
            data = raw.encode(_UTF8)
        except UnicodeEncodeError:
            raise _error("judge verdict is not encodable as UTF-8", "judge_bad_encoding") from None
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise _error("judge verdict must be bytes or str", "judge_bad_verdict")
    if len(data) > MAX_RESPONSE_BYTES:
        raise _error(
            f"judge verdict exceeds {MAX_RESPONSE_BYTES} bytes ({len(data)})",
            "judge_response_too_large",
        )
    try:
        text = data.decode(_UTF8)
    except UnicodeDecodeError:
        raise _error("judge verdict is not valid UTF-8", "judge_bad_encoding") from None

    doc = _strict_json(text)
    if not isinstance(doc, dict):
        raise _error("judge verdict must be a JSON object", "judge_bad_verdict")
    keys = frozenset(doc.keys())
    if keys != VERDICT_KEYS:
        extra = sorted(str(k) for k in keys - VERDICT_KEYS)
        missing = sorted(VERDICT_KEYS - keys)
        raise _error(
            "judge verdict keys must be exact"
            f" (extra={extra!r}, missing={missing!r})",
            "judge_bad_verdict_keys",
        )

    version = doc["schema_version"]
    if type(version) is not int or version != 1:
        raise _error("judge verdict: schema_version must be the integer 1", "judge_bad_schema")

    got_request_id = doc["request_id"]
    if not isinstance(got_request_id, str) or got_request_id != request_id:
        raise _error("judge verdict: request_id mismatch", "judge_request_id_mismatch")

    verdict = doc["verdict"]
    if not isinstance(verdict, str) or verdict not in VERDICTS:
        raise _error("judge verdict: verdict must be ALLOW, BLOCK or ABSTAIN", "judge_bad_verdict_value")

    raw_ids = doc["finding_ids"]
    if not isinstance(raw_ids, list):
        raise _error("judge verdict: finding_ids must be a list", "judge_bad_finding_ids")
    if len(raw_ids) > MAX_VERDICT_FINDING_IDS:
        raise _error(
            f"judge verdict: finding_ids exceeds {MAX_VERDICT_FINDING_IDS} entries",
            "judge_bad_finding_ids",
        )
    seen_ids: set[str] = set()
    ordered_ids: list[str] = []
    for fid in raw_ids:
        if not isinstance(fid, str):
            raise _error("judge verdict: finding_ids entries must be strings", "judge_bad_finding_ids")
        _check_utf8(fid, "finding_ids entry", "judge_bad_finding_ids")
        if fid in seen_ids:
            raise _error("judge verdict: finding_ids contains duplicates", "judge_bad_finding_ids")
        if fid not in allowed:
            raise _error(
                f"judge verdict: unknown finding_id {fid!r}", "judge_unknown_finding_id"
            )
        seen_ids.add(fid)
        ordered_ids.append(fid)

    rationale = doc["rationale"]
    if not isinstance(rationale, str):
        raise _error("judge verdict: rationale must be a string", "judge_bad_rationale")
    _check_utf8(rationale, "rationale", "judge_bad_rationale")
    if len(rationale) > MAX_RATIONALE_CHARS:
        raise _error(
            f"judge verdict: rationale exceeds {MAX_RATIONALE_CHARS} characters",
            "judge_bad_rationale",
        )

    return JudgeOutcome(
        verdict=verdict,
        finding_ids=tuple(ordered_ids),
        rationale=rationale,
        request_hash="",
        raw_verdict=text,
    )


# ---------------------------------------------------------------- transport
def _parse_endpoint(endpoint: Any) -> str:
    """``unix:///<normalized absolute path>`` -> filesystem path."""
    if not isinstance(endpoint, str) or not endpoint.startswith("unix://"):
        raise _error(
            "judge endpoint must start with unix:// followed by an absolute path",
            "judge_bad_endpoint",
        )
    path = endpoint[len("unix://") :]
    if not path.startswith("/"):
        raise _error("judge endpoint path must be absolute", "judge_bad_endpoint")
    if "\x00" in path:
        raise _error("judge endpoint path contains NUL", "judge_bad_endpoint")
    if "\\" in path or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path):
        raise _error("judge endpoint path contains a control character", "judge_bad_endpoint")
    parts = path.split("/")[1:]
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise _error(
            "judge endpoint path must be normalized (no empty, '.' or '..' segments)",
            "judge_bad_endpoint",
        )
    return path


def _read_response(sock: socket.socket, deadline: float, timeout_ms: int, path: str) -> bytes:
    """Read one newline- or EOF-framed response within the remaining budget."""
    buf = bytearray()
    while True:
        if buf.find(b"\n") != -1:
            break
        if len(buf) > MAX_RESPONSE_BYTES:
            raise _error(
                f"judge response exceeds {MAX_RESPONSE_BYTES} bytes",
                "judge_response_too_large",
                path=path,
            )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _error(
                f"judge response timed out after {timeout_ms}ms", "judge_timeout", path=path
            )
        sock.settimeout(remaining)
        try:
            chunk = sock.recv(_READ_CHUNK)
        except (TimeoutError, socket.timeout):
            raise _error(
                f"judge response timed out after {timeout_ms}ms", "judge_timeout", path=path
            ) from None
        except OSError as exc:
            raise _error(
                f"judge receive failed: {exc.strerror or exc}", "judge_transport", path=path
            ) from None
        if not chunk:
            break
        buf += chunk

    idx = buf.find(b"\n")
    if idx != -1:
        payload = bytes(buf[:idx])
        trailing = bytes(buf[idx + 1 :])
        if trailing:
            raise _error(
                "judge response has bytes after the framing newline",
                "judge_response_trailing",
                path=path,
            )
        if len(payload) > MAX_RESPONSE_BYTES:
            raise _error(
                f"judge response exceeds {MAX_RESPONSE_BYTES} bytes",
                "judge_response_too_large",
                path=path,
            )
        # One short probe: a responder that dribbles extra bytes right after the
        # newline is rejected; EOF or silence is fine.
        sock.settimeout(_TRAILING_PROBE_SECONDS)
        try:
            extra = sock.recv(1)
        except (TimeoutError, socket.timeout, BlockingIOError):
            extra = b""
        except OSError:
            extra = b""
        if extra:
            raise _error(
                "judge response has bytes after the framing newline",
                "judge_response_trailing",
                path=path,
            )
    else:
        payload = bytes(buf)
        if len(payload) > MAX_RESPONSE_BYTES:
            raise _error(
                f"judge response exceeds {MAX_RESPONSE_BYTES} bytes",
                "judge_response_too_large",
                path=path,
            )
    if payload.endswith(b"\r"):
        payload = payload[:-1]
    if not payload.strip():
        raise _error("judge response is empty", "judge_empty_response", path=path)
    return payload


def request_verdict(endpoint: str, request: dict, *, timeout_ms: int = 5000) -> JudgeOutcome:
    """Send *request* once over AF_UNIX and return the validated verdict.

    ``timeout_ms`` must satisfy ``0 < timeout_ms <= 5000`` (otherwise
    ``ValueError``).  The whole exchange shares one timeout budget; the socket
    is always closed in ``finally`` and there is no retry.
    """
    if isinstance(timeout_ms, bool) or not isinstance(timeout_ms, int):
        raise ValueError("timeout_ms must be an int in 1..5000")
    if not (0 < timeout_ms <= MAX_TIMEOUT_MS):
        raise ValueError("timeout_ms must be in 1..5000")
    path = _parse_endpoint(endpoint)

    if not isinstance(request, dict):
        raise _error("judge request must be an object", "judge_bad_request")
    request_id = request.get("request_id")
    req_findings = request.get("findings")
    if not isinstance(request_id, str) or not isinstance(req_findings, list):
        raise _error("judge request lacks request_id or findings", "judge_bad_request")
    finding_ids: set[str] = set()
    for item in req_findings:
        if not isinstance(item, dict) or not isinstance(item.get("finding_id"), str):
            raise _error("judge request finding lacks finding_id", "judge_bad_request")
        finding_ids.add(item["finding_id"])

    request_bytes = _encode_request(request)
    timeout_s = min(timeout_ms / 1000.0, MAX_TIMEOUT_SECONDS)
    deadline = time.monotonic() + timeout_s

    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        raise _error(
            f"judge socket creation failed: {exc.strerror or exc}",
            "judge_transport",
            path=path,
        ) from None
    try:
        try:
            sock.settimeout(timeout_s)
        except OSError as exc:
            raise _error(
                f"judge socket setup failed: {exc.strerror or exc}",
                "judge_transport",
                path=path,
            ) from None
        try:
            sock.connect(path)
        except (TimeoutError, socket.timeout):
            raise _error(
                f"judge connect timed out after {timeout_ms}ms",
                "judge_connect_timeout",
                path=path,
            ) from None
        except OSError as exc:
            raise _error(
                f"judge connect failed: {exc.strerror or exc}",
                "judge_connect_failed",
                path=path,
            ) from None

        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise _error(
                f"judge request timed out after {timeout_ms}ms", "judge_timeout", path=path
            )
        try:
            sock.settimeout(remaining)
        except OSError as exc:
            raise _error(
                f"judge socket setup failed: {exc.strerror or exc}",
                "judge_transport",
                path=path,
            ) from None
        try:
            sock.sendall(request_bytes + b"\n")
        except (TimeoutError, socket.timeout):
            raise _error(
                f"judge send timed out after {timeout_ms}ms", "judge_timeout", path=path
            ) from None
        except OSError as exc:
            raise _error(
                f"judge send failed: {exc.strerror or exc}", "judge_transport", path=path
            ) from None

        payload = _read_response(sock, deadline, timeout_ms, path)
    finally:
        try:
            sock.close()
        except OSError:
            pass

    outcome = validate_verdict(payload, request_id=request_id, finding_ids=finding_ids)
    # The request bytes are canonical JSON of ``request``, so this equals
    # core.canonical_hash(request); it is the hash of exactly what was sent.
    request_hash = core.sha256_bytes(request_bytes)
    return dataclasses.replace(outcome, request_hash=request_hash)



def legacy_advice(config: dict, findings: list[core.Finding], edges: list[dict], policy_hash: str) -> dict:
    """Support old Unix reviewers without giving their answer enforcement authority."""
    try:
        request = build_request(findings, edges=edges, policy_hash=policy_hash)
        result = request_verdict(config["endpoint"], request, timeout_ms=config["timeout_ms"])
    except core.JudgeError:
        return {"used": True, "verdict": None, "request_hash": None}
    return {"used": True, "verdict": result.verdict, "request_hash": result.request_hash}
