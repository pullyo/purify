"""Online OSV / registry enrichment for audit-harness (M4, W4-A).

Standard library only.  This module is the *only* place that performs network
access; it validates every URL against a small allowlist of hosts, verifies TLS
with the system trust store, enforces byte/page/time budgets, and caches only
cleaned, successful metadata through :mod:`aharness.trust`.

Design decisions documented here because the contract asks for them:

* Fetcher errors: the injected/default fetcher raises ``core.OnlineError``
  (never a separate transport exception).  Codes in ``_NON_RETRYABLE_CODES``
  (redirect policy, URL/host policy, response size) are never retried; any
  other error is treated as a retryable transport failure.
* OSV 400 fallback: a batch response with HTTP 400 is retried as one-query
  batches using the *same* ``POST /v1/querybatch`` endpoint (documented choice
  between ``/v1/query`` and a one-query batch), at most
  ``MAX_BAD_REQUEST_REFETCH`` single-query requests in total.
* Cache payloads store only parsed fields (never raw response bodies).  Each
  payload carries ``fetched_at`` so the caller-supplied ``now`` argument can
  drive TTL decisions deterministically in tests.
* Scope of ``queries``/``pages``/``details`` counters: ``queries`` is the
  number of unique OSV dependency queries in this run; ``pages`` is the number
  of OSV batch pagination rounds (including cache hits); ``details`` is the
  number of unique vulnerability ids resolved (network or cache).
"""
from __future__ import annotations

import http.client
import json
import math
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Any, Callable

from . import core, trust

# --------------------------------------------------------------------------- constants
OSV_HOST = "api.osv.dev"
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/"      # + vuln id
PYPI_URL = "https://pypi.org/pypi/{name}/{version}/json"
NPM_URL = "https://registry.npmjs.org/{name}"
OSV_MAX_BYTES = 32 * 1024 * 1024
REGISTRY_MAX_BYTES = 2 * 1024 * 1024
OSV_TTL_SECONDS = 24 * 3600
REGISTRY_TTL_SECONDS = 7 * 24 * 3600
MAX_QUERIES = 300
MAX_PAGES = 5
MAX_DETAILS = 300
MAX_ONLINE_SECONDS = 60.0
MAX_CONSECUTIVE_FAILURES = 5
MAX_RETRIES = 2                  # total 3 attempts
MAX_BAD_REQUEST_REFETCH = 20
ONLINE_PARSER_VERSION = "online-1"

ALLOWED_HOSTS = frozenset({OSV_HOST, "pypi.org", "registry.npmjs.org"})

_MAX_CACHE_PAYLOAD_BYTES = 1 << 20  # 1 MiB cleaned-payload cap
_OSV_ECOSYSTEM = {
    "npm": "npm",
    "pip": "PyPI",
    "go": "Go",
    "cargo": "cargo",
    "composer": "Packagist",
    "gem": "RubyGems",
}
_SEVERITIES = frozenset(("CRITICAL", "HIGH", "MODERATE", "LOW", "UNKNOWN"))

# Fetcher OnlineError codes that must never be retried.
_NON_RETRYABLE_CODES = frozenset(
    ("online_redirect", "online_too_large", "online_host", "online_url")
)


# --------------------------------------------------------------------------- time hooks
def _monotonic() -> float:
    """Budget clock; a module-level hook so tests can patch it deterministically."""
    return time.monotonic()


def _wall_time() -> float:
    """Wall clock used only when no ``now`` argument is given."""
    return time.time()


# --------------------------------------------------------------------------- result
@dataclass
class OnlineResult:
    vuln_hits: list[dict[str, Any]] = field(default_factory=list)
    license_by_name: dict[str, str] = field(default_factory=dict)
    queries: int = 0
    cache_hits: int = 0
    details: int = 0
    pages: int = 0
    coverage_cve: str = "NOT_REQUESTED"
    coverage_registry: str = "NOT_REQUESTED"


# --------------------------------------------------------------------------- validation helpers
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_NPM_SCOPED_RE = re.compile(
    r"^@[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$"
)
# Token-level version filter: starts with alnum, allows PEP 440 epoch/local and
# semver pre-release characters; no whitespace, quotes, or URL syntax.
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+!-]{0,127}$")


def _valid_name(ecosystem: str, name: Any) -> bool:
    if not isinstance(name, str):
        return False
    if ecosystem == "npm" and name.startswith("@"):
        return _NPM_SCOPED_RE.fullmatch(name) is not None
    if _NAME_RE.fullmatch(name) is None:
        return False
    if "//" in name or ".." in name.split("/"):
        return False
    if name.endswith("/"):
        return False
    return True


def _valid_version(version: Any) -> bool:
    if not isinstance(version, str):
        return False
    if _VERSION_RE.fullmatch(version) is None:
        return False
    if ".." in version:
        return False
    return True


def _vuln_id_ok(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    if not (1 <= len(value) <= 256):
        return False
    if value.strip() != value:
        return False
    for ch in value:
        if ch.isspace() or not ch.isprintable():
            return False
    return True


def _validate_url(url: str) -> str:
    """Allow only HTTPS URLs on the three contract hosts (no userinfo/alt port)."""
    if not isinstance(url, str) or url == "":
        raise core.OnlineError("invalid online URL", path=str(url)[:core.MAX_PATH_CHARS], code="online_url")
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise core.OnlineError(f"invalid online URL: {exc}", code="online_url") from exc
    if parts.scheme != "https":
        raise core.OnlineError(
            f"online URL must use https: {url}", path=url[:core.MAX_PATH_CHARS], code="online_url"
        )
    if parts.username is not None or parts.password is not None:
        raise core.OnlineError(
            "online URL must not contain credentials", path=url[:core.MAX_PATH_CHARS], code="online_url"
        )
    host = (parts.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise core.OnlineError(
            f"online host not allowed: {host or '<none>'}",
            path=url[:core.MAX_PATH_CHARS],
            code="online_host",
        )
    try:
        port = parts.port
    except ValueError as exc:
        raise core.OnlineError(f"invalid online URL port: {exc}", code="online_url") from exc
    if port not in (None, 443):
        raise core.OnlineError(
            f"online URL port not allowed: {port}", path=url[:core.MAX_PATH_CHARS], code="online_url"
        )
    if not parts.path.startswith("/") or parts.path == "":
        raise core.OnlineError("online URL path missing", path=url[:core.MAX_PATH_CHARS], code="online_url")
    return url


# --------------------------------------------------------------------------- PEP 440
_PEP440_RE = re.compile(
    r"""^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:(?:[-_.]?)(?P<pre_l>a|b|c|rc|alpha|beta|pre|preview)(?:[-_.]?)(?P<pre_n>[0-9]+)?)?
    (?:(?:-(?P<post_alt>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)(?:[-_.]?)(?P<post_n>[0-9]+)?))?
    (?:(?:[-_.]?)(?P<dev_l>dev)(?:[-_.]?)(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$""",
    re.IGNORECASE | re.VERBOSE | re.ASCII,
)

_PRE_RANK = {
    "a": 0,
    "alpha": 0,
    "b": 1,
    "beta": 1,
    "c": 2,
    "rc": 2,
    "pre": 2,
    "preview": 2,
}


def pep440_key(version: str) -> tuple:
    """Return a deterministic PEP 440 ordering key (epoch, release, pre, post, dev, local).

    Raises ``ValueError`` on a malformed version.
    """
    if not isinstance(version, str):
        raise ValueError("PEP 440 version must be a string")
    match = _PEP440_RE.match(version)
    if match is None:
        raise ValueError(f"invalid PEP 440 version: {version!r}")

    epoch = int(match.group("epoch")) if match.group("epoch") is not None else 0

    release = [int(part) for part in match.group("release").split(".")]
    while len(release) > 1 and release[-1] == 0:
        release.pop()

    pre_l = match.group("pre_l")
    post_alt = match.group("post_alt")
    post_l = match.group("post_l")
    post_present = post_alt is not None or post_l is not None
    dev_present = match.group("dev_l") is not None
    dev_num = int(match.group("dev_n") or 0)

    if pre_l is not None:
        pre_key = (
            1,
            _PRE_RANK[pre_l.lower()],
            int(match.group("pre_n") or 0),
        )
    elif dev_present and not post_present:
        # 1.0.devN sorts before any pre-release of 1.0
        pre_key = (0, 0, 0)
    else:
        pre_key = (2, 0, 0)

    if post_present:
        post_num = int(post_alt) if post_alt is not None else int(match.group("post_n") or 0)
        post_key = (1, post_num)
    else:
        post_key = (0, 0)

    dev_key = (0, dev_num) if dev_present else (1, 0)

    local = match.group("local")
    if local is not None:
        local_parts: list[tuple[int, Any]] = []
        for segment in re.split(r"[-_.]", local.lower()):
            if segment.isdigit():
                local_parts.append((1, int(segment)))
            else:
                local_parts.append((0, segment))
        local_key: tuple = (1, tuple(local_parts))
    else:
        local_key = (0, ())

    return (epoch, tuple(release), pre_key, post_key, dev_key, local_key)


# --------------------------------------------------------------------------- CVSS v3
_AV = {"N": Fraction(85, 100), "A": Fraction(62, 100), "L": Fraction(55, 100), "P": Fraction(2, 10)}
_AC = {"L": Fraction(77, 100), "H": Fraction(44, 100)}
_PR_U = {"N": Fraction(85, 100), "L": Fraction(62, 100), "H": Fraction(27, 100)}
_PR_C = {"N": Fraction(85, 100), "L": Fraction(68, 100), "H": Fraction(5, 10)}
_UI = {"N": Fraction(85, 100), "R": Fraction(62, 100)}
_CIA = {"N": Fraction(0), "L": Fraction(22, 100), "H": Fraction(56, 100)}
_CVSS_REQUIRED = frozenset(("AV", "AC", "PR", "UI", "S", "C", "I", "A"))


def _roundup(value: Fraction) -> float:
    """CVSS roundup: ceil to one decimal place using exact integer arithmetic."""
    scaled = value * 10
    num, den = scaled.numerator, scaled.denominator
    # ceil for a non-negative fraction
    ceil_ten = (num + den - 1) // den
    return float(Fraction(ceil_ten, 10))


def cvss_base_score(vector: str) -> float | None:
    """Compute a CVSS v3.0/v3.1 base score; malformed vectors return ``None``."""
    if not isinstance(vector, str):
        return None
    text = vector.strip()
    if text.startswith("CVSS:3.1/"):
        rest = text[len("CVSS:3.1/") :]
    elif text.startswith("CVSS:3.0/"):
        rest = text[len("CVSS:3.0/") :]
    else:
        return None
    if rest == "":
        return None
    metrics: dict[str, str] = {}
    for part in rest.split("/"):
        if part == "" or ":" not in part:
            return None
        key, _, val = part.partition(":")
        if key in metrics or val == "":
            return None
        metrics[key] = val
    if set(metrics.keys()) != _CVSS_REQUIRED:
        return None
    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        ui = _UI[metrics["UI"]]
        scope = metrics["S"]
        if scope == "U":
            pr = _PR_U[metrics["PR"]]
        elif scope == "C":
            pr = _PR_C[metrics["PR"]]
        else:
            return None
        c = _CIA[metrics["C"]]
        i = _CIA[metrics["I"]]
        a = _CIA[metrics["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = Fraction(642, 100) * iss
    else:
        # CVSS v3.1 Scope Changed impact (contract M4 repair round 1).
        impact = Fraction(752, 100) * (iss - Fraction(325, 10000)) - Fraction(2, 100) * (
            iss - Fraction(2, 100)
        ) ** 15
    exploitability = Fraction(822, 100) * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        base = min(impact + exploitability, Fraction(10))
    else:
        base = min(Fraction(108, 100) * (impact + exploitability), Fraction(10))
    return _roundup(base)


# --------------------------------------------------------------------------- aliases
def merge_aliases(vulns: list[dict]) -> dict[str, str]:
    """Union-find alias merge: every id maps to the lexicographically first id in its group."""
    if not isinstance(vulns, (list, tuple)):
        raise core.OnlineError("merge_aliases expects a list of vulnerability objects", code="online_format")
    parent: dict[str, str] = {}
    size: dict[str, int] = {}

    def add(node: str) -> None:
        if node not in parent:
            parent[node] = node
            size[node] = 1

    def find(node: str) -> str:
        root = node
        while parent[root] != root:
            root = parent[root]
        while parent[node] != root:
            nxt = parent[node]
            parent[node] = root
            node = nxt
        return root

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra == rb:
            return
        if size[ra] < size[rb]:
            ra, rb = rb, ra
        parent[rb] = ra
        size[ra] += size[rb]

    for idx, item in enumerate(vulns):
        if not isinstance(item, dict):
            raise core.OnlineError(
                f"merge_aliases: vulns[{idx}] must be an object", code="online_format"
            )
        vid = item.get("id")
        if not isinstance(vid, str) or vid == "":
            raise core.OnlineError(
                f"merge_aliases: vulns[{idx}].id must be a non-empty string", code="online_format"
            )
        add(vid)
        aliases = item.get("aliases", [])
        if aliases is None:
            aliases = []
        if not isinstance(aliases, list):
            raise core.OnlineError(
                f"merge_aliases: vulns[{idx}].aliases must be a list", code="online_format"
            )
        for aidx, alias in enumerate(aliases):
            if not isinstance(alias, str) or alias == "":
                raise core.OnlineError(
                    f"merge_aliases: vulns[{idx}].aliases[{aidx}] must be a non-empty string",
                    code="online_format",
                )
            add(alias)
            union(vid, alias)

    groups: dict[str, list[str]] = {}
    for node in parent:
        groups.setdefault(find(node), []).append(node)
    mapping: dict[str, str] = {}
    for members in groups.values():
        rep = min(members)
        for member in members:
            mapping[member] = rep
    return {key: mapping[key] for key in sorted(mapping)}


# --------------------------------------------------------------------------- vulnerability scoring
def _score_from_db_value(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        val = float(value)
        if math.isfinite(val) and 0.0 <= val <= 10.0:
            return val
        return None
    if isinstance(value, str):
        text = value.strip()
        if text == "":
            return None
        if text.upper().startswith("CVSS:"):
            return cvss_base_score(text)
        try:
            val = float(text)
        except ValueError:
            return None
        if math.isfinite(val) and 0.0 <= val <= 10.0:
            return val
        return None
    if isinstance(value, dict):
        for key in ("vector", "cvss", "score"):
            if key in value:
                found = _score_from_db_value(value[key])
                if found is not None:
                    return found
        return None
    return None


def vuln_severity_score(vuln: dict[str, Any]) -> float | None:
    """Extract a numeric CVSS v3 base score from an OSV vulnerability object."""
    if not isinstance(vuln, dict):
        return None
    severity = vuln.get("severity")
    if isinstance(severity, list):
        for entry in severity:
            if not isinstance(entry, dict):
                continue
            if entry.get("type") not in ("CVSS_V3", "CVSS_V31"):
                continue
            raw = entry.get("score")
            if isinstance(raw, str):
                score = cvss_base_score(raw)
                if score is not None:
                    return score
    db = vuln.get("database_specific")
    if isinstance(db, dict):
        for key in ("cvss", "severity"):
            if key in db:
                score = _score_from_db_value(db[key])
                if score is not None:
                    return score
    return None


def _severity_label(vuln: dict[str, Any]) -> str:
    db = vuln.get("database_specific")
    if isinstance(db, dict):
        raw = db.get("severity")
        if isinstance(raw, str):
            label = raw.strip().upper()
            if label == "MEDIUM":
                return "MODERATE"
            if label in _SEVERITIES:
                return label
    return "UNKNOWN"


def _summary_text(vuln: dict[str, Any]) -> str:
    raw = vuln.get("summary", "")
    if raw is None:
        return ""
    if not isinstance(raw, str):
        return ""
    return raw[:240]


# --------------------------------------------------------------------------- response parsing
def _parse_json_bytes(raw: Any, label: str) -> Any:
    if not isinstance(raw, (bytes, bytearray)):
        raise core.OnlineError(f"{label}: response body is not bytes", code="online_format")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise core.OnlineError(f"{label}: response is not valid UTF-8: {exc}", code="online_json") from exc
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise core.OnlineError(f"{label}: invalid JSON response: {exc}", code="online_json") from exc


def _parse_batch_obj(obj: Any, expected_len: int) -> list[dict[str, Any]]:
    if not isinstance(obj, dict):
        raise core.OnlineError("OSV querybatch response must be a JSON object", code="online_format")
    results = obj.get("results")
    if not isinstance(results, list) or len(results) != expected_len:
        raise core.OnlineError(
            f"OSV querybatch results length mismatch (expected {expected_len})", code="online_format"
        )
    parsed: list[dict[str, Any]] = []
    for idx, item in enumerate(results):
        if not isinstance(item, dict):
            raise core.OnlineError(
                f"OSV querybatch results[{idx}] must be an object", code="online_format"
            )
        if "error" in item:
            raise core.OnlineError(
                f"OSV querybatch results[{idx}] contains an error entry", code="online_format"
            )
        vulns = item.get("vulns", [])
        if vulns is None:
            vulns = []
        if not isinstance(vulns, list):
            raise core.OnlineError(
                f"OSV querybatch results[{idx}].vulns must be a list", code="online_format"
            )
        ids: list[str] = []
        for vidx, entry in enumerate(vulns):
            if not isinstance(entry, dict):
                raise core.OnlineError(
                    f"OSV querybatch results[{idx}].vulns[{vidx}] must be an object",
                    code="online_format",
                )
            vid = entry.get("id")
            if not _vuln_id_ok(vid):
                raise core.OnlineError(
                    f"OSV querybatch results[{idx}].vulns[{vidx}].id is invalid",
                    code="online_format",
                )
            ids.append(vid)
        token = item.get("next_page_token")
        if token is not None and (not isinstance(token, str) or token == "" or len(token) > 4096):
            raise core.OnlineError(
                f"OSV querybatch results[{idx}].next_page_token is invalid", code="online_format"
            )
        parsed.append({"vuln_ids": ids, "next_page_token": token})
    return parsed


def _parse_detail_obj(obj: Any, requested_id: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise core.OnlineError("OSV vulnerability detail must be a JSON object", code="online_format")
    vid = obj.get("id")
    if not isinstance(vid, str) or vid == "":
        raise core.OnlineError("OSV vulnerability detail missing id", code="online_format")
    if vid != requested_id:
        raise core.OnlineError(
            f"OSV vulnerability detail id mismatch: requested {requested_id}, got {vid}",
            code="online_format",
        )
    aliases_raw = obj.get("aliases", [])
    if aliases_raw is None:
        aliases_raw = []
    if not isinstance(aliases_raw, list):
        raise core.OnlineError("OSV vulnerability aliases must be a list", code="online_format")
    aliases: list[str] = []
    for aidx, alias in enumerate(aliases_raw):
        if not isinstance(alias, str) or alias == "":
            raise core.OnlineError(
                f"OSV vulnerability aliases[{aidx}] must be a non-empty string", code="online_format"
            )
        aliases.append(alias)
    aliases = sorted(set(aliases))

    severity = obj.get("severity")
    if severity is not None:
        if not isinstance(severity, list):
            raise core.OnlineError("OSV vulnerability severity must be a list", code="online_format")
        for sidx, entry in enumerate(severity):
            if not isinstance(entry, dict):
                raise core.OnlineError(
                    f"OSV vulnerability severity[{sidx}] must be an object", code="online_format"
                )
            stype = entry.get("type")
            if stype is not None and not isinstance(stype, str):
                raise core.OnlineError(
                    f"OSV vulnerability severity[{sidx}].type must be a string", code="online_format"
                )
            sscore = entry.get("score")
            if sscore is not None and not isinstance(sscore, str):
                raise core.OnlineError(
                    f"OSV vulnerability severity[{sidx}].score must be a string", code="online_format"
                )
    db = obj.get("database_specific")
    if db is not None and not isinstance(db, dict):
        raise core.OnlineError("OSV vulnerability database_specific must be an object", code="online_format")
    summary_raw = obj.get("summary", "")
    if summary_raw is None:
        summary = ""
    elif isinstance(summary_raw, str):
        summary = summary_raw[:240]
    else:
        raise core.OnlineError("OSV vulnerability summary must be a string", code="online_format")

    return {
        "id": vid,
        "aliases": aliases,
        "score": vuln_severity_score(obj),
        "severity": _severity_label(obj),
        "summary": summary,
    }


# --------------------------------------------------------------------------- cache payload validation
def _cache_base_ok(payload: Any, kind: str, ttl: int, now_ts: float) -> bool:
    if not isinstance(payload, dict):
        return False
    if payload.get("kind") != kind:
        return False
    fetched = payload.get("fetched_at")
    if isinstance(fetched, bool) or not isinstance(fetched, (int, float)):
        return False
    fetched_f = float(fetched)
    if not math.isfinite(fetched_f):
        return False
    if now_ts - fetched_f > ttl:
        return False
    return True


def _parse_cached_batch(payload: Any, expected_len: int, now_ts: float) -> list[dict[str, Any]] | None:
    if not _cache_base_ok(payload, "osv_batch", OSV_TTL_SECONDS, now_ts):
        return None
    results = payload.get("results")
    if not isinstance(results, list) or len(results) != expected_len:
        return None
    out: list[dict[str, Any]] = []
    for item in results:
        if not isinstance(item, dict):
            return None
        ids = item.get("vuln_ids")
        if not isinstance(ids, list) or not all(_vuln_id_ok(x) for x in ids):
            return None
        token = item.get("next_page_token")
        if token is not None and (not isinstance(token, str) or token == ""):
            return None
        out.append({"vuln_ids": list(ids), "next_page_token": token})
    return out


def _parse_cached_detail(payload: Any, vid: str, now_ts: float) -> dict[str, Any] | None:
    if not _cache_base_ok(payload, "osv_detail", OSV_TTL_SECONDS, now_ts):
        return None
    if payload.get("id") != vid:
        return None
    aliases = payload.get("aliases")
    if not isinstance(aliases, list) or not all(isinstance(a, str) and a != "" for a in aliases):
        return None
    score = payload.get("score")
    if score is not None:
        if isinstance(score, bool) or not isinstance(score, (int, float)):
            return None
        if not math.isfinite(float(score)) or not (0.0 <= float(score) <= 10.0):
            return None
        score = float(score)
    severity = payload.get("severity")
    if not isinstance(severity, str) or severity not in _SEVERITIES:
        return None
    summary = payload.get("summary")
    if not isinstance(summary, str):
        return None
    return {
        "id": vid,
        "aliases": sorted(set(aliases)),
        "score": score,
        "severity": severity,
        "summary": summary[:240],
    }


def _parse_cached_registry(payload: Any, now_ts: float) -> str | None:
    if not _cache_base_ok(payload, "registry_license", REGISTRY_TTL_SECONDS, now_ts):
        return None
    lic = payload.get("license")
    if not isinstance(lic, str) or lic.strip() == "":
        return None
    return lic


# --------------------------------------------------------------------------- registry license extraction
def _license_from_pypi(obj: Any) -> str | None:
    if not isinstance(obj, dict):
        raise core.OnlineError("PyPI response must be a JSON object", code="online_format")
    info = obj.get("info")
    if not isinstance(info, dict):
        raise core.OnlineError("PyPI response missing info object", code="online_format")
    lic = info.get("license")
    if lic is not None and not isinstance(lic, str):
        raise core.OnlineError("PyPI info.license must be a string or null", code="online_format")
    if isinstance(lic, str):
        text = lic.strip()
        if text and text.upper() != "UNKNOWN":
            return text
    classifiers = info.get("classifiers", [])
    if classifiers is None:
        classifiers = []
    if not isinstance(classifiers, list):
        raise core.OnlineError("PyPI info.classifiers must be a list", code="online_format")
    for entry in classifiers:
        if not isinstance(entry, str):
            raise core.OnlineError("PyPI info.classifiers entries must be strings", code="online_format")
        stripped = entry.strip()
        if stripped.startswith("License :: OSI Approved ::"):
            return stripped
    return None


def _npm_license_value(value: Any) -> str | None:
    if isinstance(value, str):
        text = value.strip()
        return text or None
    if isinstance(value, dict):
        typ = value.get("type")
        if isinstance(typ, str):
            text = typ.strip()
            return text or None
        return None
    if isinstance(value, list):
        return _npm_licenses_array(value)
    return None


def _npm_licenses_array(items: Any) -> str | None:
    if not isinstance(items, list):
        return None
    values: list[str] = []
    for item in items:
        if isinstance(item, str):
            text = item.strip()
        elif isinstance(item, dict) and isinstance(item.get("type"), str):
            text = item["type"].strip()
        else:
            text = ""
        if text and text not in values:
            values.append(text)
    if not values:
        return None
    if len(values) == 1:
        return values[0]
    return " OR ".join(values)


def _extract_npm_license_from_node(node: Any) -> str | None:
    if not isinstance(node, dict):
        return None
    if "license" in node:
        found = _npm_license_value(node.get("license"))
        if found:
            return found
    if "licenses" in node:
        found = _npm_licenses_array(node.get("licenses"))
        if found:
            return found
    return None


def _license_from_npm(obj: Any, version: str | None) -> str | None:
    if not isinstance(obj, dict):
        raise core.OnlineError("npm registry response must be a JSON object", code="online_format")
    if version is not None:
        versions = obj.get("versions")
        if isinstance(versions, dict) and version in versions:
            entry = versions[version]
            if not isinstance(entry, dict):
                raise core.OnlineError("npm version entry must be an object", code="online_format")
            found = _extract_npm_license_from_node(entry)
            if found:
                return found
    return _extract_npm_license_from_node(obj)


# --------------------------------------------------------------------------- request client
class _OnlineClient:
    def __init__(
        self,
        ctx: core.Context,
        fetcher: Callable[..., tuple[int, dict[str, str], bytes]],
        now_ts: float,
        sleeper: Callable[[float], Any],
    ) -> None:
        self.ctx = ctx
        self.fetcher = fetcher
        self.now_ts = now_ts
        self.sleeper = sleeper
        self.start = _monotonic()
        self.consecutive_failures = 0
        self.cache_hits = 0
        self.pages = 0
        self.queries = 0
        self.details = 0
        self.bad_request_refetches = 0
        self.cve_network_responses = 0
        self.cve_cache_hits = 0
        self.registry_network_responses = 0
        self.registry_cache_hits = 0

    # ---- time budget ---------------------------------------------------
    def _next_timeout(self) -> float:
        now_m = _monotonic()
        elapsed = now_m - self.start
        if elapsed > MAX_ONLINE_SECONDS:
            raise core.OnlineError(
                f"online time budget exceeded: {elapsed:.3f}s > {MAX_ONLINE_SECONDS}s",
                code="online_budget",
            )
        remaining = MAX_ONLINE_SECONDS - elapsed
        if remaining <= 0:
            raise core.OnlineError(
                f"online time budget exhausted after {elapsed:.3f}s", code="online_budget"
            )
        return remaining

    def _after_response_time_check(self) -> None:
        elapsed = _monotonic() - self.start
        if elapsed > MAX_ONLINE_SECONDS:
            raise core.OnlineError(
                f"online time budget exceeded: {elapsed:.3f}s > {MAX_ONLINE_SECONDS}s",
                code="online_budget",
            )

    # ---- failure accounting -------------------------------------------
    def _record_failure(self, message: str) -> None:
        self.consecutive_failures += 1
        if self.consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
            raise core.OnlineError(
                f"too many consecutive online failures ({self.consecutive_failures}): {message}",
                code="online_failures",
            )

    def _backoff(self, attempt: int) -> None:
        delay = 0.5 * (2 ** attempt)
        try:
            self.sleeper(delay)
        except core.HarnessError:
            raise
        except Exception as exc:  # noqa: BLE001 - normalize sleeper failures
            raise core.OnlineError(f"sleeper failed: {exc}", code="online_transport") from exc

    # ---- low-level request with retries --------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | None,
        headers: dict[str, str],
        max_bytes: int,
        allow_redirects: bool,
        redirect_same_host_only: bool,
    ) -> tuple[int, dict[str, str], bytes]:
        _validate_url(url)
        for attempt in range(MAX_RETRIES + 1):
            timeout = self._next_timeout()
            try:
                result = self.fetcher(
                    method,
                    url,
                    body=body,
                    headers=dict(headers),
                    timeout=timeout,
                    max_bytes=max_bytes,
                    allow_redirects=allow_redirects,
                    redirect_same_host_only=redirect_same_host_only,
                )
            except core.OnlineError as exc:
                self._after_response_time_check()
                if exc.code in _NON_RETRYABLE_CODES:
                    raise
                self._record_failure(exc.message)
                if attempt < MAX_RETRIES:
                    self._backoff(attempt)
                    continue
                raise core.OnlineError(
                    f"online request failed after {MAX_RETRIES + 1} attempts: {exc.message}",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_transport",
                ) from exc
            except Exception as exc:  # noqa: BLE001 - normalize transport exceptions
                self._after_response_time_check()
                message = f"{type(exc).__name__}: {exc}"
                self._record_failure(message)
                if attempt < MAX_RETRIES:
                    self._backoff(attempt)
                    continue
                raise core.OnlineError(
                    f"online request failed after {MAX_RETRIES + 1} attempts: {message}",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_transport",
                ) from exc

            self._after_response_time_check()
            if not isinstance(result, tuple) or len(result) != 3:
                raise core.OnlineError("fetcher returned a malformed response tuple", code="online_format")
            status, resp_headers, data = result
            if isinstance(status, bool) or not isinstance(status, int):
                raise core.OnlineError("fetcher returned a non-integer status", code="online_format")
            if not isinstance(data, (bytes, bytearray)):
                raise core.OnlineError("fetcher returned a non-bytes body", code="online_format")
            raw = bytes(data)
            header_dict = resp_headers if isinstance(resp_headers, dict) else {}
            if len(raw) > max_bytes:
                raise core.OnlineError(
                    f"response body exceeds max_bytes={max_bytes}: {url}",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_too_large",
                )

            if status >= 500:
                message = f"HTTP {status} from {url}"
                self._record_failure(message)
                if attempt < MAX_RETRIES:
                    self._backoff(attempt)
                    continue
                raise core.OnlineError(message, path=url[:core.MAX_PATH_CHARS], code="online_http")
            if 300 <= status < 400:
                raise core.OnlineError(
                    f"redirect rejected (status {status}): {url}",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_redirect",
                )
            if 400 <= status < 500:
                if status in (400, 404):
                    self.consecutive_failures = 0
                    return status, header_dict, raw
                raise core.OnlineError(
                    f"HTTP {status} from {url}", path=url[:core.MAX_PATH_CHARS], code="online_http"
                )
            if not (200 <= status < 300):
                raise core.OnlineError(
                    f"unexpected HTTP status {status} from {url}",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_http",
                )
            self.consecutive_failures = 0
            return status, header_dict, raw
        # pragma: no cover - loop always returns or raises
        raise core.OnlineError("online request loop exhausted", code="online_transport")

    # ---- cache helpers -------------------------------------------------
    def key_material(self, url: str, body: bytes | None) -> dict[str, str]:
        if body is None:
            body_text = ""
        else:
            try:
                body_text = bytes(body).decode("utf-8")
            except UnicodeDecodeError:
                body_text = bytes(body).hex()
        return {
            "content_hash": core.sha256_text("HTTPGET " + url),
            "ruleset_version": core.RULESET_VERSION,
            "policy_hash": self.ctx.policy_hash,
            "allowlist_hash": self.ctx.allowlist_hash,
            "provenance": "ONLINE",
            "parser_version": ONLINE_PARSER_VERSION,
            "query_hash": core.sha256_text(body_text),
        }

    def cache_get(self, km: dict[str, str]) -> Any:
        # TrustError propagates (never silently treated as a miss).
        return trust.cache_get(Path(self.ctx.root), "HTTP_METADATA", km)

    def cache_put(self, km: dict[str, str], payload: dict[str, Any], ttl_seconds: int) -> bool:
        try:
            encoded = core.canonical_json(payload).encode("utf-8")
        except (TypeError, ValueError, RecursionError, UnicodeEncodeError) as exc:
            raise core.OnlineError(
                f"cache payload is not serializable: {exc}", code="online_cache_payload"
            ) from exc
        if len(encoded) > _MAX_CACHE_PAYLOAD_BYTES:
            # Contract: payload-too-large skips caching and continues.
            return False
        trust.cache_put(
            Path(self.ctx.root), "HTTP_METADATA", km, payload, ttl_seconds=ttl_seconds
        )
        return True


# --------------------------------------------------------------------------- OSV lookups
def _osv_post_batch(client: _OnlineClient, batch_queries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    body_bytes = core.canonical_json({"queries": batch_queries}).encode("utf-8")
    url = OSV_BATCH_URL
    _validate_url(url)
    km = client.key_material(url, body_bytes)
    cached = client.cache_get(km)
    parsed_cache = _parse_cached_batch(cached, len(batch_queries), client.now_ts)
    if parsed_cache is not None:
        client.cache_hits += 1
        client.cve_cache_hits += 1
        return parsed_cache

    status, _headers, raw = client.request(
        "POST",
        url,
        body=body_bytes,
        headers={"Accept": "application/json", "Content-Type": "application/json"},
        max_bytes=OSV_MAX_BYTES,
        allow_redirects=False,
        redirect_same_host_only=False,
    )
    client.cve_network_responses += 1
    if status == 400:
        if len(batch_queries) == 1:
            raise core.OnlineError(
                "OSV querybatch rejected a single query with HTTP 400",
                path=url[:core.MAX_PATH_CHARS],
                code="online_bad_request",
            )
        # Documented fallback: re-query each item individually through the same
        # POST /v1/querybatch endpoint with a one-item "queries" list.
        results: list[dict[str, Any]] = []
        for query in batch_queries:
            client.bad_request_refetches += 1
            if client.bad_request_refetches > MAX_BAD_REQUEST_REFETCH:
                raise core.OnlineError(
                    f"OSV HTTP 400 single-query refetch limit exceeded ({MAX_BAD_REQUEST_REFETCH})",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_bad_request",
                )
            results.extend(_osv_post_batch(client, [query]))
        return results
    if status == 404:
        raise core.OnlineError("OSV querybatch endpoint returned HTTP 404", path=url[:core.MAX_PATH_CHARS], code="online_http404")
    if not (200 <= status < 300):
        raise core.OnlineError(
            f"unexpected OSV querybatch status {status}", path=url[:core.MAX_PATH_CHARS], code="online_http"
        )
    obj = _parse_json_bytes(raw, "OSV querybatch")
    parsed = _parse_batch_obj(obj, len(batch_queries))
    payload = {"kind": "osv_batch", "fetched_at": client.now_ts, "results": parsed}
    client.cache_put(km, payload, OSV_TTL_SECONDS)
    return parsed


def _osv_query_all(client: _OnlineClient, queries: list[dict[str, Any]]) -> list[list[str]]:
    """Run batch queries with OSV next_page_token pagination (at most MAX_PAGES rounds)."""
    accumulated: list[list[str]] = [[] for _ in queries]
    active: list[tuple[int, dict[str, Any]]] = list(enumerate(queries))
    page_round = 0
    while active:
        page_round += 1
        if page_round > MAX_PAGES:
            raise core.OnlineError(
                f"OSV pagination exceeded MAX_PAGES={MAX_PAGES}", code="online_pages"
            )
        batch_queries = [body for _idx, body in active]
        results = _osv_post_batch(client, batch_queries)
        client.pages += 1
        next_active: list[tuple[int, dict[str, Any]]] = []
        for (idx, body), result in zip(active, results):
            accumulated[idx].extend(result["vuln_ids"])
            token = result["next_page_token"]
            if token is not None:
                if page_round >= MAX_PAGES:
                    raise core.OnlineError(
                        f"OSV pagination exceeded MAX_PAGES={MAX_PAGES}", code="online_pages"
                    )
                next_body = dict(body)
                next_body["page_token"] = token
                next_active.append((idx, next_body))
        active = next_active
    return accumulated


def _fetch_detail(client: _OnlineClient, vid: str) -> dict[str, Any]:
    url = OSV_VULN_URL + urllib.parse.quote(vid, safe="")
    _validate_url(url)
    km = client.key_material(url, None)
    cached = client.cache_get(km)
    parsed_cache = _parse_cached_detail(cached, vid, client.now_ts)
    if parsed_cache is not None:
        client.cache_hits += 1
        client.cve_cache_hits += 1
        return parsed_cache

    status, _headers, raw = client.request(
        "GET",
        url,
        body=None,
        headers={"Accept": "application/json"},
        max_bytes=OSV_MAX_BYTES,
        allow_redirects=False,
        redirect_same_host_only=False,
    )
    client.cve_network_responses += 1
    if status == 404:
        raise core.OnlineError(
            f"OSV vulnerability detail not found: {vid}",
            path=url[:core.MAX_PATH_CHARS],
            code="online_http404",
        )
    if status == 400:
        raise core.OnlineError(
            f"OSV vulnerability detail rejected with HTTP 400: {vid}",
            path=url[:core.MAX_PATH_CHARS],
            code="online_bad_request",
        )
    if not (200 <= status < 300):
        raise core.OnlineError(
            f"unexpected OSV detail status {status}", path=url[:core.MAX_PATH_CHARS], code="online_http"
        )
    obj = _parse_json_bytes(raw, "OSV vulnerability detail")
    parsed = _parse_detail_obj(obj, vid)
    payload = {
        "kind": "osv_detail",
        "fetched_at": client.now_ts,
        "id": parsed["id"],
        "aliases": list(parsed["aliases"]),
        "score": parsed["score"],
        "severity": parsed["severity"],
        "summary": parsed["summary"],
    }
    client.cache_put(km, payload, OSV_TTL_SECONDS)
    return parsed


# --------------------------------------------------------------------------- registry lookups
def _license_version(dep: Any) -> tuple[str | None, bool]:
    exact = getattr(dep, "exact_version", None)
    if isinstance(exact, str) and _valid_version(exact):
        return exact, True
    resolved = getattr(dep, "resolved", None)
    candidates: list[str] = []
    if isinstance(resolved, (list, tuple)):
        for value in resolved:
            if isinstance(value, str) and _valid_version(value):
                candidates.append(value)
    if candidates:
        try:
            candidates.sort(key=pep440_key)
        except ValueError:
            candidates.sort()
        return candidates[-1], False
    version = getattr(dep, "version", "")
    if isinstance(version, str) and _valid_version(version):
        return version, False
    return None, False


def _collect_registry_targets(deps: list[Any]) -> list[dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for dep in deps:
        # Contract M4 repair round 1: only public registry dependencies may
        # leave the machine (never git/path/url/workspace/internal packages).
        if getattr(dep, "public", None) is not True:
            continue
        if getattr(dep, "source_type", None) != "registry":
            continue
        ecosystem = getattr(dep, "ecosystem", None)
        name = getattr(dep, "name", None)
        if ecosystem not in ("pip", "npm"):
            continue
        if not isinstance(name, str) or not _valid_name(ecosystem, name):
            continue
        version, is_exact = _license_version(dep)
        # A version is required for a version-specific registry lookup; when
        # the version is unknown the dependency is skipped entirely.
        if version is None:
            continue
        key = f"{ecosystem}:{name}"
        groups.setdefault(key, []).append(
            {
                "key": key,
                "ecosystem": ecosystem,
                "name": name,
                "version": version,
                "is_exact": is_exact,
                "manifest": str(getattr(dep, "manifest", "")),
            }
        )
    targets: list[dict[str, Any]] = []
    for key in sorted(groups):
        candidates = sorted(
            groups[key],
            key=lambda rec: (
                0 if rec["is_exact"] else 1,
                0 if rec["version"] is not None else 1,
                rec["manifest"],
                rec["version"] or "",
            ),
        )
        chosen = candidates[0]
        if chosen["ecosystem"] == "pip":
            url = PYPI_URL.format(
                name=urllib.parse.quote(chosen["name"], safe=""),
                version=urllib.parse.quote(chosen["version"], safe=""),
            )
        else:
            # Version-specific endpoint (contract M4 repair round 1):
            # https://registry.npmjs.org/{name}/{version}.  Scoped names are
            # quoted as a single path segment (e.g. @scope/name ->
            # %40scope%2Fname), which the npm registry accepts.
            url = (
                NPM_URL.format(name=urllib.parse.quote(chosen["name"], safe=""))
                + "/"
                + urllib.parse.quote(chosen["version"], safe="")
            )
        targets.append(
            {
                "key": key,
                "ecosystem": chosen["ecosystem"],
                "name": chosen["name"],
                "version": chosen["version"],
                "url": url,
            }
        )
    return targets


def _fetch_registry_license(client: _OnlineClient, target: dict[str, Any]) -> str | None:
    url = target["url"]
    _validate_url(url)
    km = client.key_material(url, None)
    cached = client.cache_get(km)
    cached_license = _parse_cached_registry(cached, client.now_ts)
    if cached_license is not None:
        client.cache_hits += 1
        client.registry_cache_hits += 1
        return cached_license

    status, _headers, raw = client.request(
        "GET",
        url,
        body=None,
        headers={"Accept": "application/json"},
        max_bytes=REGISTRY_MAX_BYTES,
        allow_redirects=True,
        redirect_same_host_only=True,
    )
    client.registry_network_responses += 1
    if status == 404:
        # 404 is a successful lookup with no license; never cached.
        return None
    if status == 400:
        raise core.OnlineError(
            f"registry metadata request rejected with HTTP 400: {url}",
            path=url[:core.MAX_PATH_CHARS],
            code="online_bad_request",
        )
    if not (200 <= status < 300):
        raise core.OnlineError(
            f"unexpected registry status {status}", path=url[:core.MAX_PATH_CHARS], code="online_http"
        )
    obj = _parse_json_bytes(raw, "registry metadata")
    if target["ecosystem"] == "pip":
        license_text = _license_from_pypi(obj)
    else:
        license_text = _license_from_npm(obj, target["version"])
    if license_text:
        payload = {
            "kind": "registry_license",
            "fetched_at": client.now_ts,
            "license": license_text,
        }
        client.cache_put(km, payload, REGISTRY_TTL_SECONDS)
    return license_text


# --------------------------------------------------------------------------- public enrich
def _network_mode(ctx: core.Context) -> str:
    policy = getattr(ctx, "policy", None)
    if not isinstance(policy, dict):
        raise core.OnlineError("context policy is missing", code="online_policy")
    network = policy.get("network")
    if not isinstance(network, dict):
        raise core.OnlineError("context policy.network is missing", code="online_policy")
    mode = network.get("mode")
    if mode not in ("OFF", "OSV_ONLY", "OSV_AND_REGISTRY"):
        raise core.OnlineError(f"unsupported network.mode: {mode!r}", code="online_policy")
    return mode


def _coverage(cache_hits: int, network_responses: int, *, requested: bool) -> str:
    if not requested:
        return "NOT_REQUESTED"
    if cache_hits > 0 and network_responses == 0:
        return "CACHED"
    return "COMPLETE"


def _collect_queries(deps: list[Any]) -> list[dict[str, Any]]:
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    for dep in deps:
        # Contract M4 repair round 1: OSV queries are limited to public registry
        # dependencies; private/internal or non-registry sources never leave
        # the machine.
        if getattr(dep, "public", None) is not True:
            continue
        if getattr(dep, "source_type", None) != "registry":
            continue
        ecosystem = getattr(dep, "ecosystem", None)
        name = getattr(dep, "name", None)
        exact = getattr(dep, "exact_version", None)
        if not isinstance(ecosystem, str) or not isinstance(name, str):
            raise core.OnlineError("malformed dependency object", code="online_dependency")
        osv_ecosystem = _OSV_ECOSYSTEM.get(ecosystem)
        if osv_ecosystem is None:
            continue
        if not _valid_name(ecosystem, name):
            continue
        if not isinstance(exact, str) or not _valid_version(exact):
            continue
        key = (osv_ecosystem, name, exact)
        found[key] = {
            "ecosystem": ecosystem,
            "name": name,
            "version": exact,
            "osv_ecosystem": osv_ecosystem,
        }
    return [found[key] for key in sorted(found)]


def _build_hits(
    query_records: list[dict[str, Any]],
    query_vuln_ids: list[list[str]],
    details_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    alias_input = [
        {"id": rec["id"], "aliases": rec["aliases"]} for rec in details_by_id.values()
    ]
    alias_map = merge_aliases(alias_input) if alias_input else {}
    groups: dict[str, list[str]] = {}
    for vid in alias_map:
        groups.setdefault(alias_map[vid], []).append(vid)

    hits: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    for query, vuln_ids in zip(query_records, query_vuln_ids):
        for vid in vuln_ids:
            if vid not in details_by_id:
                raise core.OnlineError(
                    f"internal: missing OSV detail record for {vid}", code="online_internal"
                )
            rep = alias_map.get(vid, vid)
            dedupe_key = (
                query["ecosystem"],
                query["name"],
                query["version"],
                rep,
            )
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            members = sorted(groups.get(rep, [vid]))
            docs = [details_by_id[m] for m in members if m in details_by_id]
            if not docs:
                docs = [details_by_id[vid]]
            rep_doc = None
            for doc in docs:
                if doc["id"] == rep:
                    rep_doc = doc
                    break
            if rep_doc is None:
                rep_doc = sorted(docs, key=lambda d: d["id"])[0]
            aliases = sorted(set(members) | set(rep_doc["aliases"]))
            aliases = [a for a in aliases if a != rep]
            hits.append(
                {
                    "ecosystem": query["ecosystem"],
                    "name": query["name"],
                    "version": query["version"],
                    "vuln_id": rep,
                    "aliases": aliases,
                    "score": rep_doc["score"],
                    "summary": rep_doc["summary"][:240],
                    "severity": rep_doc["severity"],
                }
            )
    hits.sort(
        key=lambda h: (
            h["ecosystem"],
            h["name"],
            h["version"],
            h["vuln_id"],
        )
    )
    return hits


def enrich_online(
    deps: list[core.Dependency],
    ctx: core.Context,
    *,
    fetcher: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
    now: float | None = None,
    sleeper: Callable[[float], Any] | None = None,
) -> OnlineResult:
    """Enrich merged dependencies with OSV vulnerability hits and registry licenses."""
    mode = _network_mode(ctx)
    if mode == "OFF":
        return OnlineResult()

    if fetcher is None:
        fetcher = _urllib_fetch
    if not callable(fetcher):
        raise core.OnlineError("fetcher must be callable", code="online_usage")
    if sleeper is None:
        sleeper = _default_sleeper
    if not callable(sleeper):
        raise core.OnlineError("sleeper must be callable", code="online_usage")
    now_ts = float(_wall_time() if now is None else now)
    if not math.isfinite(now_ts):
        raise core.OnlineError("now must be a finite epoch timestamp", code="online_usage")

    try:
        dep_list = list(deps)
    except TypeError as exc:
        raise core.OnlineError(f"deps must be iterable: {exc}", code="online_usage") from exc

    want_osv = mode in ("OSV_ONLY", "OSV_AND_REGISTRY")
    want_registry = mode == "OSV_AND_REGISTRY"

    query_records = _collect_queries(dep_list) if want_osv else []
    if len(query_records) > MAX_QUERIES:
        raise core.OnlineError(
            f"online OSV query limit exceeded: {len(query_records)} > {MAX_QUERIES}",
            code="online_query_limit",
        )

    registry_targets = _collect_registry_targets(dep_list) if want_registry else []

    client = _OnlineClient(ctx, fetcher, now_ts, sleeper)
    client.queries = len(query_records) if want_osv else 0

    query_vuln_ids: list[list[str]] = []
    details_by_id: dict[str, dict[str, Any]] = {}
    if want_osv and query_records:
        queries = [
            {
                "version": rec["version"],
                "package": {"name": rec["name"], "ecosystem": rec["osv_ecosystem"]},
            }
            for rec in query_records
        ]
        query_vuln_ids = _osv_query_all(client, queries)
        unique_ids = sorted({vid for ids in query_vuln_ids for vid in ids})
        if len(unique_ids) > MAX_DETAILS:
            raise core.OnlineError(
                f"online OSV detail limit exceeded: {len(unique_ids)} > {MAX_DETAILS}",
                code="online_detail_limit",
            )
        for vid in unique_ids:
            details_by_id[vid] = _fetch_detail(client, vid)
            client.details += 1

    hits = _build_hits(query_records, query_vuln_ids, details_by_id) if want_osv else []

    license_by_name: dict[str, str] = {}
    if want_registry:
        for target in registry_targets:
            license_text = _fetch_registry_license(client, target)
            if license_text:
                license_by_name[target["key"]] = license_text

    coverage_cve = _coverage(
        client.cve_cache_hits,
        client.cve_network_responses,
        requested=want_osv,
    )
    coverage_registry = _coverage(
        client.registry_cache_hits,
        client.registry_network_responses,
        requested=want_registry,
    )
    return OnlineResult(
        vuln_hits=hits,
        license_by_name=dict(sorted(license_by_name.items())),
        queries=client.queries,
        cache_hits=client.cache_hits,
        details=client.details,
        pages=client.pages,
        coverage_cve=coverage_cve,
        coverage_registry=coverage_registry,
    )


# --------------------------------------------------------------------------- default fetcher
def _default_sleeper(delay: float) -> None:
    time.sleep(delay)


def _build_ssl_context() -> ssl.SSLContext:
    """Verified TLS context: CERT_REQUIRED + hostname checking, never downgraded."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    return context


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def __init__(
        self,
        *,
        allow_redirects: bool,
        redirect_same_host_only: bool,
        original_host: str,
    ) -> None:
        super().__init__()
        self.allow_redirects = allow_redirects
        self.redirect_same_host_only = redirect_same_host_only
        self.original_host = original_host.lower()

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if not self.allow_redirects:
            raise core.OnlineError(
                f"redirect not allowed (status {code})",
                path=str(getattr(req, "full_url", ""))[:core.MAX_PATH_CHARS],
                code="online_redirect",
            )
        try:
            _validate_url(newurl)
        except core.OnlineError as exc:
            raise core.OnlineError(
                f"redirect to disallowed URL rejected: {exc.message}",
                path=str(newurl)[:core.MAX_PATH_CHARS],
                code="online_redirect",
            ) from exc
        if self.redirect_same_host_only:
            try:
                new_host = (urllib.parse.urlsplit(newurl).hostname or "").lower()
            except ValueError:
                new_host = ""
            if new_host != self.original_host:
                raise core.OnlineError(
                    f"cross-host redirect rejected: {newurl}",
                    path=str(newurl)[:core.MAX_PATH_CHARS],
                    code="online_redirect",
                )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _read_limited(stream: Any, max_bytes: int, url: str) -> bytes:
    headers = getattr(stream, "headers", None)
    if headers is not None:
        try:
            length_header = headers.get("Content-Length")
        except Exception:  # noqa: BLE001 - header object may be unusual
            length_header = None
        if length_header is not None:
            try:
                if int(length_header) > max_bytes:
                    raise core.OnlineError(
                        f"response Content-Length exceeds max_bytes={max_bytes}",
                        path=url[:core.MAX_PATH_CHARS],
                        code="online_too_large",
                    )
            except (TypeError, ValueError):
                pass
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if isinstance(chunk, str):
            chunk = chunk.encode("utf-8")
        if not isinstance(chunk, (bytes, bytearray)):
            raise core.OnlineError("response stream returned non-bytes", code="online_format")
        total += len(chunk)
        if total > max_bytes:
            raise core.OnlineError(
                f"response body exceeds max_bytes={max_bytes}: {url}",
                path=url[:core.MAX_PATH_CHARS],
                code="online_too_large",
            )
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def _urllib_fetch(
    method: str,
    url: str,
    *,
    body: bytes | None,
    headers: dict[str, str],
    timeout: float,
    max_bytes: int,
    allow_redirects: bool,
    redirect_same_host_only: bool,
) -> tuple[int, dict[str, str], bytes]:
    """Default HTTPS fetcher with verified TLS, host allowlist and strict redirects."""
    _validate_url(url)
    try:
        parts = urllib.parse.urlsplit(url)
        original_host = (parts.hostname or "").lower()
    except ValueError as exc:
        raise core.OnlineError(f"invalid online URL: {exc}", code="online_url") from exc

    handler = _RedirectHandler(
        allow_redirects=allow_redirects,
        redirect_same_host_only=redirect_same_host_only,
        original_host=original_host,
    )
    try:
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=_build_ssl_context()),
            handler,
        )
    except Exception as exc:  # noqa: BLE001 - normalize construction errors
        raise core.OnlineError(f"cannot build HTTPS opener: {exc}", code="online_transport") from exc

    request_headers = dict(headers or {})
    request_headers.setdefault("User-Agent", "audit-harness-online/1")
    request_method = method.upper()
    data = body
    if request_method in ("GET", "HEAD"):
        data = None
    try:
        req = urllib.request.Request(url, data=data, headers=request_headers, method=request_method)
    except ValueError as exc:
        raise core.OnlineError(f"invalid request: {exc}", path=url[:core.MAX_PATH_CHARS], code="online_url") from exc

    try:
        with opener.open(req, timeout=timeout) as response:
            status = response.getcode()
            if status is None:
                status = getattr(response, "status", None)
            header_dict = {str(k).lower(): str(v) for k, v in response.headers.items()}
            raw = _read_limited(response, max_bytes, url)
            if status is None or isinstance(status, bool) or not isinstance(status, int):
                raise core.OnlineError("HTTP response missing status", code="online_format")
            if 300 <= status < 400:
                raise core.OnlineError(
                    f"redirect rejected (status {status}): {url}",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_redirect",
                )
            return int(status), header_dict, raw
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        header_dict = {
            str(k).lower(): str(v) for k, v in (exc.headers.items() if exc.headers else [])
        }
        if 300 <= status < 400:
            try:
                exc.close()
            finally:
                raise core.OnlineError(
                    f"redirect rejected (status {status}): {url}",
                    path=url[:core.MAX_PATH_CHARS],
                    code="online_redirect",
                )
        try:
            raw = _read_limited(exc, max_bytes, url)
        finally:
            try:
                exc.close()
            except Exception:  # noqa: BLE001
                pass
        return status, header_dict, raw
    except core.OnlineError:
        raise
    except (urllib.error.URLError, ssl.SSLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        raise core.OnlineError(
            f"network error: {exc}", path=url[:core.MAX_PATH_CHARS], code="online_transport"
        ) from exc
    except ValueError as exc:
        raise core.OnlineError(
            f"invalid online request: {exc}", path=url[:core.MAX_PATH_CHARS], code="online_url"
        ) from exc


__all__ = [
    "OSV_HOST",
    "OSV_BATCH_URL",
    "OSV_VULN_URL",
    "PYPI_URL",
    "NPM_URL",
    "OSV_MAX_BYTES",
    "REGISTRY_MAX_BYTES",
    "OSV_TTL_SECONDS",
    "REGISTRY_TTL_SECONDS",
    "MAX_QUERIES",
    "MAX_PAGES",
    "MAX_DETAILS",
    "MAX_ONLINE_SECONDS",
    "MAX_CONSECUTIVE_FAILURES",
    "MAX_RETRIES",
    "MAX_BAD_REQUEST_REFETCH",
    "ONLINE_PARSER_VERSION",
    "OnlineResult",
    "enrich_online",
    "pep440_key",
    "cvss_base_score",
    "merge_aliases",
]
