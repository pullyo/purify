"""Cached manifest parsing wrapper (M2, W2-2).

``parse_manifest_cached`` wraps :func:`aharness.packages.parse_manifest` with
the M1 trust cache (``SCAN_BLOB`` kind).  The cache key binds every input that
may change the parse result (content, ruleset, policy, allowlist, provenance,
parser version).  A cache hit is only accepted when the cached payload has the
exact expected observation shape; anything malformed is treated as a miss and
re-parsed.  Parse failures are never cached and propagate as ``ScanError``.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import core, packages, trust

_CACHE_KIND = "SCAN_BLOB"
_OBSERVATION_STR_FIELDS = (
    "ecosystem",
    "name",
    "version",
    "manifest",
    "source_type",
    "license",
    "kind",
)
_OBSERVATION_BOOL_FIELDS = ("direct", "exact", "public")
_OBSERVATION_FIELDS = frozenset(
    _OBSERVATION_STR_FIELDS + _OBSERVATION_BOOL_FIELDS
)


def _key_material(blob: core.Blob, ctx: core.Context) -> dict[str, str]:
    kind = packages.manifest_kind(blob.display_path)
    manifest_kind = f"{kind[0]}:{kind[1]}" if kind is not None else "none"
    return {
        "content_hash": blob.content_hash,
        "ruleset_version": core.RULESET_VERSION,
        "policy_hash": ctx.policy_hash,
        "allowlist_hash": ctx.allowlist_hash,
        "provenance": blob.provenance,
        "parser_version": packages.PARSER_VERSION,
        "manifest_kind": manifest_kind,
        "display_path_hash": core.sha256_text(blob.display_path),
    }


def _restore_observations(payload: Any) -> list[core.Observation] | None:
    """Validate a cached payload strictly; return None when it is malformed."""
    if not isinstance(payload, dict):
        return None
    if frozenset(payload.keys()) != frozenset({"observations"}):
        return None
    items = payload.get("observations")
    if not isinstance(items, list):
        return None
    restored: list[core.Observation] = []
    for item in items:
        if not isinstance(item, dict):
            return None
        if frozenset(item.keys()) != _OBSERVATION_FIELDS:
            return None
        for name in _OBSERVATION_STR_FIELDS:
            if not isinstance(item[name], str):
                return None
        for name in _OBSERVATION_BOOL_FIELDS:
            if not isinstance(item[name], bool):
                return None
        restored.append(
            core.Observation(
                ecosystem=item["ecosystem"],
                name=item["name"],
                version=item["version"],
                manifest=item["manifest"],
                direct=item["direct"],
                exact=item["exact"],
                source_type=item["source_type"],
                public=item["public"],
                license=item["license"],
                kind=item["kind"],
            )
        )
    return restored


def parse_manifest_cached(
    blob: core.Blob, ctx: core.Context
) -> tuple[list[core.Observation], bool]:
    """Parse *blob* through the trust cache, returning ``(observations, hit)``."""
    key_material = _key_material(blob, ctx)
    root = Path(ctx.root)

    payload = trust.cache_get(root, _CACHE_KIND, key_material)
    if payload is not None:
        restored = _restore_observations(payload)
        if restored is not None and all(
            obs.manifest == blob.display_path for obs in restored
        ):
            return restored, True

    observations = packages.parse_manifest(blob.display_path, blob.raw)
    payload_out = {"observations": [obs.as_dict() for obs in observations]}
    trust.cache_put(root, _CACHE_KIND, key_material, payload_out)
    return observations, False


__all__ = ["parse_manifest_cached"]
