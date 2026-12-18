"""Tests for aharness.blobcache (M2, W2-2).

Every test creates its trust root inside tempfile.TemporaryDirectory with mode
0700; ~/.audit-harness is never touched.
"""
from __future__ import annotations

import glob
import json
import os
import tempfile
import unittest
from pathlib import Path

from aharness import blobcache, core, input as ain, packages, trust

PROV_CODE = core.Provenance.REPO_CODE.value
PROV_DOC = core.Provenance.REPO_DOC.value
PACKAGE_JSON = b'{"dependencies": {"left-pad": "1.3.0"}}\n'


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._trust_tmp = tempfile.TemporaryDirectory()
        self.root = self._trust_tmp.name
        os.chmod(self.root, 0o700)
        self._work_tmp = tempfile.TemporaryDirectory()
        self.work = self._work_tmp.name
        self.ctx = trust.load_context(self.root)

    def tearDown(self) -> None:
        self._trust_tmp.cleanup()
        self._work_tmp.cleanup()

    # ---- helpers ---------------------------------------------------------
    def make_blob(self, rel: str, raw: bytes, *, provenance: str = PROV_CODE):
        full = os.path.join(self.work, rel)
        parent = os.path.dirname(full)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(full, "wb") as fh:
            fh.write(raw)
        entry = core.Entry(
            path=full,
            display_path=rel,
            provenance=provenance,
            root=self.work,
        )
        return ain.read_blob(entry)

    def key_material(self, blob: core.Blob) -> dict:
        kind = packages.manifest_kind(blob.display_path)
        manifest_kind = f"{kind[0]}:{kind[1]}" if kind is not None else "none"
        return {
            "content_hash": blob.content_hash,
            "ruleset_version": core.RULESET_VERSION,
            "policy_hash": self.ctx.policy_hash,
            "allowlist_hash": self.ctx.allowlist_hash,
            "provenance": blob.provenance,
            "parser_version": packages.PARSER_VERSION,
            "manifest_kind": manifest_kind,
            "display_path_hash": core.sha256_text(blob.display_path),
        }

    def cache_docs(self) -> list[str]:
        return sorted(
            glob.glob(os.path.join(self.root, "cache", "scan", "v1", "*.json"))
        )


class TestBlobCacheRoundTrip(_Base):
    def test_first_miss_then_hit_and_cache_entry(self) -> None:
        blob = self.make_blob("package.json", PACKAGE_JSON)

        obs1, hit1 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertFalse(hit1)
        self.assertTrue(obs1, "package.json should yield at least one observation")
        self.assertTrue(all(isinstance(o, core.Observation) for o in obs1))
        names = {o.name for o in obs1}
        self.assertIn("left-pad", names)

        km = self.key_material(blob)
        payload = trust.cache_get(Path(self.root), "SCAN_BLOB", km)
        self.assertIsNotNone(payload)
        self.assertEqual(set(payload.keys()), {"observations"})
        self.assertEqual(
            payload["observations"], [o.as_dict() for o in obs1]
        )

        docs = self.cache_docs()
        self.assertEqual(len(docs), 1)
        with open(docs[0], "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        self.assertEqual(doc["kind"], "SCAN_BLOB")
        self.assertEqual(
            set(doc["key_material"].keys()),
            {
                "content_hash",
                "ruleset_version",
                "policy_hash",
                "allowlist_hash",
                "provenance",
                "parser_version",
                "manifest_kind",
                "display_path_hash",
            },
        )
        self.assertEqual(doc["key_material"], km)
        self.assertEqual(doc["key_material"]["parser_version"], packages.PARSER_VERSION)
        self.assertEqual(doc["key_material"]["ruleset_version"], core.RULESET_VERSION)

        obs2, hit2 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertTrue(hit2)
        self.assertEqual([o.as_dict() for o in obs2], [o.as_dict() for o in obs1])

    def test_provenance_is_part_of_cache_key(self) -> None:
        blob_code = self.make_blob("package.json", PACKAGE_JSON, provenance=PROV_CODE)
        obs_code, hit_code = blobcache.parse_manifest_cached(blob_code, self.ctx)
        self.assertFalse(hit_code)

        blob_doc = self.make_blob("package.json", PACKAGE_JSON, provenance=PROV_DOC)
        obs_doc, hit_doc = blobcache.parse_manifest_cached(blob_doc, self.ctx)
        self.assertFalse(hit_doc, "different provenance must miss the cache")
        self.assertEqual(
            [o.as_dict() for o in obs_doc], [o.as_dict() for o in obs_code]
        )
        self.assertEqual(len(self.cache_docs()), 2)

        _, hit_again = blobcache.parse_manifest_cached(blob_doc, self.ctx)
        self.assertTrue(hit_again)

    def test_unsupported_file_cached_as_empty(self) -> None:
        blob = self.make_blob("notes.txt", b"not a manifest\n")
        obs1, hit1 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertEqual(obs1, [])
        self.assertFalse(hit1)
        obs2, hit2 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertEqual(obs2, [])
        self.assertTrue(hit2)


class TestBlobCacheValidation(_Base):
    def _assert_bad_payload_is_miss(self, bad_payload) -> None:
        blob = self.make_blob("package.json", PACKAGE_JSON)
        expected, _ = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertTrue(expected)
        km = self.key_material(blob)

        trust.cache_put(Path(self.root), "SCAN_BLOB", km, bad_payload)
        self.assertIsNotNone(trust.cache_get(Path(self.root), "SCAN_BLOB", km))

        obs, hit2 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertFalse(hit2, "malformed cached payload must be a miss")
        self.assertEqual([o.as_dict() for o in obs], [o.as_dict() for o in expected])

        # The miss reparsed and rewrote a valid payload.
        repaired = trust.cache_get(Path(self.root), "SCAN_BLOB", km)
        self.assertEqual(repaired, {"observations": [o.as_dict() for o in expected]})

        _, hit3 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertTrue(hit3)

    def test_observations_not_a_list(self) -> None:
        self._assert_bad_payload_is_miss({"observations": "nope"})

    def test_missing_observations_key(self) -> None:
        self._assert_bad_payload_is_miss({"other": []})

    def test_extra_payload_key(self) -> None:
        self._assert_bad_payload_is_miss({"observations": [], "extra": 1})

    def test_observation_missing_field(self) -> None:
        self._assert_bad_payload_is_miss(
            {"observations": [{"ecosystem": "npm", "name": "left-pad"}]}
        )

    def test_observation_typo_field(self) -> None:
        good = core.Observation(
            ecosystem="npm", name="left-pad", version="1.3.0",
            manifest="package.json", direct=True, exact=True, kind="manifest",
        ).as_dict()
        bad = dict(good)
        bad["source_typ"] = bad.pop("source_type")
        self._assert_bad_payload_is_miss({"observations": [bad]})

    def test_observation_wrong_bool_type(self) -> None:
        good = core.Observation(
            ecosystem="npm", name="left-pad", version="1.3.0",
            manifest="package.json", direct=True, exact=True, kind="manifest",
        ).as_dict()
        bad = dict(good)
        bad["direct"] = "yes"
        self._assert_bad_payload_is_miss({"observations": [bad]})
        bad2 = dict(good)
        bad2["exact"] = 1
        self._assert_bad_payload_is_miss({"observations": [bad2]})

    def test_observation_wrong_str_type(self) -> None:
        good = core.Observation(
            ecosystem="npm", name="left-pad", version="1.3.0",
            manifest="package.json", direct=True, exact=True, kind="manifest",
        ).as_dict()
        bad = dict(good)
        bad["version"] = 130
        self._assert_bad_payload_is_miss({"observations": [bad]})

    def test_observation_not_a_dict(self) -> None:
        self._assert_bad_payload_is_miss({"observations": ["left-pad"]})

    def test_tampered_cache_file_is_miss(self) -> None:
        blob = self.make_blob("package.json", PACKAGE_JSON)
        obs1, hit1 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertFalse(hit1)
        docs = self.cache_docs()
        self.assertEqual(len(docs), 1)

        # Mutate the payload while leaving the document JSON-valid.  The
        # trust layer's payload_hash check must reject it.
        with open(docs[0], "r", encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["payload"] = {
            "observations": [
                core.Observation(
                    ecosystem="npm", name="evil", version="6.6.6",
                    manifest="package.json", direct=True, exact=True, kind="manifest",
                ).as_dict()
            ]
        }
        with open(docs[0], "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        os.chmod(docs[0], 0o600)

        obs2, hit2 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertFalse(hit2)
        self.assertEqual([o.as_dict() for o in obs2], [o.as_dict() for o in obs1])
        self.assertNotIn("evil", {o.name for o in obs2})

        # Corrupt the file to non-JSON entirely.
        with open(docs[0], "w", encoding="utf-8") as fh:
            fh.write("{not json")
        os.chmod(docs[0], 0o600)
        obs3, hit3 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertFalse(hit3)
        self.assertEqual([o.as_dict() for o in obs3], [o.as_dict() for o in obs1])


class TestBlobCacheCrossContamination(_Base):
    """V-01: cache entries must bind display path and parser identity."""

    def test_same_bytes_different_manifest_kind_do_not_collide(self) -> None:
        raw = b"requests==2.31.0\n"
        req = self.make_blob("requirements.txt", raw)
        pkg = self.make_blob("package.json", raw)

        obs_req, hit_req = blobcache.parse_manifest_cached(req, self.ctx)
        self.assertFalse(hit_req)
        self.assertEqual([o.name for o in obs_req], ["requests"])
        self.assertEqual(obs_req[0].manifest, "requirements.txt")

        with self.assertRaises(core.ScanError) as cm:
            blobcache.parse_manifest_cached(pkg, self.ctx)
        self.assertEqual(cm.exception.code, "parse_error")
        self.assertEqual(cm.exception.path, "package.json")
        # The failed JSON parse must not have been recorded as a hit.
        self.assertEqual(len(self.cache_docs()), 1)

    def test_same_bytes_different_path_keeps_own_manifest(self) -> None:
        raw = PACKAGE_JSON
        a = self.make_blob("a/package.json", raw)
        b = self.make_blob("b/package.json", raw)

        obs_a, hit_a = blobcache.parse_manifest_cached(a, self.ctx)
        self.assertFalse(hit_a)
        self.assertTrue(obs_a)
        self.assertTrue(all(o.manifest == "a/package.json" for o in obs_a))

        obs_b, hit_b = blobcache.parse_manifest_cached(b, self.ctx)
        self.assertFalse(hit_b, "different display_path must miss")
        self.assertTrue(obs_b)
        self.assertTrue(all(o.manifest == "b/package.json" for o in obs_b))
        self.assertEqual(len(self.cache_docs()), 2)

        # Each path hits its own entry afterwards.
        _, hit_a2 = blobcache.parse_manifest_cached(a, self.ctx)
        _, hit_b2 = blobcache.parse_manifest_cached(b, self.ctx)
        self.assertTrue(hit_a2)
        self.assertTrue(hit_b2)

    def test_cached_payload_with_foreign_manifest_is_miss(self) -> None:
        blob = self.make_blob("package.json", PACKAGE_JSON)
        expected, hit = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertFalse(hit)
        km = self.key_material(blob)
        bad = [
            core.Observation(
                ecosystem="npm", name="left-pad", version="1.3.0",
                manifest="other/package.json", direct=True, exact=True,
                source_type="registry", public=True, license="", kind="manifest",
            ).as_dict()
        ]
        trust.cache_put(Path(self.root), "SCAN_BLOB", km, {"observations": bad})

        obs, hit2 = blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertFalse(hit2)
        self.assertEqual([o.as_dict() for o in obs], [o.as_dict() for o in expected])
        self.assertTrue(all(o.manifest == "package.json" for o in obs))

    def test_each_key_component_change_is_a_miss(self) -> None:
        blob = self.make_blob("package.json", PACKAGE_JSON)
        blobcache.parse_manifest_cached(blob, self.ctx)
        km = self.key_material(blob)
        base = dict(km)
        variants = {
            "manifest_kind": "pip:manifest",
            "display_path_hash": core.sha256_text("elsewhere/package.json"),
            "content_hash": core.sha256_text("different bytes"),
            "parser_version": packages.PARSER_VERSION + "-other",
            "ruleset_version": core.RULESET_VERSION + "-other",
            "policy_hash": "other-policy",
            "allowlist_hash": "other-allowlist",
        }
        for key, value in variants.items():
            with self.subTest(key=key):
                changed = dict(base)
                changed[key] = value
                self.assertIsNone(
                    trust.cache_get(Path(self.root), "SCAN_BLOB", changed)
                )


class TestBlobCacheErrors(_Base):
    def test_broken_manifest_raises_scan_error_and_is_not_cached(self) -> None:
        blob = self.make_blob("package.json", b'{"dependencies": {')
        with self.assertRaises(core.ScanError) as cm:
            blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertEqual(cm.exception.code, "parse_error")
        self.assertEqual(cm.exception.exit_code, core.ExitCode.SCAN_OR_COVERAGE)

        km = self.key_material(blob)
        self.assertIsNone(trust.cache_get(Path(self.root), "SCAN_BLOB", km))
        self.assertEqual(self.cache_docs(), [])

        # Calling again still raises (nothing was cached).
        with self.assertRaises(core.ScanError):
            blobcache.parse_manifest_cached(blob, self.ctx)

    def test_broken_toml_raises_scan_error_and_is_not_cached(self) -> None:
        blob = self.make_blob("Cargo.toml", b"[dependencies\nbroken = ")
        with self.assertRaises(core.ScanError) as cm:
            blobcache.parse_manifest_cached(blob, self.ctx)
        self.assertEqual(cm.exception.code, "parse_error")
        km = self.key_material(blob)
        self.assertIsNone(trust.cache_get(Path(self.root), "SCAN_BLOB", km))


if __name__ == "__main__":
    unittest.main()
