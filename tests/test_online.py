"""Tests for aharness.online (M4, W4-A).

No test performs real network I/O: every enrichment test injects a fake fetcher
and uses a temporary 0700 trust root; the default urllib fetcher is tested with
mocked openers/streams and direct policy/handler checks.
"""
from __future__ import annotations

import copy
import io
import json
import os
import shutil
import ssl
import tempfile
import unittest
import urllib.error
from decimal import ROUND_CEILING, Decimal, localcontext
from pathlib import Path
from unittest import mock

from aharness import core, online, trust


def make_dep(
    *,
    ecosystem: str = "npm",
    name: str = "left-pad",
    version: str = "1.3.0",
    exact: str | None = "1.3.0",
    resolved: list[str] | None = None,
    manifest: str = "package-lock.json",
    public: bool = True,
    source_type: str = "registry",
) -> core.Dependency:
    if resolved is None:
        resolved = [exact] if exact is not None else []
    return core.Dependency(
        name=name,
        ecosystem=ecosystem,
        manifest=manifest,
        version=version,
        direct=True,
        exact_version=exact,
        resolved=list(resolved),
        license="",
        public=public,
        source_type=source_type,
        observations=[],
    )


class FakeFetcher:
    """Injected fetcher that records calls and delegates to a handler(call_dict)."""

    def __init__(self, handler=None):
        self.handler = handler
        self.calls: list[dict] = []

    def __call__(
        self,
        method,
        url,
        *,
        body,
        headers,
        timeout,
        max_bytes,
        allow_redirects,
        redirect_same_host_only,
    ):
        call = {
            "method": method,
            "url": url,
            "body": body,
            "headers": dict(headers),
            "timeout": timeout,
            "max_bytes": max_bytes,
            "allow_redirects": allow_redirects,
            "redirect_same_host_only": redirect_same_host_only,
        }
        self.calls.append(call)
        if self.handler is None:
            raise AssertionError("unexpected network call in test")
        return self.handler(call)


def json_resp(obj, status: int = 200, headers: dict | None = None):
    return (
        status,
        headers or {"content-type": "application/json"},
        json.dumps(obj).encode("utf-8"),
    )


def osv_batch_bodies(fetcher: FakeFetcher) -> list[dict]:
    return [
        json.loads(call["body"].decode("utf-8"))
        for call in fetcher.calls
        if call["url"] == online.OSV_BATCH_URL
    ]


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.chmod(self.root, 0o700)
        self.base_ctx = trust.load_context(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def ctx_for_mode(self, mode: str) -> core.Context:
        policy = copy.deepcopy(self.base_ctx.policy)
        policy["network"]["mode"] = mode
        return core.Context(
            root=self.root,
            policy=policy,
            policy_hash=core.canonical_hash(policy),
            allowlist=self.base_ctx.allowlist,
            allowlist_hash=self.base_ctx.allowlist_hash,
        )

    def cache_files(self) -> list[Path]:
        v1 = Path(self.root) / "cache" / "http" / "v1"
        if not v1.is_dir():
            return []
        return sorted(v1.glob("*.json"))

    def clear_cache(self) -> None:
        cache = Path(self.root) / "cache"
        if cache.exists():
            shutil.rmtree(cache)


# =========================================================================== constants / helpers
class TestConstants(unittest.TestCase):
    def test_contract_constants(self) -> None:
        self.assertEqual(online.OSV_HOST, "api.osv.dev")
        self.assertEqual(online.OSV_BATCH_URL, "https://api.osv.dev/v1/querybatch")
        self.assertEqual(online.OSV_VULN_URL, "https://api.osv.dev/v1/vulns/")
        self.assertEqual(online.PYPI_URL, "https://pypi.org/pypi/{name}/{version}/json")
        self.assertEqual(online.NPM_URL, "https://registry.npmjs.org/{name}")
        self.assertEqual(online.OSV_MAX_BYTES, 32 * 1024 * 1024)
        self.assertEqual(online.REGISTRY_MAX_BYTES, 2 * 1024 * 1024)
        self.assertEqual(online.OSV_TTL_SECONDS, 24 * 3600)
        self.assertEqual(online.REGISTRY_TTL_SECONDS, 7 * 24 * 3600)
        self.assertEqual(online.MAX_QUERIES, 300)
        self.assertEqual(online.MAX_PAGES, 5)
        self.assertEqual(online.MAX_DETAILS, 300)
        self.assertEqual(online.MAX_ONLINE_SECONDS, 60.0)
        self.assertEqual(online.MAX_CONSECUTIVE_FAILURES, 5)
        self.assertEqual(online.MAX_RETRIES, 2)
        self.assertEqual(online.MAX_BAD_REQUEST_REFETCH, 20)
        self.assertEqual(online.ONLINE_PARSER_VERSION, "online-1")

    def test_validate_url_policy(self) -> None:
        for url in (
            online.OSV_BATCH_URL,
            online.OSV_VULN_URL + "GHSA-1",
            "https://pypi.org/pypi/foo/1.0/json",
            "https://registry.npmjs.org/foo",
            "https://registry.npmjs.org/foo/1.0.0",
        ):
            self.assertEqual(online._validate_url(url), url)
        for bad in (
            "",
            "http://api.osv.dev/v1/querybatch",
            "https://evil.example/x",
            "https://api.osv.dev.evil.example/x",
            "https://user:pass@api.osv.dev/x",
            "https://api.osv.dev:8443/x",
            "https:///nohost",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(core.OnlineError):
                    online._validate_url(bad)


# =========================================================================== pep440_key
class TestPep440(unittest.TestCase):
    def test_epoch_dominates(self) -> None:
        self.assertGreater(online.pep440_key("1!1.0"), online.pep440_key("2.0"))
        self.assertLess(online.pep440_key("0!9.9"), online.pep440_key("1!0.1"))

    def test_dev_pre_final_post_order(self) -> None:
        ordered = ["1.0.dev1", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.post1"]
        keys = [online.pep440_key(v) for v in ordered]
        self.assertEqual(keys, sorted(keys))
        self.assertLess(online.pep440_key("1.0.dev1"), online.pep440_key("1.0.dev2"))
        self.assertLess(online.pep440_key("1.0a1.dev1"), online.pep440_key("1.0a1"))
        self.assertLess(online.pep440_key("1.0.post1.dev1"), online.pep440_key("1.0.post1"))

    def test_release_numeric_and_trailing_zero_equivalence(self) -> None:
        self.assertLess(online.pep440_key("1.2"), online.pep440_key("1.10"))
        self.assertLess(online.pep440_key("1.0.1"), online.pep440_key("1.1"))
        self.assertEqual(online.pep440_key("1.0"), online.pep440_key("1.0.0"))
        self.assertLess(online.pep440_key("1"), online.pep440_key("1.0.1"))

    def test_pre_aliases_and_case(self) -> None:
        self.assertEqual(online.pep440_key("1.0alpha1"), online.pep440_key("1.0a1"))
        self.assertEqual(online.pep440_key("1.0BETA2"), online.pep440_key("1.0b2"))
        self.assertEqual(online.pep440_key("1.0pre3"), online.pep440_key("1.0rc3"))
        self.assertEqual(online.pep440_key("1.0-rc1"), online.pep440_key("1.0rc1"))
        self.assertEqual(online.pep440_key("1.0-1"), online.pep440_key("1.0.post1"))

    def test_local_sorts_after_public(self) -> None:
        self.assertLess(online.pep440_key("1.0"), online.pep440_key("1.0+cpu"))
        self.assertLess(online.pep440_key("1.0+abc"), online.pep440_key("1.0+1"))

    def test_invalid_raises_value_error(self) -> None:
        for bad in ("", "abc", "1..2", "1.0-", "1.0+", "1.0 a1", "1.0.0.0.0.!"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    online.pep440_key(bad)
        with self.assertRaises(ValueError):
            online.pep440_key(None)  # type: ignore[arg-type]

    def test_non_ascii_digits_and_local_chars_are_rejected(self) -> None:
        # M4-D5: ASCII-only grammar; Arabic-Indic/full-width digits and
        # non-ASCII local segments must raise ValueError.
        for bad in ("١.٠", "１.０", "١٢.٣", "1.0+K", "1.0+é", "1.0+İ", "١!1.0"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    online.pep440_key(bad)


# =========================================================================== CVSS
class TestCvss(unittest.TestCase):
    def test_standard_vectors(self) -> None:
        self.assertEqual(
            online.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8
        )
        self.assertEqual(
            online.cvss_base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8
        )
        self.assertEqual(
            online.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0
        )
        self.assertEqual(
            online.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.0
        )
        self.assertEqual(
            online.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"), 10.0
        )
        self.assertEqual(
            online.cvss_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0
        )

    def test_metric_order_is_irrelevant(self) -> None:
        self.assertEqual(
            online.cvss_base_score("CVSS:3.1/A:H/I:H/C:H/S:U/UI:N/PR:N/AC:L/AV:N"), 9.8
        )

    def test_invalid_vectors_return_none(self) -> None:
        bad = [
            "",
            "not-a-vector",
            "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/",  # trailing slash
            "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Z/C:H/I:H/A:H",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/AV:N",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:X/C:H/I:H/A:H",
            123,
            None,
        ]
        for vector in bad:
            with self.subTest(vector=vector):
                self.assertIsNone(online.cvss_base_score(vector))

    def test_all_2592_metric_combinations_match_decimal_reference(self) -> None:
        # M4-D2: exhaustive check against an independent Decimal
        # implementation of the CVSS v3.0/v3.1 base score equations.
        av = {"N": "0.85", "A": "0.62", "L": "0.55", "P": "0.2"}
        ac = {"L": "0.77", "H": "0.44"}
        pr = {
            "U": {"N": "0.85", "L": "0.62", "H": "0.27"},
            "C": {"N": "0.85", "L": "0.68", "H": "0.5"},
        }
        ui = {"N": "0.85", "R": "0.62"}
        cia = {"N": "0", "L": "0.22", "H": "0.56"}

        def reference(vector: str) -> float:
            metrics = dict(part.split(":", 1) for part in vector.split("/")[1:])
            scope = metrics["S"]
            with localcontext() as ctx:
                ctx.prec = 60
                d = Decimal
                iss = 1 - (1 - d(cia[metrics["C"]])) * (1 - d(cia[metrics["I"]])) * (
                    1 - d(cia[metrics["A"]])
                )
                if scope == "U":
                    impact = d("6.42") * iss
                else:
                    impact = d("7.52") * (iss - d("0.0325")) - d("0.02") * (
                        iss - d("0.02")
                    ) ** 15
                exploitability = (
                    d("8.22")
                    * d(av[metrics["AV"]])
                    * d(ac[metrics["AC"]])
                    * d(pr[scope][metrics["PR"]])
                    * d(ui[metrics["UI"]])
                )
                if impact <= 0:
                    return 0.0
                total = impact + exploitability
                base = total if scope == "U" else d("1.08") * total
                base = min(base, d("10"))
                scaled = base * 10
                ceil_int = int(scaled.to_integral_value(rounding=ROUND_CEILING))
                return float(d(ceil_int) / d(10))

        count = 0
        for av_key in ("N", "A", "L", "P"):
            for ac_key in ("L", "H"):
                for scope in ("U", "C"):
                    for pr_key in ("N", "L", "H"):
                        for ui_key in ("N", "R"):
                            for c_key in ("N", "L", "H"):
                                for i_key in ("N", "L", "H"):
                                    for a_key in ("N", "L", "H"):
                                        vector = (
                                            f"CVSS:3.1/AV:{av_key}/AC:{ac_key}/"
                                            f"PR:{pr_key}/UI:{ui_key}/S:{scope}/"
                                            f"C:{c_key}/I:{i_key}/A:{a_key}"
                                        )
                                        with self.subTest(vector=vector):
                                            self.assertEqual(
                                                online.cvss_base_score(vector),
                                                reference(vector),
                                            )
                                        count += 1
        self.assertEqual(count, 2592)


# =========================================================================== merge_aliases
class TestMergeAliases(unittest.TestCase):
    def test_union_find_representative_is_sorted_first(self) -> None:
        mapping = online.merge_aliases(
            [
                {"id": "GHSA-x", "aliases": ["CVE-2"]},
                {"id": "CVE-2", "aliases": ["GHSA-x", "CVE-1"]},
                {"id": "SOLO", "aliases": []},
            ]
        )
        self.assertEqual(mapping["CVE-1"], "CVE-1")
        self.assertEqual(mapping["CVE-2"], "CVE-1")
        self.assertEqual(mapping["GHSA-x"], "CVE-1")
        self.assertEqual(mapping["SOLO"], "SOLO")
        self.assertEqual(list(mapping), sorted(mapping))

    def test_empty_and_missing_aliases(self) -> None:
        self.assertEqual(online.merge_aliases([]), {})
        self.assertEqual(online.merge_aliases([{"id": "A"}]), {"A": "A"})
        self.assertEqual(online.merge_aliases([{"id": "A", "aliases": None}]), {"A": "A"})

    def test_large_chain_is_linearish(self) -> None:
        vulns = [{"id": f"ID-{i:04d}", "aliases": [f"ID-{i+1:04d}"]} for i in range(999)]
        vulns.append({"id": "ID-0999", "aliases": []})
        mapping = online.merge_aliases(vulns)
        self.assertEqual(len(mapping), 1000)
        self.assertTrue(all(rep == "ID-0000" for rep in mapping.values()))

    def test_invalid_inputs_raise_online_error(self) -> None:
        bad_inputs = [
            "not-a-list",
            [None],
            [{"aliases": ["A"]}],
            [{"id": "", "aliases": []}],
            [{"id": 7, "aliases": []}],
            [{"id": "A", "aliases": "B"}],
            [{"id": "A", "aliases": [None]}],
            [{"id": "A", "aliases": [""]}],
        ]
        for item in bad_inputs:
            with self.subTest(item=item):
                with self.assertRaises(core.OnlineError):
                    online.merge_aliases(item)  # type: ignore[arg-type]


# =========================================================================== enrichment basics
class TestEnrichBasic(_Base):
    def test_off_mode_returns_immediately_without_fetcher(self) -> None:
        fetcher = FakeFetcher()
        result = online.enrich_online(
            [make_dep(ecosystem="pip", name="requests", version="2.0.0", exact="2.0.0")],
            self.ctx_for_mode("OFF"),
            fetcher=fetcher,
        )
        self.assertEqual(fetcher.calls, [])
        self.assertEqual(result.vuln_hits, [])
        self.assertEqual(result.license_by_name, {})
        self.assertEqual(
            (result.queries, result.cache_hits, result.details, result.pages),
            (0, 0, 0, 0),
        )
        self.assertEqual(result.coverage_cve, "NOT_REQUESTED")
        self.assertEqual(result.coverage_registry, "NOT_REQUESTED")
        self.assertFalse((Path(self.root) / "cache").exists())

    def test_osv_only_skips_registry(self) -> None:
        fetcher = FakeFetcher(lambda call: json_resp({"results": [{"vulns": []}]}))
        dep = make_dep(ecosystem="pip", name="requests", version="2.0.0", exact="2.0.0")
        result = online.enrich_online([dep], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(result.coverage_cve, "COMPLETE")
        self.assertEqual(result.coverage_registry, "NOT_REQUESTED")
        self.assertEqual(result.license_by_name, {})
        self.assertEqual(len(fetcher.calls), 1)
        self.assertEqual(fetcher.calls[0]["url"], online.OSV_BATCH_URL)

    def test_basic_hit_fields_and_response_flags(self) -> None:
        detail_id = "GHSA-xxxx-yyyy-zzzz"

        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                return json_resp({"results": [{"vulns": [{"id": detail_id}]}]})
            if call["url"] == online.OSV_VULN_URL + detail_id:
                return json_resp(
                    {
                        "id": detail_id,
                        "aliases": ["CVE-2020-1234"],
                        "summary": "bad package",
                        "severity": [
                            {
                                "type": "CVSS_V31",
                                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            }
                        ],
                        "database_specific": {"severity": "HIGH"},
                    }
                )
            if call["url"] == "https://registry.npmjs.org/left-pad/1.3.0":
                return json_resp({"license": "MIT"})
            raise AssertionError(call["url"])

        fetcher = FakeFetcher(handler)
        result = online.enrich_online(
            [make_dep()],
            self.ctx_for_mode("OSV_AND_REGISTRY"),
            fetcher=fetcher,
            now=1000.0,
        )
        self.assertEqual(
            result.vuln_hits,
            [
                {
                    "ecosystem": "npm",
                    "name": "left-pad",
                    "version": "1.3.0",
                    "vuln_id": "CVE-2020-1234",
                    "aliases": [detail_id],
                    "score": 9.8,
                    "summary": "bad package",
                    "severity": "HIGH",
                }
            ],
        )
        self.assertEqual(result.license_by_name, {"npm:left-pad": "MIT"})
        self.assertEqual((result.queries, result.details, result.pages), (1, 1, 1))
        self.assertEqual(result.cache_hits, 0)
        self.assertEqual(result.coverage_cve, "COMPLETE")
        self.assertEqual(result.coverage_registry, "COMPLETE")

        # OSV calls must not follow redirects; registry must follow same-host only.
        batch_call = fetcher.calls[0]
        detail_call = fetcher.calls[1]
        registry_call = fetcher.calls[2]
        self.assertEqual(batch_call["method"], "POST")
        self.assertFalse(batch_call["allow_redirects"])
        self.assertFalse(batch_call["redirect_same_host_only"])
        self.assertEqual(detail_call["method"], "GET")
        self.assertFalse(detail_call["allow_redirects"])
        self.assertEqual(registry_call["allow_redirects"], True)
        self.assertEqual(registry_call["redirect_same_host_only"], True)
        body = json.loads(batch_call["body"].decode("utf-8"))
        self.assertEqual(
            body,
            {
                "queries": [
                    {
                        "version": "1.3.0",
                        "package": {"name": "left-pad", "ecosystem": "npm"},
                    }
                ]
            },
        )
        for call in fetcher.calls:
            self.assertGreater(call["timeout"], 0.0)
            self.assertLessEqual(call["timeout"], 60.0)
        self.assertEqual(batch_call["max_bytes"], online.OSV_MAX_BYTES)
        self.assertEqual(registry_call["max_bytes"], online.REGISTRY_MAX_BYTES)

    def test_severity_score_variants_and_summary_truncation(self) -> None:
        vulns = [
            {"id": "V-NONE"},
            {
                "id": "V-V3",
                "summary": "A" * 300,
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
                ],
                "database_specific": {"severity": "CRITICAL"},
            },
            {
                "id": "V-DB",
                "summary": "db cvss",
                "severity": [],
                "database_specific": {
                    "cvss": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                    "severity": "MEDIUM",
                },
            },
            {"id": "V-DB-NUM", "summary": "num", "database_specific": {"cvss": 7.5, "severity": "low"}},
            {"id": "V-DB-BAD", "summary": "bad", "database_specific": {"severity": "weird"}},
            {"id": "V-V4", "summary": "v4", "severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/..."}]},
        ]
        by_id = {v["id"]: v for v in vulns}

        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                return json_resp({"results": [{"vulns": [{"id": v["id"]} for v in vulns]}]})
            vid = call["url"][len(online.OSV_VULN_URL) :]
            return json_resp(by_id[vid])

        result = online.enrich_online(
            [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=FakeFetcher(handler)
        )
        hits = {h["vuln_id"]: h for h in result.vuln_hits}
        self.assertIsNone(hits["V-NONE"]["score"])
        self.assertEqual(hits["V-NONE"]["severity"], "UNKNOWN")
        self.assertEqual(hits["V-NONE"]["summary"], "")
        self.assertEqual(hits["V-V3"]["score"], 9.8)
        self.assertEqual(hits["V-V3"]["severity"], "CRITICAL")
        self.assertEqual(len(hits["V-V3"]["summary"]), 240)
        self.assertEqual(hits["V-DB"]["score"], 6.0)
        self.assertEqual(hits["V-DB"]["severity"], "MODERATE")
        self.assertEqual(hits["V-DB-NUM"]["score"], 7.5)
        self.assertEqual(hits["V-DB-NUM"]["severity"], "LOW")
        self.assertIsNone(hits["V-DB-BAD"]["score"])
        self.assertEqual(hits["V-DB-BAD"]["severity"], "UNKNOWN")
        self.assertIsNone(hits["V-V4"]["score"])
        self.assertEqual(hits["V-V4"]["severity"], "UNKNOWN")

    def test_alias_duplicate_vulns_collapse_to_one_hit(self) -> None:
        details = {
            "GHSA-aaa": {"id": "GHSA-aaa", "aliases": ["CVE-2020-0001"], "summary": "ghsa", "database_specific": {"severity": "HIGH"}},
            "CVE-2020-0001": {"id": "CVE-2020-0001", "aliases": ["GHSA-aaa"], "summary": "cve", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]},
        }

        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                return json_resp(
                    {"results": [{"vulns": [{"id": "GHSA-aaa"}, {"id": "CVE-2020-0001"}]}]}
                )
            vid = call["url"][len(online.OSV_VULN_URL) :]
            return json_resp(details[vid])

        fetcher = FakeFetcher(handler)
        result = online.enrich_online(
            [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher
        )
        self.assertEqual(len(result.vuln_hits), 1)
        hit = result.vuln_hits[0]
        # Representative is the lexicographically first id (CVE-... < GHSA-...).
        self.assertEqual(hit["vuln_id"], "CVE-2020-0001")
        self.assertEqual(hit["aliases"], ["GHSA-aaa"])
        self.assertEqual(hit["score"], 9.8)
        self.assertEqual(hit["summary"], "cve")
        self.assertEqual(result.details, 2)

    def test_query_filtering_and_ecosystem_mapping(self) -> None:
        fetcher = FakeFetcher(lambda call: json_resp({"results": [{"vulns": []} for _ in json.loads(call["body"])["queries"]]}))
        deps = [
            make_dep(ecosystem="npm", name="left-pad", version="1.3.0", exact="1.3.0"),
            make_dep(ecosystem="npm", name="@scope/pkg", version="2.0.0", exact="2.0.0"),
            make_dep(ecosystem="pip", name="requests", version="2.31.0", exact="2.31.0"),
            make_dep(ecosystem="go", name="github.com/pkg/errors", version="v0.9.1", exact="v0.9.1"),
            make_dep(ecosystem="cargo", name="serde", version="1.0.0", exact="1.0.0"),
            make_dep(ecosystem="composer", name="vendor/pkg", version="1.0.0", exact="1.0.0"),
            make_dep(ecosystem="gem", name="rails", version="7.0.0", exact="7.0.0"),
            # Excluded: approximate version, invalid name/version, unknown ecosystem
            make_dep(ecosystem="npm", name="approx", version="^1.0.0", exact=None, resolved=[]),
            make_dep(ecosystem="npm", name="bad name", version="1.0.0", exact="1.0.0"),
            make_dep(ecosystem="npm", name="ok", version="1.0 2", exact="1.0 2"),
            make_dep(ecosystem="npm", name="ok2", version="1.0.0", exact="1.0.0/.."),
            make_dep(ecosystem="maven", name="g:a", version="1.0", exact="1.0"),
        ]
        result = online.enrich_online(deps, self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(result.queries, 7)
        bodies = osv_batch_bodies(fetcher)
        self.assertEqual(len(bodies), 1)
        queries = bodies[0]["queries"]
        self.assertEqual(
            [(q["package"]["ecosystem"], q["package"]["name"], q["version"]) for q in queries],
            [
                ("Go", "github.com/pkg/errors", "v0.9.1"),
                ("Packagist", "vendor/pkg", "1.0.0"),
                ("PyPI", "requests", "2.31.0"),
                ("RubyGems", "rails", "7.0.0"),
                ("cargo", "serde", "1.0.0"),
                ("npm", "@scope/pkg", "2.0.0"),
                ("npm", "left-pad", "1.3.0"),
            ],
        )

    def test_determinism_independent_of_dependency_order(self) -> None:
        def make_handler():
            def handler(call):
                if call["url"] == online.OSV_BATCH_URL:
                    body = json.loads(call["body"].decode("utf-8"))
                    results = []
                    for q in body["queries"]:
                        name = q["package"]["name"]
                        results.append({"vulns": [{"id": f"VULN-{name}"}]})
                    return json_resp({"results": results})
                vid = call["url"][len(online.OSV_VULN_URL) :]
                return json_resp({"id": vid, "aliases": [], "summary": vid, "database_specific": {"severity": "LOW"}})
            return handler

        deps = [
            make_dep(ecosystem="npm", name="beta", version="1.0.0", exact="1.0.0"),
            make_dep(ecosystem="pip", name="alpha", version="2.0.0", exact="2.0.0"),
            make_dep(ecosystem="npm", name="alpha", version="1.0.0", exact="1.0.0"),
        ]
        r1 = online.enrich_online(
            list(deps), self.ctx_for_mode("OSV_ONLY"), fetcher=FakeFetcher(make_handler()), now=500.0
        )
        # Fresh trust root for the second run so both actually fetch.
        with tempfile.TemporaryDirectory() as other:
            os.chmod(other, 0o700)
            base2 = trust.load_context(other)
            policy = copy.deepcopy(base2.policy)
            policy["network"]["mode"] = "OSV_ONLY"
            ctx2 = core.Context(
                root=other,
                policy=policy,
                policy_hash=core.canonical_hash(policy),
                allowlist=base2.allowlist,
                allowlist_hash=base2.allowlist_hash,
            )
            r2 = online.enrich_online(
                list(reversed(deps)), ctx2, fetcher=FakeFetcher(make_handler()), now=500.0
            )
        self.assertEqual(r1.vuln_hits, r2.vuln_hits)
        self.assertEqual(
            [(h["ecosystem"], h["name"], h["version"], h["vuln_id"]) for h in r1.vuln_hits],
            [
                ("npm", "alpha", "1.0.0", "VULN-alpha"),
                ("npm", "beta", "1.0.0", "VULN-beta"),
                ("pip", "alpha", "2.0.0", "VULN-alpha"),
            ],
        )

    def test_policy_missing_or_invalid_mode_is_online_error(self) -> None:
        ctx = self.ctx_for_mode("OSV_ONLY")
        bad_ctx = core.Context(
            root=ctx.root,
            policy={"network": {"mode": "BOGUS"}},
            policy_hash=ctx.policy_hash,
            allowlist=ctx.allowlist,
            allowlist_hash=ctx.allowlist_hash,
        )
        with self.assertRaises(core.OnlineError):
            online.enrich_online([], bad_ctx, fetcher=FakeFetcher())
        bad_ctx2 = core.Context(
            root=ctx.root,
            policy={},
            policy_hash=ctx.policy_hash,
            allowlist=ctx.allowlist,
            allowlist_hash=ctx.allowlist_hash,
        )
        with self.assertRaises(core.OnlineError):
            online.enrich_online([], bad_ctx2, fetcher=FakeFetcher())


# =========================================================================== public dependency scope
class TestPublicDependencyScope(_Base):
    def test_private_or_non_registry_dependencies_are_never_queried(self) -> None:
        # M4-D3: public=False or non-registry sources must not reach OSV/registry.
        variants = [
            dict(ecosystem="pip", name="secret-internal-pkg", exact="1.2.3", public=False, source_type="git"),
            dict(ecosystem="npm", name="secret-npm-pkg", exact="1.2.3", public=False, source_type="registry"),
            dict(ecosystem="npm", name="url-pkg", exact="1.2.3", public=True, source_type="url"),
            dict(ecosystem="pip", name="path-pkg", exact="1.2.3", public=True, source_type="path"),
            dict(ecosystem="npm", name="workspace-pkg", exact="1.2.3", public=True, source_type="workspace"),
        ]
        for spec in variants:
            with self.subTest(spec=spec):
                dep = make_dep(**spec)
                fetcher = FakeFetcher()
                result = online.enrich_online(
                    [dep],
                    self.ctx_for_mode("OSV_AND_REGISTRY"),
                    fetcher=fetcher,
                    now=1000.0,
                )
                self.assertEqual(fetcher.calls, [])
                self.assertEqual(result.license_by_name, {})
                self.assertEqual(result.queries, 0)

    def test_only_public_registry_dependency_is_sent(self) -> None:
        hidden = make_dep(
            ecosystem="npm",
            name="secret-internal-pkg",
            version="1.2.3",
            exact="1.2.3",
            public=False,
            source_type="git",
        )
        public = make_dep(
            ecosystem="npm", name="left-pad", version="1.3.0", exact="1.3.0"
        )

        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                body = json.loads(call["body"].decode("utf-8"))
                return json_resp(
                    {"results": [{"vulns": []} for _ in body["queries"]]}
                )
            if call["url"] == "https://registry.npmjs.org/left-pad/1.3.0":
                return json_resp({"license": "MIT"})
            raise AssertionError(call["url"])

        fetcher = FakeFetcher(handler)
        result = online.enrich_online(
            [hidden, public],
            self.ctx_for_mode("OSV_AND_REGISTRY"),
            fetcher=fetcher,
            now=1000.0,
        )
        self.assertEqual(result.queries, 1)
        self.assertEqual(result.license_by_name, {"npm:left-pad": "MIT"})
        self.assertEqual([c["url"] for c in fetcher.calls], [
            online.OSV_BATCH_URL,
            "https://registry.npmjs.org/left-pad/1.3.0",
        ])
        batch_body = json.loads(fetcher.calls[0]["body"].decode("utf-8"))
        self.assertEqual(
            [q["package"]["name"] for q in batch_body["queries"]], ["left-pad"]
        )


# =========================================================================== limits / format errors
class TestLimitsAndFormatErrors(_Base):
    def test_query_limit(self) -> None:
        deps = [
            make_dep(ecosystem="npm", name=f"pkg-{i}", exact="1.0.0") for i in range(301)
        ]
        fetcher = FakeFetcher()
        with self.assertRaises(core.OnlineError) as cm:
            online.enrich_online(deps, self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(cm.exception.code, "online_query_limit")
        self.assertEqual(fetcher.calls, [])

    def test_query_limit_exactly_300_allowed(self) -> None:
        deps = [make_dep(ecosystem="npm", name=f"pkg-{i}", exact="1.0.0") for i in range(300)]
        fetcher = FakeFetcher(
            lambda call: json_resp(
                {"results": [{"vulns": []} for _ in json.loads(call["body"])["queries"]]}
            )
        )
        result = online.enrich_online(deps, self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(result.queries, 300)
        self.assertEqual(len(fetcher.calls), 1)

    def test_pagination_and_page_limit(self) -> None:
        def handler_ok(call):
            if call["url"] == online.OSV_BATCH_URL:
                body = json.loads(call["body"].decode("utf-8"))
                q = body["queries"][0]
                if "page_token" not in q:
                    return json_resp(
                        {"results": [{"vulns": [{"id": "VULN-1"}], "next_page_token": "TOK1"}]}
                    )
                self.assertEqual(q["page_token"], "TOK1")
                return json_resp({"results": [{"vulns": [{"id": "VULN-2"}]}]})
            vid = call["url"][len(online.OSV_VULN_URL) :]
            return json_resp({"id": vid, "aliases": [], "summary": vid})

        fetcher = FakeFetcher(handler_ok)
        result = online.enrich_online(
            [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher
        )
        self.assertEqual(result.pages, 2)
        self.assertEqual(result.details, 2)
        self.assertEqual({h["vuln_id"] for h in result.vuln_hits}, {"VULN-1", "VULN-2"})
        bodies = osv_batch_bodies(fetcher)
        self.assertEqual(len(bodies), 2)
        self.assertEqual(bodies[1]["queries"][0]["version"], "1.3.0")
        self.assertEqual(bodies[1]["queries"][0]["page_token"], "TOK1")

    def test_pagination_only_requeries_items_with_tokens(self) -> None:
        def handler(call):
            body = json.loads(call["body"].decode("utf-8"))
            queries = body["queries"]
            results = []
            for q in queries:
                if q["package"]["name"] == "alpha":
                    if "page_token" not in q:
                        results.append({"vulns": [], "next_page_token": "T"})
                    else:
                        results.append({"vulns": []})
                else:
                    results.append({"vulns": []})
            return json_resp({"results": results})

        fetcher = FakeFetcher(handler)
        deps = [
            make_dep(ecosystem="npm", name="alpha", exact="1.0.0"),
            make_dep(ecosystem="npm", name="beta", exact="1.0.0"),
        ]
        result = online.enrich_online(deps, self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(result.pages, 2)
        bodies = osv_batch_bodies(fetcher)
        self.assertEqual(len(bodies[1]["queries"]), 1)
        self.assertEqual(bodies[1]["queries"][0]["package"]["name"], "alpha")
        self.assertEqual(bodies[1]["queries"][0]["page_token"], "T")

    def test_page_limit_exceeded(self) -> None:
        seen = {"n": 0}

        def handler(call):
            seen["n"] += 1
            body = json.loads(call["body"].decode("utf-8"))
            token = f"TOKEN-{seen['n']}"
            return json_resp(
                {"results": [{"vulns": [], "next_page_token": token} for _ in body["queries"]]}
            )

        fetcher = FakeFetcher(handler)
        with self.assertRaises(core.OnlineError) as cm:
            online.enrich_online([make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(cm.exception.code, "online_pages")
        self.assertEqual(len(fetcher.calls), online.MAX_PAGES)

    def test_detail_limit_before_detail_fetches(self) -> None:
        ids = [{"id": f"VULN-{i:04d}"} for i in range(301)]

        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                return json_resp({"results": [{"vulns": ids}]})
            raise AssertionError("detail should not be fetched past limit")

        fetcher = FakeFetcher(handler)
        with self.assertRaises(core.OnlineError) as cm:
            online.enrich_online([make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(cm.exception.code, "online_detail_limit")
        self.assertEqual(len(fetcher.calls), 1)

    def test_batch_format_errors_are_online_errors(self) -> None:
        bad_bodies = [
            b"not json",
            b"\xff\xfe",
            json.dumps([]).encode(),
            json.dumps({"results": "nope"}).encode(),
            json.dumps({"results": []}).encode(),
            json.dumps({"results": ["notdict"]}).encode(),
            json.dumps({"results": [{"vulns": "nope"}]}).encode(),
            json.dumps({"results": [{"vulns": [{"id": ""}]}]}).encode(),
            json.dumps({"results": [{"vulns": [{"id": 4}]}]}).encode(),
            json.dumps({"results": [{"vulns": [{"nope": "x"}]}]}).encode(),
            json.dumps({"results": [{"vulns": [], "next_page_token": 5}]}).encode(),
            json.dumps({"results": [{"error": {"code": 400}}]}).encode(),
            json.dumps({"results": [{"vulns": [None]}]}).encode(),
        ]
        for raw in bad_bodies:
            with self.subTest(raw=raw[:40]):
                fetcher = FakeFetcher(lambda call, raw=raw: (200, {}, raw))
                with self.assertRaises(core.OnlineError):
                    online.enrich_online([make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
                self.assertEqual(len(fetcher.calls), 1)

    def test_detail_format_errors_are_online_errors(self) -> None:
        bad_details = [
            b"not json",
            json.dumps([]).encode(),
            json.dumps({"aliases": []}).encode(),
            json.dumps({"id": "OTHER-ID"}).encode(),
            json.dumps({"id": "VULN-1", "aliases": "x"}).encode(),
            json.dumps({"id": "VULN-1", "aliases": [None]}).encode(),
            json.dumps({"id": "VULN-1", "severity": {}}).encode(),
            json.dumps({"id": "VULN-1", "severity": ["x"]}).encode(),
            json.dumps({"id": "VULN-1", "severity": [{"type": 1}]}).encode(),
            json.dumps({"id": "VULN-1", "severity": [{"type": "CVSS_V3", "score": 9.8}]}).encode(),
            json.dumps({"id": "VULN-1", "database_specific": "x"}).encode(),
            json.dumps({"id": "VULN-1", "summary": 5}).encode(),
        ]
        for raw in bad_details:
            with self.subTest(raw=raw[:60]):
                self.clear_cache()

                def handler(call, raw=raw):
                    if call["url"] == online.OSV_BATCH_URL:
                        return json_resp({"results": [{"vulns": [{"id": "VULN-1"}]}]})
                    return (200, {}, raw)

                fetcher = FakeFetcher(handler)
                with self.assertRaises(core.OnlineError):
                    online.enrich_online([make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
                self.assertEqual(len(fetcher.calls), 2)

    def test_detail_http_404_and_400_are_online_errors(self) -> None:
        for status in (404, 400):
            with self.subTest(status=status):
                self.clear_cache()

                def handler(call, status=status):
                    if call["url"] == online.OSV_BATCH_URL:
                        return json_resp({"results": [{"vulns": [{"id": "VULN-1"}]}]})
                    return (status, {}, b"{}")

                fetcher = FakeFetcher(handler)
                with self.assertRaises(core.OnlineError):
                    online.enrich_online([make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
                self.assertEqual(len(fetcher.calls), 2)


# =========================================================================== 400 fallback
class TestBadRequestFallback(_Base):
    def test_batch_400_refetches_single_queries(self) -> None:
        calls = {"batch2": 0}

        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                body = json.loads(call["body"].decode("utf-8"))
                queries = body["queries"]
                if len(queries) == 2:
                    calls["batch2"] += 1
                    return (400, {}, b'{"error": "bad batch"}')
                name = queries[0]["package"]["name"]
                if name == "alpha":
                    return json_resp({"results": [{"vulns": [{"id": "VULN-A"}]}]})
                return json_resp({"results": [{"vulns": []}]})
            vid = call["url"][len(online.OSV_VULN_URL) :]
            return json_resp({"id": vid, "aliases": [], "summary": "hit"})

        fetcher = FakeFetcher(handler)
        deps = [
            make_dep(ecosystem="npm", name="alpha", exact="1.0.0"),
            make_dep(ecosystem="npm", name="beta", exact="1.0.0"),
        ]
        result = online.enrich_online(deps, self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(calls["batch2"], 1)
        self.assertEqual(result.queries, 2)
        self.assertEqual(result.pages, 1)
        self.assertEqual(len(result.vuln_hits), 1)
        self.assertEqual(result.vuln_hits[0]["vuln_id"], "VULN-A")
        bodies = osv_batch_bodies(fetcher)
        self.assertEqual(len(bodies), 3)
        self.assertEqual([len(b["queries"]) for b in bodies], [2, 1, 1])

    def test_single_query_400_is_online_error(self) -> None:
        fetcher = FakeFetcher(lambda call: (400, {}, b"{}"))
        with self.assertRaises(core.OnlineError) as cm:
            online.enrich_online([make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(cm.exception.code, "online_bad_request")
        self.assertEqual(len(fetcher.calls), 1)

    def test_bad_request_refetch_limit_is_20(self) -> None:
        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                body = json.loads(call["body"].decode("utf-8"))
                if len(body["queries"]) > 1:
                    return (400, {}, b"{}")
                return json_resp({"results": [{"vulns": []}]})
            raise AssertionError("no details expected")

        deps = [make_dep(ecosystem="npm", name=f"pkg-{i}", exact="1.0.0") for i in range(21)]
        fetcher = FakeFetcher(handler)
        with self.assertRaises(core.OnlineError) as cm:
            online.enrich_online(deps, self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(cm.exception.code, "online_bad_request")
        self.assertEqual(len(fetcher.calls), 1 + online.MAX_BAD_REQUEST_REFETCH)

    def test_single_refetch_400_raises(self) -> None:
        def handler(call):
            return (400, {}, b"{}")

        deps = [
            make_dep(ecosystem="npm", name="alpha", exact="1.0.0"),
            make_dep(ecosystem="npm", name="beta", exact="1.0.0"),
        ]
        fetcher = FakeFetcher(handler)
        with self.assertRaises(core.OnlineError):
            online.enrich_online(deps, self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher)
        self.assertEqual(len(fetcher.calls), 2)


# =========================================================================== retries / budgets
class TestRetriesAndBudget(_Base):
    def test_5xx_retries_twice_then_online_error(self) -> None:
        sleeps: list[float] = []
        fetcher = FakeFetcher(lambda call: (503, {}, b""))
        with self.assertRaises(core.OnlineError):
            online.enrich_online(
                [make_dep()],
                self.ctx_for_mode("OSV_ONLY"),
                fetcher=fetcher,
                sleeper=sleeps.append,
            )
        self.assertEqual(len(fetcher.calls), 3)
        self.assertEqual(sleeps, [0.5, 1.0])

    def test_5xx_then_success(self) -> None:
        state = {"n": 0}

        def handler(call):
            state["n"] += 1
            if state["n"] == 1:
                return (500, {}, b"")
            return json_resp({"results": [{"vulns": []}]})

        sleeps: list[float] = []
        fetcher = FakeFetcher(handler)
        result = online.enrich_online(
            [make_dep()],
            self.ctx_for_mode("OSV_ONLY"),
            fetcher=fetcher,
            sleeper=sleeps.append,
        )
        self.assertEqual(len(fetcher.calls), 2)
        self.assertEqual(sleeps, [0.5])
        self.assertEqual(result.coverage_cve, "COMPLETE")

    def test_transport_exception_retries(self) -> None:
        def handler(call):
            raise core.OnlineError("boom", code="online_transport")

        fetcher = FakeFetcher(handler)
        sleeps: list[float] = []
        with self.assertRaises(core.OnlineError):
            online.enrich_online(
                [make_dep()],
                self.ctx_for_mode("OSV_ONLY"),
                fetcher=fetcher,
                sleeper=sleeps.append,
            )
        self.assertEqual(len(fetcher.calls), 3)
        self.assertEqual(sleeps, [0.5, 1.0])

    def test_arbitrary_fetcher_exception_is_normalized_and_retried(self) -> None:
        def handler(call):
            raise RuntimeError("socket exploded")

        fetcher = FakeFetcher(handler)
        with self.assertRaises(core.OnlineError):
            online.enrich_online(
                [make_dep()],
                self.ctx_for_mode("OSV_ONLY"),
                fetcher=fetcher,
                sleeper=lambda delay: None,
            )
        self.assertEqual(len(fetcher.calls), 3)

    def test_non_retryable_fetcher_error_is_not_retried(self) -> None:
        for code in ("online_redirect", "online_too_large", "online_host", "online_url"):
            with self.subTest(code=code):

                def handler(call, code=code):
                    raise core.OnlineError("policy", code=code)

                fetcher = FakeFetcher(handler)
                with self.assertRaises(core.OnlineError) as cm:
                    online.enrich_online(
                        [make_dep()],
                        self.ctx_for_mode("OSV_ONLY"),
                        fetcher=fetcher,
                        sleeper=lambda delay: None,
                    )
                self.assertEqual(cm.exception.code, code)
                self.assertEqual(len(fetcher.calls), 1)

    def test_4xx_except_400_404_is_immediate_online_error(self) -> None:
        for status in (401, 403, 418, 429):
            with self.subTest(status=status):
                fetcher = FakeFetcher(lambda call, status=status: (status, {}, b"{}"))
                with self.assertRaises(core.OnlineError) as cm:
                    online.enrich_online(
                        [make_dep()],
                        self.ctx_for_mode("OSV_ONLY"),
                        fetcher=fetcher,
                        sleeper=lambda delay: None,
                    )
                self.assertEqual(cm.exception.code, "online_http")
                self.assertEqual(len(fetcher.calls), 1)

    def test_3xx_is_rejected_without_retry(self) -> None:
        fetcher = FakeFetcher(lambda call: (302, {"location": "https://api.osv.dev/x"}, b""))
        with self.assertRaises(core.OnlineError) as cm:
            online.enrich_online(
                [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher
            )
        self.assertEqual(cm.exception.code, "online_redirect")
        self.assertEqual(len(fetcher.calls), 1)

    def test_response_size_cap(self) -> None:
        fetcher = FakeFetcher(lambda call: (200, {}, b"x" * 101))
        with mock.patch.object(online, "OSV_MAX_BYTES", 100):
            with self.assertRaises(core.OnlineError) as cm:
                online.enrich_online(
                    [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher
                )
        self.assertEqual(cm.exception.code, "online_too_large")
        self.assertEqual(len(fetcher.calls), 1)

    def test_consecutive_failure_cap(self) -> None:
        fetcher = FakeFetcher(lambda call: (500, {}, b""))
        with mock.patch.object(online, "MAX_RETRIES", 10), mock.patch.object(
            online, "MAX_CONSECUTIVE_FAILURES", 5
        ):
            with self.assertRaises(core.OnlineError) as cm:
                online.enrich_online(
                    [make_dep()],
                    self.ctx_for_mode("OSV_ONLY"),
                    fetcher=fetcher,
                    sleeper=lambda delay: None,
                )
        self.assertEqual(cm.exception.code, "online_failures")
        self.assertEqual(len(fetcher.calls), 5)

    def test_time_budget_exceeded_before_request(self) -> None:
        fetcher = FakeFetcher(lambda call: json_resp({"results": [{"vulns": []}]}))
        with mock.patch.object(online, "_monotonic", side_effect=[0.0, 61.0]):
            with self.assertRaises(core.OnlineError) as cm:
                online.enrich_online(
                    [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher
                )
        self.assertEqual(cm.exception.code, "online_budget")
        self.assertEqual(fetcher.calls, [])

    def test_time_budget_exceeded_during_response(self) -> None:
        clock = {"t": 0.0}

        def fake_monotonic():
            return clock["t"]

        def handler(call):
            clock["t"] = 61.0
            return json_resp({"results": [{"vulns": []}]})

        fetcher = FakeFetcher(handler)
        with mock.patch.object(online, "_monotonic", fake_monotonic):
            with self.assertRaises(core.OnlineError) as cm:
                online.enrich_online(
                    [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher
                )
        self.assertEqual(cm.exception.code, "online_budget")
        self.assertEqual(len(fetcher.calls), 1)

    def test_request_timeout_uses_remaining_budget(self) -> None:
        clock = {"t": 0.0}

        def fake_monotonic():
            return clock["t"]

        def handler(call):
            return json_resp({"results": [{"vulns": []}]})

        fetcher = FakeFetcher(handler)
        with mock.patch.object(online, "_monotonic", fake_monotonic):
            clock["t"] = 50.0
            # start is captured at client construction, which happens after this
            # patch reads 50; use a list-based clock to get start=0, next=50.
            calls = {"n": 0}

            def seq_monotonic():
                calls["n"] += 1
                if calls["n"] == 1:
                    return 0.0
                return 50.0

            with mock.patch.object(online, "_monotonic", seq_monotonic):
                result = online.enrich_online(
                    [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher
                )
        self.assertEqual(result.queries, 1)
        self.assertGreater(fetcher.calls[0]["timeout"], 9.0)
        self.assertLessEqual(fetcher.calls[0]["timeout"], 10.0)


# =========================================================================== cache
class TestCache(_Base):
    def _noop_handler(self, call):
        if call["url"] == online.OSV_BATCH_URL:
            return json_resp({"results": [{"vulns": []}]})
        raise AssertionError(call["url"])

    def test_cache_hit_skips_fetcher_and_reports_cached(self) -> None:
        fetcher = FakeFetcher(self._noop_handler)
        ctx = self.ctx_for_mode("OSV_ONLY")
        first = online.enrich_online([make_dep()], ctx, fetcher=fetcher, now=1000.0)
        self.assertEqual(first.cache_hits, 0)
        self.assertEqual(first.coverage_cve, "COMPLETE")
        self.assertEqual(len(fetcher.calls), 1)
        self.assertEqual(len(self.cache_files()), 1)

        second_fetcher = FakeFetcher()
        second = online.enrich_online([make_dep()], ctx, fetcher=second_fetcher, now=1000.0)
        self.assertEqual(second_fetcher.calls, [])
        self.assertEqual(second.cache_hits, 1)
        self.assertEqual(second.queries, 1)
        self.assertEqual(second.pages, 1)
        self.assertEqual(second.coverage_cve, "CACHED")
        self.assertEqual(second.vuln_hits, first.vuln_hits)

    def test_cache_key_material_and_clean_payload(self) -> None:
        fetcher = FakeFetcher(self._noop_handler)
        ctx = self.ctx_for_mode("OSV_ONLY")
        online.enrich_online([make_dep()], ctx, fetcher=fetcher, now=1000.0)
        files = self.cache_files()
        self.assertEqual(len(files), 1)
        doc = json.loads(files[0].read_text(encoding="utf-8"))
        self.assertEqual(doc["kind"], "HTTP_METADATA")
        km = doc["key_material"]
        self.assertEqual(
            set(km),
            {
                "content_hash",
                "ruleset_version",
                "policy_hash",
                "allowlist_hash",
                "provenance",
                "parser_version",
                "query_hash",
            },
        )
        self.assertEqual(km["content_hash"], core.sha256_text("HTTPGET " + online.OSV_BATCH_URL))
        self.assertEqual(km["ruleset_version"], core.RULESET_VERSION)
        self.assertEqual(km["policy_hash"], ctx.policy_hash)
        self.assertEqual(km["allowlist_hash"], ctx.allowlist_hash)
        self.assertEqual(km["provenance"], "ONLINE")
        self.assertEqual(km["parser_version"], online.ONLINE_PARSER_VERSION)
        body = fetcher.calls[0]["body"]
        self.assertEqual(km["query_hash"], core.sha256_text(body.decode("utf-8")))
        self.assertEqual(doc["payload"]["kind"], "osv_batch")
        self.assertEqual(
            doc["payload"]["results"], [{"vuln_ids": [], "next_page_token": None}]
        )
        self.assertEqual(set(doc["payload"]), {"kind", "fetched_at", "results"})

    def test_cache_ttl_expiry_for_osv_and_registry(self) -> None:
        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                return json_resp({"results": [{"vulns": []}]})
            if call["url"] == "https://registry.npmjs.org/left-pad/1.3.0":
                return json_resp({"license": "MIT"})
            raise AssertionError(call["url"])

        ctx = self.ctx_for_mode("OSV_AND_REGISTRY")
        t0 = 10_000.0
        f1 = FakeFetcher(handler)
        r1 = online.enrich_online([make_dep()], ctx, fetcher=f1, now=t0)
        self.assertEqual(r1.coverage_cve, "COMPLETE")
        self.assertEqual(r1.coverage_registry, "COMPLETE")

        # Within both TTLs: all cached.
        f2 = FakeFetcher()
        r2 = online.enrich_online([make_dep()], ctx, fetcher=f2, now=t0 + 100.0)
        self.assertEqual(f2.calls, [])
        self.assertEqual(r2.coverage_cve, "CACHED")
        self.assertEqual(r2.coverage_registry, "CACHED")
        self.assertEqual(r2.cache_hits, 2)

        # Past OSV TTL but inside registry TTL: OSV refetched, registry cached.
        f3 = FakeFetcher(handler)
        r3 = online.enrich_online(
            [make_dep()], ctx, fetcher=f3, now=t0 + online.OSV_TTL_SECONDS + 1
        )
        self.assertEqual([c["url"] for c in f3.calls], [online.OSV_BATCH_URL])
        self.assertEqual(r3.coverage_cve, "COMPLETE")
        self.assertEqual(r3.coverage_registry, "CACHED")
        self.assertEqual(r3.cache_hits, 1)

        # Past registry TTL as well: both refetched.
        f4 = FakeFetcher(handler)
        r4 = online.enrich_online(
            [make_dep()], ctx, fetcher=f4, now=t0 + online.REGISTRY_TTL_SECONDS + 1
        )
        self.assertEqual(len(f4.calls), 2)
        self.assertEqual(r4.coverage_cve, "COMPLETE")
        self.assertEqual(r4.coverage_registry, "COMPLETE")

    def test_failure_response_is_never_cached(self) -> None:
        fetcher_fail = FakeFetcher(lambda call: (500, {}, b""))
        ctx = self.ctx_for_mode("OSV_ONLY")
        with self.assertRaises(core.OnlineError):
            online.enrich_online(
                [make_dep()],
                ctx,
                fetcher=fetcher_fail,
                now=1000.0,
                sleeper=lambda delay: None,
            )
        self.assertEqual(self.cache_files(), [])

        fetcher_ok = FakeFetcher(self._noop_handler)
        result = online.enrich_online([make_dep()], ctx, fetcher=fetcher_ok, now=1000.0)
        self.assertEqual(result.coverage_cve, "COMPLETE")
        self.assertEqual(len(fetcher_ok.calls), 1)
        self.assertEqual(len(self.cache_files()), 1)

    def test_malformed_json_response_is_never_cached(self) -> None:
        fetcher = FakeFetcher(lambda call: (200, {}, b"not json"))
        ctx = self.ctx_for_mode("OSV_ONLY")
        with self.assertRaises(core.OnlineError):
            online.enrich_online([make_dep()], ctx, fetcher=fetcher, now=1000.0)
        self.assertEqual(self.cache_files(), [])

    def test_cache_payload_too_large_is_skipped_and_continues(self) -> None:
        fetcher = FakeFetcher(self._noop_handler)
        ctx = self.ctx_for_mode("OSV_ONLY")
        with mock.patch.object(online, "_MAX_CACHE_PAYLOAD_BYTES", 10):
            result = online.enrich_online([make_dep()], ctx, fetcher=fetcher, now=1000.0)
        self.assertEqual(result.coverage_cve, "COMPLETE")
        self.assertEqual(len(fetcher.calls), 1)
        self.assertEqual(self.cache_files(), [])
        fetcher2 = FakeFetcher(self._noop_handler)
        online.enrich_online([make_dep()], ctx, fetcher=fetcher2, now=1000.0)
        self.assertEqual(len(fetcher2.calls), 1)

    def test_trust_error_from_cache_is_propagated(self) -> None:
        cache = Path(self.root) / "cache"
        cache.mkdir(mode=0o700)
        os.chmod(cache, 0o700)
        http_dir = cache / "http"
        http_dir.mkdir(mode=0o700)
        os.chmod(http_dir, 0o700)
        v1 = http_dir / "v1"
        v1.mkdir(mode=0o755)
        os.chmod(v1, 0o755)
        fetcher = FakeFetcher(self._noop_handler)
        with self.assertRaises(core.TrustError):
            online.enrich_online(
                [make_dep()], self.ctx_for_mode("OSV_ONLY"), fetcher=fetcher, now=1000.0
            )
        self.assertEqual(fetcher.calls, [])

    def test_corrupt_cache_doc_is_a_miss_and_refetches(self) -> None:
        fetcher = FakeFetcher(self._noop_handler)
        ctx = self.ctx_for_mode("OSV_ONLY")
        online.enrich_online([make_dep()], ctx, fetcher=fetcher, now=1000.0)
        files = self.cache_files()
        self.assertEqual(len(files), 1)
        raw = files[0].read_bytes()
        # Corrupt the payload while keeping the file mode: trust treats it as a miss.
        files[0].write_bytes(b"{broken")
        fetcher2 = FakeFetcher(self._noop_handler)
        result = online.enrich_online([make_dep()], ctx, fetcher=fetcher2, now=1000.0)
        self.assertEqual(len(fetcher2.calls), 1)
        self.assertEqual(result.coverage_cve, "COMPLETE")
        # The refetched document is valid JSON again and contains the clean payload.
        doc = json.loads(files[0].read_text(encoding="utf-8"))
        self.assertEqual(doc["kind"], "HTTP_METADATA")
        self.assertEqual(doc["payload"]["kind"], "osv_batch")
        self.assertNotEqual(files[0].read_bytes(), b"{broken")


# =========================================================================== registry licenses
class TestRegistryLicenses(_Base):
    def _registry_only_dep(self, ecosystem="pip", name="requests", version="2.0.0"):
        # approximate exact_version=None keeps OSV out of the request path
        return make_dep(
            ecosystem=ecosystem,
            name=name,
            version=version,
            exact=None,
            resolved=[],
        )

    def _license_handler(self, payload):
        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                queries = json.loads(call["body"].decode("utf-8"))["queries"]
                return json_resp({"results": [{"vulns": []} for _ in queries]})
            return json_resp(payload)

        return handler

    def test_pypi_info_license(self) -> None:
        fetcher = FakeFetcher(
            self._license_handler({"info": {"license": "MIT", "classifiers": []}})
        )
        dep = make_dep(ecosystem="pip", name="requests", exact="2.0.0")
        result = online.enrich_online(
            [dep], self.ctx_for_mode("OSV_AND_REGISTRY"), fetcher=fetcher, now=1000.0
        )
        self.assertEqual(result.license_by_name, {"pip:requests": "MIT"})
        self.assertEqual(result.coverage_cve, "COMPLETE")
        self.assertEqual(result.coverage_registry, "COMPLETE")
        registry_calls = [c for c in fetcher.calls if c["url"].startswith("https://pypi.org/")]
        self.assertEqual(len(registry_calls), 1)
        self.assertEqual(
            registry_calls[0]["url"], "https://pypi.org/pypi/requests/2.0.0/json"
        )

    def test_pypi_classifier_fallback(self) -> None:
        for info in (
            {"license": "", "classifiers": ["License :: OSI Approved :: Apache Software License"]},
            {"license": "UNKNOWN", "classifiers": ["License :: OSI Approved :: MIT License"]},
            {"classifiers": ["Programming Language :: Python", "License :: OSI Approved :: BSD License"]},
        ):
            with self.subTest(info=info):
                with tempfile.TemporaryDirectory() as root:
                    os.chmod(root, 0o700)
                    base = trust.load_context(root)
                    policy = copy.deepcopy(base.policy)
                    policy["network"]["mode"] = "OSV_AND_REGISTRY"
                    ctx = core.Context(
                        root=root,
                        policy=policy,
                        policy_hash=core.canonical_hash(policy),
                        allowlist=base.allowlist,
                        allowlist_hash=base.allowlist_hash,
                    )
                    dep = make_dep(ecosystem="pip", name="requests", exact="2.0.0")
                    fetcher = FakeFetcher(self._license_handler({"info": info}))
                    result = online.enrich_online([dep], ctx, fetcher=fetcher, now=1000.0)
                    expected = [c for c in info["classifiers"] if c.startswith("License :: OSI Approved :: ")][0]
                    self.assertEqual(result.license_by_name, {"pip:requests": expected})

    def test_pypi_404_is_success_with_no_license_and_not_cached(self) -> None:
        fetcher = FakeFetcher(lambda call: (404, {}, b"{}"))
        ctx = self.ctx_for_mode("OSV_AND_REGISTRY")
        dep = self._registry_only_dep()
        r1 = online.enrich_online([dep], ctx, fetcher=fetcher, now=1000.0)
        self.assertEqual(r1.license_by_name, {})
        self.assertEqual(r1.coverage_registry, "COMPLETE")
        self.assertEqual(r1.queries, 0)
        self.assertEqual(len(fetcher.calls), 1)
        self.assertEqual(self.cache_files(), [])

        fetcher2 = FakeFetcher(lambda call: (404, {}, b"{}"))
        r2 = online.enrich_online([dep], ctx, fetcher=fetcher2, now=1000.0)
        self.assertEqual(len(fetcher2.calls), 1)
        self.assertEqual(r2.license_by_name, {})

    def test_npm_license_shapes(self) -> None:
        cases = [
            ({"license": "MIT"}, "MIT"),
            ({"license": {"type": "BSD-2-Clause"}}, "BSD-2-Clause"),
            (
                {"licenses": [{"type": "MIT", "url": "u"}, {"type": "Apache-2.0", "url": "u"}]},
                "MIT OR Apache-2.0",
            ),
            ({"license": ["ISC", "MIT"]}, "ISC OR MIT"),
        ]
        for payload, expected in cases:
            with self.subTest(payload=payload):
                with tempfile.TemporaryDirectory() as root:
                    os.chmod(root, 0o700)
                    base = trust.load_context(root)
                    policy = copy.deepcopy(base.policy)
                    policy["network"]["mode"] = "OSV_AND_REGISTRY"
                    ctx = core.Context(
                        root=root,
                        policy=policy,
                        policy_hash=core.canonical_hash(policy),
                        allowlist=base.allowlist,
                        allowlist_hash=base.allowlist_hash,
                    )
                    dep = make_dep(ecosystem="npm", name="left-pad", exact="1.3.0")
                    fetcher = FakeFetcher(self._license_handler(payload))
                    result = online.enrich_online([dep], ctx, fetcher=fetcher, now=1000.0)
                    self.assertEqual(result.license_by_name, {"npm:left-pad": expected})
                    registry_calls = [
                        c for c in fetcher.calls if c["url"].startswith("https://registry.npmjs.org/")
                    ]
                    self.assertEqual(len(registry_calls), 1)
                    self.assertEqual(
                        registry_calls[0]["url"], "https://registry.npmjs.org/left-pad/1.3.0"
                    )

    def test_npm_version_specific_license_preferred(self) -> None:
        payload = {
            "license": "ROOT",
            "versions": {"1.3.0": {"license": {"type": "MIT-VERSION"}}},
        }
        fetcher = FakeFetcher(self._license_handler(payload))
        result = online.enrich_online(
            [make_dep(ecosystem="npm", name="left-pad", exact="1.3.0")],
            self.ctx_for_mode("OSV_AND_REGISTRY"),
            fetcher=fetcher,
            now=1000.0,
        )
        self.assertEqual(result.license_by_name, {"npm:left-pad": "MIT-VERSION"})

    def test_npm_404_and_other_4xx(self) -> None:
        dep = self._registry_only_dep(ecosystem="npm", name="missing-pkg", version="1.0.0")
        fetcher404 = FakeFetcher(lambda call: (404, {}, b"{}"))
        result = online.enrich_online(
            [dep], self.ctx_for_mode("OSV_AND_REGISTRY"), fetcher=fetcher404, now=1000.0
        )
        self.assertEqual(result.license_by_name, {})
        self.assertEqual(result.coverage_registry, "COMPLETE")

        fetcher403 = FakeFetcher(lambda call: (403, {}, b"{}"))
        with self.assertRaises(core.OnlineError):
            online.enrich_online(
                [dep], self.ctx_for_mode("OSV_AND_REGISTRY"), fetcher=fetcher403, now=1000.0
            )
        self.assertEqual(len(fetcher403.calls), 1)

    def test_registry_malformed_responses_are_online_errors(self) -> None:
        bad_pypi = [
            b"not json",
            json.dumps([]).encode(),
            json.dumps({}).encode(),
            json.dumps({"info": "nope"}).encode(),
            json.dumps({"info": {"license": 7}}).encode(),
            json.dumps({"info": {"classifiers": "x"}}).encode(),
            json.dumps({"info": {"classifiers": [7]}}).encode(),
        ]
        for raw in bad_pypi:
            with self.subTest(eco="pip", raw=raw[:40]):
                fetcher = FakeFetcher(lambda call, raw=raw: (200, {}, raw))
                with self.assertRaises(core.OnlineError):
                    online.enrich_online(
                        [self._registry_only_dep()],
                        self.ctx_for_mode("OSV_AND_REGISTRY"),
                        fetcher=fetcher,
                        now=1000.0,
                    )
        bad_npm = [b"not json", json.dumps([]).encode(), json.dumps({"versions": {"1.0.0": "x"}}).encode()]
        for raw in bad_npm:
            with self.subTest(eco="npm", raw=raw[:40]):
                fetcher = FakeFetcher(lambda call, raw=raw: (200, {}, raw))
                with self.assertRaises(core.OnlineError):
                    online.enrich_online(
                        [
                            self._registry_only_dep(
                                ecosystem="npm", name="left-pad", version="1.0.0"
                            )
                        ],
                        self.ctx_for_mode("OSV_AND_REGISTRY"),
                        fetcher=fetcher,
                        now=1000.0,
                    )

    def test_multiple_versions_exact_version_preferred(self) -> None:
        dep_ambiguous = make_dep(
            ecosystem="pip",
            name="requests",
            version=">=1.0",
            exact=None,
            resolved=["1.2.0", "1.10.0"],
        )
        fetcher = FakeFetcher(
            self._license_handler({"info": {"license": "Apache-2.0", "classifiers": []}})
        )
        result = online.enrich_online(
            [dep_ambiguous],
            self.ctx_for_mode("OSV_AND_REGISTRY"),
            fetcher=fetcher,
            now=1000.0,
        )
        self.assertEqual(result.license_by_name, {"pip:requests": "Apache-2.0"})
        self.assertEqual(
            fetcher.calls[0]["url"], "https://pypi.org/pypi/requests/1.10.0/json"
        )

        dep_exact = make_dep(
            ecosystem="pip", name="requests", version="1.5.0", exact="1.5.0"
        )
        with tempfile.TemporaryDirectory() as root:
            os.chmod(root, 0o700)
            base = trust.load_context(root)
            policy = copy.deepcopy(base.policy)
            policy["network"]["mode"] = "OSV_AND_REGISTRY"
            ctx = core.Context(
                root=root,
                policy=policy,
                policy_hash=core.canonical_hash(policy),
                allowlist=base.allowlist,
                allowlist_hash=base.allowlist_hash,
            )
            fetcher2 = FakeFetcher(
                self._license_handler({"info": {"license": "MIT", "classifiers": []}})
            )
            online.enrich_online([dep_ambiguous, dep_exact], ctx, fetcher=fetcher2, now=1000.0)
            registry_calls = [
                c for c in fetcher2.calls if c["url"].startswith("https://pypi.org/")
            ]
            self.assertEqual(len(registry_calls), 1)
            self.assertEqual(
                registry_calls[0]["url"], "https://pypi.org/pypi/requests/1.5.0/json"
            )

    def test_registry_host_outside_allowlist_is_online_error(self) -> None:
        fetcher = FakeFetcher()
        with mock.patch.object(online, "NPM_URL", "https://evil.example/{name}"):
            with self.assertRaises(core.OnlineError) as cm:
                online.enrich_online(
                    [self._registry_only_dep(ecosystem="npm", name="left-pad")],
                    self.ctx_for_mode("OSV_AND_REGISTRY"),
                    fetcher=fetcher,
                    now=1000.0,
                )
        self.assertEqual(cm.exception.code, "online_host")
        self.assertEqual(fetcher.calls, [])

    def test_npm_versioned_endpoint_and_cache_are_per_version(self) -> None:
        # M4-D4: foo@1.0.0 (MIT) and foo@2.0.0 (GPL-3.0) must not share a
        # cache entry (the cache key includes the versioned request URL).
        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                body = json.loads(call["body"].decode("utf-8"))
                return json_resp({"results": [{"vulns": []} for _ in body["queries"]]})
            if call["url"] == "https://registry.npmjs.org/foo/1.0.0":
                return json_resp({"license": "MIT"})
            if call["url"] == "https://registry.npmjs.org/foo/2.0.0":
                return json_resp({"license": "GPL-3.0"})
            raise AssertionError(call["url"])

        ctx = self.ctx_for_mode("OSV_AND_REGISTRY")

        def dep(version: str) -> core.Dependency:
            return make_dep(
                ecosystem="npm", name="foo", version=version, exact=version
            )

        f1 = FakeFetcher(handler)
        r1 = online.enrich_online([dep("1.0.0")], ctx, fetcher=f1, now=1000.0)
        self.assertEqual(r1.license_by_name, {"npm:foo": "MIT"})
        self.assertIn("https://registry.npmjs.org/foo/1.0.0", [c["url"] for c in f1.calls])

        f2 = FakeFetcher(handler)
        r2 = online.enrich_online([dep("2.0.0")], ctx, fetcher=f2, now=1000.0)
        self.assertEqual(r2.license_by_name, {"npm:foo": "GPL-3.0"})
        self.assertIn("https://registry.npmjs.org/foo/2.0.0", [c["url"] for c in f2.calls])

        # Re-reading each version hits its own cache entry with the right license.
        f3 = FakeFetcher()
        r3 = online.enrich_online([dep("1.0.0")], ctx, fetcher=f3, now=1000.0)
        self.assertEqual(f3.calls, [])
        self.assertEqual(r3.license_by_name, {"npm:foo": "MIT"})
        self.assertEqual(r3.coverage_registry, "CACHED")

        f4 = FakeFetcher()
        r4 = online.enrich_online([dep("2.0.0")], ctx, fetcher=f4, now=1000.0)
        self.assertEqual(f4.calls, [])
        self.assertEqual(r4.license_by_name, {"npm:foo": "GPL-3.0"})
        self.assertEqual(r4.coverage_registry, "CACHED")

    def test_npm_without_known_version_skips_registry_lookup(self) -> None:
        dep = make_dep(
            ecosystem="npm",
            name="left-pad",
            version="",
            exact=None,
            resolved=[],
        )
        fetcher = FakeFetcher()
        result = online.enrich_online(
            [dep], self.ctx_for_mode("OSV_AND_REGISTRY"), fetcher=fetcher, now=1000.0
        )
        self.assertEqual(fetcher.calls, [])
        self.assertEqual(result.license_by_name, {})
        self.assertEqual(result.queries, 0)

    def test_scoped_npm_url_is_versioned_and_quoted(self) -> None:
        dep = make_dep(
            ecosystem="npm", name="@scope/pkg", version="2.0.0", exact="2.0.0"
        )
        expected_url = "https://registry.npmjs.org/%40scope%2Fpkg/2.0.0"

        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                body = json.loads(call["body"].decode("utf-8"))
                return json_resp({"results": [{"vulns": []} for _ in body["queries"]]})
            if call["url"] == expected_url:
                return json_resp({"license": "MIT"})
            raise AssertionError(call["url"])

        fetcher = FakeFetcher(handler)
        result = online.enrich_online(
            [dep], self.ctx_for_mode("OSV_AND_REGISTRY"), fetcher=fetcher, now=1000.0
        )
        self.assertEqual(result.license_by_name, {"npm:@scope/pkg": "MIT"})
        self.assertIn(expected_url, [c["url"] for c in fetcher.calls])

    def test_registry_license_cached_independently(self) -> None:
        def handler(call):
            if call["url"] == online.OSV_BATCH_URL:
                return json_resp({"results": [{"vulns": []}]})
            if call["url"] == "https://pypi.org/pypi/requests/2.0.0/json":
                return json_resp({"info": {"license": "MIT", "classifiers": []}})
            raise AssertionError(call["url"])

        ctx = self.ctx_for_mode("OSV_AND_REGISTRY")
        dep = make_dep(ecosystem="pip", name="requests", exact="2.0.0")
        f1 = FakeFetcher(handler)
        online.enrich_online([dep], ctx, fetcher=f1, now=1000.0)
        f2 = FakeFetcher()
        r2 = online.enrich_online([dep], ctx, fetcher=f2, now=1000.0)
        self.assertEqual(f2.calls, [])
        self.assertEqual(r2.cache_hits, 2)
        self.assertEqual(r2.coverage_cve, "CACHED")
        self.assertEqual(r2.coverage_registry, "CACHED")
        self.assertEqual(r2.license_by_name, {"pip:requests": "MIT"})


# =========================================================================== default fetcher (mocked)
class _FakeStream:
    def __init__(self, chunks, headers=None, status=200):
        self._chunks = list(chunks)
        self.headers = headers if headers is not None else {}
        self.status = status

    def getcode(self):
        return self.status

    def read(self, n=-1):
        if not self._chunks:
            return b""
        return self._chunks.pop(0)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestDefaultFetcher(unittest.TestCase):
    def test_ssl_context_is_verified(self) -> None:
        ctx = online._build_ssl_context()
        self.assertIs(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_fetch_rejects_bad_url_before_opener(self) -> None:
        with mock.patch.object(online.urllib.request, "build_opener") as build:
            with self.assertRaises(core.OnlineError):
                online._urllib_fetch(
                    "GET",
                    "https://evil.example/x",
                    body=None,
                    headers={},
                    timeout=1.0,
                    max_bytes=100,
                    allow_redirects=False,
                    redirect_same_host_only=False,
                )
            build.assert_not_called()

    def test_redirect_handler_policy(self) -> None:
        req = mock.Mock()
        req.full_url = "https://api.osv.dev/v1/querybatch"

        handler_deny = online._RedirectHandler(
            allow_redirects=False, redirect_same_host_only=False, original_host="api.osv.dev"
        )
        with self.assertRaises(core.OnlineError) as cm:
            handler_deny.redirect_request(req, None, 302, "Found", {}, "https://api.osv.dev/x")
        self.assertEqual(cm.exception.code, "online_redirect")

        handler_cross = online._RedirectHandler(
            allow_redirects=True, redirect_same_host_only=True, original_host="pypi.org"
        )
        for target in (
            "https://files.pythonhosted.org/x",
            "https://api.osv.dev/x",
            "http://pypi.org/x",
        ):
            with self.subTest(target=target):
                with self.assertRaises(core.OnlineError):
                    handler_cross.redirect_request(req, None, 302, "Found", {}, target)

        handler_same = online._RedirectHandler(
            allow_redirects=True, redirect_same_host_only=True, original_host="pypi.org"
        )
        with mock.patch.object(
            online.urllib.request.HTTPRedirectHandler, "redirect_request", return_value="OK"
        ) as super_method:
            self.assertEqual(
                handler_same.redirect_request(req, None, 302, "Found", {}, "https://pypi.org/x"),
                "OK",
            )
            super_method.assert_called_once()

    def test_read_limited(self) -> None:
        class _Headers(dict):
            pass

        stream = _FakeStream([b"abc", b"def"], headers=_Headers({"Content-Length": "6"}))
        self.assertEqual(online._read_limited(stream, 10, "https://pypi.org/x"), b"abcdef")

        stream_bad_header = _FakeStream(
            [b"abc"], headers=_Headers({"Content-Length": "100"})
        )
        with self.assertRaises(core.OnlineError) as cm:
            online._read_limited(stream_bad_header, 10, "https://pypi.org/x")
        self.assertEqual(cm.exception.code, "online_too_large")

        stream_chunks = _FakeStream([b"12345", b"67890", b"1"])
        with self.assertRaises(core.OnlineError):
            online._read_limited(stream_chunks, 10, "https://pypi.org/x")

    def test_urllib_fetch_uses_verified_opener_and_limits(self) -> None:
        captured = {}

        class FakeOpener:
            def __init__(self, response):
                self.response = response

            def open(self, req, timeout=None):
                captured["req"] = req
                captured["timeout"] = timeout
                return self.response

        def fake_build_opener(*handlers):
            captured["handlers"] = handlers
            return FakeOpener(
                _FakeStream([b'{"ok": true}'], headers={"content-type": "application/json"})
            )

        with mock.patch.object(online.urllib.request, "build_opener", fake_build_opener):
            status, headers, raw = online._urllib_fetch(
                "GET",
                "https://pypi.org/pypi/x/1.0/json",
                body=None,
                headers={"Accept": "application/json"},
                timeout=5.0,
                max_bytes=100,
                allow_redirects=True,
                redirect_same_host_only=True,
            )
        self.assertEqual(status, 200)
        self.assertEqual(headers["content-type"], "application/json")
        self.assertEqual(raw, b'{"ok": true}')
        self.assertEqual(captured["timeout"], 5.0)
        self.assertEqual(captured["req"].get_method(), "GET")
        handlers = captured["handlers"]
        https_handlers = [h for h in handlers if hasattr(h, "_context")]
        self.assertTrue(https_handlers)
        self.assertIs(https_handlers[0]._context.verify_mode, ssl.CERT_REQUIRED)
        redirect_handlers = [
            h for h in handlers if isinstance(h, online._RedirectHandler)
        ]
        self.assertEqual(len(redirect_handlers), 1)
        self.assertTrue(redirect_handlers[0].allow_redirects)
        self.assertTrue(redirect_handlers[0].redirect_same_host_only)

    def test_urllib_fetch_302_response_raises(self) -> None:
        class FakeOpener:
            def open(self, req, timeout=None):
                return _FakeStream([], headers={"location": "https://pypi.org/x"}, status=302)

        with mock.patch.object(
            online.urllib.request, "build_opener", lambda *h: FakeOpener()
        ):
            with self.assertRaises(core.OnlineError) as cm:
                online._urllib_fetch(
                    "GET",
                    "https://pypi.org/x",
                    body=None,
                    headers={},
                    timeout=1.0,
                    max_bytes=100,
                    allow_redirects=True,
                    redirect_same_host_only=True,
                )
        self.assertEqual(cm.exception.code, "online_redirect")

    def test_urllib_fetch_http_error_returns_status(self) -> None:
        url = "https://pypi.org/pypi/x/1.0/json"

        class FakeOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    url,
                    404,
                    "Not Found",
                    {"Content-Length": "2"},
                    io.BytesIO(b"{}"),
                )

        with mock.patch.object(
            online.urllib.request, "build_opener", lambda *h: FakeOpener()
        ):
            status, headers, raw = online._urllib_fetch(
                "GET",
                url,
                body=None,
                headers={},
                timeout=1.0,
                max_bytes=100,
                allow_redirects=True,
                redirect_same_host_only=True,
            )
        self.assertEqual(status, 404)
        self.assertEqual(raw, b"{}")

    def test_urllib_fetch_http_302_error_raises_redirect(self) -> None:
        url = "https://pypi.org/x"

        class FakeOpener:
            def open(self, req, timeout=None):
                raise urllib.error.HTTPError(
                    url, 302, "Found", {"Location": "https://evil.example/x"}, io.BytesIO(b"")
                )

        with mock.patch.object(
            online.urllib.request, "build_opener", lambda *h: FakeOpener()
        ):
            with self.assertRaises(core.OnlineError) as cm:
                online._urllib_fetch(
                    "GET",
                    url,
                    body=None,
                    headers={},
                    timeout=1.0,
                    max_bytes=100,
                    allow_redirects=True,
                    redirect_same_host_only=True,
                )
        self.assertEqual(cm.exception.code, "online_redirect")

    def test_urllib_fetch_network_error_is_online_error(self) -> None:
        class FakeOpener:
            def open(self, req, timeout=None):
                raise urllib.error.URLError("dns failure")

        with mock.patch.object(
            online.urllib.request, "build_opener", lambda *h: FakeOpener()
        ):
            with self.assertRaises(core.OnlineError) as cm:
                online._urllib_fetch(
                    "GET",
                    "https://pypi.org/x",
                    body=None,
                    headers={},
                    timeout=1.0,
                    max_bytes=100,
                    allow_redirects=True,
                    redirect_same_host_only=True,
                )
        self.assertEqual(cm.exception.code, "online_transport")

    def test_urllib_fetch_response_size_is_bounded(self) -> None:
        class FakeOpener:
            def open(self, req, timeout=None):
                return _FakeStream([b"12345", b"67890"], headers={})

        with mock.patch.object(
            online.urllib.request, "build_opener", lambda *h: FakeOpener()
        ):
            with self.assertRaises(core.OnlineError) as cm:
                online._urllib_fetch(
                    "GET",
                    "https://pypi.org/x",
                    body=None,
                    headers={},
                    timeout=1.0,
                    max_bytes=5,
                    allow_redirects=True,
                    redirect_same_host_only=True,
                )
        self.assertEqual(cm.exception.code, "online_too_large")

    def test_urllib_fetch_post_sets_body_and_method(self) -> None:
        captured = {}

        class FakeOpener:
            def open(self, req, timeout=None):
                captured["req"] = req
                return _FakeStream([b"{}"], headers={})

        with mock.patch.object(
            online.urllib.request, "build_opener", lambda *h: FakeOpener()
        ):
            status, _, raw = online._urllib_fetch(
                "POST",
                online.OSV_BATCH_URL,
                body=b"{}",
                headers={"Content-Type": "application/json"},
                timeout=2.0,
                max_bytes=100,
                allow_redirects=False,
                redirect_same_host_only=False,
            )
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"{}")
        req = captured["req"]
        self.assertEqual(req.get_method(), "POST")
        self.assertEqual(req.data, b"{}")
        self.assertEqual(req.get_header("Content-type"), "application/json")


if __name__ == "__main__":
    unittest.main()
