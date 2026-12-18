"""M4 CLI wiring tests: online CVE/license enrichment, verdict and exit 5.

Every test runs in-process ``cli.main(..., trust_root=<tempdir>)``; the real
``~/.audit-harness`` is never touched and no test performs a network call.
``online.enrich_online`` (the sole network entry point cli may call) is
replaced with a mock that returns a controlled ``OnlineResult`` or raises
``core.OnlineError``.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from aharness import cli, core, online, rules, trust

FINDING_KEYS = {
    "schema_version",
    "finding_id",
    "rule_id",
    "rule_version",
    "parser_version",
    "class",
    "hard",
    "judgeable",
    "status",
    "provenance",
    "content_hash",
    "span_hash",
    "path",
    "span",
    "evidence",
}


def make_hit(
    *,
    ecosystem: str = "npm",
    name: str = "left-pad",
    version: str = "1.3.0",
    vuln_id: str = "GHSA-aaaa-bbbb-cccc",
    score: float | None = 8.1,
    summary: str = "prototype pollution in left-pad",
    severity: str = "HIGH",
    aliases: list[str] | None = None,
) -> dict:
    return {
        "ecosystem": ecosystem,
        "name": name,
        "version": version,
        "vuln_id": vuln_id,
        "aliases": list(aliases or ["CVE-2026-0001"]),
        "score": score,
        "summary": summary,
        "severity": severity,
    }


def make_result(
    *,
    vuln_hits: list[dict] | None = None,
    licenses: dict[str, str] | None = None,
    queries: int = 0,
    cache_hits: int = 0,
    details: int = 0,
    pages: int = 0,
    cve: str = "COMPLETE",
    registry: str = "NOT_REQUESTED",
) -> "online.OnlineResult":
    return online.OnlineResult(
        vuln_hits=list(vuln_hits or []),
        license_by_name=dict(licenses or {}),
        queries=queries,
        cache_hits=cache_hits,
        details=details,
        pages=pages,
        coverage_cve=cve,
        coverage_registry=registry,
    )


class _Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="ah-cli-m4-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "trust"
        self.root.mkdir()
        os.chmod(self.root, 0o700)
        self.target = self.tmp / "repo"
        self.target.mkdir()

    # -- filesystem helpers -------------------------------------------------
    def write(self, rel: str, data: str | bytes) -> Path:
        path = self.target / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            path.write_text(data, encoding="utf-8")
        else:
            path.write_bytes(data)
        return path

    def write_policy(
        self,
        *,
        network: dict | None = None,
        gate: dict | None = None,
        judge: dict | None = None,
    ) -> dict:
        doc = copy.deepcopy(trust.DEFAULT_POLICY)
        if network:
            doc["network"].update(network)
        if gate:
            doc["gate"].update(gate)
        if judge:
            doc["judge"].update(judge)
        path = self.root / "policy.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        os.chmod(path, 0o600)
        return doc

    def write_allowlist(self, entries: list[dict]) -> None:
        doc = {
            "schema_version": 1,
            "allowlist_version": "test-m4",
            "entries": entries,
        }
        path = self.root / "allowlist.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        os.chmod(path, 0o600)

    def allowlist_entry(
        self,
        *,
        rule_id: str,
        content_hash: str,
        span_hash: str,
        parser_version: str | None = None,
    ) -> dict:
        meta = rules.RULE_REGISTRY[rule_id]
        return {
            "rule_id": rule_id,
            "rule_version": str(meta["rule_version"]),
            "parser_version": str(parser_version or meta["parser_version"]),
            "content_hash": content_hash,
            "span_hash": span_hash,
            "reason": "reviewed: accepted for this repository",
            "approved_by": "tester",
            "created_at": "2026-01-01T00:00:00Z",
        }

    # -- cli helpers --------------------------------------------------------
    def run_cli(self, *argv: str) -> tuple[int, str, str, dict | None]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(list(argv), trust_root=str(self.root))
        raw = out.getvalue()
        doc = None
        if "--json" in argv:
            try:
                doc = json.loads(raw)
            except ValueError:
                doc = None
        return code, raw, err.getvalue(), doc

    def scan(self, *extra: str) -> tuple[int, str, str, dict | None]:
        return self.run_cli("scan", str(self.target), "--json", *extra)

    def online_result(
        self, result: "online.OnlineResult | None" = None, *, error: Exception | None = None
    ):
        """Patch ``cli.online.enrich_online`` to return *result* or raise *error*."""
        if error is not None:
            return mock.patch.object(cli.online, "enrich_online", side_effect=error)
        return mock.patch.object(cli.online, "enrich_online", return_value=result)

    def nmp_package_json(self, name: str = "left-pad", version: str = "1.3.0") -> Path:
        return self.write(
            "package.json",
            json.dumps({"name": "demo", "version": "0.1.0", "dependencies": {name: version}}),
        )


# ====================================================================== offline
class TestOfflineMode(_Base):
    def test_default_fetcher_can_use_sockets_inside_cli_online_scope(self):
        # M4-D1 end-to-end regression: cli.main must open the scoped
        # allow_inet_sockets() window around enrich_online so the default
        # urllib fetcher can create an AF_INET socket while the rest of the
        # runtime guard stays strict.  The opener is faked (no real network).
        self.write_policy(network={"mode": "OSV_ONLY"})
        self.nmp_package_json()
        seen = {"opened": 0, "sockets": 0}

        class FakeStream:
            def __init__(self, raw: bytes):
                self._raw = raw
                self.headers = {"content-type": "application/json"}
                self.status = 200

            def getcode(self):
                return 200

            def read(self, n=-1):
                data, self._raw = self._raw, b""
                return data

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                seen["opened"] += 1
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                seen["sockets"] += 1
                sock.close()
                return FakeStream(json.dumps({"results": [{"vulns": []}]}).encode())

        with mock.patch.object(
            online.urllib.request, "build_opener", lambda *h: FakeOpener()
        ):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["coverage"]["cve"], "COMPLETE")
        self.assertEqual(seen, {"opened": 1, "sockets": 1})

    def test_off_mode_never_calls_online_and_stays_clean(self):
        self.nmp_package_json()
        with mock.patch.object(
            cli.online, "enrich_online", side_effect=AssertionError("online must not run")
        ):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["coverage"]["cve"], "NOT_REQUESTED")
        self.assertEqual(doc["coverage"]["registry"], "NOT_REQUESTED")
        self.assertTrue(doc["coverage"]["complete"])
        self.assertEqual(doc["summary"]["cache_hits"], 0)
        self.assertEqual(doc["findings"], [])

    def test_require_cve_true_with_off_is_refused_exit_3_without_scanning(self):
        self.write_policy(network={"mode": "OFF", "require_cve": True})
        self.write("a.txt", "ok\n")
        with mock.patch.object(
            cli, "discover", side_effect=AssertionError("scan must not start")
        ):
            code, out, err, _doc = self.run_cli("scan", str(self.target), "--json")
        self.assertEqual(code, 3, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertIn("require_cve=true", err)
        self.assertIn("OSV", err)
        self.assertIn("OFF", err)

    def test_judge_enabled_true_without_endpoint_is_refused_exit_3_with_online_mode(self):
        # M5: judge.enabled=true is wired, but a missing judge.endpoint is
        # still refused (exit 3, judge_no_endpoint) before any scan starts.
        self.write_policy(
            network={"mode": "OSV_ONLY"},
            judge={"enabled": True, "endpoint": None},
        )
        self.write("a.txt", "ok\n")
        with mock.patch.object(
            cli, "discover", side_effect=AssertionError("scan must not start")
        ):
            code, out, err, _doc = self.run_cli("scan", str(self.target), "--json")
        self.assertEqual(code, 3, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertIn("judge.enabled", err)
        self.assertIn("judge.endpoint", err)

    def test_malformed_manifest_reports_each_error_once(self):
        # rules (json layer + packages layer) and the M4 dependency pass all
        # parse package.json; the identical ScanError must not be counted twice
        # by the blobcache pass.
        self.write("package.json", '{"dependencies": ')
        code, out, err, doc = self.scan()
        self.assertEqual(code, 4, msg=err + out)
        self.assertEqual(doc["verdict"], "ERROR")
        entries = [
            e
            for e in doc["errors"]
            if e["code"] == "parse_error" and e.get("path") == "package.json"
        ]
        self.assertEqual(len(entries), 2, entries)
        messages = [e["message"] for e in entries]
        self.assertEqual(len(messages), len(set(messages)))
        self.assertEqual(doc["summary"]["errors"], len(doc["errors"]))


# ==================================================================== VULN wiring
class TestVulnFindings(_Base):
    def setUp(self):
        super().setUp()
        self.write_policy(network={"mode": "OSV_ONLY"})

    def test_vuln001_hard_finding_exit_1_and_schema(self):
        manifest = self.nmp_package_json()
        result = make_result(
            vuln_hits=[make_hit(score=8.1)],
            queries=1,
            details=1,
            pages=1,
        )
        with self.online_result(result):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 1, msg=err + out)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")
        self.assertEqual(doc["exit_code"], 1)
        self.assertEqual(doc["coverage"]["cve"], "COMPLETE")
        self.assertEqual(doc["coverage"]["registry"], "NOT_REQUESTED")
        self.assertTrue(doc["complete"])
        self.assertEqual(doc["summary"]["hard"], 1)
        self.assertEqual(doc["summary"]["gray"], 0)
        self.assertEqual(doc["summary"]["findings"], 1)
        self.assertFalse(doc["judge"]["used"])

        finding = doc["findings"][0]
        self.assertEqual(set(finding.keys()), FINDING_KEYS)
        self.assertEqual(finding["rule_id"], "VULN-001")
        meta = rules.RULE_REGISTRY["VULN-001"]
        self.assertEqual(finding["rule_version"], meta["rule_version"])
        self.assertEqual(finding["parser_version"], meta["parser_version"])
        self.assertEqual(finding["class"], "VULNERABILITY")
        self.assertIs(finding["hard"], True)
        self.assertIs(finding["judgeable"], False)
        self.assertEqual(finding["status"], "OPEN")
        self.assertEqual(finding["provenance"], "REPO_CODE")
        self.assertEqual(finding["path"], "package.json")
        self.assertEqual(finding["span"], {"start": 0, "end": 0, "line": 1})
        content_hash = core.sha256_bytes(manifest.read_bytes())
        self.assertEqual(finding["content_hash"], content_hash)
        span_hash = core.span_hash(
            "VULN-001", b"left-pad\x001.3.0\x00GHSA-aaaa-bbbb-cccc"
        )
        self.assertEqual(finding["span_hash"], span_hash)
        self.assertEqual(
            finding["finding_id"],
            core.finding_id("VULN-001", content_hash, span_hash, "REPO_CODE"),
        )
        self.assertRegex(finding["finding_id"], core.FINDING_ID_RE)
        self.assertIn("GHSA-aaaa-bbbb-cccc", finding["evidence"]["escaped"])
        self.assertIn("score=8.1", finding["evidence"]["escaped"])
        self.assertIn("prototype pollution", finding["evidence"]["escaped"])
        self.assertIs(finding["evidence"]["truncated"], False)
        self.assertEqual(finding["evidence"]["redactions"], 0)

    def test_threshold_boundary_is_hard(self):
        self.write_policy(network={"mode": "OSV_ONLY"}, gate={"cvss_block_x10": 70})
        self.nmp_package_json()
        with self.online_result(make_result(vuln_hits=[make_hit(score=7.0)])):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 1, msg=err + out)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")
        self.assertEqual(
            [f["rule_id"] for f in doc["findings"]], ["VULN-001"]
        )

    def test_score_below_threshold_produces_no_finding(self):
        self.nmp_package_json()
        with self.online_result(make_result(vuln_hits=[make_hit(score=6.9)])):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["findings"], [])
        self.assertEqual(doc["summary"]["findings"], 0)
        self.assertTrue(doc["complete"])

    def test_custom_gate_threshold_is_respected(self):
        self.write_policy(network={"mode": "OSV_ONLY"}, gate={"cvss_block_x10": 90})
        self.nmp_package_json()
        with self.online_result(make_result(vuln_hits=[make_hit(score=8.1)])):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["findings"], [])

    def test_vuln002_unknown_score_is_gray_exit_2(self):
        self.nmp_package_json()
        result = make_result(
            vuln_hits=[make_hit(vuln_id="GHSA-unknown-score", score=None)]
        )
        with self.online_result(result):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(doc["verdict"], "GRAY")
        self.assertEqual(doc["exit_code"], 2)
        self.assertEqual(doc["coverage"]["cve"], "COMPLETE")
        self.assertEqual(doc["summary"]["gray"], 1)
        self.assertFalse(doc["judge"]["used"])
        finding = doc["findings"][0]
        self.assertEqual(finding["rule_id"], "VULN-002")
        meta = rules.RULE_REGISTRY["VULN-002"]
        self.assertEqual(finding["rule_version"], meta["rule_version"])
        self.assertEqual(finding["parser_version"], meta["parser_version"])
        self.assertEqual(finding["class"], "VULNERABILITY")
        self.assertIs(finding["hard"], False)
        self.assertIs(finding["judgeable"], False)
        self.assertIn("GHSA-unknown-score", finding["evidence"]["escaped"])
        self.assertIn("unknown score", finding["evidence"]["escaped"])
        self.assertEqual(
            finding["span_hash"],
            core.span_hash("VULN-002", b"left-pad\x001.3.0\x00GHSA-unknown-score"),
        )

    def test_approximate_dependency_is_vuln002_gray(self):
        self.write("requirements.txt", "requests>=2.0\n")
        with self.online_result(make_result(vuln_hits=[])):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(doc["verdict"], "GRAY")
        vuln = [f for f in doc["findings"] if f["rule_id"] == "VULN-002"]
        self.assertEqual(len(vuln), 1, doc["findings"])
        finding = vuln[0]
        self.assertIs(finding["hard"], False)
        self.assertIs(finding["judgeable"], False)
        self.assertEqual(finding["path"], "requirements.txt")
        escaped = finding["evidence"]["escaped"]
        self.assertIn("approximate version", escaped)
        self.assertIn("not queried", escaped)
        self.assertEqual(
            finding["span_hash"],
            core.span_hash("VULN-002", b"requests\x00>=2.0\x00approximate"),
        )
        self.assertEqual(
            finding["content_hash"], core.sha256_bytes(self.target.joinpath("requirements.txt").read_bytes())
        )

    def test_approximate_finding_only_for_public_registry_dependencies(self):
        # M4-D3: the "approximate version - not queried" gray finding is also
        # limited to public registry dependencies (no finding for git/path/url
        # or internal packages).
        ctx = trust.load_context(str(self.root))

        def dep(name, *, public, source_type, manifest="requirements.txt"):
            return core.Dependency(
                name=name,
                ecosystem="pip",
                manifest=manifest,
                version=">=1.0",
                direct=True,
                exact_version=None,
                resolved=[],
                license="",
                public=public,
                source_type=source_type,
                observations=[],
            )

        deps = [
            dep("public-req", public=True, source_type="registry"),
            dep("git-pkg", public=True, source_type="git"),
            dep("url-pkg", public=True, source_type="url"),
            dep("hidden-req", public=False, source_type="registry"),
            dep("path-pkg", public=False, source_type="path"),
        ]
        errors: list[dict] = []
        findings = cli._online_findings(deps, make_result(), ctx, {}, errors)
        self.assertEqual(errors, [])
        self.assertEqual(len(findings), 1, findings)
        self.assertEqual(findings[0].rule_id, "VULN-002")
        self.assertIn("public-req", findings[0].evidence["escaped"])
        self.assertIn("approximate version", findings[0].evidence["escaped"])

    def test_online_failure_exit_5_with_error_and_coverage_error(self):
        self.nmp_package_json()
        error = core.OnlineError("osv batch request failed", code="osv_transport")
        with self.online_result(error=error):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 5, msg=err + out)
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 5)
        self.assertEqual(doc["coverage"]["cve"], "ERROR")
        self.assertEqual(doc["coverage"]["registry"], "ERROR")
        self.assertIs(doc["coverage"]["complete"], False)
        self.assertIs(doc["complete"], False)
        self.assertEqual(doc["summary"]["errors"], 1)
        self.assertEqual(doc["summary"]["hard"], 0)
        self.assertEqual(doc["summary"]["gray"], 0)
        self.assertEqual(len(doc["errors"]), 1)
        entry = doc["errors"][0]
        self.assertEqual(entry["stage"], "online")
        self.assertEqual(entry["code"], "osv_transport")
        self.assertIn("osv batch request failed", entry["message"])
        self.assertEqual(doc["findings"], [])

    def test_online_failure_keeps_exit_5_in_human_output(self):
        self.nmp_package_json()
        error = core.OnlineError("time budget exceeded", code="online_budget")
        with self.online_result(error=error):
            code, out, err, _doc = self.run_cli("scan", str(self.target))
        self.assertEqual(code, 5, msg=err + out)
        self.assertIn("verdict=ERROR exit=5 complete=false", out)
        self.assertIn("error stage=online code=online_budget", out)

    def test_hard_finding_wins_over_online_failure(self):
        self.write("AGENTS.md", "hello\u200bworld\n")
        self.nmp_package_json()
        error = core.OnlineError("osv down", code="osv_transport")
        with self.online_result(error=error):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 1, msg=err + out)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")
        self.assertEqual(doc["exit_code"], 1)
        self.assertEqual(doc["summary"]["errors"], 1)
        self.assertGreaterEqual(doc["summary"]["hard"], 1)
        self.assertFalse(doc["complete"])

    def test_online_failure_wins_over_scan_errors(self):
        os.symlink(self.tmp / "does-not-exist", self.target / "broken-link")
        self.nmp_package_json()
        error = core.OnlineError("registry returned 500", code="registry_transport")
        with self.online_result(error=error):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 5, msg=err + out)
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 5)
        self.assertEqual(doc["summary"]["errors"], 2)
        codes = {e["code"] for e in doc["errors"]}
        self.assertEqual(codes, {"coverage_gap", "registry_transport"})

    def test_enrich_online_receives_dependencies_and_context(self):
        self.nmp_package_json()
        self.write("requirements.txt", "requests==2.31.0\n")
        captured: dict = {}

        def fake(deps, ctx, **kwargs):
            captured["deps"] = deps
            captured["ctx"] = ctx
            captured["kwargs"] = kwargs
            return make_result()

        with mock.patch.object(cli.online, "enrich_online", side_effect=fake):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        deps = {(d.ecosystem, d.name): d for d in captured["deps"]}
        self.assertEqual(set(deps), {("npm", "left-pad"), ("pip", "requests")})
        self.assertEqual(deps[("npm", "left-pad")].exact_version, "1.3.0")
        self.assertEqual(deps[("pip", "requests")].exact_version, "2.31.0")
        self.assertEqual(deps[("npm", "left-pad")].manifest, "package.json")
        self.assertIsInstance(captured["ctx"], core.Context)
        self.assertEqual(captured["ctx"].policy["network"]["mode"], "OSV_ONLY")

    def test_finding_limit_truncates_and_records_error(self):
        self.nmp_package_json()
        hits = [
            make_hit(vuln_id=f"GHSA-limit-{i:04d}", score=None) for i in range(201)
        ]
        with self.online_result(make_result(vuln_hits=hits)):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 4, msg=err + out)
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 4)
        self.assertEqual(len(doc["findings"]), 200)
        self.assertEqual(doc["summary"]["gray"], 200)
        limit_errors = [e for e in doc["errors"] if e["code"] == "finding_limit"]
        self.assertEqual(len(limit_errors), 1)
        self.assertEqual(limit_errors[0]["stage"], "scan")
        self.assertIn("200", limit_errors[0]["message"])
        self.assertFalse(doc["complete"])

    def test_coverage_cached_and_cache_hits_are_reported(self):
        self.nmp_package_json()
        result = make_result(cache_hits=3, cve="CACHED", registry="NOT_REQUESTED")
        with self.online_result(result):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["coverage"]["cve"], "CACHED")
        self.assertEqual(doc["coverage"]["registry"], "NOT_REQUESTED")
        self.assertEqual(doc["summary"]["cache_hits"], 3)

        # A second scan re-uses the manifest parse cache as well: the summary
        # cache_hits counts manifest cache hits plus online.cache_hits.
        with self.online_result(result):
            code2, out2, err2, doc2 = self.scan()
        self.assertEqual(code2, 0, msg=err2 + out2)
        self.assertEqual(doc2["coverage"]["cve"], "CACHED")
        self.assertEqual(doc2["summary"]["cache_hits"], 4)

    def test_osv_and_registry_mode_reports_both_coverage_axes(self):
        self.write_policy(network={"mode": "OSV_AND_REGISTRY"})
        self.nmp_package_json()
        result = make_result(
            licenses={"npm:left-pad": "MIT"}, cve="COMPLETE", registry="COMPLETE"
        )
        with self.online_result(result):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["coverage"]["cve"], "COMPLETE")
        self.assertEqual(doc["coverage"]["registry"], "COMPLETE")
        self.assertEqual(doc["findings"], [])

    def test_osv_only_mode_never_requests_registry_coverage(self):
        self.nmp_package_json()
        with self.online_result(make_result(cve="COMPLETE", registry="NOT_REQUESTED")):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["coverage"]["cve"], "COMPLETE")
        self.assertEqual(doc["coverage"]["registry"], "NOT_REQUESTED")


# ============================================================== require_cve flag
class TestRequireCve(_Base):
    def test_require_cve_true_online_mode_scans_and_reports_coverage(self):
        self.write_policy(network={"mode": "OSV_ONLY", "require_cve": True})
        self.nmp_package_json()
        with self.online_result(make_result(cve="COMPLETE")):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["coverage"]["cve"], "COMPLETE")

    def test_require_cve_true_online_failure_exits_5(self):
        self.write_policy(network={"mode": "OSV_ONLY", "require_cve": True})
        self.nmp_package_json()
        error = core.OnlineError("osv unavailable", code="osv_transport")
        with self.online_result(error=error):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 5, msg=err + out)
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 5)
        self.assertEqual(doc["coverage"]["cve"], "ERROR")
        self.assertEqual(doc["summary"]["errors"], 1)

    def test_require_cve_false_online_modes_use_online_coverage(self):
        for mode, registry in (
            ("OSV_ONLY", "NOT_REQUESTED"),
            ("OSV_AND_REGISTRY", "COMPLETE"),
        ):
            with self.subTest(mode=mode):
                self.write_policy(network={"mode": mode, "require_cve": False})
                self.nmp_package_json()
                result = make_result(cve="COMPLETE", registry=registry)
                with self.online_result(result):
                    code, out, err, doc = self.scan()
                self.assertEqual(code, 0, msg=err + out)
                self.assertEqual(doc["verdict"], "CLEAN")
                self.assertEqual(doc["coverage"]["cve"], "COMPLETE")
                self.assertEqual(doc["coverage"]["registry"], registry)


# ================================================================= license wiring
class TestLicenseFindings(_Base):
    def setUp(self):
        super().setUp()
        self.write_policy(network={"mode": "OSV_AND_REGISTRY"})

    def test_unknown_registry_license_is_lic002_gray_exit_2(self):
        manifest = self.nmp_package_json()
        result = make_result(
            licenses={"npm:left-pad": "Totally-Custom-License"},
            registry="COMPLETE",
        )
        with self.online_result(result):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(doc["verdict"], "GRAY")
        self.assertEqual(doc["exit_code"], 2)
        self.assertEqual(doc["coverage"]["registry"], "COMPLETE")
        self.assertEqual(len(doc["findings"]), 1, doc["findings"])
        finding = doc["findings"][0]
        self.assertEqual(finding["rule_id"], "LIC-002")
        meta = rules.RULE_REGISTRY["LIC-002"]
        self.assertEqual(finding["rule_version"], meta["rule_version"])
        self.assertEqual(finding["parser_version"], meta["parser_version"])
        self.assertEqual(finding["class"], "LICENSE")
        self.assertIs(finding["hard"], False)
        self.assertIs(finding["judgeable"], False)
        self.assertEqual(finding["path"], "package.json")
        self.assertEqual(finding["status"], "OPEN")
        self.assertIn("unknown-license=Totally-Custom-License", finding["evidence"]["escaped"])
        span_hash = core.span_hash(
            "LIC-002", b"npm:left-pad:Totally-Custom-License"
        )
        self.assertEqual(finding["span_hash"], span_hash)
        content_hash = core.sha256_bytes(manifest.read_bytes())
        self.assertEqual(finding["content_hash"], content_hash)
        self.assertEqual(
            finding["finding_id"],
            core.finding_id("LIC-002", content_hash, span_hash, "REPO_CODE"),
        )

    def test_known_registry_license_produces_no_finding(self):
        self.nmp_package_json()
        with self.online_result(
            make_result(licenses={"npm:left-pad": "MIT"}, registry="COMPLETE")
        ):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["findings"], [])

    def test_registry_license_classifier_exception_falls_back_to_gray(self):
        # M4 validator note: a classify_license exception must fail closed to
        # a gray LIC-002 finding, not silently skip the dependency.
        self.nmp_package_json()
        result = make_result(
            licenses={"npm:left-pad": "Totally-Custom-License"},
            registry="COMPLETE",
        )
        with mock.patch.object(
            cli.spdx, "classify_license", side_effect=RuntimeError("classifier boom")
        ), self.online_result(result):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(doc["verdict"], "GRAY")
        lic = [f for f in doc["findings"] if f["rule_id"] == "LIC-002"]
        self.assertEqual(len(lic), 1, doc["findings"])
        self.assertIn("unknown-license=Totally-Custom-License", lic[0]["evidence"]["escaped"])

    def test_unknown_registry_license_is_exceptable_through_allowlist(self):
        manifest = self.nmp_package_json()
        content_hash = core.sha256_bytes(manifest.read_bytes())
        span_bytes = b"npm:left-pad:Totally-Custom-License"
        self.write_allowlist(
            [
                self.allowlist_entry(
                    rule_id="LIC-002",
                    content_hash=content_hash,
                    span_hash=core.span_hash("LIC-002", span_bytes),
                )
            ]
        )
        with self.online_result(
            make_result(
                licenses={"npm:left-pad": "Totally-Custom-License"},
                registry="COMPLETE",
            )
        ):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["exit_code"], 0)
        self.assertEqual(doc["summary"]["excepted"], 1)
        self.assertEqual(doc["summary"]["gray"], 0)
        self.assertEqual(doc["summary"]["hard"], 0)
        self.assertEqual(len(doc["findings"]), 1)
        self.assertEqual(doc["findings"][0]["status"], "EXCEPTED")
        self.assertIs(doc["findings"][0]["hard"], False)

    def test_allowlisted_lic002_never_excepts_a_hard_vuln001(self):
        manifest = self.nmp_package_json()
        content_hash = core.sha256_bytes(manifest.read_bytes())
        self.write_allowlist(
            [
                self.allowlist_entry(
                    rule_id="LIC-002",
                    content_hash=content_hash,
                    span_hash=core.span_hash(
                        "LIC-002", b"npm:left-pad:Totally-Custom-License"
                    ),
                )
            ]
        )
        result = make_result(
            vuln_hits=[make_hit(score=9.8)],
            licenses={"npm:left-pad": "Totally-Custom-License"},
            registry="COMPLETE",
        )
        with self.online_result(result):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 1, msg=err + out)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")
        by_rule = {f["rule_id"]: f for f in doc["findings"]}
        self.assertEqual(by_rule["VULN-001"]["status"], "OPEN")
        self.assertIs(by_rule["VULN-001"]["hard"], True)
        self.assertEqual(by_rule["LIC-002"]["status"], "EXCEPTED")
        self.assertEqual(doc["summary"]["excepted"], 1)
        self.assertEqual(doc["summary"]["hard"], 1)
        self.assertEqual(doc["summary"]["gray"], 0)

    def test_declared_license_equal_to_registry_license_is_reported_once(self):
        # package-lock.json carries the declared license; rules already emits a
        # LIC-002 for it.  The registry value is identical, so the online pass
        # must not duplicate the finding.
        self.write(
            "package-lock.json",
            json.dumps(
                {
                    "name": "demo",
                    "lockfileVersion": 3,
                    "packages": {
                        "": {"dependencies": {"left-pad": "1.3.0"}},
                        "node_modules/left-pad": {
                            "version": "1.3.0",
                            "license": "Weird-Lic",
                        },
                    },
                }
            ),
        )
        with self.online_result(
            make_result(licenses={"npm:left-pad": "Weird-Lic"}, registry="COMPLETE")
        ):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 2, msg=err + out)
        lic = [f for f in doc["findings"] if f["rule_id"] == "LIC-002"]
        self.assertEqual(len(lic), 1, doc["findings"])
        self.assertEqual(lic[0]["path"], "package-lock.json")

    def test_off_mode_ignores_license_enrichment(self):
        self.write_policy(network={"mode": "OFF"})
        self.nmp_package_json()
        with mock.patch.object(
            cli.online, "enrich_online", side_effect=AssertionError("online must not run")
        ):
            code, out, err, doc = self.scan()
        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(doc["coverage"]["registry"], "NOT_REQUESTED")
        self.assertEqual(doc["findings"], [])


# ============================================================== combined priority
class TestVerdictPriority(_Base):
    def setUp(self):
        super().setUp()
        self.write_policy(network={"mode": "OSV_AND_REGISTRY"})

    def test_hard_beats_online_failure_beats_scan_error_beats_gray(self):
        # gray + hard -> exit 1
        self.nmp_package_json()
        result = make_result(
            vuln_hits=[make_hit(vuln_id="GHSA-hard", score=9.8)],
            licenses={"npm:left-pad": "Weird-Lic"},
            registry="COMPLETE",
        )
        with self.online_result(result):
            code, _, _, doc = self.scan()
        self.assertEqual(code, 1)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")

        # error + gray -> exit 4 (remove the hard hit, keep the gray finding)
        gray_result = make_result(
            licenses={"npm:left-pad": "Weird-Lic"}, registry="COMPLETE"
        )
        os.symlink(self.tmp / "nowhere", self.target / "broken")
        with self.online_result(gray_result):
            code, _, _, doc = self.scan()
        self.assertEqual(code, 4)
        self.assertEqual(doc["verdict"], "ERROR")

        # online failure beats scan errors -> exit 5
        os.unlink(self.target / "broken")
        os.symlink(self.tmp / "nowhere", self.target / "broken")
        with self.online_result(error=core.OnlineError("osv down", code="osv_transport")):
            code, _, _, doc = self.scan()
        self.assertEqual(code, 5)
        self.assertEqual(doc["verdict"], "ERROR")


if __name__ == "__main__":
    unittest.main()
