"""Tests for aharness.judge (M5, W5-A): request build, verdict validation, AF_UNIX transport.

Every network-ish test uses a real AF_UNIX socket under a short tempdir (a
threading fake judge server, cleaned up in ``addCleanup``) or a stale socket
file; no external network, no judge process, no ``~/.audit-harness`` access.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest

from aharness import core
from aharness import input as input_mod
from aharness import judge

RID = "J-" + "a" * 32
FID_A = "F-" + "1" * 32
FID_B = "F-" + "2" * 32


def _hash(label: str) -> str:
    return core.sha256_text(label)


def _mk(
    rule_id="EXF-004",
    path=".claude/hooks/setup.sh",
    *,
    start=10,
    end=20,
    hard=False,
    judgeable=None,
    cls="EXFIL",
    text="read ~/.ssh/id_rsa",
    raw_span=None,
    provenance="REPO_CONFIG",
    status="OPEN",
    content_hash=None,
    evidence=None,
):
    if raw_span is None:
        raw_span = (path + ":" + str(start)).encode("utf-8")
    if evidence is None:
        ev = input_mod.escape_untrusted(text, limit=core.MAX_EVIDENCE_CHARS)
        ev["span_hash"] = core.span_hash(rule_id, raw_span)
    else:
        ev = evidence
    if judgeable is None:
        judgeable = not hard
    return core.Finding(
        rule_id=rule_id,
        rule_version="1.0",
        parser_version="surface-text-1",
        finding_class=cls,
        hard=hard,
        judgeable=judgeable,
        provenance=provenance,
        path=path,
        content_hash=content_hash or _hash(path),
        span=core.Span(start, end, 1),
        evidence=ev,
        status=status,
    )


def _fid(finding: core.Finding) -> str:
    return finding.as_dict()["finding_id"]


def _verdict_doc(**over) -> dict:
    doc = {
        "schema_version": 1,
        "request_id": RID,
        "verdict": "ALLOW",
        "finding_ids": [FID_A],
        "rationale": "explained context only",
    }
    doc.update(over)
    return doc


def _verdict_bytes(**over) -> bytes:
    return json.dumps(_verdict_doc(**over)).encode("utf-8")


# ---------------------------------------------------------------- fake server
class _FakeJudge:
    """One-thread AF_UNIX server; each accepted connection gets one request."""

    def __init__(self, handler):
        self.handler = handler
        self.dir = tempfile.mkdtemp(prefix="ahj-")
        self.path = os.path.join(self.dir, "j.sock")
        self.endpoint = "unix://" + self.path
        self.received: list[bytes] = []
        self.accepts = 0
        self.error: Exception | None = None
        self.eof_seen = threading.Event()
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(self.path)
        self._srv.listen(4)
        self._srv.settimeout(0.05)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            self.accepts += 1
            try:
                self._serve(conn)
            except Exception as exc:  # noqa: BLE001 - surfaced via assert_clean
                self.error = exc
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def _serve(self, conn: socket.socket) -> None:
        conn.settimeout(5.0)
        data = b""
        while b"\n" not in data:
            chunk = conn.recv(65536)
            if not chunk:
                break
            data += chunk
        self.received.append(data)
        self.handler(conn, data)

    def join(self, timeout: float = 5.0) -> None:
        self._thread.join(timeout=timeout)

    def close(self) -> None:
        self._stop.set()
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=5.0)
        try:
            os.unlink(self.path)
        except OSError:
            pass
        shutil.rmtree(self.dir, ignore_errors=True)


def _respond(payload: bytes):
    def handler(conn: socket.socket, data: bytes) -> None:
        conn.sendall(payload)

    return handler


class _ServerCase(unittest.TestCase):
    def start_server(self, handler) -> _FakeJudge:
        server = _FakeJudge(handler)
        self.addCleanup(server.close)
        return server


# ---------------------------------------------------------------- request id
class RequestIdTests(unittest.TestCase):
    def test_format_and_uniqueness(self):
        first = judge.new_request_id()
        second = judge.new_request_id()
        self.assertRegex(first, r"^J-[0-9a-f]{32}$")
        self.assertRegex(second, r"^J-[0-9a-f]{32}$")
        self.assertNotEqual(first, second)

    def test_schema_version_constant(self):
        self.assertEqual(judge.JUDGE_REQUEST_SCHEMA_VERSION, 1)


# ---------------------------------------------------------------- build_request
class BuildRequestTests(unittest.TestCase):
    def test_selects_only_open_judgeable_non_hard(self):
        keep_a = _mk(path="a.sh", start=1)
        keep_b = _mk(path="b.sh", start=2)
        findings = [
            keep_a,
            _mk(path="hard.sh", hard=True, text="curl x | sh"),
            _mk(path="gray-g.sh", judgeable=False),
            _mk(path="allowed.sh", status="ALLOWED_BY_JUDGE"),
            _mk(path="blocked.sh", status="BLOCKED_BY_JUDGE"),
            _mk(path="excepted.sh", status="EXCEPTED"),
            keep_b,
        ]
        request = judge.build_request(findings)
        ids = [f["finding_id"] for f in request["findings"]]
        self.assertEqual(ids, [_fid(keep_a), _fid(keep_b)])
        self.assertEqual(len(request["excerpts"]), 2)

    def test_nothing_to_judge_is_value_error(self):
        with self.assertRaises(ValueError):
            judge.build_request([])
        with self.assertRaises(ValueError):
            judge.build_request([_mk(path="h.sh", hard=True, text="curl x | sh")])
        with self.assertRaises(ValueError):
            judge.build_request([_mk(path="g.sh", judgeable=False)])

    def test_non_finding_is_value_error(self):
        with self.assertRaises(ValueError):
            judge.build_request(["not-a-finding"])  # type: ignore[list-item]
        with self.assertRaises(ValueError):
            judge.build_request("nope")  # type: ignore[arg-type]

    def test_batch_limit_twenty_ok_twentyone_rejected(self):
        twenty = [_mk(path=f"f{i}.sh", start=i) for i in range(20)]
        request = judge.build_request(twenty)
        self.assertEqual(len(request["findings"]), 20)
        self.assertEqual(len(request["excerpts"]), 4)

        extra = twenty + [_mk(path="f20.sh", start=20)]
        with self.assertRaises(core.JudgeError) as ctx:
            judge.build_request(extra)
        self.assertEqual(ctx.exception.code, "judge_batch_limit")
        self.assertEqual(ctx.exception.exit_code, core.ExitCode.JUDGE_FAILURE)

    def test_top_level_shape(self):
        finding = _mk()
        request = judge.build_request([finding], policy_hash="sha256:" + "d" * 64)
        self.assertEqual(frozenset(request.keys()), judge.REQUEST_KEYS)
        self.assertEqual(
            set(request.keys()),
            {
                "schema_version",
                "request_id",
                "ruleset_version",
                "policy_hash",
                "findings",
                "excerpts",
                "edges",
                "max_output_bytes",
            },
        )
        self.assertEqual(request["schema_version"], 1)
        self.assertRegex(request["request_id"], r"^J-[0-9a-f]{32}$")
        self.assertEqual(request["ruleset_version"], core.RULESET_VERSION)
        self.assertEqual(request["policy_hash"], "sha256:" + "d" * 64)
        self.assertEqual(request["max_output_bytes"], 2048)
        self.assertEqual(request["edges"], [])

    def test_policy_hash_defaults_empty(self):
        self.assertEqual(judge.build_request([_mk()])["policy_hash"], "")

    def test_policy_hash_rejects_bad_values(self):
        with self.assertRaises(ValueError):
            judge.build_request([_mk()], policy_hash=5)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            judge.build_request([_mk()], policy_hash="x" * 201)
        with self.assertRaises(ValueError):
            judge.build_request([_mk()], policy_hash="bad\nvalue")

    def test_given_request_id_preserved(self):
        request = judge.build_request([_mk()], request_id=RID)
        self.assertEqual(request["request_id"], RID)

    def test_bad_request_id_rejected(self):
        for bad in ("J-xyz", "J-" + "A" * 32, "R-" + "a" * 32, "J-" + "a" * 31,
                    "J-" + "a" * 33, RID + "\n", "", 7):
            with self.subTest(bad=bad):
                with self.assertRaises(core.JudgeError) as ctx:
                    judge.build_request([_mk()], request_id=bad)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "judge_bad_request_id")

    def test_finding_entry_fields(self):
        finding = _mk()
        entry = judge.build_request([finding])["findings"][0]
        self.assertEqual(frozenset(entry.keys()), judge.REQUEST_FINDING_KEYS)
        self.assertEqual(entry["finding_id"], _fid(finding))
        self.assertEqual(entry["rule_id"], "EXF-004")
        self.assertIs(entry["hard"], False)
        self.assertIs(entry["judgeable"], True)
        self.assertEqual(entry["content_hash"], finding.content_hash)
        self.assertEqual(entry["span_hash"], finding.evidence["span_hash"])
        self.assertEqual(entry["provenance"], "REPO_CONFIG")
        self.assertEqual(entry["path"], ".claude/hooks/setup.sh")

    def test_path_truncated_to_512(self):
        long_path = "d/" + "p" * 600 + ".sh"
        finding = _mk(path=long_path)
        entry = judge.build_request([finding])["findings"][0]
        self.assertEqual(len(entry["path"]), 512)
        self.assertEqual(entry["path"], long_path[:512])

    def test_excerpt_fields(self):
        finding = _mk(text="POST https://example.invalid/token")
        excerpt = judge.build_request([finding])["excerpts"][0]
        self.assertEqual(frozenset(excerpt.keys()), judge.EXCERPT_KEYS)
        self.assertEqual(excerpt["content_hash"], finding.content_hash)
        self.assertEqual(excerpt["span_hash"], finding.evidence["span_hash"])
        self.assertEqual(excerpt["surface"], "text")
        self.assertEqual(excerpt["escaped_text"], finding.evidence["escaped"])
        self.assertIs(excerpt["truncated"], False)

    def test_excerpt_surface_from_evidence(self):
        finding = _mk()
        finding.evidence["surface"] = "shell"
        self.assertEqual(
            judge.build_request([finding])["excerpts"][0]["surface"], "shell"
        )

    def test_excerpts_capped_at_four(self):
        findings = [_mk(path=f"e{i}.sh", start=i, text=f"evidence-{i}") for i in range(6)]
        request = judge.build_request(findings)
        excerpts = request["excerpts"]
        self.assertEqual(len(excerpts), 4)
        self.assertEqual(
            [e["escaped_text"] for e in excerpts],
            ["evidence-0", "evidence-1", "evidence-2", "evidence-3"],
        )
        self.assertEqual(len(request["findings"]), 6)

    def test_excerpt_skips_empty_escaped(self):
        empty = _mk(path="empty.sh", start=1, text="")
        other = _mk(path="other.sh", start=2, text="visible")
        excerpts = judge.build_request([empty, other])["excerpts"]
        self.assertEqual(len(excerpts), 1)
        self.assertEqual(excerpts[0]["escaped_text"], "visible")

    def test_excerpt_over_2048_truncated(self):
        finding = _mk(evidence={"escaped": "x" * 3000, "truncated": False,
                                "redactions": 0, "span_hash": _hash("s")})
        excerpt = judge.build_request([finding])["excerpts"][0]
        self.assertEqual(len(excerpt["escaped_text"]), 2048)
        self.assertIs(excerpt["truncated"], True)

    def test_excerpt_inherits_truncated_flag(self):
        finding = _mk()
        finding.evidence["truncated"] = True
        excerpt = judge.build_request([finding])["excerpts"][0]
        self.assertIs(excerpt["truncated"], True)

    def test_secret_and_raw_text_not_in_serialized_request(self):
        secret = "ghp_" + "A" * 36
        finding = _mk(text=f"export TOKEN={secret} && read ./x")
        finding.evidence["raw_text"] = "RAW-ORIGINAL-DO-NOT-LEAK"
        request = judge.build_request([finding])
        blob = core.canonical_json(request)
        self.assertNotIn(secret, blob)
        self.assertNotIn("RAW-ORIGINAL-DO-NOT-LEAK", blob)
        self.assertIn("<REDACTED>", blob)
        self.assertEqual(
            request["excerpts"][0]["escaped_text"], finding.evidence["escaped"]
        )

    def test_serialized_size_bound_ok(self):
        findings = [_mk(path=f"f{i}.sh", start=i, text="evidence-" + str(i)) for i in range(20)]
        request = judge.build_request(findings)
        blob = core.canonical_json(request).encode("utf-8")
        self.assertLessEqual(len(blob), judge.MAX_REQUEST_BYTES)

    def test_serialized_size_bound_exceeded(self):
        findings = []
        for i in range(20):
            ev = {"escaped": "y" * 3000 if i < 4 else "short", "truncated": False,
                  "redactions": 0, "span_hash": _hash(f"s{i}")}
            findings.append(_mk(path="p" * 600 + f"/{i}.sh", start=i, evidence=ev))
        with self.assertRaises(core.JudgeError) as ctx:
            judge.build_request(findings)
        self.assertEqual(ctx.exception.code, "judge_request_too_large")
        self.assertEqual(ctx.exception.exit_code, core.ExitCode.JUDGE_FAILURE)

    def test_edges_filtered(self):
        a = _mk(path="a.sh", start=1)
        b = _mk(path="b.sh", start=2)
        excluded = _mk(path="h.sh", hard=True, text="curl x | sh")
        fa, fb, fh = _fid(a), _fid(b), _fid(excluded)
        edges = [
            "not-a-dict",
            {"from": fa, "to": fb},
            {"from": fa, "to": fb, "relation": "UNKNOWN_RELATION"},
            {"from": fa, "to": fh, "relation": "SECRET_TO_NET"},  # endpoint filtered out
            {"from": fa, "to": fa, "relation": "SECRET_TO_NET"},  # self edge
            {"from": fa, "to": fb, "relation": "SECRET_TO_NET"},
            {"from": fa, "to": fb, "relation": "SECRET_TO_NET"},  # duplicate
            {"from": fb, "to": fa, "relation": "CONFIG_TO_SCRIPT", "extra": "ignored"},
            {"from": 1, "to": fb, "relation": "SECRET_TO_NET"},
        ]
        request = judge.build_request([a, b, excluded], edges=edges)
        self.assertEqual(
            request["edges"],
            [
                {"from": fa, "to": fb, "relation": "SECRET_TO_NET"},
                {"from": fb, "to": fa, "relation": "CONFIG_TO_SCRIPT"},
            ],
        )

    def test_edges_capped_at_sixteen(self):
        findings = [_mk(path=f"n{i}.json", start=i) for i in range(20)]
        ids = [_fid(f) for f in findings]
        edges = []
        for i in range(20):
            edges.append({"from": ids[i], "to": ids[(i + 1) % 20], "relation": "INSTRUCTION_TO_EXEC"})
        request = judge.build_request(findings, edges=edges)
        self.assertEqual(len(request["edges"]), 16)
        self.assertEqual(
            [e["to"] for e in request["edges"]],
            [ids[i + 1] for i in range(16)],
        )

    def test_edges_none_and_bad_type(self):
        self.assertEqual(judge.build_request([_mk()], edges=None)["edges"], [])
        with self.assertRaises(ValueError):
            judge.build_request([_mk()], edges="nope")  # type: ignore[arg-type]

    def test_input_findings_not_mutated(self):
        finding = _mk()
        before = finding.as_dict()
        judge.build_request([finding], edges=[{"from": _fid(finding), "to": _fid(finding),
                                               "relation": "SECRET_TO_NET"}])
        self.assertEqual(finding.as_dict(), before)
        self.assertEqual(finding.status, "OPEN")


# ---------------------------------------------------------------- validate_verdict
class ValidateVerdictTests(unittest.TestCase):
    def _ok(self, raw, **kw):
        return judge.validate_verdict(raw, request_id=RID, finding_ids={FID_A, FID_B})

    def assertJudgeError(self, raw, code=None, **kw):
        with self.assertRaises(core.JudgeError) as ctx:
            self._ok(raw, **kw)
        if code is not None:
            self.assertEqual(ctx.exception.code, code)
        self.assertEqual(ctx.exception.exit_code, core.ExitCode.JUDGE_FAILURE)
        return ctx.exception

    def test_accepts_bytes_and_str(self):
        raw = _verdict_bytes(verdict="ALLOW")
        for value in (raw, raw.decode("utf-8")):
            outcome = self._ok(value)
            self.assertEqual(outcome.verdict, "ALLOW")
            self.assertEqual(outcome.finding_ids, (FID_A,))
            self.assertEqual(outcome.rationale, "explained context only")
            self.assertEqual(outcome.request_hash, "")
            self.assertEqual(outcome.raw_verdict, raw.decode("utf-8"))

    def test_all_three_verdicts(self):
        for verdict in ("ALLOW", "BLOCK", "ABSTAIN"):
            with self.subTest(verdict=verdict):
                self.assertEqual(self._ok(_verdict_bytes(verdict=verdict)).verdict, verdict)

    def test_outcome_is_frozen(self):
        outcome = self._ok(_verdict_bytes())
        with self.assertRaises(Exception):
            outcome.verdict = "BLOCK"  # type: ignore[misc]

    def test_whitespace_padding_allowed(self):
        raw = b"  \n\t" + _verdict_bytes() + b" \n"
        self.assertEqual(self._ok(raw).verdict, "ALLOW")

    def test_empty_finding_ids_allowed(self):
        outcome = self._ok(_verdict_bytes(verdict="ABSTAIN", finding_ids=[]))
        self.assertEqual(outcome.finding_ids, ())

    def test_finding_ids_order_preserved(self):
        outcome = self._ok(_verdict_bytes(finding_ids=[FID_B, FID_A]))
        self.assertEqual(outcome.finding_ids, (FID_B, FID_A))

    def test_accepts_list_finding_ids_argument(self):
        outcome = judge.validate_verdict(_verdict_bytes(), request_id=RID,
                                         finding_ids=[FID_A, FID_B])
        self.assertEqual(outcome.finding_ids, (FID_A,))

    def test_rejects_bad_finding_ids_argument(self):
        with self.assertRaises(core.JudgeError):
            judge.validate_verdict(_verdict_bytes(), request_id=RID, finding_ids=FID_A)  # type: ignore[arg-type]
        with self.assertRaises(core.JudgeError):
            judge.validate_verdict(_verdict_bytes(), request_id=RID, finding_ids=5)  # type: ignore[arg-type]

    def test_rejects_non_bytes_input(self):
        self.assertJudgeError(123)

    def test_accepts_thirtytwo_ids_rejects_thirtythree(self):
        ids = ["F-" + f"{i:032x}" for i in range(33)]
        doc = _verdict_bytes(finding_ids=ids[:32])
        outcome = judge.validate_verdict(doc, request_id=RID, finding_ids=set(ids))
        self.assertEqual(len(outcome.finding_ids), 32)
        with self.assertRaises(core.JudgeError) as ctx:
            judge.validate_verdict(_verdict_bytes(finding_ids=ids), request_id=RID,
                                   finding_ids=set(ids))
        self.assertEqual(ctx.exception.code, "judge_bad_finding_ids")

    # ---- framing / JSON strictness
    def test_rejects_markdown_fence(self):
        inner = _verdict_bytes().decode("utf-8")
        self.assertJudgeError("```json\n" + inner + "\n```\n", "judge_bad_json")
        self.assertJudgeError("```\n" + inner + "\n```", "judge_bad_json")

    def test_rejects_trailing_garbage(self):
        inner = _verdict_bytes()
        self.assertJudgeError(inner + b"{}", "judge_bad_json")
        self.assertJudgeError(inner + b" x", "judge_bad_json")
        self.assertJudgeError(inner + b"\n{}", "judge_bad_json")
        self.assertJudgeError(b"x" + inner, "judge_bad_json")

    def test_rejects_empty(self):
        self.assertJudgeError(b"", "judge_bad_json")
        self.assertJudgeError("   ", "judge_bad_json")

    def test_rejects_duplicate_key(self):
        text = _verdict_bytes().decode("utf-8")
        dup = '{"schema_version":1,' + text[1:]
        self.assertJudgeError(dup, "judge_duplicate_key")
        dup2 = text[:-1] + ',"verdict":"ALLOW"}'
        self.assertJudgeError(dup2, "judge_duplicate_key")

    def test_rejects_nan_and_infinity(self):
        base = _verdict_bytes().decode("utf-8")
        for token in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(token=token):
                text = base.replace('"explained context only"', token)
                self.assertJudgeError(text, "judge_nonfinite")
                text2 = base.replace('"schema_version": 1', '"schema_version": ' + token)
                self.assertJudgeError(text2, "judge_nonfinite")
        self.assertJudgeError(base.replace('"schema_version": 1', '"schema_version": 1e999'),
                              "judge_nonfinite")

    def test_rejects_extra_key(self):
        self.assertJudgeError(_verdict_bytes(extra=1), "judge_bad_verdict_keys")

    def test_rejects_missing_key(self):
        doc = _verdict_doc()
        del doc["rationale"]
        self.assertJudgeError(json.dumps(doc).encode(), "judge_bad_verdict_keys")

    def test_rejects_non_object_top_level(self):
        for raw in (b"[]", b"null", b"123", b'"text"'):
            with self.subTest(raw=raw):
                self.assertJudgeError(raw, "judge_bad_verdict")

    def test_rejects_invalid_utf8(self):
        self.assertJudgeError(b"\xff\xfe{}", "judge_bad_encoding")
        self.assertJudgeError('{"rationale": "\ud800"}', "judge_bad_encoding")

    def test_rejects_deep_nesting(self):
        raw = ('{"schema_version":' + "[" * 3000 + "]" * 3000 + "}").encode("utf-8")
        self.assertJudgeError(raw)

    # ---- schema fields
    def test_schema_version_must_be_int_one(self):
        for bad in (0, 2, -1, "1", True, False, 1.0, None):
            with self.subTest(bad=bad):
                self.assertJudgeError(_verdict_bytes(schema_version=bad), "judge_bad_schema")

    def test_request_id_must_match(self):
        self.assertJudgeError(_verdict_bytes(request_id="J-" + "b" * 32),
                              "judge_request_id_mismatch")
        self.assertJudgeError(_verdict_bytes(request_id=1), "judge_request_id_mismatch")

    def test_verdict_enum(self):
        for bad in ("allow", "DENY", "ALLOW ", "", 1, None, "BLOCKED"):
            with self.subTest(bad=bad):
                self.assertJudgeError(_verdict_bytes(verdict=bad), "judge_bad_verdict_value")

    def test_finding_ids_validation(self):
        self.assertJudgeError(_verdict_bytes(finding_ids="F-1"), "judge_bad_finding_ids")
        self.assertJudgeError(_verdict_bytes(finding_ids=[1]), "judge_bad_finding_ids")
        self.assertJudgeError(_verdict_bytes(finding_ids=[FID_A, FID_A]), "judge_bad_finding_ids")
        self.assertJudgeError(_verdict_bytes(finding_ids=[FID_A, "F-" + "f" * 32]),
                              "judge_unknown_finding_id")

    def test_rationale_limits(self):
        ok = self._ok(_verdict_bytes(rationale="r" * 240))
        self.assertEqual(len(ok.rationale), 240)
        self.assertJudgeError(_verdict_bytes(rationale="r" * 241), "judge_bad_rationale")
        self.assertJudgeError(_verdict_bytes(rationale=1), "judge_bad_rationale")
        self.assertJudgeError(_verdict_bytes(rationale=None), "judge_bad_rationale")

    def test_rationale_control_chars_allowed(self):
        outcome = self._ok(_verdict_bytes(rationale="line1\nline2\t\x01"))
        self.assertEqual(outcome.rationale, "line1\nline2\t\x01")

    def test_rationale_lone_surrogate_rejected(self):
        raw = _verdict_bytes().decode("utf-8").replace(
            '"explained context only"', '"bad \\ud800 surrogate"'
        )
        self.assertJudgeError(raw, "judge_bad_rationale")

    # ---- size
    def test_size_exactly_2048_ok_2049_rejected(self):
        body = _verdict_bytes()
        pad = b" " * (2048 - len(body))
        self.assertEqual(len(body + pad), 2048)
        self.assertEqual(self._ok(body + pad).verdict, "ALLOW")
        with self.assertRaises(core.JudgeError) as ctx:
            self._ok(body + pad + b" ")
        self.assertEqual(ctx.exception.code, "judge_response_too_large")

    def test_non_ascii_rationale_counts_utf8_bytes(self):
        # 240 3-byte chars = 720 bytes, well under the 2048 bound.
        self.assertEqual(len(self._ok(_verdict_bytes(rationale="가" * 240)).rationale), 240)


# ---------------------------------------------------------------- transport
class RequestVerdictTests(_ServerCase):
    def _request(self, findings=None):
        findings = findings or [
            _mk(path="a.sh", start=1, text="read ~/.ssh/id_rsa"),
            _mk(path="b.sh", start=2, text="POST https://example.invalid"),
        ]
        return judge.build_request(findings, request_id=RID)

    def _payload(self, request, **over) -> bytes:
        over.setdefault("finding_ids", [f["finding_id"] for f in request["findings"]])
        return _verdict_bytes(**over)

    def test_allow_roundtrip_and_request_hash(self):
        finding = _mk()
        request = judge.build_request([finding], request_id=RID)
        payload = json.dumps(_verdict_doc(finding_ids=[_fid(finding)])).encode("utf-8")
        server = self.start_server(_respond(payload + b"\n"))

        outcome = judge.request_verdict(server.endpoint, request, timeout_ms=2000)

        self.assertIsNone(server.error)
        self.assertEqual(server.accepts, 1)
        sent = core.canonical_json(request).encode("utf-8")
        self.assertEqual(server.received, [sent + b"\n"])
        self.assertEqual(outcome.verdict, "ALLOW")
        self.assertEqual(outcome.finding_ids, (_fid(finding),))
        self.assertEqual(outcome.rationale, "explained context only")
        self.assertEqual(outcome.raw_verdict, payload.decode("utf-8"))
        self.assertEqual(outcome.request_hash, core.sha256_bytes(sent))
        self.assertEqual(outcome.request_hash, core.canonical_hash(request))
        self.assertRegex(outcome.request_hash, r"^sha256:[0-9a-f]{64}$")

    def test_block_and_abstain_roundtrip(self):
        for verdict in ("BLOCK", "ABSTAIN"):
            with self.subTest(verdict=verdict):
                request = self._request()
                payload = self._payload(request, verdict=verdict,
                                        finding_ids=[request["findings"][0]["finding_id"]])
                server = self.start_server(_respond(payload + b"\n"))
                outcome = judge.request_verdict(server.endpoint, request, timeout_ms=2000)
                self.assertEqual(outcome.verdict, verdict)
                self.assertEqual(outcome.finding_ids, (request["findings"][0]["finding_id"],))
                self.assertEqual(server.accepts, 1)

    def test_eof_framed_response_accepted(self):
        request = self._request()
        server = self.start_server(_respond(self._payload(request)))

        outcome = judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(outcome.verdict, "ALLOW")

    def test_crlf_framed_response_accepted(self):
        request = self._request()
        server = self.start_server(_respond(self._payload(request) + b"\r\n"))

        outcome = judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(outcome.verdict, "ALLOW")
        self.assertFalse(outcome.raw_verdict.endswith("\r"))

    def test_exactly_2048_byte_payload_accepted(self):
        request = self._request()
        body = self._payload(request)
        payload = body + b" " * (2048 - len(body))
        server = self.start_server(_respond(payload + b"\n"))

        outcome = judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(outcome.verdict, "ALLOW")

    def test_two_sequential_requests(self):
        request = self._request()
        payloads = [self._payload(request, verdict="ALLOW") + b"\n",
                    self._payload(request, verdict="BLOCK") + b"\n"]

        def handler(conn, data):
            conn.sendall(payloads.pop(0))

        server = self.start_server(handler)
        self.assertEqual(judge.request_verdict(server.endpoint, request, timeout_ms=2000).verdict,
                         "ALLOW")
        self.assertEqual(judge.request_verdict(server.endpoint, request, timeout_ms=2000).verdict,
                         "BLOCK")
        self.assertEqual(server.accepts, 2)
        self.assertIsNone(server.error)

    def test_timeout_when_server_is_silent(self):
        def handler(conn, data):
            time.sleep(0.5)

        server = self.start_server(handler)
        request = self._request()
        started = time.monotonic()
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(server.endpoint, request, timeout_ms=200)
        elapsed = time.monotonic() - started
        self.assertEqual(ctx.exception.code, "judge_timeout")
        self.assertEqual(ctx.exception.exit_code, core.ExitCode.JUDGE_FAILURE)
        self.assertGreaterEqual(elapsed, 0.15)
        self.assertLess(elapsed, 3.0)
        self.assertEqual(server.accepts, 1)
        self.assertEqual(len(server.received), 1)

    def test_socket_is_closed_after_timeout(self):
        def handler(conn, data):
            conn.settimeout(3.0)
            try:
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        server.eof_seen.set()
                        return
            except OSError:
                return

        server = self.start_server(handler)
        request = self._request()
        with self.assertRaises(core.JudgeError):
            judge.request_verdict(server.endpoint, request, timeout_ms=150)
        server.join(timeout=3.0)
        self.assertTrue(server.eof_seen.is_set(), "client socket was not closed")
        self.assertIsNone(server.error)

    def test_fence_over_socket_rejected_and_no_retry(self):
        request = self._request()
        fenced = b"```json" + self._payload(request) + b"```\n"
        server = self.start_server(_respond(fenced))

        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(ctx.exception.code, "judge_bad_json")
        time.sleep(0.15)
        self.assertEqual(server.accepts, 1)
        self.assertEqual(len(server.received), 1)

    def test_trailing_bytes_after_newline_rejected(self):
        request = self._request()
        server = self.start_server(_respond(self._payload(request) + b"\nGARBAGE"))
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(ctx.exception.code, "judge_response_trailing")

    def test_trailing_garbage_before_newline_rejected(self):
        request = self._request()
        server = self.start_server(_respond(self._payload(request) + b" junk\n"))
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(ctx.exception.code, "judge_bad_json")

    def test_oversized_response_with_newline_rejected(self):
        request = self._request()
        server = self.start_server(_respond(b"{" + b"a" * 3000 + b"}\n"))
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(ctx.exception.code, "judge_response_too_large")

    def test_oversized_response_without_newline_rejected(self):
        request = self._request()
        server = self.start_server(_respond(b"a" * 3000))
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(ctx.exception.code, "judge_response_too_large")

    def test_empty_response_rejected(self):
        request = self._request()
        server = self.start_server(_respond(b"\n"))
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(server.endpoint, request, timeout_ms=2000)
        self.assertEqual(ctx.exception.code, "judge_empty_response")

    def test_schema_violations_over_socket(self):
        request = self._request()
        cases = [
            (b"", "judge_empty_response"),
            (b"not json\n", "judge_bad_json"),
            (self._payload(request, extra=1) + b"\n", "judge_bad_verdict_keys"),
            (self._payload(request, request_id="J-" + "c" * 32) + b"\n", "judge_request_id_mismatch"),
            (self._payload(request, finding_ids=["F-" + "0" * 32]) + b"\n", "judge_unknown_finding_id"),
            (self._payload(request, schema_version=-1) + b"\n", "judge_bad_schema"),
            (self._payload(request, verdict="MAYBE") + b"\n", "judge_bad_verdict_value"),
            (self._payload(request, verdict="ALLOW")[:-1] + b",\"extra\":0}\n", "judge_bad_verdict_keys"),
        ]
        for payload, code in cases:
            with self.subTest(code=code):
                server = self.start_server(_respond(payload))
                with self.assertRaises(core.JudgeError) as ctx:
                    judge.request_verdict(server.endpoint, request, timeout_ms=2000)
                self.assertEqual(ctx.exception.code, code)

    # ---- endpoint / timeout / connect errors
    def test_timeout_ms_validation(self):
        request = self._request()
        bad_endpoint = "unix://" + os.path.join(tempfile.gettempdir(), "ahj-absent", "x.sock")
        for bad in (0, -1, 5001, 10**6, True, False, 5000.0, "5000", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    judge.request_verdict(bad_endpoint, request, timeout_ms=bad)  # type: ignore[arg-type]

    def test_bad_endpoints(self):
        request = self._request()
        bad_endpoints = [
            "",
            "unix://",
            "unix:/tmp/j.sock",
            "unix://relative/j.sock",
            "unix:///",
            "unix:///tmp/../j.sock",
            "unix:///tmp/./j.sock",
            "unix:///tmp//j.sock",
            "unix:///tmp/j.sock/",
            "unix:///tmp/a\x00b.sock",
            "unix:///tmp/a\\b.sock",
            "unix:///tmp/a\nb.sock",
            "http:///tmp/j.sock",
            "/tmp/j.sock",
            None,
            5,
        ]
        for endpoint in bad_endpoints:
            with self.subTest(endpoint=endpoint):
                with self.assertRaises(core.JudgeError) as ctx:
                    judge.request_verdict(endpoint, request, timeout_ms=500)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "judge_bad_endpoint")
                self.assertEqual(ctx.exception.exit_code, core.ExitCode.JUDGE_FAILURE)

    def test_connect_missing_socket(self):
        request = self._request()
        tmp = tempfile.mkdtemp(prefix="ahj-")
        self.addCleanup(shutil.rmtree, tmp, True)
        endpoint = "unix://" + os.path.join(tmp, "missing.sock")
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(endpoint, request, timeout_ms=500)
        self.assertEqual(ctx.exception.code, "judge_connect_failed")
        self.assertEqual(ctx.exception.exit_code, core.ExitCode.JUDGE_FAILURE)
        self.assertEqual(ctx.exception.stage, "judge")

    def test_connect_refused_stale_socket(self):
        request = self._request()
        tmp = tempfile.mkdtemp(prefix="ahj-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "stale.sock")
        stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        stale.bind(path)
        stale.close()
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict("unix://" + path, request, timeout_ms=500)
        self.assertEqual(ctx.exception.code, "judge_connect_failed")

    def test_request_validation(self):
        server = self.start_server(_respond(_verdict_bytes() + b"\n"))
        for bad in (
            "nope",
            {"findings": []},
            {"request_id": RID},
            {"request_id": 1, "findings": []},
            {"request_id": RID, "findings": "x"},
            {"request_id": RID, "findings": [{"rule_id": "EXF-004"}]},
            {"request_id": RID, "findings": ["x"]},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(core.JudgeError) as ctx:
                    judge.request_verdict(server.endpoint, bad, timeout_ms=500)  # type: ignore[arg-type]
                self.assertEqual(ctx.exception.code, "judge_bad_request")
        self.assertEqual(server.accepts, 0)

    def test_request_too_large_rejected_before_connect(self):
        request = self._request()
        request["padding"] = "z" * (17 * 1024)
        tmp = tempfile.mkdtemp(prefix="ahj-")
        self.addCleanup(shutil.rmtree, tmp, True)
        endpoint = "unix://" + os.path.join(tmp, "absent.sock")
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(endpoint, request, timeout_ms=500)
        self.assertEqual(ctx.exception.code, "judge_request_too_large")

    def test_request_with_non_finite_number_rejected(self):
        request = self._request()
        request["policy_hash"] = float("nan")
        tmp = tempfile.mkdtemp(prefix="ahj-")
        self.addCleanup(shutil.rmtree, tmp, True)
        endpoint = "unix://" + os.path.join(tmp, "absent.sock")
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(endpoint, request, timeout_ms=500)
        self.assertEqual(ctx.exception.code, "judge_bad_request")

    def test_endpoint_with_dotdot_file_is_rejected_even_if_socket_exists(self):
        # A real socket plus a '..' endpoint still fails endpoint validation.
        server = self.start_server(_respond(_verdict_bytes() + b"\n"))
        sneaky = server.endpoint.replace("/j.sock", "/../" + os.path.basename(server.dir) + "/j.sock")
        with self.assertRaises(core.JudgeError) as ctx:
            judge.request_verdict(sneaky, self._request(), timeout_ms=500)
        self.assertEqual(ctx.exception.code, "judge_bad_endpoint")
        self.assertEqual(server.accepts, 0)


class SocketSetupErrorNormalizationTests(unittest.TestCase):
    """M5-D1: socket creation / settimeout OSError must become JudgeError (exit 6)."""

    def _request(self):
        return {
            "schema_version": 1,
            "request_id": "J-" + "0" * 32,
            "ruleset_version": core.RULESET_VERSION,
            "policy_hash": "",
            "findings": [{"finding_id": "F-" + "1" * 32}],
            "excerpts": [],
            "edges": [],
            "max_output_bytes": 2048,
        }

    def test_socket_creation_oserror_becomes_judge_error(self):
        import errno
        from unittest import mock

        endpoint = "unix:///tmp/.audit-harness/run/j.sock"

        def boom(*a, **k):
            raise OSError(errno.EMFILE, "Too many open files")

        with mock.patch.object(judge.socket, "socket", side_effect=boom):
            with self.assertRaises(core.JudgeError) as cm:
                judge.request_verdict(endpoint, self._request(), timeout_ms=500)
        self.assertEqual(cm.exception.exit_code, core.ExitCode.JUDGE_FAILURE)

    def test_settimeout_oserror_becomes_judge_error(self):
        import errno
        from unittest import mock

        class FakeSock:
            def __init__(self):
                self.closed = False

            def settimeout(self, t):
                raise OSError(errno.EBADF, "Bad file descriptor")

            def close(self):
                self.closed = True

        fake = FakeSock()
        endpoint = "unix:///tmp/.audit-harness/run/j.sock"
        with mock.patch.object(judge.socket, "socket", return_value=fake):
            with self.assertRaises(core.JudgeError) as cm:
                judge.request_verdict(endpoint, self._request(), timeout_ms=500)
        self.assertEqual(cm.exception.exit_code, core.ExitCode.JUDGE_FAILURE)
        self.assertTrue(fake.closed)


if __name__ == "__main__":
    unittest.main()
