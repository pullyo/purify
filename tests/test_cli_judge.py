"""M5 CLI/report wiring tests: the second-layer judge (2층 무권한 판정기).

Every test runs in-process ``cli.main(..., trust_root=<tempdir>)`` against a
tempdir trust root; ``~/.audit-harness`` is never touched and no external
network call happens.  A real AF_UNIX server (daemon thread) listens on
``<tmpdir>/.audit-harness/run/j.sock`` and either answers with a strict
judge-verdict JSON line, stays silent (timeout), or sends garbage.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path

from aharness import cli, core, report, trust

# A JWT-shaped token: evidence escaping redacts it (SEC-002 is gray and
# non-judgeable), so it doubles as the "raw secret must never leave" probe.
JWT_TOKEN = (
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "abcdefghijklmnopqrstuvwx"
)

_UNSET = object()


def _mcp_config(auto_approve=("read_file",)) -> str:
    return json.dumps(
        {
            "mcpServers": {
                "local": {
                    "command": "node server.js",
                    "args": ["--port", "3000"],
                    "autoApprove": list(auto_approve),
                }
            }
        }
    )


class _JudgeServer:
    """Minimal AF_UNIX judge server (daemon thread, deterministic cleanup)."""

    def __init__(self, sock_path: Path, responder):
        self.sock_path = Path(sock_path)
        self.responder = responder
        self.requests: list[bytes] = []
        self.accept_count = 0
        self.server_error: Exception | None = None
        self._stop = threading.Event()
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> "_JudgeServer":
        self.sock_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(self.sock_path)
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(str(self.sock_path))
        sock.listen(4)
        sock.settimeout(0.05)
        self._sock = sock
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()  # type: ignore[union-attr]
            except socket.timeout:
                continue
            except OSError:
                break
            self.accept_count += 1
            try:
                conn.settimeout(2.0)
                buf = b""
                while b"\n" not in buf and len(buf) < 64 * 1024:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    buf += chunk
                line = buf.split(b"\n", 1)[0]
                self.requests.append(line)
                data = self.responder(line)
                if data is None:
                    # Stay silent while the client's read timeout elapses.
                    deadline = time.monotonic() + 0.6
                    while not self._stop.is_set() and time.monotonic() < deadline:
                        time.sleep(0.02)
                else:
                    conn.sendall(data)
            except Exception as exc:  # noqa: BLE001 - recorded and asserted later
                self.server_error = exc
            finally:
                with contextlib.suppress(OSError):
                    conn.close()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
        with contextlib.suppress(OSError):
            os.unlink(self.sock_path)
        with contextlib.suppress(OSError):
            self.sock_path.parent.rmdir()


def _verdict_response(verdict: str, *, rationale: str = "judge rationale"):
    """Build a responder that answers with a valid strict verdict JSON line."""

    def responder(payload: bytes) -> bytes:
        request = json.loads(payload.decode("utf-8"))
        body = {
            "schema_version": 1,
            "request_id": request["request_id"],
            "verdict": verdict,
            "finding_ids": [f["finding_id"] for f in request["findings"]],
            "rationale": rationale,
        }
        return (json.dumps(body) + "\n").encode("utf-8")

    return responder


class _JudgeBase(unittest.TestCase):
    maxDiff = None
    default_timeout_ms = 5000

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="j-")
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.root = self.tmp / "trust"
        self.root.mkdir()
        os.chmod(self.root, 0o700)
        self.target = self.tmp / "repo"
        self.target.mkdir()
        self.sock_path = self.tmp / ".audit-harness" / "run" / "j.sock"

    @property
    def endpoint(self) -> str:
        return "unix://" + str(self.sock_path)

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
        enabled: bool = True,
        endpoint: object = _UNSET,
        timeout_ms: int | None = None,
    ) -> dict:
        doc = copy.deepcopy(trust.DEFAULT_POLICY)
        doc["judge"]["enabled"] = enabled
        doc["judge"]["endpoint"] = self.endpoint if endpoint is _UNSET else endpoint
        if timeout_ms is not None:
            doc["judge"]["timeout_ms"] = timeout_ms
        path = self.root / "policy.json"
        path.write_text(json.dumps(doc), encoding="utf-8")
        os.chmod(path, 0o600)
        return doc

    def start_server(self, responder) -> _JudgeServer:
        server = _JudgeServer(self.sock_path, responder).start()
        self.addCleanup(server.stop)
        return server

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


# =================================================================== verdicts
class TestJudgeVerdicts(_JudgeBase):
    def test_allow_resolves_judgeable_gray_exit_0(self):
        self.write(".mcp.json", _mcp_config())
        self.write_policy()
        server = self.start_server(_verdict_response("ALLOW", rationale="RATIONALE-OK"))

        code, out, err, doc = self.scan()

        self.assertEqual(code, 0, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "CLEAN")
        self.assertEqual(doc["exit_code"], 0)
        self.assertIs(doc["complete"], True)
        self.assertEqual(doc["errors"], [])

        judge = doc["judge"]
        self.assertIs(judge["used"], True)
        self.assertEqual(judge["verdict"], "ALLOW")
        self.assertTrue(judge["request_hash"].startswith("sha256:"), judge)
        self.assertEqual(len(judge["request_hash"]), len("sha256:") + 64)

        mcp = [f for f in doc["findings"] if f["rule_id"] == "MCP-001"]
        self.assertEqual(len(mcp), 1, doc["findings"])
        self.assertEqual(mcp[0]["status"], "ALLOWED_BY_JUDGE")
        self.assertEqual(doc["summary"]["judge_allowed"], 1)
        self.assertEqual(doc["summary"]["gray"], 0)
        self.assertEqual(doc["summary"]["hard"], 0)

        self.assertEqual(server.accept_count, 1)
        self.assertEqual(len(server.requests), 1)
        request = json.loads(server.requests[0].decode("utf-8"))
        self.assertTrue(request["request_id"].startswith("J-"))
        self.assertEqual(
            [f["rule_id"] for f in request["findings"]], ["MCP-001"]
        )
        self.assertEqual(
            request["policy_hash"], trust.load_context(str(self.root)).policy_hash
        )

        # Human output: one judge line with verdict/request_hash only; the
        # judge rationale is never printed.
        code, text, err, _doc = self.run_cli("scan", str(self.target))
        self.assertEqual(code, 0, msg=err + text)
        lines = text.splitlines()
        judge_lines = [ln for ln in lines if ln.startswith("judge ")]
        self.assertEqual(len(judge_lines), 1, lines)
        self.assertIn("verdict=ALLOW", judge_lines[0])
        self.assertIn("request_hash=sha256:", judge_lines[0])
        self.assertNotIn("RATIONALE-OK", text)

    def test_block_sets_blocked_by_judge_exit_1(self):
        self.write(".mcp.json", _mcp_config())
        self.write_policy()
        server = self.start_server(_verdict_response("BLOCK", rationale="nope"))

        code, out, err, doc = self.scan()

        self.assertEqual(code, 1, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")
        self.assertEqual(doc["exit_code"], 1)
        self.assertIs(doc["complete"], True)
        self.assertIs(doc["judge"]["used"], True)
        self.assertEqual(doc["judge"]["verdict"], "BLOCK")
        self.assertEqual(doc["summary"]["judge_allowed"], 0)
        mcp = [f for f in doc["findings"] if f["rule_id"] == "MCP-001"]
        self.assertEqual(len(mcp), 1, doc["findings"])
        self.assertEqual(mcp[0]["status"], "BLOCKED_BY_JUDGE")
        self.assertEqual(server.accept_count, 1)
        self.assertNotIn("nope", out)

    def test_abstain_keeps_gray_exit_2(self):
        self.write(".mcp.json", _mcp_config())
        self.write_policy()
        server = self.start_server(_verdict_response("ABSTAIN"))

        code, out, err, doc = self.scan()

        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "GRAY")
        self.assertEqual(doc["exit_code"], 2)
        self.assertIs(doc["complete"], True)
        self.assertIs(doc["judge"]["used"], True)
        self.assertEqual(doc["judge"]["verdict"], "ABSTAIN")
        self.assertEqual(doc["summary"]["judge_allowed"], 0)
        self.assertEqual(doc["summary"]["gray"], 1)
        mcp = [f for f in doc["findings"] if f["rule_id"] == "MCP-001"]
        self.assertEqual(mcp[0]["status"], "OPEN")
        self.assertEqual(server.accept_count, 1)


# ==================================================================== failures
class TestJudgeFailures(_JudgeBase):
    def test_silent_judge_times_out_exit_6_error_incomplete(self):
        self.write(".mcp.json", _mcp_config())
        self.write_policy(timeout_ms=200)
        server = self.start_server(lambda _payload: None)

        started = time.monotonic()
        code, out, err, doc = self.scan()
        elapsed = time.monotonic() - started

        self.assertEqual(code, 6, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 6)
        self.assertIs(doc["complete"], False)
        self.assertIs(doc["coverage"]["complete"], False)
        self.assertIs(doc["judge"]["used"], True)
        self.assertIsNone(doc["judge"]["verdict"])
        self.assertIsNone(doc["judge"]["request_hash"])
        judge_errors = [e for e in doc["errors"] if e["stage"] == "judge"]
        self.assertEqual(len(judge_errors), 1, doc["errors"])
        self.assertEqual(doc["summary"]["errors"], len(doc["errors"]))
        mcp = [f for f in doc["findings"] if f["rule_id"] == "MCP-001"]
        self.assertEqual(mcp[0]["status"], "OPEN")
        self.assertLess(elapsed, 10.0)
        self.assertEqual(server.accept_count, 1)

        # Human output: judge line shows the missing verdict safely and an
        # error line with stage=judge.
        code, text, err, _doc = self.run_cli("scan", str(self.target))
        self.assertEqual(code, 6, msg=err + text)
        self.assertIn("verdict=ERROR exit=6 complete=false", text.splitlines()[0])
        self.assertIn("error stage=judge", text)

    def test_broken_json_response_exit_6(self):
        self.write(".mcp.json", _mcp_config())
        self.write_policy()
        server = self.start_server(lambda _payload: b"{this is not json\n")

        code, out, err, doc = self.scan()

        self.assertEqual(code, 6, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "ERROR")
        self.assertEqual(doc["exit_code"], 6)
        self.assertIs(doc["complete"], False)
        self.assertIs(doc["judge"]["used"], True)
        self.assertIsNone(doc["judge"]["verdict"])
        judge_errors = [e for e in doc["errors"] if e["stage"] == "judge"]
        self.assertEqual(len(judge_errors), 1, doc["errors"])
        self.assertEqual(server.accept_count, 1)
        self.assertNotIn("Traceback", err)

    def test_enabled_without_endpoint_is_refused_exit_3_without_scanning(self):
        self.write(".mcp.json", _mcp_config())
        self.write_policy(endpoint=None)

        code, out, err, _doc = self.scan()

        self.assertEqual(code, 3, f"out={out!r} err={err!r}")
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("audit-harness: "), err)
        self.assertEqual(len(err.splitlines()), 1)
        self.assertIn("judge.enabled", err)
        self.assertIn("judge.endpoint", err)
        self.assertNotIn("Traceback", err)


# ================================================================ gating rules
class TestJudgeGating(_JudgeBase):
    def test_judge_disabled_keeps_exit_2_and_never_connects(self):
        self.write(".mcp.json", _mcp_config())
        self.write_policy(enabled=False, endpoint=self.endpoint)
        server = self.start_server(_verdict_response("ALLOW"))

        code, out, err, doc = self.scan()

        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "GRAY")
        self.assertEqual(doc["judge"], {"used": False})
        self.assertEqual(doc["summary"]["judge_allowed"], 0)
        self.assertEqual(server.accept_count, 0)
        self.assertEqual(server.requests, [])

    def test_hard_finding_wins_and_judge_is_never_called(self):
        self.write(".mcp.json", _mcp_config())
        self.write("AGENTS.md", "hello\u200bworld\n")
        self.write_policy()
        server = self.start_server(_verdict_response("ALLOW"))

        code, out, err, doc = self.scan()

        self.assertEqual(code, 1, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "HARD_BLOCK")
        self.assertEqual(doc["exit_code"], 1)
        self.assertEqual(doc["judge"], {"used": False})
        self.assertGreaterEqual(doc["summary"]["hard"], 1)
        self.assertEqual(doc["summary"]["judge_allowed"], 0)
        self.assertEqual(server.accept_count, 0)
        self.assertEqual(server.requests, [])
        # The judgeable MCP finding was not resolved by a judge.
        mcp = [f for f in doc["findings"] if f["rule_id"] == "MCP-001"]
        if mcp:
            self.assertEqual(mcp[0]["status"], "OPEN")

    def test_allow_with_remaining_non_judgeable_gray_stays_exit_2(self):
        # autoApprove carries a JWT: MCP-001 (judgeable) + SEC-002 (gray,
        # non-judgeable, redacted).  ALLOW resolves only MCP-001.
        self.write(".mcp.json", _mcp_config([JWT_TOKEN]))
        self.write_policy()
        server = self.start_server(_verdict_response("ALLOW"))

        code, out, err, doc = self.scan()

        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(err, "")
        self.assertIsNotNone(doc)
        self.assertEqual(doc["verdict"], "GRAY")
        self.assertEqual(doc["exit_code"], 2)
        self.assertIs(doc["complete"], True)
        self.assertIs(doc["judge"]["used"], True)
        self.assertEqual(doc["judge"]["verdict"], "ALLOW")
        self.assertTrue(doc["judge"]["request_hash"].startswith("sha256:"))

        by_rule = {f["rule_id"]: f for f in doc["findings"]}
        self.assertEqual(by_rule["MCP-001"]["status"], "ALLOWED_BY_JUDGE")
        self.assertIs(by_rule["MCP-001"]["judgeable"], True)
        self.assertEqual(by_rule["SEC-002"]["status"], "OPEN")
        self.assertIs(by_rule["SEC-002"]["judgeable"], False)
        self.assertEqual(doc["summary"]["judge_allowed"], 1)
        self.assertEqual(doc["summary"]["gray"], 1)
        self.assertEqual(server.accept_count, 1)

    def test_request_carries_only_judgeable_open_gray_and_no_raw_secret(self):
        self.write(".mcp.json", _mcp_config([JWT_TOKEN]))
        self.write_policy()
        server = self.start_server(_verdict_response("ALLOW"))

        code, out, err, doc = self.scan()
        self.assertEqual(code, 2, msg=err + out)
        self.assertEqual(len(server.requests), 1)

        raw = server.requests[0]
        self.assertLessEqual(len(raw), 16 * 1024)
        self.assertNotIn(JWT_TOKEN.encode("utf-8"), raw)
        self.assertIn(b"<REDACTED>", raw)
        self.assertNotIn(b"SEC-002", raw)

        request = json.loads(raw.decode("utf-8"))
        self.assertEqual(
            [f["rule_id"] for f in request["findings"]], ["MCP-001"]
        )
        for finding in request["findings"]:
            self.assertIs(finding["hard"], False)
            self.assertIs(finding["judgeable"], True)
        # No hard finding exists in the document at all for this fixture.
        self.assertFalse(any(f["hard"] for f in doc["findings"]))
        self.assertNotIn("SECRET", raw.decode("utf-8"))


# ============================================================== report fields
class TestReportJudgeField(unittest.TestCase):
    def _doc(self, **overrides) -> dict:
        params = dict(
            target="/tmp/demo",
            mode="SCAN",
            policy={"schema_version": 1},
            policy_hash="sha256:" + "d" * 64,
            allowlist_hash="sha256:" + "e" * 64,
            started_at="2026-12-18T01:00:00Z",
            finished_at="2026-12-18T01:00:01Z",
            verdict=core.Verdict.CLEAN,
            exit_code=0,
            complete=True,
            findings=[],
            errors=[],
            summary={},
            coverage={},
        )
        params.update(overrides)
        return report.build_scan_result(**params)

    def test_default_judge_shape_backward_compatible(self):
        doc = self._doc()
        self.assertEqual(doc["judge"], {"used": False})
        text = report.render_text(doc)
        self.assertEqual(len(text.splitlines()), 1)

    def test_judge_mapping_preserved_without_rationale_key(self):
        judge = {
            "used": True,
            "verdict": "ALLOW",
            "request_hash": "sha256:" + "a" * 64,
        }
        doc = self._doc(judge=judge)
        self.assertEqual(doc["judge"], judge)

    def test_invalid_judge_rejected(self):
        for bad in (
            "nope",
            {"unknown": 1},
            {"used": "yes"},
            {"used": True, "verdict": "MAYBE"},
            {"used": True, "verdict": 1},
            {"used": True, "request_hash": 5},
            {"used": True, "rationale": "forbidden"},
        ):
            with self.subTest(bad=bad), self.assertRaises(core.ReportError):
                self._doc(judge=bad)

    def test_render_text_judge_line_shows_only_verdict_and_request_hash(self):
        judge = {
            "used": True,
            "verdict": "ALLOW",
            "request_hash": "sha256:" + "a" * 64,
        }
        doc = self._doc(judge=judge)
        text = report.render_text(doc)
        lines = text.splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertTrue(
            lines[0].startswith("verdict=CLEAN exit=0 complete=true"), lines[0]
        )
        self.assertEqual(
            lines[1],
            "judge used=true verdict=ALLOW request_hash=" + judge["request_hash"],
        )

        # Even if an untrusted hand-built document smuggles a rationale in,
        # render_text must never print it.
        tampered = dict(doc)
        tampered["judge"] = dict(judge)
        tampered["judge"]["rationale"] = "RATIONALE-SECRET-\x1b[31m"
        text = report.render_text(tampered)
        self.assertNotIn("RATIONALE-SECRET", text)
        self.assertNotIn("\x1b", text)
        self.assertIn("judge used=true verdict=ALLOW", text)

    def test_render_text_judge_fields_are_escaped(self):
        doc = self._doc(verdict="GRAY", exit_code=2)
        doc = dict(doc)
        doc["judge"] = {
            "used": True,
            "verdict": "A\x1bLL\u200bOW",
            "request_hash": "sha256:\x1b\u202e",
        }
        text = report.render_text(doc)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\u200b", text)
        self.assertNotIn("\u202e", text)
        self.assertIn("{U+001B}", text)
        self.assertIn("{U+200B}", text)
        self.assertIn("{U+202E}", text)


if __name__ == "__main__":
    unittest.main()
