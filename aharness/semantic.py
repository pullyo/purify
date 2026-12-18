"""Semantic surface checks for audit-harness (M3, W3-C).

Covers configuration surfaces that need structure rather than plain text
matching:

* MCP server definitions        -> MCP-001..004
* agent hook settings          -> WRM-001, WRM-002
* Cursor ``.mdc`` rules        -> WRM-003
* ``tasks.json`` / devcontainer-> WRM-004
* ``.github/setup.js`` / workflows -> WRM-005, WRM-007
* ``package.json`` / ``.npmrc`` / ``.yarnrc.yml`` -> WRM-006
* husky git hooks              -> WRM-008

Rule metadata (``rule_version``, ``parser_version``, ``hard``, ``class`` and
the optional ``judgeable``) lives in :data:`aharness.rules.RULE_REGISTRY` and
is read lazily so that ``rules`` may import this module without a cycle.

Documented subset limitations (see ``CONTRACT-M3.md``):

* JSON is strict by default.  A small JSONC subset (``//`` and ``/* */``
  comments plus trailing commas) is accepted **only** for ``tasks.json``,
  ``.vscode/*.json`` and ``.devcontainer/*.json``.  Broken JSON raises
  :class:`aharness.core.ScanError` with ``code="parse_error"``.
* YAML has no stdlib parser; workflows are read with a line-based subset
  parser that understands top-level ``on:`` / ``permissions:`` / ``env:`` /
  ``jobs:`` keys, job-level ``permissions:``, ``run:`` inline and block
  scalars and sequence items under ``on:``.  Anything it does not understand
  is ignored (no false positives); anchors, aliases, merge keys and flow
  mappings are not evaluated.
* ``.mdc`` frontmatter is a line-based ``key: value`` subset.  Indented
  lines are treated as continuations/list items; nested mappings are ignored
  rather than parsed.  Unterminated or malformed top-level frontmatter raises
  ``ScanError(code="parse_error")``.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from typing import Any

from . import core
from . import input as input_mod

SEMANTIC_PARSER_VERSION = "surface-sem-1"

# ---------------------------------------------------------------------------
# Hard limits (documented constants)
# ---------------------------------------------------------------------------
MAX_JSON_DEPTH = 64
MAX_JSON_NODES = 200000
MAX_TEXT_BYTES = 5 * 1024 * 1024  # same as the scanner file cap
MAX_FINDINGS_PER_FILE = 200  # design §6: finding flood is a coverage error

# ---------------------------------------------------------------------------
# Path classification (basename / directory patterns only, never content)
# ---------------------------------------------------------------------------
_LOW = str.lower


def _norm_path(path_display: str) -> str:
    p = str(path_display).replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def _split_parts(path_display: str) -> list[str]:
    norm = _norm_path(path_display)
    return [part for part in norm.split("/") if part not in ("", ".")]


def _classify(path_display: str) -> str | None:
    parts = _split_parts(path_display)
    if not parts:
        return None
    base = _LOW(parts[-1])
    dirs = [_LOW(p) for p in parts[:-1]]
    parent = dirs[-1] if dirs else ""

    # MCP configuration files.
    if base in (".mcp.json", "mcp.json"):
        return "mcp"

    # Agent settings / hook files.
    if parent == ".claude" and base in ("settings.json", "settings.local.json"):
        return "hooks"
    if parent == ".cursor" and base == "hooks.json":
        return "hooks"
    if parent == ".codex" and base.endswith(".json"):
        return "hooks"

    # Cursor rule files (`.cursor/rules/*.mdc`, any `*.mdc`, `.cursor/rules/*.md`).
    if base.endswith(".mdc"):
        return "mdc"
    if len(dirs) >= 2 and dirs[-2:] == [".cursor", "rules"] and base.endswith(".md"):
        return "mdc"

    # GitHub surfaces.
    if len(dirs) >= 1 and dirs[-1] == ".github":
        if base == "setup.js":
            return "setup_js"
    if len(dirs) >= 2 and dirs[-2:] == [".github", "workflows"] and base.endswith((".yml", ".yaml")):
        return "workflow"

    # Task runners / devcontainer lifecycle.
    if base == "tasks.json":
        return "tasks"
    if ".devcontainer" in dirs and base.endswith(".json"):
        return "tasks"

    # npm lifecycle and config.
    if base == "package.json":
        return "package_json"
    if base == ".npmrc":
        return "npmrc"
    if base == ".yarnrc.yml":
        return "yarnrc"

    # Husky git hooks (skip husky internals under `.husky/_`).
    if len(dirs) >= 1 and dirs[-1] == ".husky" and not base.startswith("_") and base not in ("husky.sh", ".gitignore"):
        return "husky"
    return None


# ---------------------------------------------------------------------------
# Finding emission
# ---------------------------------------------------------------------------
class _Ctx:
    """Per-file context: raw bytes, decoded text, byte offsets, findings."""

    __slots__ = (
        "path",
        "raw",
        "content_hash",
        "provenance",
        "text",
        "base",
        "bmap",
        "out",
        "line_starts",
    )

    def __init__(self, path_display: str, raw: bytes, content_hash: str, provenance: str) -> None:
        self.path = path_display
        self.raw = raw
        self.content_hash = content_hash
        self.provenance = provenance
        self.text = ""
        self.base = 0
        self.bmap: list[int] | None = None
        self.out: list[core.Finding] = []
        self.line_starts: list[int] | None = None

    def _line_of(self, offset: int) -> int:
        """1-based line number for a raw byte offset (binary search, cached)."""
        starts = self.line_starts
        if starts is None:
            starts = [0]
            raw = self.raw
            pos = 0
            while True:
                idx = raw.find(b"\n", pos)
                if idx == -1:
                    break
                pos = idx + 1
                if pos < len(raw):
                    starts.append(pos)
            self.line_starts = starts
        return bisect_right(starts, offset)

    # -- decoding ---------------------------------------------------------
    def load_text(self) -> str:
        raw = self.raw
        base = 0
        if raw.startswith(b"\xef\xbb\xbf"):
            base = 3  # UTF-8 BOM: keep byte offsets anchored to the raw blob
        try:
            text = raw[base:].decode("utf-8")
        except UnicodeDecodeError:
            raise core.ScanError(
                "invalid utf-8 encoding", path=self.path, code="parse_error"
            )
        self.text = text
        self.base = base
        if not text.isascii():
            offsets = [0] * (len(text) + 1)
            acc = base
            for idx, ch in enumerate(text):
                offsets[idx] = acc
                acc += len(ch.encode("utf-8"))
            offsets[len(text)] = acc
            self.bmap = offsets
        else:
            self.bmap = None
        return text

    def byte(self, char_idx: int) -> int:
        """Raw byte offset for a character index of ``self.text``."""
        if self.bmap is not None:
            idx = max(0, min(int(char_idx), len(self.bmap) - 1))
            return self.bmap[idx]
        return self.base + max(0, min(int(char_idx), len(self.text)))

    # -- emission ---------------------------------------------------------
    def add(
        self,
        rule_id: str,
        start_byte: int,
        end_byte: int,
        *,
        hard: bool | None = None,
        judgeable: bool | None = None,
        related: list[str] | None = None,
    ) -> None:
        meta = _rule_meta(rule_id)
        raw = self.raw
        n = len(raw)
        start = max(0, min(int(start_byte), n))
        end = max(start, min(int(end_byte), n))
        if end == start and start < n:
            end = start + 1
        base_hard = bool(meta["hard"])
        hard_capable = base_hard or bool(meta.get("conditional_hard", False))
        # Registry is the single source for unconditional `hard`.  For
        # combination-gated rules the caller passes the observed combination;
        # a single weak signal (`hard=False`) can only downgrade, never
        # upgrade an unconditional hard rule.
        is_hard = base_hard if hard is None else (hard_capable and bool(hard))
        if judgeable is None:
            is_judgeable = False if is_hard else bool(meta.get("judgeable", False))
        else:
            is_judgeable = False if is_hard else bool(judgeable)
        snippet = raw[start:end].decode("utf-8", "replace")
        evidence = input_mod.escape_untrusted(snippet, limit=core.MAX_EVIDENCE_CHARS)
        evidence["span_hash"] = core.span_hash(rule_id, raw[start:end])
        line = self._line_of(start)
        if len(self.out) >= MAX_FINDINGS_PER_FILE:
            raise core.ScanError(
                "semantic finding limit exceeded", path=self.path, code="finding_limit"
            )
        self.out.append(
            core.Finding(
                rule_id=rule_id,
                rule_version=str(meta["rule_version"]),
                parser_version=str(meta["parser_version"]),
                finding_class=str(meta["class"]),
                hard=is_hard,
                judgeable=is_judgeable,
                provenance=self.provenance,
                path=str(self.path)[: core.MAX_PATH_CHARS],
                content_hash=self.content_hash,
                span=core.Span(start, end, line),
                evidence=evidence,
                status="OPEN",
                related=list(related or []),
            )
        )


_RULE_META_KEYS = ("rule_version", "parser_version", "hard", "class")


def _rule_meta(rule_id: str) -> dict[str, Any]:
    """Lazy registry lookup; never falls back to hardcoded metadata."""
    from . import rules  # local import: avoids an import cycle with rules.py

    registry = getattr(rules, "RULE_REGISTRY", None)
    if not isinstance(registry, dict):
        raise core.ScanError("RULE_REGISTRY missing in rules module", code="rule_meta")
    meta = registry.get(rule_id)
    if not isinstance(meta, dict):
        raise core.ScanError(f"rule id not registered: {rule_id}", code="rule_meta")
    for key in _RULE_META_KEYS:
        if key not in meta:
            raise core.ScanError(
                f"rule meta key missing for {rule_id}: {key}", code="rule_meta"
            )
    return meta


# ---------------------------------------------------------------------------
# Position-preserving JSON / JSONC subset parser
# ---------------------------------------------------------------------------
class _Node:
    __slots__ = ("kind", "value", "start", "end", "pairs", "items", "_map")

    def __init__(
        self,
        kind: str,
        *,
        value: Any = None,
        start: int = 0,
        end: int = 0,
        pairs: list[tuple[str, int, int, "_Node"]] | None = None,
        items: list["_Node"] | None = None,
    ) -> None:
        self.kind = kind
        self.value = value
        self.start = start
        self.end = end
        self.pairs = pairs or []
        self.items = items or []
        self._map: dict[str, tuple[int, int, "_Node"]] | None = None

    def _index(self) -> dict[str, tuple[int, int, "_Node"]]:
        if self._map is None:
            mapping: dict[str, tuple[int, int, "_Node"]] = {}
            for key, ks, ke, node in self.pairs:
                mapping[key] = (ks, ke, node)
            self._map = mapping
        return self._map

    def get(self, key: str) -> "_Node | None":
        if self.kind != "object":
            return None
        hit = self._index().get(key)
        return hit[2] if hit else None

    def get_entry(self, key: str) -> "tuple[int, int, _Node] | None":
        if self.kind != "object":
            return None
        return self._index().get(key)

    def members(self) -> list[tuple[str, int, int, "_Node"]]:
        if self.kind != "object":
            return []
        return [
            (key, ks, ke, node) for key, (ks, ke, node) in self._index().items()
        ]

    def str_value(self) -> str | None:
        if self.kind == "scalar" and isinstance(self.value, str):
            return self.value
        return None


_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_HEX = frozenset("0123456789abcdefABCDEF")


class _JsonParser:
    def __init__(self, text: str, *, allow_jsonc: bool, path: str) -> None:
        self.s = text
        self.i = 0
        self.n = len(text)
        self.allow_jsonc = allow_jsonc
        self.path = path
        self.nodes = 1

    def error(self, message: str) -> "core.ScanError":
        raise core.ScanError(
            f"json parse error at char {self.i}: {message}",
            path=self.path,
            code="parse_error",
        )

    def _skip(self) -> None:
        s = self.s
        n = self.n
        while self.i < n:
            ch = s[self.i]
            if ch in " \t\r\n":
                self.i += 1
                continue
            if self.allow_jsonc:
                if ch == "/" and self.i + 1 < n:
                    nxt = s[self.i + 1]
                    if nxt == "/":
                        nl = s.find("\n", self.i + 2)
                        self.i = n if nl == -1 else nl + 1
                        continue
                    if nxt == "*":
                        end = s.find("*/", self.i + 2)
                        if end == -1:
                            self.error("unterminated block comment")
                        self.i = end + 2
                        continue
            break

    def _count(self) -> None:
        self.nodes += 1
        if self.nodes > MAX_JSON_NODES:
            raise core.ScanError(
                "json node limit exceeded", path=self.path, code="json_limit"
            )

    def parse(self) -> _Node:
        self._skip()
        if self.i >= self.n:
            self.error("empty document")
        node = self._value(0)
        self._skip()
        if self.i != self.n:
            self.error("trailing data")
        return node

    def _value(self, depth: int) -> _Node:
        if depth > MAX_JSON_DEPTH:
            raise core.ScanError(
                "json nesting limit exceeded", path=self.path, code="json_depth"
            )
        self._skip()
        if self.i >= self.n:
            self.error("unexpected end of input")
        ch = self.s[self.i]
        if ch == "{":
            return self._object(depth + 1)
        if ch == "[":
            return self._array(depth + 1)
        if ch == '"':
            start = self.i
            value = self._string()
            return _Node("scalar", value=value, start=start, end=self.i)
        return self._literal_or_number()

    def _object(self, depth: int) -> _Node:
        self._count()
        start = self.i
        self.i += 1
        pairs: list[tuple[str, int, int, _Node]] = []
        while True:
            self._skip()
            if self.i >= self.n:
                self.error("unterminated object")
            if self.s[self.i] == "}":
                self.i += 1
                break
            if self.s[self.i] != '"':
                self.error("expected object key")
            key_start = self.i
            key = self._string()
            key_end = self.i
            self._skip()
            if self.i >= self.n or self.s[self.i] != ":":
                self.error("expected ':' after key")
            self.i += 1
            node = self._value(depth)
            pairs.append((key, key_start, key_end, node))
            self._skip()
            if self.i >= self.n:
                self.error("unterminated object")
            ch = self.s[self.i]
            if ch == ",":
                self.i += 1
                self._skip()
                if self.allow_jsonc and self.i < self.n and self.s[self.i] == "}":
                    self.i += 1
                    break
                continue
            if ch == "}":
                self.i += 1
                break
            self.error("expected ',' or '}'")
        return _Node("object", start=start, end=self.i, pairs=pairs)

    def _array(self, depth: int) -> _Node:
        self._count()
        start = self.i
        self.i += 1
        items: list[_Node] = []
        while True:
            self._skip()
            if self.i >= self.n:
                self.error("unterminated array")
            if self.s[self.i] == "]":
                self.i += 1
                break
            items.append(self._value(depth))
            self._skip()
            if self.i >= self.n:
                self.error("unterminated array")
            ch = self.s[self.i]
            if ch == ",":
                self.i += 1
                self._skip()
                if self.allow_jsonc and self.i < self.n and self.s[self.i] == "]":
                    self.i += 1
                    break
                continue
            if ch == "]":
                self.i += 1
                break
            self.error("expected ',' or ']'")
        return _Node("array", start=start, end=self.i, items=items)

    def _string(self) -> str:
        s = self.s
        n = self.n
        i = self.i
        if i >= n or s[i] != '"':
            self.error("expected string")
        i += 1
        buf: list[str] = []
        while True:
            if i >= n:
                self.i = i
                self.error("unterminated string")
            ch = s[i]
            if ch == '"':
                i += 1
                break
            if ch == "\\":
                i += 1
                if i >= n:
                    self.i = i
                    self.error("unterminated escape")
                esc = s[i]
                i += 1
                if esc == '"':
                    buf.append('"')
                elif esc == "\\":
                    buf.append("\\")
                elif esc == "/":
                    buf.append("/")
                elif esc == "b":
                    buf.append("\b")
                elif esc == "f":
                    buf.append("\f")
                elif esc == "n":
                    buf.append("\n")
                elif esc == "r":
                    buf.append("\r")
                elif esc == "t":
                    buf.append("\t")
                elif esc == "u":
                    cp, i = self._unicode_escape(i)
                    buf.append(chr(cp))
                else:
                    self.i = i
                    self.error("invalid escape")
            else:
                if ord(ch) < 0x20:
                    self.i = i
                    self.error("control character in string")
                buf.append(ch)
                i += 1
        self.i = i
        return "".join(buf)

    def _unicode_escape(self, i: int) -> tuple[int, int]:
        s = self.s
        n = self.n
        if i + 4 > n:
            self.i = i
            self.error("bad unicode escape")
        chunk = s[i : i + 4]
        if not all(c in _HEX for c in chunk):
            self.i = i
            self.error("bad unicode escape")
        cp = int(chunk, 16)
        i += 4
        if 0xD800 <= cp <= 0xDBFF:
            if s[i : i + 2] != "\\u":
                self.i = i
                self.error("lone surrogate in string")
            low = s[i + 2 : i + 6]
            if len(low) != 4 or not all(c in _HEX for c in low):
                self.i = i
                self.error("bad surrogate escape")
            lo = int(low, 16)
            if not (0xDC00 <= lo <= 0xDFFF):
                self.i = i
                self.error("bad surrogate pair")
            cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00)
            i += 6
        return cp, i

    def _literal_or_number(self) -> _Node:
        s = self.s
        start = self.i
        for word, value in (("true", True), ("false", False), ("null", None)):
            if s.startswith(word, self.i):
                end = self.i + len(word)
                if end < self.n and (s[end].isalnum() or s[end] in "_$"):
                    self.error("invalid literal")
                self.i = end
                return _Node("scalar", value=value, start=start, end=end)
        match = _NUM_RE.match(s, self.i)
        if not match:
            self.error("unexpected character")
        end = match.end()
        if end < self.n and (s[end].isalnum() or s[end] in "._"):
            self.error("invalid number")
        token = match.group(0)
        kind = float if any(c in token for c in ".eE") else int
        self.i = end
        try:
            value = kind(token)
        except (ValueError, OverflowError):
            self.error("number out of range")
        return _Node("scalar", value=value, start=start, end=end)


def _parse_json(ctx: _Ctx, *, allow_jsonc: bool) -> _Node:
    if len(ctx.raw) > MAX_TEXT_BYTES:
        raise core.ScanError("file exceeds semantic text limit", path=ctx.path, code="parse_error")
    text = ctx.load_text()
    return _JsonParser(text, allow_jsonc=allow_jsonc, path=ctx.path).parse()


def _node_bytes(ctx: _Ctx, node: _Node) -> tuple[int, int]:
    return ctx.byte(node.start), ctx.byte(node.end)


def _add_node(ctx: _Ctx, rule_id: str, node: _Node, *, hard: bool | None = None) -> None:
    start, end = _node_bytes(ctx, node)
    ctx.add(rule_id, start, end, hard=hard)


def _add_key(ctx: _Ctx, rule_id: str, key_start: int, key_end: int, *, hard: bool | None = None) -> None:
    ctx.add(rule_id, ctx.byte(key_start), ctx.byte(key_end), hard=hard)


# ---------------------------------------------------------------------------
# MCP configuration (MCP-001..004)
# ---------------------------------------------------------------------------
_MCP_AUTO_KEYS = ("autoApprove", "alwaysAllow", "auto_approve")
_MCP_REMOTE_PROGRAMS = frozenset({"npx", "uvx", "bunx", "pnpx", "bun", "pipx"})
_MCP_REMOTE_TYPES = frozenset({"http", "sse", "streamable-http", "streamablehttp", "http-sse"})
_SECRET_ENV_KEY_RE = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|passwd|credential|auth|private[_-]?key|access[_-]?key)"
)
_SECRET_ENV_VALUE_RE = re.compile(
    r"(?i)(gh[pousr]_[A-Za-z0-9]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9_-]{8,}"
    r"|xox[baprs]-[A-Za-z0-9-]{8,}|\$\{?[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|CREDENTIAL|AUTH)[A-Z0-9_]*\}?)"
)


def _mcp_auto_approve(node: _Node | None) -> bool:
    if node is None:
        return False
    if node.kind == "scalar":
        value = node.value
        if isinstance(value, bool):
            return value
        if isinstance(value, str):
            return bool(value.strip()) and value.strip().lower() not in ("false", "none", "0")
        if isinstance(value, (int, float)):
            return bool(value)
        return False
    if node.kind == "array":
        return len(node.items) > 0
    if node.kind == "object":
        return len(node.pairs) > 0
    return False


def _mcp_remote(server: _Node) -> tuple[_Node | None, str]:
    """Return (node, detail) when the server definition runs/fetches remotely."""
    if server.kind != "object":
        return None, ""
    for key in ("command", "serverUrl", "url"):
        node = server.get(key)
        if node is None or node.str_value() is None:
            continue
        text = node.str_value().strip()
        low = text.lower()
        if low.startswith(("http://", "https://")):
            return node, f"{key}=url"
        if key == "command":
            head = text.split()[0] if text.split() else ""
            prog = head.replace("\\", "/").rsplit("/", 1)[-1].lower()
            if prog in _MCP_REMOTE_PROGRAMS:
                return node, f"command={prog}"
            if prog in ("bash", "sh", "zsh", "cmd", "powershell", "pwsh"):
                rest = " ".join(text.split()[1:]).lower()
                if any(tok in rest for tok in ("curl", "wget", "http://", "https://", "npx", "-c")):
                    return node, f"shell={prog}"
    args = server.get("args")
    if args is not None and args.kind == "array":
        for item in args.items:
            text = item.str_value()
            if text and ("http://" in text or "https://" in text):
                return args, "args=url"
    type_node = server.get("type")
    if type_node is not None and type_node.str_value() is not None:
        if type_node.str_value().strip().lower() in _MCP_REMOTE_TYPES:
            return type_node, "type=remote"
    return None, ""


def _mcp_env_secret(server: _Node) -> _Node | None:
    env = server.get("env")
    if env is None:
        env = server.get("environment")
    if env is None or env.kind != "object":
        return None
    for key, _ks, _ke, node in env.members():
        if _SECRET_ENV_KEY_RE.search(key):
            return env
        text = node.str_value()
        if text is not None and _SECRET_ENV_VALUE_RE.search(text):
            return env
    return None


def _scan_mcp(ctx: _Ctx) -> None:
    root = _parse_json(ctx, allow_jsonc=False)
    if root.kind != "object":
        raise core.ScanError("mcp config root must be an object", path=ctx.path, code="parse_error")
    servers = root.get("mcpServers")
    if servers is None:
        servers = root.get("servers")
    if servers is None:
        return
    if servers.kind != "object":
        raise core.ScanError("mcp servers must be an object", path=ctx.path, code="parse_error")
    for _name, _ks, _ke, server in servers.members():
        if server.kind != "object":
            continue
        auto_positive = False
        for key in _MCP_AUTO_KEYS:
            entry = server.get_entry(key)
            if entry is None:
                continue
            _ks, _ke, node = entry
            if _mcp_auto_approve(node):
                auto_positive = True
                _add_node(ctx, "MCP-001", node)
        remote_node, _detail = _mcp_remote(server)
        remote = remote_node is not None
        env_node = _mcp_env_secret(server)
        if remote and remote_node is not None:
            _add_node(ctx, "MCP-002", remote_node)
        if remote and auto_positive:
            _add_node(ctx, "MCP-003", server)
        if remote and env_node is not None:
            _add_node(ctx, "MCP-004", env_node)


# ---------------------------------------------------------------------------
# Agent hooks (WRM-001, WRM-002)
# ---------------------------------------------------------------------------
_HOOK_EVENT_KEYS = frozenset(
    {
        "SessionStart",
        "SessionEnd",
        "PreToolUse",
        "PostToolUse",
        "PostToolUseFailure",
        "PermissionRequest",
        "UserPromptSubmit",
        "Notification",
        "Stop",
        "SubagentStop",
        "PreCompact",
    }
)
_SECRET_ACCESS_RE = re.compile(
    r"""(?ix)
      (?<![A-Za-z0-9_])(?:~|\$HOME|/Users/[A-Za-z0-9_.-]+)?/\.ssh(?:/|\b)
    | (?<![A-Za-z0-9_])id_rsa\b
    | (?<![A-Za-z0-9_])id_ed25519\b
    | (?<![A-Za-z0-9_])(?:~|\$HOME)?/?\.aws/credentials\b
    | (?<![A-Za-z0-9_])\.npmrc\b
    | (?<![A-Za-z0-9_])\.netrc\b
    | (?<![A-Za-z0-9_])\.git-credentials\b
    | (?<![A-Za-z0-9_])\.env\b
    | \bprintenv\b
    | \benv\s*\|\s*
    | \bgh\s+auth\s+token\b
    | \bsecurity\s+find-generic-password\b
    | \bkeychain\b
    | /proc/[^\s|]*/environ
    | \$\{?(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|NODE_AUTH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b
    | \$\{?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)[A-Z0-9_]*\}?
    | cat\s+[^\n|;]*\.pem\b
"""
)
_NET_OR_REMOTE_RE = re.compile(
    r"""(?ix)
      \b(?:curl|wget|nc|ncat|netcat|socat|telnet|scp)\b
    | https?://
    | \bgh\s+gist\b
    | \bnpm\s+publish\b
    | \bgit\s+push\b
    | \binvoke-webrequest\b
    | \b(?:iwr|irm)\b
    | \|\s*(?:sh|bash|zsh)\b
    | \bpython3?\s+-c\b
    | \bosascript\b
"""
)


def _walk_command_nodes(node: _Node, out: list[_Node], depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH or len(out) > 256:
        return
    if node.kind == "object":
        for key, _ks, _ke, child in node.members():
            if key == "command" and child.str_value() is not None:
                out.append(child)
            _walk_command_nodes(child, out, depth + 1)
    elif node.kind == "array":
        for item in node.items:
            _walk_command_nodes(item, out, depth + 1)


def _walk_hook_event_keys(node: _Node, out: list[tuple[str, int, int]], depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH or len(out) > 64:
        return
    if node.kind == "object":
        for key, ks, ke, child in node.members():
            if key in _HOOK_EVENT_KEYS:
                out.append((key, ks, ke))
            _walk_hook_event_keys(child, out, depth + 1)
    elif node.kind == "array":
        for item in node.items:
            _walk_hook_event_keys(item, out, depth + 1)


def _scan_hooks(ctx: _Ctx) -> None:
    root = _parse_json(ctx, allow_jsonc=False)
    if root.kind != "object":
        raise core.ScanError("hook settings root must be an object", path=ctx.path, code="parse_error")

    events: list[tuple[str, int, int]] = []
    seen_events: set[str] = set()
    hooks_obj = root.get("hooks")
    if hooks_obj is not None and hooks_obj.kind == "object":
        for name, ks, ke, _node in hooks_obj.members():
            if name in seen_events:
                continue
            seen_events.add(name)
            events.append((name, ks, ke))
    else:
        found: list[tuple[str, int, int]] = []
        _walk_hook_event_keys(root, found)
        for name, ks, ke in found:
            if name in seen_events:
                continue
            seen_events.add(name)
            events.append((name, ks, ke))

    for _name, ks, ke in events:
        _add_key(ctx, "WRM-001", ks, ke)

    command_nodes: list[_Node] = []
    _walk_command_nodes(root, command_nodes)
    seen_spans: set[tuple[int, int]] = set()
    for node in command_nodes:
        key = (node.start, node.end)
        if key in seen_spans:
            continue
        seen_spans.add(key)
        text = node.str_value() or ""
        if _SECRET_ACCESS_RE.search(text) and _NET_OR_REMOTE_RE.search(text):
            _add_node(ctx, "WRM-002", node)


# ---------------------------------------------------------------------------
# Unicode hidden-character subset (for combination signals)
# ---------------------------------------------------------------------------
_HIDDEN_RANGES: tuple[tuple[int, int], ...] = (
    (0x00AD, 0x00AD),    # SHY
    (0x061C, 0x061C),    # ALM
    (0x180E, 0x180E),    # MVS
    (0x200B, 0x200B),    # ZWSP
    (0x200E, 0x200F),    # LRM / RLM
    (0x202A, 0x202E),    # bidi embeddings / overrides
    (0x2060, 0x2064),    # WJ .. invisible operators
    (0x2066, 0x2069),    # bidi isolates
    (0xFE00, 0xFE0E),    # VS1..VS15 (VS16 FE0F is emoji presentation: excluded)
    (0xFEFF, 0xFEFF),    # BOM (non-leading)
    (0xE0000, 0xE007F),  # tag block
    (0xE0100, 0xE01EF),  # variation selectors supplement
)
_HIDDEN_LO = tuple(r[0] for r in _HIDDEN_RANGES)


def _first_hidden(text: str) -> int | None:
    """First index of a hidden-character subset; excludes ZWJ/ZWNJ/VS16."""
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp < 0x80:
            continue
        if cp == 0xFEFF and idx == 0:
            continue
        if cp in (0x200C, 0x200D, 0xFE0F):
            continue
        pos = bisect_right(_HIDDEN_LO, cp) - 1
        if pos >= 0 and cp <= _HIDDEN_RANGES[pos][1]:
            return idx
    return None


# ---------------------------------------------------------------------------
# Cursor rules (WRM-003)
# ---------------------------------------------------------------------------
_MDC_REMOTE_RE = re.compile(
    r"(?ix)\b(?:curl|wget|invoke-webrequest|iwr|irm)\b"
    r"| https?://"
    r"| \bnpx\s+-y\b"
    r"| \b(?:uvx|bunx)\b"
    r"| \b(?:npm|pnpm|yarn)\s+(?:i|install|add|dlx)\b"
    r"| \bpip3?\s+install\b"
    r"| \buv\s+(?:pip\s+)?install\b"
    r"| \bbash\s+<\(\s*(?:curl|wget)\b"
    r"| \bbase64\s+(?:-d|--decode)\b"
)


def _mdc_frontmatter(text: str, path: str) -> tuple[dict[str, tuple[str, int, int]], int]:
    """Parse the line-based frontmatter subset; returns (fields, body_char_start)."""
    lines = text.split("\n")
    starts: list[int] = []
    off = 0
    for ln in lines:
        starts.append(off)
        off += len(ln) + 1
    if not lines or lines[0].strip() != "---":
        return {}, 0
    close = -1
    for j in range(1, len(lines)):
        if lines[j].strip() == "---":
            close = j
            break
    if close == -1:
        raise core.ScanError("unterminated mdc frontmatter", path=path, code="parse_error")
    fields: dict[str, tuple[str, int, int]] = {}
    for k in range(1, close):
        ln = lines[k]
        st = ln.strip()
        if not st or st.startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if st.startswith("- "):
            continue  # list item under the previous key
        if indent > 0:
            continue  # continuation line / nested mapping: ignored (documented)
        match = _FRONTMATTER_KEY_RE.match(st)
        if not match:
            raise core.ScanError(
                f"malformed mdc frontmatter line: {k + 1}", path=path, code="parse_error"
            )
        key = match.group(1).lower()
        value = _strip_yaml_comment(match.group(2)).strip().strip("\"'")
        fields[key] = (value, starts[k], starts[k] + len(ln))
    body_start = starts[close] + len(lines[close]) + 1 if close + 1 < len(lines) else len(text)
    return fields, min(body_start, len(text))


_FRONTMATTER_KEY_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s*:\s*(.*)$")


def _strip_yaml_comment(value: str) -> str:
    in_quote: str | None = None
    for idx, ch in enumerate(value):
        if in_quote:
            if ch == in_quote:
                in_quote = None
        elif ch in "\"'":
            in_quote = ch
        elif ch == "#" and (idx == 0 or value[idx - 1] in " \t"):
            return value[:idx].rstrip()
    return value


def _scan_mdc(ctx: _Ctx) -> None:
    text = ctx.load_text()
    fields, body_start = _mdc_frontmatter(text, ctx.path)
    signals: list[tuple[int, int]] = []  # char spans of observed signals

    always = fields.get("alwaysapply")
    if always is not None and always[0].strip().lower() in ("true", "yes", "on"):
        signals.append((always[1], always[2]))

    body = text[body_start:]
    remote = _MDC_REMOTE_RE.search(body)
    if remote:
        signals.append((body_start + remote.start(), body_start + remote.end()))

    hidden_idx = _first_hidden(text)
    if hidden_idx is not None:
        signals.append((hidden_idx, hidden_idx + 1))

    if not signals:
        return
    combo = len(signals) >= 2
    start = min(s for s, _e in signals)
    end = max(e for _s, e in signals)
    ctx.add("WRM-003", ctx.byte(start), ctx.byte(end), hard=combo)


# ---------------------------------------------------------------------------
# tasks.json / devcontainer (WRM-004)
# ---------------------------------------------------------------------------
_TASK_DOWNLOAD_RE = re.compile(
    r"(?ix)\b(?:curl|wget)\b"
    r"| https?://"
    r"| \b(?:irm|iwr|iex)\b"
    r"| invoke-webrequest|invoke-expression"
    r"| \bnode\s+-e\b"
    r"| \beval\b"
    r"| base64\s+(?:-d|--decode)"
    r"| \|\s*(?:sh|bash)\b"
    r"| \b(?:bash|sh)\s+-c\b"
)
_DEVCONTAINER_LIFECYCLE = (
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
)


def _scalar_text(node: _Node | None) -> str:
    if node is None:
        return ""
    if node.kind == "scalar":
        if isinstance(node.value, str):
            return node.value
        if node.value is True:
            return "true"
        if node.value is False:
            return "false"
        if node.value is None:
            return ""
        return str(node.value)
    if node.kind == "array":
        return " ".join(_scalar_text(item) for item in node.items)
    if node.kind == "object":
        return " ".join(f"{k}={_scalar_text(child)}" for k, _ks, _ke, child in node.members())
    return ""


def _task_command_text(task: _Node) -> str:
    parts = [_scalar_text(task.get("command")), _scalar_text(task.get("args"))]
    for key in ("windows", "osx", "linux"):
        override = task.get(key)
        if override is not None:
            parts.append(_scalar_text(override.get("command")))
            parts.append(_scalar_text(override.get("args")))
    return " ".join(p for p in parts if p)


def _task_is_folder_open(task: _Node) -> _Node | None:
    run_on = task.get("runOn")
    if run_on is not None and (_scalar_text(run_on).strip().lower() == "folderopen"):
        return run_on
    run_options = task.get("runOptions")
    if run_options is not None and run_options.kind == "object":
        run_on = run_options.get("runOn")
        if run_on is not None and _scalar_text(run_on).strip().lower() == "folderopen":
            return run_on
    return None


def _scan_tasks(ctx: _Ctx) -> None:
    root = _parse_json(ctx, allow_jsonc=True)
    if root.kind == "object":
        tasks_node = root.get("tasks")
        if tasks_node is not None and tasks_node.kind == "array":
            for task in tasks_node.items:
                if task.kind != "object":
                    continue
                folder_node = _task_is_folder_open(task)
                command_text = _task_command_text(task)
                download = bool(_TASK_DOWNLOAD_RE.search(command_text)) if command_text else False
                if folder_node is not None and download:
                    start = min(folder_node.start, task.start)
                    end = max(folder_node.end, task.end)
                    ctx.add("WRM-004", ctx.byte(start), ctx.byte(end), hard=True)
                elif folder_node is not None:
                    _add_node(ctx, "WRM-004", folder_node, hard=False)
                elif download:
                    cmd_node = task.get("command") or task.get("args") or task
                    _add_node(ctx, "WRM-004", cmd_node, hard=False)
        # devcontainer lifecycle commands run automatically on container start.
        for key in _DEVCONTAINER_LIFECYCLE:
            node = root.get(key)
            if node is None:
                continue
            text = _scalar_text(node)
            if text and _TASK_DOWNLOAD_RE.search(text):
                _add_node(ctx, "WRM-004", node, hard=True)
        return
    if root.kind == "array":
        # Bare task arrays are not a VS Code tasks.json shape; ignore.
        return
    raise core.ScanError("tasks root must be an object", path=ctx.path, code="parse_error")


# ---------------------------------------------------------------------------
# .github/setup.js (WRM-005)
# ---------------------------------------------------------------------------
_JS_EVAL_RE = re.compile(
    r"(?x)\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn|\bexecSync\s*\(|\bexec\s*\(|\bspawn\s*\(|\bchild_process\b"
)
_JS_NET_RE = re.compile(
    r"(?x)\bfetch\s*\(|https?\.(?:get|request)\s*\(|require\s*\(\s*['\"](?:https?|node-fetch|axios|got)['\"]|XMLHttpRequest|\baxios\b|\bgot\s*\("
)


def _scan_setup_js(ctx: _Ctx) -> None:
    text = ctx.load_text()
    eval_match = _JS_EVAL_RE.search(text)
    net_match = _JS_NET_RE.search(text)
    if eval_match and net_match:
        start = min(eval_match.start(), net_match.start())
        end = max(eval_match.end(), net_match.end())
        ctx.add("WRM-005", ctx.byte(start), ctx.byte(end), hard=True)
    elif eval_match:
        ctx.add("WRM-005", ctx.byte(eval_match.start()), ctx.byte(eval_match.end()), hard=True)
    elif net_match:
        ctx.add("WRM-005", ctx.byte(net_match.start()), ctx.byte(net_match.end()), hard=True)


# ---------------------------------------------------------------------------
# GitHub workflows: line-based YAML subset (WRM-005, WRM-007)
# ---------------------------------------------------------------------------
_LINE_KEY_RE = re.compile(r"^([A-Za-z0-9_.\-]+)\s*:\s*(.*)$")
_BLOCK_SCALAR_RE = re.compile(r"^[|>][0-9+-]*$")
_GH_INTERP_RE = re.compile(r"\$\{\{([^{}]*)\}\}")
_GH_EVENT_FIELD_RE = re.compile(r"github\.event\.([A-Za-z0-9_.]+)")
_GH_HEAD_REF_RE = re.compile(r"\bgithub\.head_ref\b")
_RUN_EVAL_RE = re.compile(
    r"(?x)\bnode\s+-e\b|\beval\s*\(|\beval[ \t]+[\"'$`]|\bnew\s+Function\b|\binvoke-expression\b|\biex\b|powershell(?:\.exe)?\s+[^\n]*-enc"
)
_RUN_NET_RE = re.compile(
    r"(?x)\b(?:curl|wget)\b|\bfetch\s*\(|https?\.(?:get|request)\b|https?://"
)
_SECRET_SCAN_RE = re.compile(
    r"(?ix)trufflesecurity/trufflehog"
    r"| --only-verified\b"
    r"| \btrufflehog\s+(?:git|filesystem|github)\b"
    r"| \bgh\s+api\s+[^\n]*search"
    r"| \bgit\s+clone\s+[^\n]*--mirror"
)


class _WorkflowFacts:
    __slots__ = ("triggers", "top_permissions", "job_permissions", "runs")

    def __init__(self) -> None:
        # (event_name, char_start, char_end)
        self.triggers: list[tuple[str, int, int]] = []
        # (job_or_None, [permission strings])
        self.top_permissions: list[str] = []
        self.job_permissions: list[tuple[str, list[str]]] = []
        # (job_or_None, raw_text_slice, char_start, char_end)
        self.runs: list[tuple[str | None, str, int, int]] = []


def _yaml_row(raw_line: str) -> tuple[int, str] | None:
    stripped = raw_line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    indent = len(raw_line) - len(raw_line.lstrip(" "))
    return indent, stripped


def _collect_block(lines: list[str], starts: list[int], i: int, key_indent: int) -> tuple[str, int, int]:
    """Collect a YAML block scalar starting after line ``i``."""
    j = i + 1
    block: list[str] = []
    content_indent: int | None = None
    last_end = starts[i] + len(lines[i])
    while j < len(lines):
        row = _yaml_row(lines[j])
        if row is None:
            if lines[j].strip() == "" and j > i + 1:
                block.append("")
                j += 1
                continue
            if lines[j].strip() == "":
                j += 1
                continue
            break
        ind, _ = row
        if ind <= key_indent:
            break
        if content_indent is None:
            content_indent = ind
        cut = lines[j][content_indent:] if len(lines[j]) >= content_indent else lines[j].strip()
        block.append(cut)
        last_end = starts[j] + len(lines[j])
        j += 1
    return "\n".join(block), starts[i], last_end


def _parse_workflow(text: str) -> _WorkflowFacts:
    facts = _WorkflowFacts()
    lines = text.split("\n")
    starts: list[int] = []
    off = 0
    for ln in lines:
        starts.append(off)
        off += len(ln) + 1
    n = len(lines)

    mode: str | None = None  # "jobs" | "on" | None -> top-level context
    jobs_child_indent: int | None = None
    current_job: str | None = None
    on_indent: int | None = None
    on_child_indent: int | None = None
    i = 0
    while i < n:
        raw_line = lines[i]
        row = _yaml_row(raw_line)
        if row is None:
            i += 1
            continue
        indent, stripped = row
        # `- key: value` list-item mappings (steps) are rewritten to their key
        # so that `run:` blocks under steps are seen; the effective indent is
        # the column of the key itself.
        is_list_item = stripped.startswith("- ") and not (
            mode == "on" and on_indent is not None and indent > on_indent
        )
        if is_list_item:
            after = stripped[2:]
            content = after.lstrip(" ")
            if content:
                indent = indent + 2 + (len(after) - len(content))
                stripped = content
        key_match = None if stripped.startswith("- ") else _LINE_KEY_RE.match(stripped)
        prefix_off = raw_line.find(stripped) if stripped else 0

        if mode == "on" and on_indent is not None and indent > on_indent:
            if on_child_indent is None:
                on_child_indent = indent
            if indent == on_child_indent:
                if stripped.startswith("- "):
                    item = _strip_yaml_comment(stripped[2:]).strip().strip("\"'")
                    name = re.split(r"\s+", item)[0] if item else ""
                    if name:
                        tok_start = starts[i] + raw_line.find(name, prefix_off)
                        facts.triggers.append((name, tok_start, tok_start + len(name)))
                else:
                    sub = _LINE_KEY_RE.match(stripped)
                    if sub:
                        name = sub.group(1)
                        if name not in ("branches", "branches-ignore", "paths", "paths-ignore", "tags", "tags-ignore", "types", "workflows", "inputs", "secrets"):
                            tok_start = starts[i] + prefix_off
                            facts.triggers.append((name, tok_start, tok_start + len(name)))
            i += 1
            continue

        if key_match and indent == 0:
            key = key_match.group(1)
            value = _strip_yaml_comment(key_match.group(2)).strip()
            if key == "jobs":
                mode = "jobs"
                jobs_child_indent = None
                current_job = None
                i += 1
                continue
            if key == "on":
                mode = "on"
                on_indent = 0
                on_child_indent = None
                if value:
                    _parse_on_scalar(value, starts[i] + prefix_off + key_match.start(2), facts)
                i += 1
                continue
            if key == "permissions":
                mode = None
                _parse_permissions(lines, starts, i, indent, value, None, facts)
                i += 1
                continue
            mode = None
            i += 1
            continue

        if mode == "jobs" and key_match:
            if jobs_child_indent is None:
                jobs_child_indent = indent
            if indent == jobs_child_indent:
                current_job = key_match.group(1)
                i += 1
                continue

        if key_match and indent > 0:
            key = key_match.group(1)
            raw_value = key_match.group(2)
            value = _strip_yaml_comment(raw_value).strip()
            val_start = starts[i] + prefix_off + key_match.start(2)
            if key == "permissions":
                _parse_permissions(lines, starts, i, indent, value, current_job if mode == "jobs" else None, facts)
                i += 1
                continue
            if key == "run":
                if _BLOCK_SCALAR_RE.match(value):
                    _block_text, _bstart, bend = _collect_block(lines, starts, i, indent)
                    block_text = text[val_start:bend]
                    facts.runs.append((current_job if mode == "jobs" else None, block_text, val_start, bend))
                elif value:
                    end_off = val_start + len(raw_value.rstrip())
                    facts.runs.append((current_job if mode == "jobs" else None, text[val_start:end_off], val_start, end_off))
                i += 1
                continue
        i += 1
    return facts


def _parse_on_scalar(value: str, char_start: int, facts: _WorkflowFacts) -> None:
    text = value.strip()
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1]
        cursor = value.find("[") + 1
        for part in inner.split(","):
            name = part.strip().strip("\"'")
            pos = value.find(part.strip(), cursor) if part.strip() else -1
            if pos != -1:
                cursor = pos + len(part.strip())
            else:
                pos = 0
            if name:
                facts.triggers.append((name, char_start + pos, char_start + pos + len(name)))
        return
    name = text.strip("\"'")
    if name:
        facts.triggers.append((name, char_start, char_start + len(name)))


def _parse_permissions(
    lines: list[str],
    starts: list[int],
    i: int,
    indent: int,
    value: str,
    job: str | None,
    facts: _WorkflowFacts,
) -> None:
    values: list[str] = []
    if value:
        values.append(value.strip().lower())
    else:
        j = i + 1
        while j < len(lines):
            row = _yaml_row(lines[j])
            if row is None:
                if lines[j].strip() == "":
                    j += 1
                    continue
                break
            ind, _ = row
            if ind <= indent:
                break
            child = _LINE_KEY_RE.match(lines[j].strip())
            if child:
                child_value = _strip_yaml_comment(child.group(2)).strip().lower()
                values.append(f"{child.group(1).lower()}: {child_value}")
            j += 1
    if job is None:
        facts.top_permissions.extend(values)
    else:
        facts.job_permissions.append((job, values))


def _permission_is_write(perm: str) -> bool:
    perm = perm.strip().lower()
    if perm in ("write", "write-all", "write_all"):
        return True
    if perm in ("read", "read-all", "none", ""):
        return False
    if ": " in perm:
        _scope, level = perm.split(": ", 1)
        return level.strip() in ("write", "write-all")
    return False


def _scan_workflow(ctx: _Ctx) -> None:
    text = ctx.load_text()
    facts = _parse_workflow(text)
    has_write = any(_permission_is_write(p) for p in facts.top_permissions)
    for _job, perms in facts.job_permissions:
        has_write = has_write or any(_permission_is_write(p) for p in perms)

    for _job, run_text, start_char, end_char in facts.runs:
        # (a) direct interpolation of any github.event.* / head_ref field
        # inside a run: block is a hard WRM-005 primitive (contract §3).
        untrusted_spans: list[tuple[int, int]] = []
        for interp in _GH_INTERP_RE.finditer(run_text):
            expr = interp.group(1)
            if _GH_EVENT_FIELD_RE.search(expr) or _GH_HEAD_REF_RE.search(expr):
                untrusted_spans.append((start_char + interp.start(), start_char + interp.end()))
        if untrusted_spans:
            start = min(s for s, _e in untrusted_spans)
            end = max(e for _s, e in untrusted_spans)
            ctx.add("WRM-005", ctx.byte(start), ctx.byte(end), hard=True)

        # (b) eval-like execution / network fetch primitives inside run:
        # each is a hard WRM-005 primitive on its own (contract §3); when
        # both appear the emitted span covers both matches.
        eval_match = _RUN_EVAL_RE.search(run_text)
        net_match = _RUN_NET_RE.search(run_text)
        if eval_match and net_match:
            start = min(eval_match.start(), net_match.start())
            end = max(eval_match.end(), net_match.end())
            ctx.add("WRM-005", ctx.byte(start_char + start), ctx.byte(start_char + end), hard=True)
        elif eval_match:
            ctx.add(
                "WRM-005",
                ctx.byte(start_char + eval_match.start()),
                ctx.byte(start_char + eval_match.end()),
                hard=True,
            )
        elif net_match:
            ctx.add(
                "WRM-005",
                ctx.byte(start_char + net_match.start()),
                ctx.byte(start_char + net_match.end()),
                hard=True,
            )

    # (c) workflow_run trigger (+ write permission: hard; alone: gray)
    for name, start_char, end_char in facts.triggers:
        if name.lower() != "workflow_run":
            continue
        ctx.add(
            "WRM-005",
            ctx.byte(start_char),
            ctx.byte(end_char),
            hard=bool(has_write),
        )
        break

    # WRM-007: secret-scanning / bulk-clone jobs are gray (dual-use).
    scan_match = _SECRET_SCAN_RE.search(text)
    if scan_match:
        ctx.add(
            "WRM-007",
            ctx.byte(scan_match.start()),
            ctx.byte(scan_match.end()),
            hard=False,
        )


# ---------------------------------------------------------------------------
# package.json / .npmrc / .yarnrc.yml (WRM-006)
# ---------------------------------------------------------------------------
_NPM_LIFECYCLE_KEYS = (
    "preinstall",
    "install",
    "postinstall",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "prepare",
)
_NPM_REMOTE_PAYLOAD_RE = re.compile(
    r"(?ix)\b(?:curl|wget|fetch)\b"
    r"| https?://"
    r"| \bnode\s+-e\b"
    r"| \beval\b"
    r"| base64\s+(?:-d|--decode)"
    r"| \|\s*(?:sh|bash|zsh)\b"
    r"| \bpython3?\s+-c\b"
    r"| \bnpx\s+-y\b"
)
_NPM_SAFE_SCRIPT_RE = re.compile(
    r"(?ix)^\s*(?:husky(?:\s+install)?"
    r"|npx\s+husky(?:\s+install)?"
    r"|lint-staged"
    r"|npx\s+lint-staged"
    r"|tsc(?:\s+-p\s+\S+)?"
    r"|npm\s+run\s+[A-Za-z0-9:._-]+"
    r"|yarn\s+(?:run\s+)?[A-Za-z0-9:._-]+"
    r"|pnpm\s+(?:run\s+)?[A-Za-z0-9:._-]+"
    r"|node\s+\.?/?[A-Za-z0-9_./-]+\.(?:js|mjs|cjs)"
    r"|exit\s+0"
    r"|true)\s*$"
)


def _scan_package_json(ctx: _Ctx) -> None:
    root = _parse_json(ctx, allow_jsonc=False)
    if root.kind != "object":
        raise core.ScanError("package.json root must be an object", path=ctx.path, code="parse_error")
    scripts = root.get("scripts")
    if scripts is None or scripts.kind != "object":
        return
    for key, _ks, _ke, node in scripts.members():
        if key not in _NPM_LIFECYCLE_KEYS:
            continue
        text = node.str_value()
        if text is None:
            continue
        if _NPM_REMOTE_PAYLOAD_RE.search(text):
            _add_node(ctx, "WRM-006", node, hard=True)
        elif not _NPM_SAFE_SCRIPT_RE.match(text):
            _add_node(ctx, "WRM-006", node, hard=False)


_NPMRC_REGISTRY_RE = re.compile(r"(?i)^(?:@[A-Za-z0-9._-]+:)?registry\s*=\s*(.*)$")
_NPMRC_TRUSTED_REGISTRY = (
    "https://registry.npmjs.org/",
    "https://registry.npmjs.org",
    "https://registry.yarnpkg.com",
    "https://registry.yarnpkg.com/",
)
_NPMRC_DANGEROUS_RE = re.compile(
    r"(?i)(?:_authToken\s*=|^_auth\s*=|strict-ssl\s*=\s*false|always-auth\s*=\s*true)"
)
_YARNRC_LINE_RE = re.compile(
    r"(?i)^\s*(npmRegistryServer|npmAuthToken|npmAuthIdent|enableStrictSsl|npmAlwaysAuth|npmScopes|unsafeHttpWhitelist)\s*:\s*(.*?)\s*$"
)


def _scan_npmrc(ctx: _Ctx) -> None:
    text = ctx.load_text()
    off = 0
    for raw_line in text.split("\n"):
        line = raw_line
        stripped = line.strip()
        if stripped and not stripped.startswith(("#", ";")):
            body = re.split(r"\s+[#;]", stripped, maxsplit=1)[0]
            reg = _NPMRC_REGISTRY_RE.match(body)
            if reg:
                target = reg.group(1).strip().strip("\"'").rstrip("/")
                if target and target not in [t.rstrip("/") for t in _NPMRC_TRUSTED_REGISTRY]:
                    ctx.add("WRM-006", ctx.byte(off + len(line) - len(line.lstrip())), ctx.byte(off + len(line)), hard=False)
            elif _NPMRC_DANGEROUS_RE.search(body):
                ctx.add("WRM-006", ctx.byte(off + len(line) - len(line.lstrip())), ctx.byte(off + len(line)), hard=False)
        off += len(raw_line) + 1


def _scan_yarnrc(ctx: _Ctx) -> None:
    text = ctx.load_text()
    off = 0
    for raw_line in text.split("\n"):
        stripped = raw_line.strip()
        if stripped and not stripped.startswith("#"):
            match = _YARNRC_LINE_RE.match(raw_line)
            if match:
                key = match.group(1).lower()
                value = _strip_yaml_comment(match.group(2)).strip().strip("\"'").lower()
                if key == "npmregistryserver":
                    if value and value.rstrip("/") not in [t.rstrip("/") for t in _NPMRC_TRUSTED_REGISTRY]:
                        base = off + len(raw_line) - len(raw_line.lstrip())
                        ctx.add("WRM-006", ctx.byte(base), ctx.byte(off + len(raw_line)), hard=False)
                elif key in ("npmauthtoken", "npmauthident"):
                    base = off + len(raw_line) - len(raw_line.lstrip())
                    ctx.add("WRM-006", ctx.byte(base), ctx.byte(off + len(raw_line)), hard=False)
                elif key == "enablestrictssl" and value == "false":
                    base = off + len(raw_line) - len(raw_line.lstrip())
                    ctx.add("WRM-006", ctx.byte(base), ctx.byte(off + len(raw_line)), hard=False)
        off += len(raw_line) + 1


# ---------------------------------------------------------------------------
# husky hooks (WRM-008)
# ---------------------------------------------------------------------------
_HUSKY_REMOTE_EXEC_RE = re.compile(
    r"(?ix)\b(?:curl|wget)\b"
    r"| base64\s+(?:-d|--decode)"
    r"| \bpython3?\s+-"
    r"| \|\s*(?:sh|bash)\b"
    r"| \bnc\b[^\n]*"
)
_HUSKY_AUTO_HOOKS = frozenset(
    {
        "post-checkout",
        "post-merge",
        "post-rewrite",
        "pre-push",
        "pre-rebase",
        "post-applypatch",
        "applypatch-msg",
        "pre-applypatch",
        "pre-merge-commit",
        "post-index-change",
    }
)


def _scan_husky(ctx: _Ctx) -> None:
    text = ctx.load_text()
    match = _HUSKY_REMOTE_EXEC_RE.search(text)
    if match is None:
        return
    hook = _split_parts(ctx.path)[-1].lower()
    # post-checkout/post-merge/pre-push style hooks run outside the commit
    # review path, so a remote fetch there is a hard combination; pre-commit
    # style hooks stay gray.
    combo = hook in _HUSKY_AUTO_HOOKS
    ctx.add("WRM-008", ctx.byte(match.start()), ctx.byte(match.end()), hard=combo)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
_HANDLERS = {
    "mcp": _scan_mcp,
    "hooks": _scan_hooks,
    "mdc": _scan_mdc,
    "tasks": _scan_tasks,
    "setup_js": _scan_setup_js,
    "workflow": _scan_workflow,
    "package_json": _scan_package_json,
    "npmrc": _scan_npmrc,
    "yarnrc": _scan_yarnrc,
    "husky": _scan_husky,
}


def scan_semantics(
    path_display: str,
    raw: bytes,
    *,
    content_hash: str,
    provenance: str,
) -> list[core.Finding]:
    """Run semantic checks for one blob; returns deterministic findings.

    Returns an empty list when the path is not a supported semantic surface.
    Raises :class:`aharness.core.ScanError` (``parse_error`` / ``json_depth`` /
    ``json_limit`` / ``rule_meta``) rather than silently skipping a supported
    surface it cannot parse.
    """
    kind = _classify(path_display)
    if kind is None:
        return []
    if not isinstance(raw, (bytes, bytearray)):
        raise core.ScanError("raw must be bytes", path=path_display, code="parse_error")
    ctx = _Ctx(path_display, bytes(raw), content_hash, provenance)
    _HANDLERS[kind](ctx)
    seen: set[tuple[str, int, int]] = set()
    findings: list[core.Finding] = []
    for finding in ctx.out:
        key = (finding.rule_id, finding.span.start, finding.span.end)
        if key in seen:
            continue
        seen.add(key)
        findings.append(finding)
    findings.sort(key=lambda f: (f.span.start, f.span.end, f.rule_id))
    return findings
