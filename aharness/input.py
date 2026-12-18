"""Safe filesystem discovery, bounded reads and untrusted-text escaping.

Standard library only. This module never follows symlinks, never opens
non-regular files, never recurses (an explicit stack is used), and never
writes to disk.
"""
from __future__ import annotations

import errno
import os
import re
import stat
import unicodedata
from dataclasses import dataclass, field

from . import core


def _invalid_path_error(message: str, *, path: str) -> core.ScanError:
    """A path string the OS rejected (embedded NUL, lone surrogate, ...)."""
    return core.ScanError(message, path=path, code="invalid_path")

# ---------------------------------------------------------------- constants
SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        "venv",
        ".venv",
        "site-packages",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "installs",
        "packages",
        "prefix",
        "vendor",
    }
)

SKIP_FILE_SUFFIXES: frozenset[str] = frozenset(
    {
        ".pyc",
        ".pyo",
        ".so",
        ".dylib",
        ".dll",
        ".o",
        ".a",
        ".class",
        ".jar",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".pdf",
        ".zip",
        ".gz",
        ".bz2",
        ".xz",
        ".tar",
        ".7z",
        ".mp3",
        ".mp4",
        ".mov",
        ".wav",
        ".sqlite",
        ".sqlite3",
        ".db",
        ".db-wal",
        ".db-shm",
        ".sock",
        ".clip",
    }
)

_READ_CHUNK = 65536


@dataclass
class Discovery:
    """Result of a safe directory walk."""

    entries: list[core.Entry] = field(default_factory=list)
    dirs_visited: int = 0
    files_seen: int = 0
    skipped: int = 0
    symlinks_skipped: int = 0
    special_skipped: int = 0
    case_aliases: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- helpers
def normalize_display_path(path: str) -> str:
    """NFC-normalize a display path (never raises on surrogate-escaped names)."""
    return unicodedata.normalize("NFC", path)


def _is_skipped_file_name(name: str) -> bool:
    lower = name.lower()
    suffix = os.path.splitext(lower)[1]
    if suffix in SKIP_FILE_SUFFIXES:
        return True
    # SQLite WAL/SHM sidecar files for arbitrary sqlite/db base names.
    if lower.endswith("-wal") or lower.endswith("-shm"):
        stem = lower[:-4]
        if stem.endswith((".db", ".sqlite", ".sqlite3")):
            return True
    return False


def _broken_symlink(path: str) -> bool:
    """True only when following the link fails with a 'broken' errno."""
    try:
        os.stat(path)
    except OSError as exc:
        return exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP)
    return False


def _scan_error(message: str, *, path: str, code: str) -> core.ScanError:
    return core.ScanError(message, path=path, code=code)


def discover(root: str, *, provenance: str, max_depth: int = 12) -> Discovery:
    """Walk *root* safely and deterministically.

    * Symlinks are never followed (files and directories alike).
    * FIFOs/sockets/devices are counted and never opened.
    * Recursion is avoided via an explicit stack.
    * Directory inodes are deduplicated; differing spellings become
      ``case_aliases``.
    * Unreadable directories raise :class:`core.ScanError` (never silent).
    """
    root_str = os.fsdecode(root)
    try:
        root_abs = os.path.abspath(root_str)
    except ValueError as exc:
        raise _invalid_path_error(
            f"invalid scan path: {exc}", path=root_str
        )
    result = Discovery()

    try:
        root_st = os.lstat(root_abs)
    except FileNotFoundError:
        raise _scan_error(
            f"scan root does not exist: {root_str}", path=root_str, code="missing"
        )
    except ValueError as exc:
        raise _invalid_path_error(
            f"invalid scan path: {exc}", path=root_str
        )
    except OSError as exc:
        raise _scan_error(
            f"cannot stat scan root: {root_str}: {exc.strerror or exc}",
            path=root_str,
            code="unreadable_dir",
        )

    mode = root_st.st_mode

    # ---- symlink root: never follow
    if stat.S_ISLNK(mode):
        result.symlinks_skipped += 1
        root_display = normalize_display_path(os.path.basename(root_abs) or root_abs)
        if _broken_symlink(root_abs):
            result.gaps.append(f"broken_symlink:{root_display}")
        return result

    # ---- single-file root
    if stat.S_ISREG(mode):
        result.files_seen += 1
        display = normalize_display_path(os.path.basename(root_abs) or root_abs)
        result.entries.append(
            core.Entry(
                path=root_abs,
                display_path=display,
                provenance=provenance,
                root=root_str,
            )
        )
        result.entries.sort(key=lambda entry: entry.display_path)
        return result

    # ---- non-regular root (FIFO, socket, device, ...)
    if not stat.S_ISDIR(mode):
        result.special_skipped += 1
        return result

    # ---- directory root
    seen_dirs: dict[tuple[int, int], str] = {(root_st.st_dev, root_st.st_ino): "."}
    stack: list[tuple[str, str, int]] = [(root_abs, "", 0)]  # (abs, rel_display, depth)

    while stack:
        dir_path, rel_dir, depth = stack.pop()
        dir_display = rel_dir or "."
        try:
            with os.scandir(dir_path) as iterator:
                raw_entries = list(iterator)
        except ValueError as exc:
            raise _invalid_path_error(
                f"invalid directory path: {dir_display}: {exc}",
                path=normalize_display_path(dir_display),
            )
        except OSError as exc:
            raise _scan_error(
                f"cannot read directory: {dir_display}: {exc.strerror or exc}",
                path=normalize_display_path(dir_display),
                code="unreadable_dir",
            )
        result.dirs_visited += 1

        # Deterministic traversal independent of filesystem order.
        try:
            raw_entries.sort(key=lambda de: de.name)
        except TypeError:
            raw_entries.sort(key=lambda de: str(de.name))

        child_dirs: list[tuple[str, str, int]] = []
        for de in raw_entries:
            name = de.name
            full_path = os.path.join(dir_path, name)
            rel_item = f"{rel_dir}/{name}" if rel_dir else name
            display = normalize_display_path(rel_item)
            item_depth = depth + 1

            try:
                is_link = de.is_symlink()
            except OSError as exc:
                raise _scan_error(
                    f"cannot inspect entry: {display}: {exc.strerror or exc}",
                    path=display,
                    code="unreadable_dir",
                )
            if is_link:
                result.symlinks_skipped += 1
                if _broken_symlink(full_path):
                    result.gaps.append(f"broken_symlink:{display}")
                continue

            try:
                st = de.stat(follow_symlinks=False)
            except OSError as exc:
                raise _scan_error(
                    f"cannot stat entry: {display}: {exc.strerror or exc}",
                    path=display,
                    code="unreadable_dir",
                )

            st_mode = st.st_mode
            if stat.S_ISDIR(st_mode):
                if name in SKIP_DIR_NAMES:
                    result.skipped += 1
                    continue
                if item_depth > max_depth:
                    result.skipped += 1
                    continue
                key = (st.st_dev, st.st_ino)
                if key in seen_dirs:
                    result.skipped += 1
                    existing = seen_dirs[key]
                    if display != existing:
                        result.case_aliases.append(f"{display} == {existing}")
                    continue
                seen_dirs[key] = display
                child_dirs.append((full_path, rel_item, item_depth))
            elif stat.S_ISREG(st_mode):
                result.files_seen += 1
                if item_depth > max_depth:
                    result.skipped += 1
                    continue
                if _is_skipped_file_name(name):
                    result.skipped += 1
                    continue
                result.entries.append(
                    core.Entry(
                        path=full_path,
                        display_path=display,
                        provenance=provenance,
                        root=root_str,
                    )
                )
            else:
                # FIFO, socket, device, etc. Never opened.
                result.special_skipped += 1

        # Reverse so LIFO pop visits child directories in sorted order.
        for item in reversed(child_dirs):
            stack.append(item)

    result.entries.sort(key=lambda entry: entry.display_path)
    result.case_aliases.sort()
    result.gaps.sort()
    return result


# ---------------------------------------------------------------- reading
def read_blob(entry: core.Entry, *, max_file_bytes: int = 5242880, opener=None) -> core.Blob:
    """Open, validate and read one regular file without following symlinks."""
    display = entry.display_path
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    try:
        fd = (os.open if opener is None else opener)(entry.path, flags)
    except ValueError as exc:
        # Embedded NUL / lone surrogate in the path: a scan error, never a crash.
        raise _invalid_path_error(
            f"invalid file path: {display}: {exc}", path=display
        )
    except OSError as exc:
        err = exc.errno
        if err == errno.ELOOP:
            raise _scan_error(
                f"refusing to follow symlink: {display}", path=display, code="symlink"
            )
        if err == errno.ENOENT:
            raise _scan_error(
                f"file disappeared: {display}", path=display, code="missing"
            )
        if err in (errno.EACCES, errno.EPERM):
            raise _scan_error(
                f"permission denied: {display}", path=display, code="unreadable"
            )
        raise _scan_error(
            f"cannot open file: {display}: {exc.strerror or exc}",
            path=display,
            code="unreadable",
        )

    try:
        try:
            st1 = os.fstat(fd)
        except OSError as exc:
            raise _scan_error(
                f"cannot stat file: {display}: {exc.strerror or exc}",
                path=display,
                code="unreadable",
            )
        if not stat.S_ISREG(st1.st_mode):
            raise _scan_error(
                f"not a regular file: {display}", path=display, code="not_regular"
            )
        if st1.st_size > max_file_bytes:
            raise _scan_error(
                f"file too large: {display} ({st1.st_size} > {max_file_bytes})",
                path=display,
                code="too_large",
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = max_file_bytes + 1 - total
            if remaining <= 0:
                break
            try:
                chunk = os.read(fd, min(_READ_CHUNK, remaining))
            except OSError as exc:
                raise _scan_error(
                    f"cannot read file: {display}: {exc.strerror or exc}",
                    path=display,
                    code="unreadable",
                )
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_file_bytes:
                raise _scan_error(
                    f"file grew beyond limit: {display} (> {max_file_bytes})",
                    path=display,
                    code="too_large",
                )

        try:
            st2 = os.fstat(fd)
        except OSError as exc:
            raise _scan_error(
                f"cannot re-stat file: {display}: {exc.strerror or exc}",
                path=display,
                code="unreadable",
            )

        before = (st1.st_dev, st1.st_ino, st1.st_size, st1.st_mtime_ns)
        after = (st2.st_dev, st2.st_ino, st2.st_size, st2.st_mtime_ns)
        if before != after:
            raise _scan_error(
                f"file changed while reading: {display}", path=display, code="toctou"
            )
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    raw = b"".join(chunks)
    return core.Blob(
        path=entry.path,
        display_path=entry.display_path,
        raw=raw,
        content_hash=core.sha256_bytes(raw),
        line_starts=build_line_index(raw),
        provenance=entry.provenance,
    )


def build_line_index(raw: bytes) -> list[int]:
    """Byte offsets of line starts; no trailing sentinel for a final newline."""
    starts = [0]
    length = len(raw)
    pos = 0
    while True:
        idx = raw.find(b"\n", pos)
        if idx == -1:
            break
        nxt = idx + 1
        if nxt < length:
            starts.append(nxt)
        pos = nxt
        if pos >= length:
            break
    return starts


# ---------------------------------------------------------------- redaction
_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_REDACTORS: tuple[re.Pattern[str], ...] = (
    _PEM_PRIVATE_KEY_RE,
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
)

_REDACTED = "<REDACTED>"
_HIDDEN_CATEGORIES = frozenset({"Cf", "Cc", "Cs", "Co", "Cn"})
_LINE_SEPARATORS = frozenset({"\u2028", "\u2029"})


def redact_secrets(text: str) -> tuple[str, int]:
    """Replace known secret-shaped tokens with ``<REDACTED>``."""
    count = 0
    for pattern in _REDACTORS:
        text, n = pattern.subn(_REDACTED, text)
        count += n
    return text, count


def escape_untrusted(text: str, *, limit: int = core.MAX_EVIDENCE_CHARS) -> dict:
    """Redact secrets, neutralize control/hidden characters, and truncate.

    ``limit`` must be a real ``int`` (not ``bool``) in 1..4096; anything else
    raises ``ValueError``.  Truncation never splits a ``{U+XXXX}`` token: the
    output is cut at the last whole token boundary that fits, so the result is
    always <= ``limit`` characters and every ``{`` starts a complete token.
    """
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an int (not bool) in 1..4096")
    if not (1 <= limit <= 4096):
        raise ValueError("limit must be in 1..4096")

    redacted, redactions = redact_secrets(text)
    pieces: list[str] = []
    for ch in redacted:
        if ch in _LINE_SEPARATORS or unicodedata.category(ch) in _HIDDEN_CATEGORIES:
            pieces.append("{U+%04X}" % ord(ch))
        else:
            pieces.append(ch)

    out: list[str] = []
    used = 0
    truncated = False
    for piece in pieces:
        if used + len(piece) > limit:
            truncated = True
            break
        out.append(piece)
        used += len(piece)
    escaped = "".join(out)

    return {"escaped": escaped, "truncated": truncated, "redactions": redactions}
