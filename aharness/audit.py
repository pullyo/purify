"""Read-only, bounded macOS audit discovery. Never follow filesystem links."""
from __future__ import annotations

import datetime
import errno
import fnmatch
import os
import pwd
import re
import stat
import time
from dataclasses import dataclass, field

from . import core
from .input import SKIP_DIR_NAMES, SKIP_FILE_SUFFIXES, normalize_display_path, read_blob

AUDIT_DIR_SKIP_NAMES = frozenset(SKIP_DIR_NAMES) | {
    "cache", "Cache", "Caches", "caches", "logs", "sessions"
}
METADATA_ONLY_GLOBS = (
    ".claude.json", ".codex/auth.json", ".claude/.credentials.json",
    ".hermes/.env", ".hermes/auth.json", ".hermes/shared/nous_auth.json",
    ".hermes/profiles/*/.env", ".hermes/profiles/*/auth.json",
)
_AGENT_ROOTS = {".claude", ".codex", ".omh", ".hermes"}
_SQLITE = re.compile(r"\.(?:db|sqlite3?)(?:-\d+)?$|-wal$|-shm$", re.I)
_DENIED = {errno.EACCES, errno.EPERM}
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_SKIP_DIRS = {name.casefold() for name in AUDIT_DIR_SKIP_NAMES} - {".vscode", ".idea"}


@dataclass
class AuditOutcome:
    entries: list[core.Entry] = field(default_factory=list)
    metadata_only: list[dict] = field(default_factory=list)
    roots: list[dict] = field(default_factory=list)
    case_aliases: list[str] = field(default_factory=list)
    broken_symlinks: list[str] = field(default_factory=list)
    dirs_visited: int = 0
    files_seen: int = 0
    skipped: int = 0
    symlinks_skipped: int = 0
    sockets_skipped: int = 0
    sqlite_skipped: int = 0
    special_skipped: int = 0
    gaps: list[str] = field(default_factory=list)
    budget_exceeded: bool = False


@dataclass
class AuditEntry(core.Entry):
    identity: tuple[int, int]


def home_dir() -> str:
    return pwd.getpwuid(os.getuid()).pw_dir


def expand_root(raw: str, *, home: str | None = None) -> str:
    if not isinstance(raw, str) or not raw or "\0" in raw:
        raise ValueError("invalid audit root")
    raw.encode("utf-8", errors="strict")
    if raw == "~" or raw.startswith("~/"):
        raw = (home if home is not None else home_dir()) + raw[1:]
    if not raw.startswith("/") or raw.startswith("//") or ".." in raw.split("/"):
        raise ValueError("audit root must be absolute and must not contain '..'")
    raw = os.path.normpath(raw)
    if raw == "/":
        raise ValueError("auditing the filesystem root is not supported")
    return raw


def _agent_scope(path: str, home: str) -> bool:
    rel = os.path.relpath(path, home)
    return rel.split(os.sep, 1)[0].casefold() in _AGENT_ROOTS


def is_metadata_only(path: str, *, home: str) -> bool:
    rel = os.path.relpath(path, home)
    if rel == "." or rel == ".." or rel.startswith("../"):
        return False
    rel = rel.casefold()
    if any(fnmatch.fnmatchcase(rel, glob) for glob in METADATA_ONLY_GLOBS):
        return True
    base = os.path.basename(rel)
    return _agent_scope(path, home) and (
        base in {"auth.json", "credentials.json", ".credentials.json", ".env"}
        or base.startswith(".env.")
    )


def plan_roots(ctx: core.Context, *, include_user_dirs: bool = False,
               home: str | None = None) -> list[tuple[str, str, int]]:
    home = home if home is not None else home_dir()
    policy = ctx.policy["audit"]
    roots = [(raw, int(ctx.policy["scan"]["max_depth"])) for raw in policy["roots"]]
    if include_user_dirs:
        roots += [(raw, int(policy["user_dirs_depth"])) for raw in policy["user_dirs"]]
    plan = []
    for raw, depth in roots:
        try:
            path = expand_root(raw, home=home)
        except ValueError as exc:
            raise core.TrustError("invalid path in audit policy", code="audit_root") from exc
        provenance = (core.Provenance.AUDIT_AGENT_HOME if _agent_scope(path, home)
                      else core.Provenance.AUDIT_PROJECT)
        plan.append((path, provenance.value, depth))
    return plan


def _open_dir(path: str) -> int:
    """Open each component relative to an open parent, rejecting symlinks."""
    fd = os.open("/", _DIR_FLAGS)
    try:
        for piece in path.split("/")[1:]:
            if not piece:
                continue
            child = os.open(piece, _DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_audit_blob(entry: AuditEntry, *, max_file_bytes: int) -> core.Blob:
    def open_candidate(path: str, flags: int) -> int:
        directory, name = os.path.split(path)
        parent = _open_dir(directory)
        try:
            fd = os.open(name, flags, dir_fd=parent)
            try:
                st = os.fstat(fd)
                if (st.st_dev, st.st_ino) != entry.identity:
                    raise core.ScanError("audit candidate changed after discovery",
                                         path=entry.display_path, code="toctou")
                return fd
            except BaseException:
                os.close(fd)
                raise
        finally:
            os.close(parent)
    return read_blob(entry, max_file_bytes=max_file_bytes, opener=open_candidate)


def _metadata(out: AuditOutcome, path: str, st: os.stat_result) -> None:
    timestamp = datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc)
    out.metadata_only.append({"path": path, "mode": f"{stat.S_IMODE(st.st_mode):04o}",
                              "size": st.st_size,
                              "mtime": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ")})


def audit_discover(ctx: core.Context, *, include_user_dirs: bool = False,
                   home: str | None = None, now=time.monotonic,
                   started: float | None = None) -> AuditOutcome:
    home = home if home is not None else home_dir()
    deadline = (now() if started is None else started) + ctx.policy["audit"]["max_seconds"]
    out = AuditOutcome()
    seen: dict[tuple[int, int], str] = {}

    def failed(exc: OSError, shown: str) -> str:
        denied = isinstance(exc, PermissionError) or exc.errno in _DENIED
        out.gaps.append(("tcc_denied:" if denied else "read_error:") + shown)
        return "TCC_DENIED" if denied else "ERROR"

    for root, provenance, max_depth in plan_roots(ctx, include_user_dirs=include_user_dirs,
                                                  home=home):
        record = {"path": root, "status": "SCANNED"}
        out.roots.append(record)
        if now() >= deadline:
            out.budget_exceeded = True
            record["status"] = "SKIPPED_POLICY"
            continue
        try:
            root_st = os.lstat(root)
        except FileNotFoundError:
            record["status"] = "NOT_FOUND"
            continue
        except OSError as exc:
            record["status"] = failed(exc, root)
            continue
        if stat.S_ISLNK(root_st.st_mode):
            out.symlinks_skipped += 1
            out.skipped += 1
            record["status"] = "SKIPPED_POLICY"
            continue
        if is_metadata_only(root, home=home):
            out.files_seen += 1
            _metadata(out, root, root_st)
            continue
        if not stat.S_ISDIR(root_st.st_mode) or os.path.basename(root).casefold() in _SKIP_DIRS:
            record["status"] = failed(OSError(errno.ENOTDIR, "invalid audit root"), root)
            continue
        pending = [(root, 0, (root_st.st_dev, root_st.st_ino))]
        entries = []
        while pending:
            if now() >= deadline:
                out.budget_exceeded = True
                break
            directory, depth, expected = pending.pop()
            label = normalize_display_path(os.path.relpath(directory, root))
            try:
                fd = _open_dir(directory)
                try:
                    st = os.fstat(fd)
                    identity = (st.st_dev, st.st_ino)
                    if identity != expected:
                        raise OSError(errno.EAGAIN, "directory changed")
                    if identity in seen:
                        previous = seen[identity]
                        if previous != directory:
                            out.case_aliases.append(directory + " == " + previous)
                        continue
                    seen[identity] = directory
                    out.dirs_visited += 1
                    children = []
                    with os.scandir(fd) as listing:
                        for child in listing:
                            if now() >= deadline:
                                out.budget_exceeded = True
                                break
                            children.append(child)
                    for child in sorted(children, key=lambda item: (normalize_display_path(item.name), item.name)):
                        if now() >= deadline:
                            out.budget_exceeded = True
                            break
                        path = os.path.join(directory, child.name)
                        display = normalize_display_path(os.path.relpath(path, root))
                        if depth + 1 > max_depth:
                            out.skipped += 1
                            continue
                        try:
                            st = child.stat(follow_symlinks=False)
                        except OSError as exc:
                            failed(exc, display)
                            continue
                        mode = st.st_mode
                        if is_metadata_only(path, home=home):
                            out.files_seen += 1
                            _metadata(out, path, st)
                        elif stat.S_ISLNK(mode):
                            out.symlinks_skipped += 1
                            out.skipped += 1
                            # Metadata only; never open or inventory a link target.
                            try:
                                os.stat(child.name, dir_fd=fd)
                            except OSError as exc:
                                if exc.errno in {errno.ENOENT, errno.ELOOP, errno.ENOTDIR}:
                                    out.broken_symlinks.append(display)
                                    out.gaps.append("broken_symlink:" + display)
                                else:
                                    failed(exc, display)
                        elif stat.S_ISDIR(mode):
                            if child.name.casefold() in _SKIP_DIRS:
                                out.skipped += 1
                            else:
                                pending.append((path, depth + 1, (st.st_dev, st.st_ino)))
                        else:
                            out.files_seen += 1
                            if stat.S_ISSOCK(mode):
                                out.sockets_skipped += 1
                            elif not stat.S_ISREG(mode):
                                out.special_skipped += 1
                            elif _SQLITE.search(child.name):
                                out.sqlite_skipped += 1
                            elif os.path.splitext(child.name.lower())[1] not in SKIP_FILE_SUFFIXES:
                                entries.append(AuditEntry(path, display, provenance, root,
                                                          (st.st_dev, st.st_ino)))
                                continue
                            out.skipped += 1
                finally:
                    os.close(fd)
            except OSError as exc:
                status = failed(exc, root if depth == 0 else label)
                if depth == 0:
                    record["status"] = status
        out.entries.extend(sorted(entries, key=lambda entry: (entry.display_path, entry.path)))
    return out
