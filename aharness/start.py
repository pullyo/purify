"""Interactive, single-target launcher for the Purify terminal entry point."""
from __future__ import annotations

import os
import shlex
import stat
import sys

from aharness import banner, cli, trust


def _file_or_directory(path: str) -> bool:
    try:
        mode = os.lstat(os.path.abspath(path)).st_mode
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(mode) or stat.S_ISDIR(mode)


def _expand_home(path: str) -> str:
    return os.path.expanduser(path) if path == "~" or path.startswith("~/") else path


def parse_target(line: str) -> str | None:
    """Accept a literal path or one shell-quoted path, without shell execution."""
    line = line.strip()
    if not line or any(ord(char) < 32 or ord(char) == 127 for char in line):
        return None
    path = _expand_home(line)
    if _file_or_directory(path):
        return path
    try:
        parts = shlex.split(line, comments=False)
    except ValueError:
        return None
    if len(parts) == 1:
        path = _expand_home(parts[0])
        if path and _file_or_directory(path):
            return path
    return None


def _prepare_settings() -> bool:
    root = trust.default_trust_root()
    try:
        root.lstat()
    except FileNotFoundError:
        answer = input("Create the private local settings folder (~/.audit-harness) and scan? [y/N] ")
        if answer.strip().lower() not in {"y", "yes"}:
            return False
        try:
            root.mkdir(mode=0o700)
        except FileExistsError:
            pass  # The scanner still verifies owner, mode, and symlink status.
    return True


def choose_and_scan(*, assist: bool = False, assist_local: bool = False) -> int:
    banner.main()
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        return 0
    print("\nDrag one file or folder from Finder, or type its path.")
    try:
        while True:
            line = input("Path (Enter to exit): ")
            if not line.strip():
                return 0
            target = parse_target(line)
            if target is not None:
                break
            print("Enter the path to one existing file or folder and try again.")
        if not _prepare_settings():
            return 0
        # Do not let the path be interpreted as a command-line option.
        mode = ["--assist"] if assist else (["--assist-local"] if assist_local else [])
        return cli.main(["scan", *mode, "--", target], prog="purify")
    except (EOFError, KeyboardInterrupt):
        print()
        return 0
    except OSError:
        print("Purify could not access or create the local settings folder.", file=sys.stderr)
        return 3
