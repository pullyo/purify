"""Text-only landing screen; independent from scan output."""
from __future__ import annotations

import os
import shutil
import sys
import textwrap

_RESET = "\x1b[0m"
_TITLE = "PURIFY"
_TAG = "Read-only security scanner"
_WORDMARK = (
    ("11110","10001","10001","11110","10000","10000","10000"),
    ("10001","10001","10001","10001","10001","10001","01110"),
    ("11110","10001","10001","11110","10100","10010","10001"),
    ("11111","00100","00100","00100","00100","00100","11111"),
    ("11111","10000","10000","11110","10000","10000","10000"),
    ("10001","10001","01010","00100","00100","00100","00100"),
)
_PALETTE = (117, 123, 122, 157, 158, 229)


def _wordmark(color: bool, scale: int) -> list[str]:
    result = []
    for row in range(7):
        parts = []
        for glyph, tint in zip(_WORDMARK, _PALETTE):
            block = "".join("█" * scale if c == "1" else " " * scale for c in glyph[row])
            parts.append(f"\x1b[38;5;{tint}m{block}{_RESET}" if color else block)
        result.append(" ".join(parts))
    return result


def render(*, columns: int, lines: int, color: bool, interactive: bool) -> str:
    footer = "./purify --help"
    if not interactive or columns < 36 or lines < 14:
        return f"{_TITLE}\n{footer}\n"
    accent = "\x1b[38;5;123m" if color else ""
    strong = "\x1b[1;97m" if color else ""
    muted = "\x1b[38;5;250m" if color else ""
    rule_color = "\x1b[38;5;60m" if color else ""
    reset = _RESET if color else ""
    rows = _wordmark(color, 2 if columns >= 72 else 1)
    rows += [
        "",
        f"{strong}{_TITLE}{reset}" +
        (f"   {muted}{_TAG}{reset}" if columns >= 46 else ""),
    ]
    if columns < 46:
        rows.append(f"{muted}{_TAG}{reset}")
    if lines < 21:
        rows += [f"{accent}Ready{reset}  No scan started.",
                 f"{muted}Help{reset}  {footer}"]
        return "\n".join(rows) + "\n"

    line_width = min(columns - 1, 78)
    rule = f"{rule_color}{'─' * line_width}{reset}"
    rows += [
        f"{accent}Ready{reset}   {muted}No scan started.{reset}",
        *([""] if columns >= 46 else []),
        rule,
        f"{strong}COMMANDS{reset}",
    ]
    for label, command, description in (
        ("SCAN", "./purify scan <folder>", "Scan a specific folder"),
        ("AUDIT", "./purify audit --help", "Show options for a wider audit"),
    ):
        prefix = f"  {accent}{label:<7}{reset}{command}"
        if columns >= 37 + len(description):
            rows.append(prefix + " " * (28 - len(command)) + f"{muted}{description}{reset}")
        else:
            rows.append(prefix)
            rows.extend(f"         {muted}{line}{reset}"
                        for line in textwrap.wrap(description, columns - 9))
    rows += [rule, f"{muted}Help{reset}   {footer}"]
    return "\n".join(rows) + "\n"


def main() -> int:
    columns, lines = shutil.get_terminal_size(fallback=(80, 24))
    interactive = sys.stdout.isatty()
    color = interactive and os.getenv("TERM") != "dumb" and "NO_COLOR" not in os.environ
    sys.stdout.write(render(columns=columns, lines=lines, color=color, interactive=interactive))
    return 0
