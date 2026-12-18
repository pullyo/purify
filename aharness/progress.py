"""Animated activity indicator for human-facing terminal scans, separate from reports."""
from __future__ import annotations

import os
from contextlib import contextmanager
from threading import Event, Thread
from itertools import cycle


@contextmanager
def spinner(stream, label: str, *, enabled: bool, interval: float = 0.12):
    if not enabled:
        yield
        return

    stop = Event()
    glyphs = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    try:
        glyphs.encode(getattr(stream, "encoding", None) or "ascii")
    except (UnicodeError, LookupError):
        glyphs = "|/-" + chr(92)
    frames = cycle(glyphs)
    previous_width = 0

    def refresh(message: str) -> None:
        nonlocal previous_width
        try:
            width = max(1, os.get_terminal_size(stream.fileno()).columns - 1)
        except (OSError, AttributeError, ValueError):
            width = 79
        message = message[:width]
        try:
            stream.write("\r" + message.ljust(min(width, previous_width)) + "\r")
            stream.flush()
            previous_width = len(message)
        except (OSError, ValueError):
            pass

    def tick() -> None:
        while not stop.wait(interval):
            refresh(f"{next(frames)} {label}...")

    refresh(f"{next(frames)} {label}...")
    worker = Thread(target=tick, name="purify-progress", daemon=True)
    try:
        worker.start()
        yield
    finally:
        stop.set()
        if worker.ident is not None:
            worker.join()
        refresh("")
