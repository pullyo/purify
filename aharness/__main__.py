"""Module entry point: ``python3 -m aharness ...``."""
from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
