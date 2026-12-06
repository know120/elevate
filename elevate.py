#!/usr/bin/env python3
"""Cross-platform direct runner for Elevate without requiring package installation."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from elevate.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
