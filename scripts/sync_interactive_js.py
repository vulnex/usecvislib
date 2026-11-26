#
# VULNEX -Universal Security Visualization Library-
#
# File: sync_interactive_js.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Copy the interaction core into the frontend [IV1.3].

The canonical files live in ``src/usecvislib/svgengine/static/`` (package
data, used by the interactive HTML export). The frontend's Docker build
only sees ``frontend/``, so it gets a copy in ``frontend/src/interactive/``.
``tests/test_packaging.py`` fails while the copies differ.

    python scripts/sync_interactive_js.py           # copy
    python scripts/sync_interactive_js.py --check   # exit 1 if out of date
"""

import shutil
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SOURCE = REPO / "src" / "usecvislib" / "svgengine" / "static"
TARGET = REPO / "frontend" / "src" / "interactive"
FILES = ("usv_interactive.js", "usv_interactive.css", "usv_page.js")


def stale() -> list[str]:
    """Files whose frontend copy is missing or differs from the canonical one."""
    return [
        name
        for name in FILES
        if not (TARGET / name).exists() or (TARGET / name).read_bytes() != (SOURCE / name).read_bytes()
    ]


def main(argv: list[str]) -> int:
    if "--check" in argv:
        out = stale()
        for name in out:
            print(f"out of date: frontend/src/interactive/{name} (run scripts/sync_interactive_js.py)")
        return 1 if out else 0
    TARGET.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copyfile(SOURCE / name, TARGET / name)
        print(f"copied {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
