#
# VULNEX -Universal Security Visualization Library-
#
# File: check_wheel.py
# Author: Simon Roses Femerling
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Check an installed usecvislib (from a wheel, not the source tree).

0.6.0's wheel lacked the shape gallery, so pip installs could not draw
custom diagrams although every test passed against the source tree. CI
builds the wheel, installs it in a clean virtualenv and runs this script
with that virtualenv's Python, from outside the repository:

    python scripts/check_wheel.py <repository root>

It checks that the installed package is not the source tree, has the
project's version, ships every data file the source tree has, and can
render an interactive HTML page (which reads the packaged static files).
"""

import subprocess
import sys
import tempfile
from importlib import metadata
from pathlib import Path


def main(repo: Path) -> int:
    import usecvislib

    installed = Path(usecvislib.__file__).resolve().parent
    source = (repo / "src" / "usecvislib").resolve()
    problems = []

    if installed == source:
        problems.append(f"usecvislib is imported from the source tree ({installed}), not from the wheel")

    from usecvislib.utils import tomllib

    version = tomllib.loads((repo / "pyproject.toml").read_text(encoding="utf-8"))["project"]["version"]
    for name, value in (("__version__", usecvislib.__version__), ("metadata", metadata.version("usecvislib"))):
        if value != version:
            problems.append(f"{name} is {value}, pyproject.toml says {version}")

    # Every non-Python file of the source package is in the installed one
    data = sorted(
        p.relative_to(source).as_posix()
        for p in source.rglob("*")
        if p.is_file() and p.suffix not in (".py", ".pyc") and "__pycache__" not in p.parts
    )
    missing = [f for f in data if not (installed / f).is_file()]
    if missing:
        problems.append(f"not in the wheel: {', '.join(missing)}")

    # The shape gallery and an interactive page, from the installed package
    from usecvislib.attacktrees import AttackTrees
    from usecvislib.shapes import ShapeRegistry

    registry = ShapeRegistry()
    registry.load_builtin_shapes()
    if not registry.list_shapes():
        problems.append("the shape gallery is empty")

    with tempfile.TemporaryDirectory() as tmp:
        config = repo / "templates" / "attack-trees" / "insider_threat.tml"
        AttackTrees(str(config), str(Path(tmp) / "tree"), format="html", render_engine="svg").BuildAttackTree()
        page = (Path(tmp) / "tree.html").read_text(encoding="utf-8")
        if 'id="usv-model"' not in page or "Content-Security-Policy" not in page:
            problems.append("the interactive HTML page is incomplete")

    # The installed console script, next to this Python (not another usecvis on PATH)
    cli = subprocess.run([str(Path(sys.executable).parent / "usecvis"), "-h"], capture_output=True, text=True)
    if "Visualization mode" not in cli.stdout + cli.stderr:
        problems.append("the usecvis command did not print its help")

    for problem in problems:
        print(f"FAIL {problem}")
    if not problems:
        print(f"OK usecvislib {version} from {installed}: {len(data)} data files, gallery, HTML page, CLI")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python scripts/check_wheel.py <repository root>")
    sys.exit(main(Path(sys.argv[1]).resolve()))
