#
# VULNEX -Universal Security Visualization Library-
#
# File: test_e2e_fixtures.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""The browser end-to-end fixtures match what the library and API produce now [IV7.14]."""

import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")


def test_e2e_fixtures_are_current():
    script = Path(__file__).resolve().parent.parent / "scripts" / "make_e2e_fixtures.py"
    result = subprocess.run([sys.executable, str(script), "--check"], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr[-2000:]
