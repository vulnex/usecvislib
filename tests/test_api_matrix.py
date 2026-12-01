#
# VULNEX -Universal Security Visualization Library-
#
# File: test_api_matrix.py
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

"""Tests for the Incident Timeline API router.

Covers: POST /visualize/timeline, /analyze/timeline, /validate/timeline.
"""

import io
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
os.environ["USECVISLIB_AUTH_ENABLED"] = "false"

from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)

TEMPLATES = Path(__file__).parent.parent / "templates" / "matrices"
TEMPLATE = TEMPLATES / "control_coverage.toml"


def _upload(content=None, filename="matrix.toml"):
    return ("file", (filename, io.BytesIO(content or TEMPLATE.read_bytes()), "application/octet-stream"))


class TestMatrixApi:
    def test_visualize_svg_png_html(self):
        r = client.post("/visualize/matrix?format=svg", files=[_upload()])
        assert r.status_code == 200 and b"usv-cell" in r.content
        r = client.post("/visualize/matrix?format=png&style=sv_dark", files=[_upload()])
        assert r.status_code == 200 and r.content[:8] == b"\x89PNG\r\n\x1a\n"
        r = client.post("/visualize/matrix?format=html&report=true", files=[_upload()])
        assert r.status_code == 200 and b"Cells missing" in r.content

    def test_dot_is_refused(self):
        assert client.post("/visualize/matrix?format=dot", files=[_upload()]).status_code in (400, 422)

    def test_analyze(self):
        body = client.post("/analyze/matrix", files=[_upload()]).json()
        assert (body["rows"], body["columns"], body["worst_state"]) == (4, 6, "missing")
        assert body["weakest_columns"][0] == {"column": "patching", "count": 2}

    def test_validate(self):
        assert client.post("/validate/matrix", files=[_upload()]).json() == {"valid": True, "errors": []}
        bad = b'[matrix]\nname = "x"\n[[rows]]\nid = "a"\n[rows.cells]\nc = "sideways"\n'
        body = client.post("/validate/matrix", files=[_upload(bad)]).json()
        assert body["valid"] is False and "unknown state 'sideways'" in body["errors"][0]

    def test_interactive(self):
        body = client.post("/interactive/matrix?style=sv_print", files=[_upload()]).json()
        assert body["model"]["module"] == "matrix" and "erp__mfa" in body["model"]["nodes"]
        assert body["model"]["views"]["worst_state"] == "missing"

    def test_styles_listing_and_detection(self):
        assert client.get("/styles").json()["matrix"] == [
            "sv_default",
            "sv_dark",
            "sv_print",
            "sv_corporate",
            "sv_minimal",
        ]

    def test_bad_input_is_400(self):
        assert client.post("/visualize/matrix?format=svg", files=[_upload(b'rows = "nope"\n')]).status_code == 400
