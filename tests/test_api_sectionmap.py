#
# VULNEX -Universal Security Visualization Library-
#
# File: test_api_sectionmap.py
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

TEMPLATE = Path(__file__).parent.parent / "templates" / "section-maps" / "upx_packed_elf.toml"


def _upload(content=None, filename="sections.toml"):
    return ("file", (filename, io.BytesIO(content or TEMPLATE.read_bytes()), "application/octet-stream"))


class TestSectionMapApi:
    def test_visualize_svg_and_png(self):
        r = client.post("/visualize/section-map?format=svg", files=[_upload()])
        assert r.status_code == 200 and r.headers["content-type"].startswith("image/svg")
        assert b"usv-region" in r.content and b"PACKED (signature)" in r.content
        r = client.post("/visualize/section-map?format=png&style=sv_dark", files=[_upload()])
        assert r.status_code == 200 and r.content[:8] == b"\x89PNG\r\n\x1a\n"

    def test_visualize_html(self):
        r = client.post("/visualize/section-map?format=html", files=[_upload()])
        assert r.status_code == 200 and b"Content-Security-Policy" in r.content

    def test_dot_is_refused(self):
        r = client.post("/visualize/section-map?format=dot", files=[_upload()])
        assert r.status_code in (400, 422)

    def test_analyze(self):
        r = client.post("/analyze/section-map", files=[_upload()])
        assert r.status_code == 200
        body = r.json()
        assert body["regions"] == 5 and body["top_band_regions"] == ["LOAD[1]", "UPX1"]
        assert body["max_entropy"] == {"region": "UPX1", "entropy": 7.96}

    def test_validate(self):
        r = client.post("/validate/section-map", files=[_upload()])
        assert r.json() == {"valid": True, "errors": []}
        bad = b'[sections]\ntitle = "x"\nbands = [[8.0, "a", "#000"], [5.0, "b", "#111"]]\n[[regions]]\nname = "a"\nentropy = 9\n'
        body = client.post("/validate/section-map", files=[_upload(bad)]).json()
        assert body["valid"] is False and len(body["errors"]) == 2

    def test_interactive(self):
        r = client.post("/interactive/section-map?style=sv_print", files=[_upload()])
        assert r.status_code == 200
        body = r.json()
        assert body["model"]["module"] == "sectionmap" and "UPX1" in body["model"]["nodes"]
        assert 'data-usv-theme="sv_print"' in body["svg"]

    def test_bad_input_is_400(self):
        r = client.post("/visualize/section-map?format=svg", files=[_upload(b'regions = "nope"\n')])
        assert r.status_code == 400
