#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_api_trend.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.1
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the Trend Chart API router.

Covers: POST /visualize/trend, /analyze/trend, /validate/trend, and the
trend presets in /styles.
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
os.environ["USECVISLIB_AUTH_ENABLED"] = "false"

from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)

TEMPLATE = Path(__file__).resolve().parent.parent / "templates" / "trends" / "engagement_metrics.toml"

SMALL = b"""
[trend]
name = "Two metrics"

[[series]]
name = "Hosts"
unit = "hosts"
points = [{t = "2026-10-01T09:00:00Z", value = 10}, {t = "2026-10-02T09:00:00Z", value = 15}]

[[rows]]
t = "2026-10-01T09:00:00Z"
metric = "Exploitable paths"
value = 3

[[rows]]
t = "2026-10-02T09:00:00Z"
metric = "Exploitable paths"
value = 1
"""


def _file(data=SMALL, name="trend.toml"):
    return {"file": (name, data, "application/octet-stream")}


@pytest.mark.parametrize(
    "fmt,media,magic",
    [("png", "image/png", b"\x89PNG"), ("svg", "image/svg+xml", b"<"), ("pdf", "application/pdf", b"%PDF")],
)
def test_visualize_formats(fmt, media, magic):
    response = client.post("/visualize/trend", params={"format": fmt}, files=_file(TEMPLATE.read_bytes()))
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith(media)
    assert response.content.lstrip()[: len(magic)] == magic


@pytest.mark.parametrize("style", ["tr_default", "tr_dark", "tr_corporate"])
def test_visualize_styles(style):
    response = client.post("/visualize/trend", params={"format": "svg", "style": style}, files=_file())
    assert response.status_code == 200, response.text


def test_visualize_rejects_other_formats_and_styles():
    assert client.post("/visualize/trend", params={"format": "dot"}, files=_file()).status_code == 422
    assert client.post("/visualize/trend", params={"style": "sv_default"}, files=_file()).status_code == 422


def test_analyze():
    response = client.post("/analyze/trend", files=_file())
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["name"] == "Two metrics"
    assert data["total_series"] == 2 and data["total_points"] == 4
    assert data["start_time"].startswith("2026-10-01") and data["end_time"].startswith("2026-10-02")
    hosts = data["series"]["Hosts"]
    assert (hosts["first"], hosts["last"], hosts["change"], hosts["unit"]) == (10, 15, 5, "hosts")
    assert data["series"]["Exploitable paths"]["change"] == -2


def test_validate():
    assert client.post("/validate/trend", files=_file()).json() == {"valid": True, "errors": []}
    empty = client.post("/validate/trend", files=_file(b'[trend]\nname = "x"\n')).json()
    assert empty["valid"] is False and "No series defined" in empty["errors"]


def test_bad_input_is_a_client_error():
    response = client.post("/analyze/trend", files=_file(b"series = 3\n"))  # series must be a list
    assert response.status_code == 400
    assert client.post("/validate/trend", files=_file(b"x", name="trend.exe")).status_code == 400


def test_styles_list_the_trend_presets():
    styles = client.get("/styles").json()["trend"]
    assert styles[0] == "tr_default" and {"tr_dark", "tr_print", "tr_corporate"} <= set(styles)
