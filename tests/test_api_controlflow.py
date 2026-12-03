#
# VULNEX -Universal Security Visualization Library-
#
# File: test_api_controlflow.py
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

"""Tests for the Control Flow Graph API router.

Covers: POST /visualize|analyze|validate|interactive/control-flow, /control-flow/paths,
/control-flow/import, and the control flow options of /diff/render and /interactive/drift.
"""

import io
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
os.environ["USECVISLIB_AUTH_ENABLED"] = "false"

from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)

HAVE_DOT = shutil.which("dot") is not None
needs_dot = pytest.mark.skipif(not HAVE_DOT, reason="graphviz 'dot' not installed")

TEMPLATES = Path(__file__).parent.parent / "templates" / "control-flow"
PARSE = TEMPLATES / "parse_packet_overflow.toml"
SERVICE = TEMPLATES / "service_call_graph.toml"
FIXTURES = Path(__file__).parent / "fixtures" / "controlflow"


def _upload(path=PARSE, content=None, name="file"):
    data = content if content is not None else path.read_bytes()
    return (name, (getattr(path, "name", "cfg.toml"), io.BytesIO(data), "application/octet-stream"))


def _drift_files():
    return [
        _upload(TEMPLATES / "auth_check_v1.toml", name="old_file"),
        _upload(TEMPLATES / "auth_check_v2.toml", name="new_file"),
    ]


class TestVisualizeControlFlow:
    @needs_dot
    def test_png_svg_html(self):
        r = client.post("/visualize/control-flow?format=png", files=[_upload()])
        assert r.status_code == 200 and r.content[:8] == b"\x89PNG\r\n\x1a\n"
        r = client.post("/visualize/control-flow?format=svg&render_engine=svg&style=sv_dark", files=[_upload()])
        assert r.status_code == 200 and b"<svg" in r.content
        r = client.post("/visualize/control-flow?format=html&render_engine=svg", files=[_upload()])
        assert r.status_code == 200 and b"<html" in r.content.lower()

    @needs_dot
    def test_view_function_code_focus(self):
        params = {"format": "svg", "function": "log_empty", "code": "none"}
        r = client.post("/visualize/control-flow", params=params, files=[_upload()])
        assert r.status_code == 200
        r = client.post("/visualize/control-flow", params={"format": "svg", "focus": "sinks"}, files=[_upload()])
        assert r.status_code == 200
        params = {"format": "svg", "view": "callgraph", "group_by": "library", "render_engine": "svg"}
        r = client.post("/visualize/control-flow", params=params, files=[_upload(SERVICE)])
        assert r.status_code == 200 and b"<svg" in r.content

    def test_bad_options_are_rejected(self):
        assert client.post("/visualize/control-flow?view=flat", files=[_upload()]).status_code == 422
        assert client.post("/visualize/control-flow?code=most", files=[_upload()]).status_code == 422
        assert client.post("/visualize/control-flow?radius=-1", files=[_upload()]).status_code == 422
        r = client.post("/visualize/control-flow?format=svg&function=nope", files=[_upload()])
        assert r.status_code == 400 and "nope" in r.json()["detail"]

    def test_bad_input_is_400(self):
        r = client.post("/visualize/control-flow?format=svg", files=[_upload(content=b'functions = "nope"\n')])
        assert r.status_code == 400


class TestAnalyzeValidate:
    def test_analyze(self):
        body = client.post("/analyze/control-flow", files=[_upload()]).json()
        assert body["entry"] == "parse_packet"
        assert [(h["function"], h["api"]) for h in body["sinks"]] == [
            ("parse_packet", "memcpy"),
            ("log_empty", "fprintf"),
        ]
        assert body["exposure"]["reach_both"] == ["parse_packet"]
        assert body["paths"]["kind"] == "control-flow reachability (not data flow)"
        assert body["functions"]["parse_packet"]["blocks"] == 7

    def test_validate(self):
        assert client.post("/validate/control-flow", files=[_upload()]).json() == {"valid": True, "errors": []}


class TestPaths:
    def test_block_paths(self):
        params = {"function": "parse_packet", "source": "b0", "target": "b3"}
        body = client.post("/control-flow/paths", params=params, files=[_upload()]).json()
        assert body["paths"] == [["b0", "b1", "b2", "b3"]] and body["function"] == "parse_packet"
        assert body["truncated"] is False and "not data flow" in body["kind"]

    def test_avoid_blocks_a_path(self):
        params = {"function": "parse_packet", "source": "b0", "target": "b3", "avoid": "b2"}
        body = client.post("/control-flow/paths", params=params, files=[_upload()]).json()
        assert body["paths"] == [] and body["avoid"] == ["b2"]

    def test_function_paths(self):
        params = {"source": "main", "target": "run_hook"}
        body = client.post("/control-flow/paths", params=params, files=[_upload(SERVICE)]).json()
        assert body["paths"] == [["main", "listen_loop", "handle_request", "apply_setting", "run_hook"]]
        assert "function" not in body or body["function"] is None

    def test_unknown_block_is_400(self):
        params = {"function": "parse_packet", "source": "b0", "target": "zz"}
        r = client.post("/control-flow/paths", params=params, files=[_upload()])
        assert r.status_code == 400 and "zz" in r.json()["detail"]

    def test_bounds(self):
        params = {"source": "main", "target": "run_hook", "max_paths": 0}
        assert client.post("/control-flow/paths", params=params, files=[_upload(SERVICE)]).status_code == 422


@needs_dot
class TestInteractive:
    def test_function_view(self):
        body = client.post("/interactive/control-flow", files=[_upload()]).json()
        model = body["model"]
        assert model["module"] == "controlflow" and "<svg" in body["svg"]
        assert model["views"]["paths"]

    def test_callgraph_view(self):
        params = {"view": "callgraph", "style": "sv_dark", "details": "minimal"}
        body = client.post("/interactive/control-flow", params=params, files=[_upload(SERVICE)]).json()
        assert body["model"]["module"] == "controlflow"


class TestStylesAndDetection:
    def test_styles_listing(self):
        styles = client.get("/styles").json()["control_flow"]
        assert styles[:5] == ["cf_default", "cf_dark", "cf_print", "cf_minimal", "cf_ida"]
        assert "sv_default" in styles

    def test_export_sections(self):
        body = client.get("/export/sections?mode=control_flow").json()
        assert body["sections"] == ["cfg", "functions", "calls", "analysis"]


@needs_dot
class TestDrift:
    def test_render_drift_detects_control_flow(self):
        r = client.post("/diff/render", files=_drift_files(), params={"format": "svg", "render_engine": "svg"})
        assert r.status_code == 200 and b"<svg" in r.content
        assert json.loads(r.headers["X-Diff-Summary"])

    def test_render_drift_callgraph_view(self):
        params = {"format": "svg", "mode": "control_flow", "view": "callgraph", "style": "cf_dark"}
        r = client.post("/diff/render", files=_drift_files(), params=params)
        assert r.status_code == 200

    def test_interactive_drift_function(self):
        params = {"mode": "control_flow", "function": "check_login"}
        r = client.post("/interactive/drift", files=_drift_files(), params=params)
        assert r.status_code == 200 and r.json()["model"]["module"] == "controlflow"

    def test_bad_view_is_422(self):
        params = {"mode": "control_flow", "view": "flat"}
        assert client.post("/diff/render", files=_drift_files(), params=params).status_code == 422


class TestCollapse:
    def test_visualize_and_interactive(self):
        q = "view=callgraph&collapse=all&render_engine=svg"
        r = client.post(f"/visualize/control-flow?format=svg&{q}", files=[_upload(SERVICE)])
        assert r.status_code == 200 and b"8 imports" in r.content
        r = client.post(f"/interactive/control-flow?{q}", files=[_upload(SERVICE)])
        assert r.status_code == 200 and "__group_libc_so_6" in r.json()["model"]["nodes"]
        r = client.post("/visualize/control-flow?view=callgraph&max_nodes=0", files=[_upload(SERVICE)])
        assert r.status_code == 422


class TestImport:
    def test_rizin_export_to_toml_then_analyze(self):
        export = FIXTURES / "demo_rz_export.json"
        r = client.post("/control-flow/import?tool=rizin&format=toml", files=[_upload(export)])
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["filename"] == "demo_rz_export_cfg.toml" and body["format"] == "toml"
        assert body["entry"] == "entry0" and body["functions"] == 2 and body["external"] == 3
        # the config feeds the other routes
        cfg = body["content"].encode()
        r = client.post("/analyze/control-flow", files=[_upload(content=cfg)])
        assert r.status_code == 200 and set(r.json()["functions"]) == {"entry0", "sym._handle"}

    def test_functions_filter(self):
        export = FIXTURES / "demo_r2_export.json"
        r = client.post("/control-flow/import?functions=_handle", files=[_upload(export)])
        assert r.status_code == 200, r.text
        body = r.json()
        config = json.loads(body["content"])
        assert [f["id"] for f in config["functions"] if not f.get("external")] == ["sym._handle"]
        assert body["entry"] == "sym._handle" and body["functions"] == 1
        # calls of the functions left out go too (main -> _handle from agCj)
        assert all(c["from"] == "sym._handle" for c in config.get("calls", []))
        assert "main" not in {f["id"] for f in config["functions"]}
        r = client.post("/control-flow/import?functions=nope", files=[_upload(export)])
        assert r.status_code == 400 and "no exported function" in r.json()["detail"]

    def test_runtime_option(self):
        export = FIXTURES / "demo_elf_r2_export.json"
        r = client.post("/control-flow/import", files=[_upload(export)])
        assert r.status_code == 200 and r.json()["functions"] == 2
        r = client.post("/control-flow/import?runtime=true", files=[_upload(export)])
        assert r.status_code == 200 and r.json()["functions"] == 10

    def test_bad_exports_are_400(self):
        r = client.post("/control-flow/import?tool=rizin", files=[_upload(FIXTURES / "switch_rz_agf.json")])
        assert r.status_code == 400 and "afbj" in r.json()["detail"]
        r = client.post("/control-flow/import", files=[_upload(content=b"[1, 2", name="file")])
        assert r.status_code == 400  # cfg.toml: not a .json file
        bad = ("file", ("x.json", io.BytesIO(b"{not json"), "application/json"))
        r = client.post("/control-flow/import", files=[bad])
        assert r.status_code == 400 and "not JSON" in r.json()["detail"]

    def test_bad_tool_is_422(self):
        r = client.post("/control-flow/import?tool=ghidra", files=[_upload(FIXTURES / "demo_r2_export.json")])
        assert r.status_code == 422
