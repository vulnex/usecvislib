#
# VULNEX -Universal Security Visualization Library-
#
# File: test_matrix.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the matrix / scorecard chart (mode 13, SVG engine only)."""

import importlib.util
import json
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from usecvislib import MatrixBuilder, MatrixChart
from usecvislib.matrix import DEFAULT_STATES
from usecvislib.svgengine import metrics, themes

TESTS_DIR = Path(__file__).parent
FIXTURE = str(TESTS_DIR / "matrix_scorecard.toml")
GOLDEN_DIR = TESTS_DIR / "golden" / "matrix"
SVG_PRESETS = ["sv_default", "sv_dark", "sv_print", "sv_corporate", "sv_minimal"]
SVG_NS = "{http://www.w3.org/2000/svg}"
UPDATE = os.environ.get("USECVISLIB_UPDATE_GOLDEN") == "1"


def _write(tmp_path, data: dict, name="m.json") -> str:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def _render(inputfile, tmp_path, styleid="", name="out", **kwargs) -> str:
    m = MatrixChart(inputfile, str(tmp_path / name), format="svg", styleid=styleid, **kwargs)
    m.build()
    return (tmp_path / f"{name}.svg").read_text(encoding="utf-8")


def _cells(root):
    return {g.get("data-node-id"): g for g in root.iter(f"{SVG_NS}g") if "usv-cell" in g.get("class", "").split()}


def _rows(root):
    return {g.get("data-group-id"): g for g in root.iter(f"{SVG_NS}g") if "usv-row" in g.get("class", "").split()}


def _fill(cell) -> str:
    return next(cell.iter(f"{SVG_NS}rect")).get("fill")


def _texts(root) -> list[str]:
    return [t.text or "" for t in root.iter(f"{SVG_NS}text")]


REQUEST_EXAMPLE = {
    "matrix": {"name": "Hardening scorecard", "row_header": "binary"},
    "states": {
        "present": {"label": "present", "color": "#15803d"},
        "partial": {"label": "partial", "color": "#d97706"},
        "absent": {"label": "absent", "color": "#b91c1c"},
        "unknown": {"label": "unknown", "color": "#9ca3af"},
        "na": {"label": "n/a", "color": "#e5e7eb"},
    },
    "rows": [
        {
            "id": "bin-1",
            "label": "agent-a (x86_64)",
            "cells": {
                "pie": {"state": "present", "tooltip": "ET_DYN", "attrs": {"data-record": "s-hard-0001"}},
                "nx": {"state": "partial"},
                "relro": {"state": "absent"},
                "canary": {"state": "unknown"},
                "cfi": {"state": "na"},
            },
        }
    ],
}


class TestLoad:
    def test_request_example_states_colors_and_legend(self, tmp_path):
        root = ET.fromstring(_render(_write(tmp_path, REQUEST_EXAMPLE), tmp_path))
        cells = _cells(root)
        assert {cid: _fill(c) for cid, c in cells.items()} == {
            "bin-1__pie": "#15803d",
            "bin-1__nx": "#d97706",
            "bin-1__relro": "#b91c1c",
            "bin-1__canary": "#9ca3af",
            "bin-1__cfi": "#e5e7eb",
        }
        legend = next(g for g in root.iter(f"{SVG_NS}g") if "usv-legend" in g.get("class", ""))
        assert [t.text for t in legend.iter(f"{SVG_NS}text")] == ["present", "partial", "absent", "unknown", "n/a"]

    def test_attrs_on_cells_and_rows(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path))
        assert _cells(root)["bin-1__pie"].get("data-record") == "s-hard-0001"
        assert _rows(root)["bin-1"].get("data-target") == "abc123"
        assert _cells(root)["bin-1__nx"].get("data-record") is None

    def test_tooltips(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path))
        pie = _cells(root)["bin-1__pie"]
        assert pie[0].tag == f"{SVG_NS}title"
        assert pie[0].text == "agent-a (x86_64) · PIE: present\nET_DYN"
        row2 = _rows(root)["bin-2"]
        assert row2[0].tag == f"{SVG_NS}title" and row2[0].text.startswith("agent-a (arm64) with a very long label")

    def test_default_states_and_na_alias(self, tmp_path):
        m = MatrixChart(FIXTURE, "unused")
        m.load()
        assert list(m.states) == list(DEFAULT_STATES)
        assert m.default_state == "na"  # given as "n/a"
        assert m.rows[1].cells["cfi"].state == "na"  # left out: the default state

    def test_derived_columns_and_empty_cells(self, tmp_path):
        data = {
            "matrix": {"name": "x"},
            "rows": [{"id": "a", "cells": {"c1": "present"}}, {"id": "b", "cells": {"c2": "absent"}}],
        }
        m = MatrixChart(_write(tmp_path, data), str(tmp_path / "o"), format="svg")
        m.build()
        assert m.columns == ["c1", "c2"]
        assert m.rows[0].cells["c2"].state is None
        root = ET.fromstring((tmp_path / "o.svg").read_text(encoding="utf-8"))
        assert _cells(root)["a__c2"].get("data-state") == "empty"
        assert "no value" in _texts(root)

    def test_cell_text_modes(self, tmp_path):
        data = {**REQUEST_EXAMPLE, "matrix": {"name": "x", "cell_text": "letter"}}
        cell = _cells(ET.fromstring(_render(_write(tmp_path, data), tmp_path)))["bin-1__relro"]
        assert [t.text for t in cell.iter(f"{SVG_NS}text")] == ["A"]
        data["matrix"]["cell_text"] = "none"
        cell = _cells(ET.fromstring(_render(_write(tmp_path, data, "n.json"), tmp_path, name="n")))["bin-1__relro"]
        assert list(cell.iter(f"{SVG_NS}text")) == []


class TestValidate:
    def test_fixture_is_clean(self):
        m = MatrixChart(FIXTURE, "unused")
        assert m.validate() == []

    def test_problems_are_reported(self, tmp_path):
        data = {
            "matrix": {"name": "x", "columns": ["a"], "cell_text": "words", "default_state": "maybe"},
            "rows": [
                {"id": "r", "cells": {"a": "sideways", "b": "present"}, "attrs": {"data-group-id": "x"}},
                {"id": "r", "cells": {"a": "present"}},
                "not a row",
            ],
        }
        errors = MatrixChart(_write(tmp_path, data), "unused").validate()
        text = "\n".join(errors)
        for needle in (
            "unknown state 'sideways'",
            "unknown state 'maybe'",
            "column 'b' is not in matrix.columns",
            "Duplicate row id 'r'",
            "Row #3 is not a table",
            "cell_text 'words'",
            "'data-group-id' is reserved",
        ):
            assert needle in text, needle

    def test_empty_matrix(self, tmp_path):
        errors = MatrixChart(_write(tmp_path, {"matrix": {"name": "x"}, "rows": []}), "unused").validate()
        assert "No rows defined" in errors

    def test_colliding_cell_ids(self, tmp_path):
        data = {
            "matrix": {"name": "x"},
            "rows": [{"id": "a.b", "cells": {"c": "present"}}, {"id": "a_b", "cells": {"c": "present"}}],
        }
        assert any(
            "a_b__c" in e or "collide" in e.lower() for e in MatrixChart(_write(tmp_path, data), "unused").validate()
        )


class TestEngine:
    def test_graphviz_engine_draws_with_the_svg_engine(self, tmp_path):
        m = MatrixChart(FIXTURE, str(tmp_path / "o"), format="svg", render_engine="graphviz")
        assert m.render_engine == "svg" and m.styleid == "sv_default"
        m.build()
        assert (tmp_path / "o.svg").read_text(encoding="utf-8").count("usv-cell") >= 24

    def test_unknown_preset_falls_back(self, tmp_path):
        assert "usv-cell" in _render(FIXTURE, tmp_path, styleid="sv_nope")

    @pytest.mark.skipif(importlib.util.find_spec("cairosvg") is None, reason="PNG output needs cairosvg")
    def test_png(self, tmp_path):
        MatrixChart(FIXTURE, str(tmp_path / "o"), format="png").build()
        assert (tmp_path / "o.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"


class TestLayout:
    def test_twelve_columns_with_long_headers_fit(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path))
        min_x, min_y, width, _height = (float(v) for v in root.get("viewBox").split())
        family = themes.resolve(None)["font"]["family"]
        heads = [g for g in root.iter(f"{SVG_NS}g") if "usv-colhead" in g.get("class", "")]
        assert len(heads) == 12
        for g in heads:
            t = next(g.iter(f"{SVG_NS}text"))
            assert "rotate(-45" in t.get("transform", "")
            w = metrics.measure_text(t.text, family, float(t.get("font-size")))
            x, y = float(t.get("x")), float(t.get("y"))
            reach = w * 0.7071
            assert x + reach <= min_x + width and y - reach >= min_y, t.text

    def test_short_headers_stay_level(self, tmp_path):
        root = ET.fromstring(_render(_write(tmp_path, REQUEST_EXAMPLE), tmp_path))
        heads = [next(g.iter(f"{SVG_NS}text")) for g in root.iter(f"{SVG_NS}g") if "usv-colhead" in g.get("class", "")]
        assert heads and all("transform" not in t.attrib for t in heads)

    def test_long_row_label_is_cut(self, tmp_path):
        texts = _texts(ET.fromstring(_render(FIXTURE, tmp_path)))
        cut = next(t for t in texts if t.startswith("agent-a (arm64)"))
        assert cut.endswith("…")

    @pytest.mark.parametrize("preset", SVG_PRESETS)
    def test_every_preset_renders_with_readable_cells(self, tmp_path, preset):
        root = ET.fromstring(_render(FIXTURE, tmp_path, styleid=preset))
        assert root.get("data-usv-module") == "matrix"
        for cell in _cells(root).values():
            for t in cell.iter(f"{SVG_NS}text"):
                assert _contrast(_fill(cell), t.get("fill")) >= 3.0, (cell.get("data-node-id"), preset)


def _luminance(color: str) -> float:
    rgb = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast(a: str, b: str) -> float:
    la, lb = sorted((_luminance(a), _luminance(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


class TestModelAndStats:
    def test_stats(self):
        m = MatrixChart(FIXTURE, "unused")
        m.load()
        stats = m.get_stats()
        assert (stats["rows"], stats["columns"], stats["cells"]) == (2, 12, 24)
        assert stats["state_counts"] == {"present": 6, "partial": 2, "absent": 2, "unknown": 1, "na": 13}
        assert stats["worst_state"] == "absent" and stats["worst_cells"] == 2
        assert {c["column"] for c in stats["weakest_columns"]} == {"canary", "bti"}

    def test_interactive_model(self, tmp_path):
        m = MatrixChart(FIXTURE, str(tmp_path / "o"), format="svg")
        m.build()
        model = m.interactive_model()
        assert len(model["nodes"]) == 24 and set(model["groups"]) == {"bin-1", "bin-2"}
        pie = model["nodes"]["bin-1__pie"]
        fields = {f["label"]: f["value"] for f in pie["fields"]}
        assert fields == {"binary": "agent-a (x86_64)", "Column": "PIE", "State": "present"}
        assert pie["description"] == "ET_DYN" and pie["group"] == "bin-1"
        assert model["facets"]["state"] == ["present", "partial", "absent", "unknown", "na"]
        assert model["views"]["state"]["absent"] == ["bin-1__canary", "bin-2__bti"]
        assert model["views"]["worst_state"] == "absent"
        assert model["views"]["facet_labels"]["state"] == {"na": "n/a"}
        assert model["views"]["facet_labels"]["column"]["pie"] == "PIE"
        assert "data-record" not in json.dumps(model)

    def test_interactivity_contract(self, tmp_path):
        spec = importlib.util.spec_from_file_location(
            "audit", TESTS_DIR.parent / "scripts" / "audit_interactive_contract.py"
        )
        audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(audit)
        report = audit.ModuleReport()
        audit.audit_svg(_render(FIXTURE, tmp_path), "matrix_scorecard", report)
        assert report.issue_count == 0, dict(report.issues)

    def test_html_export(self, tmp_path):
        m = MatrixChart(FIXTURE, str(tmp_path / "o"), format="html")
        m.build()
        page = (tmp_path / "o.html").read_text(encoding="utf-8")
        assert "usv-cell" in page and "Content-Security-Policy" in page


class TestBuilder:
    def test_builder_round_trip(self, tmp_path):
        b = MatrixBuilder("Scorecard", row_header="binary", default_state="na")
        b.add_column("pie", "PIE", "Position-independent executable").add_column("nx", "NX")
        b.add_row("b1", "agent-a", cells={"pie": "present", "nx": {"state": "absent", "tooltip": "exec stack"}},
                  attrs={"data-record": "b-1"})  # fmt: skip
        m = b.to_matrix(str(tmp_path / "o"))
        m.build()
        assert m.validate() == []
        assert m.column_tooltips == {"pie": "Position-independent executable"}
        svg = (tmp_path / "o.svg").read_text(encoding="utf-8")
        assert 'data-record="b-1"' in svg and re.search(r">PIE<", svg)

    def test_custom_states_replace_defaults(self, tmp_path):
        b = MatrixBuilder("Coverage").add_state("covered", "Covered", "#166534").add_state("gap", "Gap", "#991b1b")
        b.add_row("r1", "Asset", cells={"c1": "covered", "c2": "gap"})
        m = b.to_matrix(str(tmp_path / "o"))
        m.load()
        assert list(m.states) == ["covered", "gap"] and m.worst_state == "gap"


def _corporate_font_is_fallback() -> bool:
    """The sv_corporate golden was made where none of its fonts (Calibri, Carlito,
    Segoe UI, Arial) is installed, as on CI: text measured in matplotlib's DejaVu Sans."""
    from matplotlib.font_manager import FontProperties, findfont

    stack = ["Calibri", "Carlito", "Segoe UI", "Arial", "sans-serif"]
    return Path(findfont(FontProperties(family=stack))).name.startswith("DejaVuSans")


class TestGolden:
    @pytest.mark.parametrize("preset", SVG_PRESETS)
    def test_golden_per_preset(self, tmp_path, preset):
        if preset == "sv_corporate" and not _corporate_font_is_fallback():
            pytest.skip("the sv_corporate golden assumes none of its fonts is installed (as on CI)")
        actual = _render(FIXTURE, tmp_path, styleid=preset)
        golden = GOLDEN_DIR / f"matrix_scorecard.{preset}.svg"
        if UPDATE:
            golden.parent.mkdir(parents=True, exist_ok=True)
            golden.write_text(actual, encoding="utf-8")
        assert golden.exists(), "run with USECVISLIB_UPDATE_GOLDEN=1 (in the container)"
        assert actual == golden.read_text(encoding="utf-8")


class TestIntegration:
    TEMPLATES = TESTS_DIR.parent / "templates" / "matrices"

    def test_batch(self, tmp_path):
        from usecvislib.batch import BatchProcessor

        result = BatchProcessor("matrix", str(tmp_path), format="svg").process_directory(str(self.TEMPLATES))
        assert result.success_count == 3 and result.failure_count == 0

    def test_data_diff(self):
        from usecvislib.diff import compare_files

        d = compare_files(str(self.TEMPLATES / "control_coverage.toml"), FIXTURE, "matrix")
        assert d.has_changes

    def test_cli(self, tmp_path, capsys):
        from usecvislib.usecvis import _main

        out = tmp_path / "cli"
        assert _main(
            ["-m", "13", "-i", str(self.TEMPLATES / "control_coverage.toml"), "-o", str(out), "-f", "svg"]
        ) in (0, None)
        assert (tmp_path / "cli.svg").exists() and "Most 'missing' cells: patching (2)" in capsys.readouterr().out

    def test_engagement_picture(self, tmp_path):
        from usecvislib.engagement import Engagement

        (tmp_path / "controls.toml").write_bytes((self.TEMPLATES / "control_coverage.toml").read_bytes())
        manifest = tmp_path / "engagement.toml"
        manifest.write_text(
            '[engagement]\nname = "x"\n\n[[pictures]]\nid = "controls"\nmodule = "matrix"\nconfig = "controls.toml"\n',
            encoding="utf-8",
        )
        built = Engagement(str(manifest)).build()
        assert built["pictures"][0]["model"]["module"] == "matrix"

    def test_report_findings(self, tmp_path):
        from usecvislib.svgengine import report

        m = MatrixChart(str(self.TEMPLATES / "control_coverage.toml"), str(tmp_path / "o"), format="svg")
        m.build()
        sections = report.findings(m.interactive_model())
        assert sections[0]["title"] == "Cells missing" and sections[0]["columns"] == ["Column", "Row", "Detail"]
        assert ["Offline backup", "CRM (SaaS)", "No export of the tenant's data"] in [
            r["cells"] for r in sections[0]["rows"]
        ]

    def test_render_drift_is_not_offered(self):
        from usecvislib.diffrender import render_diff

        with pytest.raises((ValueError, NotImplementedError)):
            render_diff(
                FIXTURE, FIXTURE, visualization_type="matrix", output="unused", format="svg", render_engine="svg"
            )
