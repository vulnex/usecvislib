#
# VULNEX -Universal Security Visualization Library-
#
# File: test_sectionmap.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the section map (a binary's sections and entropy, SVG engine only)."""

import importlib.util
import json
import os
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from usecvislib import SectionMap, SectionMapBuilder
from usecvislib.sectionmap import DEFAULT_BANDS, format_size
from usecvislib.svgengine import report

TESTS_DIR = Path(__file__).parent
TEMPLATE_DIR = TESTS_DIR.parent / "templates" / "section-maps"
TEMPLATES = sorted(p.name for p in TEMPLATE_DIR.iterdir() if p.suffix == ".toml")
ELF = str(TEMPLATE_DIR / "elf_service.toml")
GOLDEN_DIR = TESTS_DIR / "golden" / "sectionmap"
SVG_PRESETS = ["sv_default", "sv_dark", "sv_print", "sv_corporate", "sv_minimal"]
SVG_NS = "{http://www.w3.org/2000/svg}"
UPDATE = os.environ.get("USECVISLIB_UPDATE_GOLDEN") == "1"

# The request's two example regions
REQUEST_EXAMPLE = {
    "sections": {"title": "Sections and entropy", "verdict": "not packed · file entropy 2.239"},
    "regions": [
        {"name": ".text", "kind": "section", "offset": 4432, "size": 852, "flags": "rx", "entropy": 5.63,
         "small_sample": True, "attrs": {"data-record": "s-sec-0014"}},
        {"name": "LOAD[3]", "kind": "segment", "offset": 4096, "size": 1197, "flags": "rx", "entropy": 5.43,
         "small_sample": True},
    ],
}  # fmt: skip


def _write(tmp_path, data, name="s.json") -> str:
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


def _render(inputfile, tmp_path, styleid="", name="out") -> str:
    sm = SectionMap(inputfile, str(tmp_path / name), format="svg", styleid=styleid)
    sm.build()
    return (tmp_path / f"{name}.svg").read_text(encoding="utf-8")


def _regions(root):
    return {g.get("data-node-id"): g for g in root.iter(f"{SVG_NS}g") if "usv-region" in g.get("class", "").split()}


def _texts(el) -> list[str]:
    return [t.text or "" for t in el.iter(f"{SVG_NS}text")]


def _rects(el):
    return list(el.iter(f"{SVG_NS}rect"))


class TestRequestExample:
    def test_two_regions_render_as_described(self, tmp_path):
        root = ET.fromstring(_render(_write(tmp_path, REQUEST_EXAMPLE), tmp_path))
        regions = _regions(root)
        text, load = regions["_text"], regions["LOAD_3_"]
        # name, offset (hex), size, flags, value marked * (small sample)
        assert _texts(text) == [".text", "0x1150", "852", "rx", "5.63*"]
        assert _texts(load) == ["LOAD[3]", "0x1000", "1197", "rx", "5.43*"]
        # segments bold, sections not
        assert {t.get("font-weight") for t in load.iter(f"{SVG_NS}text") if t.text != "5.43*"} == {"bold"}
        assert all(t.get("font-weight") is None for t in text.iter(f"{SVG_NS}text"))
        # small sample: the bar (over its track) is lighter, colored by band (code and data)
        track, bar = _rects(text)
        assert bar.get("fill") == "#2563eb" and bar.get("fill-opacity") == "0.45"
        assert float(bar.get("width")) == pytest.approx(float(track.get("width")) * 5.63 / 8, abs=0.01)
        assert text.get("data-record") == "s-sec-0014"
        assert text.get("data-kind") == "section" and load.get("data-kind") == "segment"
        assert "not packed · file entropy 2.239" in _texts(root)

    def test_entropy_null_shows_too_small(self, tmp_path):
        data = {
            **REQUEST_EXAMPLE,
            "regions": [{"name": ".init", "offset": 4096, "size": 27, "flags": "rx", "entropy": None}],
        }
        root = ET.fromstring(_render(_write(tmp_path, data), tmp_path))
        init = _regions(root)["_init"]
        assert _texts(init)[-1] == "too small"
        assert len(_rects(init)) == 1  # the track only, no bar
        assert init.get("data-band") == "too small" and init.get("data-entropy") is None
        assert any(t.startswith("too small: ") for t in _texts(root))

    def test_tooltip_default_and_override(self, tmp_path):
        root = ET.fromstring(_render(_write(tmp_path, REQUEST_EXAMPLE), tmp_path))
        title = _regions(root)["_text"][0]
        assert title.tag == f"{SVG_NS}title"
        assert title.text.startswith(".text (section)\noffset 0x1150 size 852\nflags rx\nentropy 5.63*")
        data = json.loads(json.dumps(REQUEST_EXAMPLE))
        data["regions"][0]["tooltip"] = "custom"
        root = ET.fromstring(_render(_write(tmp_path, data, "t.json"), tmp_path, name="t"))
        assert _regions(root)["_text"][0].text == "custom"


class TestOptions:
    def test_default_bands(self):
        sm = SectionMap(ELF, "unused")
        sm.load()
        assert [(b.upper, b.label, b.color) for b in sm.bands] == DEFAULT_BANDS
        assert [sm.band_of(v).label for v in (0.0, 3.99, 4.0, 6.49, 6.5, 7.19, 7.2, 8.0)] == [
            "padding, tables, strings", "padding, tables, strings", "code and data", "code and data",
            "near-compressed", "near-compressed", "compressed or encrypted", "compressed or encrypted",
        ]  # fmt: skip

    def test_custom_bands_and_bad_bands(self, tmp_path):
        data = {**REQUEST_EXAMPLE, "bands": [[5.0, "low", "#cccccc"], [8.0, "high", "#000000"]]}
        root = ET.fromstring(_render(_write(tmp_path, data), tmp_path))
        assert _rects(_regions(root)["_text"])[1].get("fill") == "#000000"
        legend = next(g for g in root.iter(f"{SVG_NS}g") if "usv-legend" in g.get("class", ""))
        assert _texts(legend) == ["high"]  # only the bands shown
        for bands in ([[8.0, "a", "#000"], [5.0, "b", "#111"]], [[5.0, "a", "#000"], [7.0, "b", "#111"]], "x"):
            sm = SectionMap(_write(tmp_path, {**REQUEST_EXAMPLE, "bands": bands}, "b.json"), "unused")
            assert any("bands must ascend and end at 8.0" in e for e in sm.validate()), bands
            assert [(b.upper, b.label, b.color) for b in sm.bands] == DEFAULT_BANDS

    def test_max_rows(self, tmp_path):
        data = {**REQUEST_EXAMPLE, "sections": {"title": "x", "max_rows": 1}}
        root = ET.fromstring(_render(_write(tmp_path, data), tmp_path))
        assert list(_regions(root)) == ["_text"]
        assert "+1 more" in _texts(root)
        sm = SectionMap(_write(tmp_path, data, "m.json"), "unused")
        assert sm.get_stats()["regions"] == 2

    @pytest.mark.parametrize(("status", "color"), [("ok", "#15803d"), ("warn", "#b45309"), ("bad", "#b91c1c")])
    def test_verdict_status_attrs_and_tooltip(self, tmp_path, status, color):
        verdict = {
            "text": "PACKED (signature): UPX",
            "status": status,
            "tooltip": "why",
            "attrs": {"data-record": "p1"},
        }
        data = {**REQUEST_EXAMPLE, "sections": {"title": "x", "verdict": verdict}}
        root = ET.fromstring(_render(_write(tmp_path, data), tmp_path))
        g = next(g for g in root.iter(f"{SVG_NS}g") if "usv-verdict" in g.get("class", ""))
        assert g.get("data-record") == "p1" and g[0].text == "why"
        line = next(g.iter(f"{SVG_NS}text"))
        assert (
            line.text == "PACKED (signature): UPX" and line.get("fill") == color and line.get("font-weight") == "bold"
        )

    def test_size_format(self):
        assert format_size(852) == "852" and format_size(88000, "human") == "85.9 KiB"
        assert format_size(5 * 1024 * 1024, "human") == "5.0 MiB" and format_size(900, "human") == "900"

    def test_repeated_names_stay_apart(self, tmp_path):
        data = {
            "sections": {"title": "x"},
            "regions": [{"name": "__text", "entropy": 5.0}, {"name": "__text", "entropy": 6.0}],
        }
        sm = SectionMap(_write(tmp_path, data), "unused")
        assert [r.id for r in (sm.load() or sm).regions] == ["__text", "__text#2"]
        assert sm.validate() == []

    def test_problems_are_reported(self, tmp_path):
        data = {
            "sections": {"title": "x", "max_rows": -1, "size_format": "words",
                         "verdict": {"text": "v", "status": "odd", "attrs": {"data-from": "x"}}},
            "regions": [
                {"name": "a", "entropy": 9.5, "offset": -1, "size": "big", "attrs": {"data-band": "x"}},
                {"name": "b", "entropy": "high"},
                "nope",
            ],
        }  # fmt: skip
        sm = SectionMap(_write(tmp_path, data), "unused")
        text = "\n".join(sm.validate())
        for needle in ("max_rows", "size_format 'words'", "status 'odd'", "Verdict: attrs: 'data-from' is reserved",
                       "entropy 9.5 outside 0-8", "offset must be a whole number", "size must be a whole number",
                       "'data-band' is reserved", "Region 'b': entropy must be a number", "Region #3 is not a table"):  # fmt: skip
            assert needle in text, needle
        assert sm.regions[0].entropy == 8.0

    def test_empty(self, tmp_path):
        sm = SectionMap(
            _write(tmp_path, {"sections": {"title": "x"}, "regions": []}), str(tmp_path / "o"), format="svg"
        )
        assert "No regions defined" in sm.validate()
        sm.build()
        assert _regions(ET.fromstring((tmp_path / "o.svg").read_text(encoding="utf-8"))) == {}


class TestStatsModelReport:
    def test_stats(self):
        stats = SectionMap(str(TEMPLATE_DIR / "upx_packed_elf.toml"), "unused").get_stats()
        assert (stats["regions"], stats["sections"], stats["segments"]) == (5, 3, 2)
        assert stats["too_small"] == 1 and stats["small_sample"] == 2
        assert stats["max_entropy"] == {"region": "UPX1", "entropy": 7.96}
        assert stats["top_band_regions"] == ["LOAD[1]", "UPX1"]

    def test_model_and_report(self, tmp_path):
        sm = SectionMap(str(TEMPLATE_DIR / "upx_packed_elf.toml"), str(tmp_path / "o"), format="svg")
        sm.build()
        model = sm.interactive_model()
        upx1 = model["nodes"]["UPX1"]
        fields = {f["label"]: f["value"] for f in upx1["fields"]}
        assert (
            fields["Entropy"] == "7.96" and fields["Band"] == "compressed or encrypted" and fields["Offset"] == "0x400"
        )
        assert model["facets"]["band"][-1] == "too small"
        assert model["views"]["band"]["compressed or encrypted"] == ["LOAD_1_", "UPX1"]
        assert model["views"]["top_band"] == "compressed or encrypted"
        sections = report.findings(model)
        assert sections[0]["title"] == "Regions in the top entropy band (compressed or encrypted)"
        assert [r["cells"][0] for r in sections[0]["rows"]] == ["UPX1", "LOAD[1]"]

    def test_interactivity_contract(self, tmp_path):
        spec = importlib.util.spec_from_file_location(
            "audit", TESTS_DIR.parent / "scripts" / "audit_interactive_contract.py"
        )
        audit = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(audit)
        report_ = audit.ModuleReport()
        audit.audit_svg(_render(ELF, tmp_path), "elf_service", report_)
        assert report_.issue_count == 0, dict(report_.issues)

    def test_html_and_graphviz_engine_value(self, tmp_path):
        sm = SectionMap(ELF, str(tmp_path / "o"), format="html", render_engine="graphviz")
        sm.build()
        assert "usv-region" in (tmp_path / "o.html").read_text(encoding="utf-8")


class TestBuilder:
    def test_builder(self, tmp_path):
        b = SectionMapBuilder(verdict="not packed", status="ok").set_notes(too_small="under 512 B")
        b.add_region("LOAD[0]", kind="segment", size=4096, flags="rx", entropy=5.1)
        b.add_region(".init", size=27, flags="rx", attrs={"data-record": "r2"})
        sm = b.to_section_map(str(tmp_path / "o"))
        sm.build()
        svg = (tmp_path / "o.svg").read_text(encoding="utf-8")
        assert sm.validate() == [] and 'data-record="r2"' in svg and "too small: under 512 B" in svg


def _corporate_font_is_fallback() -> bool:
    """The sv_corporate golden was made where none of its fonts (Calibri, Carlito,
    Segoe UI, Arial) is installed, as on CI: text measured in matplotlib's DejaVu Sans."""
    from matplotlib.font_manager import FontProperties, findfont

    stack = ["Calibri", "Carlito", "Segoe UI", "Arial", "sans-serif"]
    return Path(findfont(FontProperties(family=stack))).name.startswith("DejaVuSans")


class TestGolden:
    @pytest.mark.parametrize("template", TEMPLATES)
    def test_golden_per_template(self, tmp_path, template):
        self._check(_render(str(TEMPLATE_DIR / template), tmp_path), GOLDEN_DIR / f"{template}.sv_default.svg")

    @pytest.mark.parametrize("preset", SVG_PRESETS[1:])
    def test_golden_per_preset(self, tmp_path, preset):
        if preset == "sv_corporate" and not _corporate_font_is_fallback():
            pytest.skip("the sv_corporate golden assumes none of its fonts is installed (as on CI)")
        self._check(_render(ELF, tmp_path, styleid=preset), GOLDEN_DIR / f"elf_service.toml.{preset}.svg")

    @staticmethod
    def _check(actual, golden):
        if UPDATE:
            golden.parent.mkdir(parents=True, exist_ok=True)
            golden.write_text(actual, encoding="utf-8")
        assert golden.exists(), "run with USECVISLIB_UPDATE_GOLDEN=1 (in the container)"
        assert actual == golden.read_text(encoding="utf-8")
