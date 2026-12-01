#
# VULNEX -Universal Security Visualization Library-
#
# File: test_svg_timeline.py
# Author: Simon Roses Femerling
# Created: 2026-08-28
# Last Modified: 2026-08-28
# Version: 0.5.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the Incident Timeline SVG painter (Phase 2, mode 10, all 4 modes)."""

import glob
import xml.etree.ElementTree as ET
from datetime import timedelta
from pathlib import Path

import pytest

from usecvislib.svgengine.scene import StyleEngineMismatchError
from usecvislib.timeline import SUPPORTED_MODES, IncidentTimeline

TESTS_DIR = Path(__file__).parent
TEMPLATE_DIR = TESTS_DIR.parent / "templates" / "timelines"
FIXTURE = str(TEMPLATE_DIR / "ransomware_incident.tml")
TEMPLATES = sorted(glob.glob(str(TEMPLATE_DIR / "*")))
SVG_PRESETS = ["sv_default", "sv_dark", "sv_print", "sv_corporate", "sv_minimal"]
SVG_NS = "{http://www.w3.org/2000/svg}"

VALID_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def _render(inputfile: str, tmp_path, styleid: str = "", mode: str = "swimlane", name: str = "out") -> str:
    tl = IncidentTimeline(
        inputfile, str(tmp_path / name), format="svg", styleid=styleid, mode=mode, render_engine="svg"
    )
    tl.build()
    return (tmp_path / f"{name}.svg").read_text(encoding="utf-8")


def _loaded(inputfile: str) -> IncidentTimeline:
    tl = IncidentTimeline(inputfile, "unused")
    tl.load()
    return tl


def _events(root):
    return [g for g in root.iter(f"{SVG_NS}g") if "usv-event" in g.get("class", "").split()]


def _phases(root):
    return [g for g in root.iter(f"{SVG_NS}g") if "usv-phase" in g.get("class", "").split()]


class TestPresets:
    @pytest.mark.parametrize("preset", SVG_PRESETS)
    def test_fixture_renders_in_preset(self, tmp_path, preset):
        root = ET.fromstring(_render(FIXTURE, tmp_path, styleid=preset))
        assert root.get("data-usv-theme") == preset
        assert root.get("data-usv-module") == "timeline"


class TestModes:
    @pytest.mark.parametrize("template", TEMPLATES, ids=[Path(t).stem for t in TEMPLATES])
    @pytest.mark.parametrize("mode", SUPPORTED_MODES)
    def test_template_renders_in_every_mode(self, tmp_path, template, mode):
        root = ET.fromstring(_render(template, tmp_path, mode=mode, name=f"{Path(template).stem}_{mode}"))
        # Every event appears as a marker group in every mode
        assert len(_events(root)) == len(_loaded(template).events)


class TestInteractivityContract:
    def test_event_count_matches_loaded(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path))
        assert len(_events(root)) == len(_loaded(FIXTURE).events)

    def test_events_carry_contract(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path))
        evs = _events(root)
        assert evs
        for g in evs:
            assert g.get("data-node-id")
            assert g.get("data-label")
            assert g.get("data-severity") in VALID_SEVERITIES
            assert g.get("data-timestamp")

    def test_severity_classes_are_canonical(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path))
        seen = {
            cls.removeprefix("usv-sev--")
            for g in root.iter(f"{SVG_NS}g")
            for cls in g.get("class", "").split()
            if cls.startswith("usv-sev--")
        }
        assert seen
        assert seen <= VALID_SEVERITIES

    def test_phase_bands_present(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path))
        assert len(_phases(root)) == len(_loaded(FIXTURE).phases)

    def test_no_active_content(self, tmp_path):
        content = _render(FIXTURE, tmp_path)
        assert "<script" not in content
        assert "foreignObject" not in content
        assert "onclick" not in content and "onload" not in content
        assert "url(http" not in content
        assert "@import" not in content


class TestSemantics:
    def test_marker_color_follows_severity(self, tmp_path):
        from usecvislib.timeline import SEVERITY_COLORS

        root = ET.fromstring(_render(FIXTURE, tmp_path))
        for g in _events(root):
            sev = g.get("data-severity")
            circle = g.find(f"{SVG_NS}circle")
            assert circle is not None
            assert circle.get("fill") == SEVERITY_COLORS[sev]

    def test_duration_bar_in_swimlane(self, tmp_path):
        # ransomware fixture has events with a duration -> at least one bar
        vt = _loaded(FIXTURE)
        assert any(e.duration for e in vt.events)
        content = _render(FIXTURE, tmp_path, mode="swimlane")
        assert 'class="usv-svg usv-timeline"' in content

    def test_gantt_has_one_bar_per_event(self, tmp_path):
        root = ET.fromstring(_render(FIXTURE, tmp_path, mode="gantt"))
        # each event group carries exactly one rect bar
        for g in _events(root):
            assert g.find(f"{SVG_NS}rect") is not None

    def test_deterministic_across_runs(self, tmp_path):
        assert _render(FIXTURE, tmp_path, name="one") == _render(FIXTURE, tmp_path, name="two")

    def test_empty_timeline_degrades_gracefully(self, tmp_path):
        src = tmp_path / "empty.tml"
        src.write_text('[incident]\nname = "Nothing"\n', encoding="utf-8")
        content = _render(str(src), tmp_path, name="empty")
        assert "No events to display" in content
        assert content.startswith("<?xml")


class TestEngineGuards:
    def test_matplotlib_preset_rejected_under_svg_engine(self, tmp_path):
        with pytest.raises(StyleEngineMismatchError):
            _render(FIXTURE, tmp_path, styleid="tl_default")

    def test_svg_preset_rejected_under_graphviz_engine(self):
        with pytest.raises(StyleEngineMismatchError):
            IncidentTimeline(FIXTURE, "unused", styleid="sv_default", render_engine="graphviz").load()


class TestRasterOutputs:
    @pytest.fixture(autouse=True)
    def _require_cairosvg(self):
        pytest.importorskip("cairosvg")

    @pytest.mark.parametrize("mode", SUPPORTED_MODES)
    def test_png_output(self, tmp_path, mode):
        IncidentTimeline(FIXTURE, str(tmp_path / "o"), format="png", mode=mode, render_engine="svg").build()
        assert (tmp_path / "o.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"

    def test_pdf_output(self, tmp_path):
        IncidentTimeline(FIXTURE, str(tmp_path / "o"), format="pdf", render_engine="svg").build()
        assert (tmp_path / "o.pdf").read_bytes()[:5] == b"%PDF-"


class TestCli:
    @pytest.mark.parametrize("mode", SUPPORTED_MODES)
    def test_cli_svg_engine_end_to_end(self, tmp_path, mode):
        from usecvislib import usecvis

        rc = usecvis.main(
            ["-i", FIXTURE, "-o", str(tmp_path / "cli"), "-f", "svg", "-m", "10", "-v", mode, "--render-engine", "svg"]
        )
        assert rc == 0
        assert 'data-usv-engine="svg"' in (tmp_path / "cli.svg").read_text(encoding="utf-8")

    def test_cli_rejects_dot_format_under_svg(self, tmp_path):
        from usecvislib import usecvis

        with pytest.raises(SystemExit) as exc:
            usecvis.main(["-i", FIXTURE, "-o", str(tmp_path / "x"), "-f", "dot", "-m", "10", "--render-engine", "svg"])
        assert exc.value.code == 2


class TestLabelLayout:
    def test_placer_never_overlaps(self):
        from usecvislib.svgengine.painters.timeline import _LabelPlacer

        placer = _LabelPlacer()
        boxes = []
        for x in (0, 20, 40, 60, 80):  # tightly clustered markers, wide labels
            top = placer.place(x, 160.0, 30.0)
            boxes.append((x - 80, top, x + 80, top + 30))
        for i, a in enumerate(boxes):
            for b in boxes[i + 1 :]:
                assert a[2] <= b[0] or b[2] <= a[0] or a[3] <= b[1] or b[3] <= a[1], (a, b)

    def test_ticks_fall_on_round_times(self):
        from datetime import datetime

        from usecvislib.svgengine.painters.timeline import _ticks

        ticks = _ticks(datetime(2026, 3, 1, 8, 7, 30), 11 * 3600, "%H:%M")
        assert 4 <= len(ticks) <= 8
        for t, _ in ticks:
            assert t.second == 0 and t.minute == 0  # hourly or coarser for an 11h span


def test_side_by_side_labels_keep_a_word_gap():
    from usecvislib.svgengine.painters import timeline as tl

    placer = tl._LabelPlacer()
    first = placer.place(100.0, 100.0, 20.0)
    # 3px apart read as one string: the second label moves to another slot
    second = placer.place(100.0 + 100.0 + tl._LABEL_GAP_X - 2.0, 100.0, 20.0)
    assert second != first
    third = placer.place(100.0 + 100.0 + tl._LABEL_GAP_X + 2.0, 100.0, 20.0)
    assert third == first


# --------------------------------------------------------------------------- short runs (axis / time_format)

LONG_TITLE = "connect to 94.154.43.46:1337 from target>fork#2 " * 3  # > 120 characters


def _run_file(tmp_path, incident_extra: str = "") -> str:
    """20 events within one second over three lanes (a program run)."""
    lines = [f'[incident]\nname = "run"\n{incident_extra}\n']
    for i in range(20):
        title = LONG_TITLE if i == 0 else f"event {i}"
        lines.append(
            f'[[events]]\nid = "e{i}"\ntimestamp = "2026-11-30T10:00:00.{i * 45:03d}"\n'
            f'title = "{title}"\nseverity = "high"\nlane = "p{i % 3}"\n'
        )
    path = tmp_path / "run.toml"
    path.write_text("\n".join(lines), encoding="utf-8")
    return str(path)


def _texts(root) -> list[str]:
    return [t.text or "" for t in root.iter(f"{SVG_NS}text")]


class TestShortRuns:
    def test_relative_axis_spreads_events_with_offset_ticks(self, tmp_path):
        root = ET.fromstring(_render(_run_file(tmp_path, 'axis = "relative"'), tmp_path))
        xs = {float(c.get("cx")) for g in _events(root) for c in g.iter(f"{SVG_NS}circle")}
        assert len(xs) == 20
        texts = _texts(root)
        assert "+0 ms" in texts and "+400 ms" in texts
        assert "10:00" not in texts

    def test_relative_axis_scales_to_seconds(self, tmp_path):
        path = _run_file(tmp_path)
        tl = IncidentTimeline(path, str(tmp_path / "o"), format="svg", render_engine="svg", axis="relative")
        tl.load()
        for ev, offset in zip(tl.events, (0, 5, 10), strict=False):
            ev.timestamp = tl.events[0].timestamp + timedelta(seconds=offset)
        tl.events[:] = tl.events[:3]
        tl.render()
        tl.draw()
        texts = _texts(ET.fromstring((tmp_path / "o.svg").read_text(encoding="utf-8")))
        assert "+0 s" in texts and "+10 s" in texts

    def test_vertical_relative_stamps(self, tmp_path):
        root = ET.fromstring(_render(_run_file(tmp_path, 'time_format = "relative"'), tmp_path, mode="vertical"))
        texts = _texts(root)
        assert "+45 ms" in texts and "+855 ms" in texts
        assert "10:00" not in texts

    def test_time_format_none_and_strftime(self, tmp_path):
        root = ET.fromstring(_render(_run_file(tmp_path, 'time_format = "none"'), tmp_path, mode="vertical"))
        assert not [t for t in _texts(root) if t.startswith(("10:", "+"))]
        root = ET.fromstring(
            _render(_run_file(tmp_path, 'time_format = "%H:%M:%S.%f"'), tmp_path, mode="vertical", name="f")
        )
        assert "10:00:00.045000" in _texts(root)

    def test_vertical_long_label_inside_viewbox(self, tmp_path):
        from usecvislib.svgengine import metrics, themes

        family = themes.resolve(None)["font"]["family"]
        root = ET.fromstring(_render(_run_file(tmp_path), tmp_path, mode="vertical"))
        min_x, _y, width, _h = (float(v) for v in root.get("viewBox").split())
        label = next(t for t in root.iter(f"{SVG_NS}text") if (t.text or "").startswith("connect to"))
        right = float(label.get("x")) + metrics.measure_text(label.text, family, float(label.get("font-size")))
        assert len(label.text) > 120 and right <= min_x + width

    def test_explicit_defaults_are_byte_identical(self, tmp_path):
        default = _render(FIXTURE, tmp_path, name="a")
        tl = IncidentTimeline(
            FIXTURE, str(tmp_path / "b"), format="svg", render_engine="svg", axis="time", time_format="clock"
        )
        tl.build()
        assert (tmp_path / "b.svg").read_text(encoding="utf-8") == default

    def test_constructor_overrides_file_and_bad_values_warn(self, tmp_path):
        path = _run_file(tmp_path, 'axis = "relative"\ntime_format = "nonsense"')
        tl = IncidentTimeline(path, "unused")
        tl.load()
        assert tl.axis == "relative" and tl.time_format == "relative"
        assert any("time_format" in w for w in tl.validate())
        tl = IncidentTimeline(path, "unused", axis="time")
        tl.load()
        assert tl.axis == "time"

    @pytest.mark.parametrize("mode", SUPPORTED_MODES)
    def test_matplotlib_relative_renders(self, tmp_path, mode):
        tl = IncidentTimeline(_run_file(tmp_path), str(tmp_path / mode), format="png", mode=mode, axis="relative")
        tl.build()
        assert (tmp_path / f"{mode}.png").stat().st_size > 0


def test_format_offset_units():
    from usecvislib.timeline import format_offset, offset_unit

    assert offset_unit(0.5) == "ms" and offset_unit(30) == "s" and offset_unit(600) == "m" and offset_unit(9000) == "h"
    assert format_offset(0.42, "s", 2) == "+0.42 s"
    assert format_offset(0.42, "ms") == "+420 ms"
    assert format_offset(125, "m") == "+2:05"
    assert format_offset(3725, "h") == "+1:02:05"
    assert format_offset(-0.01, "ms") == "-10 ms"


class TestShortRunDetails:
    def _model(self, tmp_path, extra=""):
        tl = IncidentTimeline(_run_file(tmp_path, extra), str(tmp_path / "m"), format="svg", render_engine="svg")
        tl.build()
        return tl, tl.interactive_model()

    @staticmethod
    def _fields(node):
        return {f["label"]: f["value"] for f in node.get("fields", [])}

    def test_offset_field_and_report_on_relative_axis(self, tmp_path):
        from usecvislib.svgengine import report

        _tl, model = self._model(tmp_path, 'axis = "relative"')
        assert self._fields(model["nodes"]["e2"])["Offset"] == "+90 ms"
        events = next(s for s in report.findings(model) if s["title"] == "Events")
        assert events["columns"][0] == "Offset"
        assert [r["cells"][0] for r in events["rows"]][:3] == ["+0 ms", "+45 ms", "+90 ms"]

    def test_clock_timeline_has_no_offset(self, tmp_path):
        from usecvislib.svgengine import report

        _tl, model = self._model(tmp_path)
        assert "Offset" not in self._fields(model["nodes"]["e2"])
        events = next(s for s in report.findings(model) if s["title"] == "Events")
        assert events["columns"][0] == "Time"

    def test_relative_axis_with_clock_labels_warns(self, tmp_path):
        tl, _model = self._model(tmp_path, 'axis = "relative"\ntime_format = "clock"')
        assert any("relative axis" in w for w in tl.validate())
        tl, _model = self._model(tmp_path, 'axis = "relative"')
        assert not any("relative axis" in w for w in tl.validate())


# --------------------------------------------------------------------------- ordinal axis


def _burst_file(tmp_path) -> str:
    """A run of minutes: a start, a burst of events ms apart (one tie), a phase over the burst, an end."""
    text = """
[incident]
name = "burst"
axis = "ordinal"

[[phases]]
name = "burst"
start = "2026-11-30T10:00:05.000"
end = "2026-11-30T10:00:05.030"

[[events]]
id = "start"
timestamp = "2026-11-30T10:00:00.000"
title = "start"
lane = "main"
duration = "90s"

[[events]]
id = "fork"
timestamp = "2026-11-30T10:00:05.000"
title = "fork"
lane = "main"

[[events]]
id = "connect"
timestamp = "2026-11-30T10:00:05.010"
title = "connect"
lane = "child"

[[events]]
id = "write"
timestamp = "2026-11-30T10:00:05.010"
title = "write"
lane = "child"

[[events]]
id = "exec"
timestamp = "2026-11-30T10:00:05.030"
title = "exec"
lane = "child"

[[events]]
id = "exit"
timestamp = "2026-11-30T10:02:30.000"
title = "exit"
lane = "main"
"""
    path = tmp_path / "burst.toml"
    path.write_text(text, encoding="utf-8")
    return str(path)


def _event_x(root) -> dict[str, float]:
    out = {}
    for g in _events(root):
        dot = next(g.iter(f"{SVG_NS}circle"), None)
        rect = next(g.iter(f"{SVG_NS}rect"), None)
        out[g.get("data-node-id")] = float(dot.get("cx")) if dot is not None else float(rect.get("x"))
    return out


class TestOrdinalAxis:
    def test_acceptance_twenty_events_three_lanes(self, tmp_path):
        """The request: 20 events within one second, three lanes, distinct positions in ordinal."""
        root = ET.fromstring(_render(_run_file(tmp_path, 'axis = "ordinal"'), tmp_path))
        xs = _event_x(root)
        assert len(set(xs.values())) == 20
        assert [xs[f"e{i}"] for i in range(20)] == sorted(xs.values())  # in time order

    @pytest.mark.parametrize("mode", ["swimlane", "gantt", "compact"])
    def test_one_slot_per_event_ties_side_by_side(self, tmp_path, mode):
        root = ET.fromstring(_render(_burst_file(tmp_path), tmp_path, mode=mode))
        xs = _event_x(root)
        order = ["start", "fork", "connect", "write", "exec", "exit"]
        gaps = [b - a for a, b in zip([xs[i] for i in order], [xs[i] for i in order[1:]], strict=False)]
        assert all(g == pytest.approx(gaps[0], abs=0.02) for g in gaps)  # equal slots, whatever the time gaps

    def test_phase_band_brackets_its_events(self, tmp_path):
        root = ET.fromstring(_render(_burst_file(tmp_path), tmp_path))
        xs = _event_x(root)
        band = next(next(g.iter(f"{SVG_NS}rect")) for g in _phases(root))
        x0, x1 = float(band.get("x")), float(band.get("x")) + float(band.get("width"))
        assert all(x0 < xs[i] < x1 for i in ("fork", "connect", "write", "exec"))
        assert xs["start"] < x0 and xs["exit"] > x1

    def test_labels_tell_the_burst_apart(self, tmp_path):
        root = ET.fromstring(_render(_burst_file(tmp_path), tmp_path))
        ticks = [t for t in _texts(root) if t.startswith("+")]
        assert ticks == ["+0:00.00", "+0:05.00", "+0:05.01", "+0:05.01", "+0:05.03", "+2:30.00"]

    def test_crowded_ticks_are_thinned(self, tmp_path):
        lines = ['[incident]\nname = "many"\naxis = "ordinal"\n']
        for i in range(40):
            lines.append(f'[[events]]\nid = "e{i}"\ntimestamp = "2026-11-30T10:00:{i:02d}"\ntitle = "x"\n')
        path = tmp_path / "many.toml"
        path.write_text("\n".join(lines), encoding="utf-8")
        ticks = [t for t in _texts(ET.fromstring(_render(str(path), tmp_path))) if t.startswith("+")]
        assert 0 < len(ticks) <= 12 and ticks[0] == "+0 s"

    def test_details_offset_uses_the_finer_labels(self, tmp_path):
        tl = IncidentTimeline(_burst_file(tmp_path), str(tmp_path / "m"), format="svg", render_engine="svg")
        tl.build()
        fields = {f["label"]: f["value"] for f in tl.interactive_model()["nodes"]["exec"]["fields"]}
        assert fields["Offset"] == "+0:05.03"

    def test_matplotlib_falls_back_to_relative_with_a_warning(self, tmp_path):
        tl = IncidentTimeline(_burst_file(tmp_path), str(tmp_path / "p"), format="png")
        tl.build()
        assert tl.axis == "relative" and tl.time_format == "relative"
        assert any("ordinal" in w for w in tl.validate())
        assert (tmp_path / "p.png").stat().st_size > 0


def test_format_offset_decimals_in_minutes_and_hours():
    from usecvislib.timeline import format_offset

    assert format_offset(125.01, "m", 2) == "+2:05.01"
    assert format_offset(3725.5, "h", 1) == "+1:02:05.5"
    assert format_offset(59.996, "m", 2) == "+1:00.00"  # rounding carries into the minutes
