#
# VULNEX -Universal Security Visualization Library-
#
# File: test_user_attrs.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""User attributes: a host application's own data-* on drawn elements."""

import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from usecvislib.builders import TimelineBuilder
from usecvislib.svgengine import shapes
from usecvislib.svgengine.shapes import USER_ATTR_DENY, USER_ATTR_PREFIX_DENY, apply_user_attrs, clean_user_attrs
from usecvislib.timeline import EVENT_DATA_KEYS, IncidentTimeline

STATIC = Path(__file__).parent.parent / "src" / "usecvislib" / "svgengine" / "static"
SVG_NS = "{http://www.w3.org/2000/svg}"


class TestClean:
    def test_accepts_data_names_and_scalars(self):
        clean, warnings = clean_user_attrs({"data-record": "s-hard-0001", "data-n": 3, "data-ok": True})
        assert clean == {"data-record": "s-hard-0001", "data-n": "3", "data-ok": "true"}
        assert warnings == []

    @pytest.mark.parametrize(
        "name",
        ["onclick", "href", "data-", "data-Upper", "data_x", "data-x y", "data-" + "a" * 60, "style"],
    )
    def test_rejects_other_names(self, name):
        clean, warnings = clean_user_attrs({name: "v"})
        assert clean == {} and len(warnings) == 1 and "not a data-* name" in warnings[0]

    @pytest.mark.parametrize("name", ["data-node-id", "data-from", "data-kind", "data-usv-engine", "data-usv-x"])
    def test_rejects_contract_names(self, name):
        clean, warnings = clean_user_attrs({name: "v"})
        assert clean == {} and "reserved" in warnings[0]

    def test_rejects_module_reserved_names(self):
        clean, warnings = clean_user_attrs({"data-lane": "x", "data-mine": "y"}, reserved=("lane",))
        assert clean == {"data-mine": "y"} and "data-lane" in warnings[0]

    def test_rejects_non_scalars_long_values_and_non_tables(self):
        clean, warnings = clean_user_attrs({"data-a": [1], "data-b": {"x": 1}, "data-c": None, "data-d": "x" * 1025})
        assert clean == {} and len(warnings) == 4
        assert clean_user_attrs(["data-a"])[1] == ["attrs must be a table of data-* attributes; ignored"]
        assert clean_user_attrs(None) == ({}, [])

    def test_escaping_round_trips(self):
        g = shapes.group(["usv-node"], {"node-id": "n1"})
        value = "\"quoted\" <tag> & 'single'\nline"
        apply_user_attrs(g, clean_user_attrs({"data-note": value})[0])
        assert ET.fromstring(ET.tostring(g, encoding="unicode")).get("data-note") == value

    def test_picture_attributes_win(self):
        g = shapes.group(["usv-node"], {"node-id": "n1", "lane": "a"})
        apply_user_attrs(g, {"data-lane": "user", "data-x": "1"})
        assert g.get("data-lane") == "a" and g.get("data-x") == "1"


def test_deny_list_covers_every_data_attribute_the_js_reads():
    """The interaction core and the HTML page select and read these; users must not set them."""
    names = set()
    for js in STATIC.glob("*.js"):
        text = js.read_text(encoding="utf-8")
        names |= set(re.findall(r"data-([a-z][a-z0-9-]*)", text))
        # element.dataset.fooBar reads data-foo-bar
        names |= {re.sub(r"[A-Z]", lambda m: "-" + m.group(0).lower(), n) for n in re.findall(r"dataset\.(\w+)", text)}
    assert names, "no data-* found in the static JS"
    missing = sorted(n for n in names if n not in USER_ATTR_DENY and not n.startswith(USER_ATTR_PREFIX_DENY))
    assert missing == [], f"add to USER_ATTR_DENY: {missing}"


def _timeline(tmp_path, attrs, name="tl"):
    b = TimelineBuilder("run")
    b.add_event("e1", "2026-11-30T10:00:00", "start", lane="p0", attrs=attrs)
    b.add_event("e2", "2026-11-30T10:00:01", "connect", lane="p1")
    path = tmp_path / f"{name}.json"
    path.write_text(b.to_json(), encoding="utf-8")
    return str(path)


class TestTimelineEvents:
    @pytest.mark.parametrize("mode", ["swimlane", "gantt", "vertical", "compact"])
    def test_attrs_on_the_event_in_every_mode(self, tmp_path, mode):
        tl = IncidentTimeline(
            _timeline(tmp_path, {"data-record": "s-run-0001"}),
            str(tmp_path / "o"),
            format="svg",
            mode=mode,
            render_engine="svg",
        )
        tl.build()
        root = ET.fromstring((tmp_path / "o.svg").read_text(encoding="utf-8"))
        events = {g.get("data-node-id"): g for g in root.iter(f"{SVG_NS}g") if "usv-event" in g.get("class", "")}
        assert events["e1"].get("data-record") == "s-run-0001"
        assert events["e2"].get("data-record") is None

    def test_rejected_attrs_warn(self, tmp_path):
        tl = IncidentTimeline(_timeline(tmp_path, {"data-lane": "x", "data-from": "e2", "onclick": "x"}), "unused")
        tl.load()
        warnings = [w for w in tl.validate() if "attrs" in w]
        assert len(warnings) == 3 and all(w.startswith("Event 'e1'") for w in warnings)

    def test_reserved_names_cover_the_painters_event_data(self):
        from usecvislib.svgengine.painters.timeline import _event_data
        from usecvislib.timeline import TimelineEvent, parse_timestamp

        ev = TimelineEvent(
            id="e1",
            timestamp=parse_timestamp("2026-11-30T10:00:00"),
            title="t",
            technique="T1059",
            technique_inferred=True,
            technique_confidence="hypothesis",
        )
        assert set(_event_data(ev)) <= USER_ATTR_DENY | set(EVENT_DATA_KEYS)

    def test_output_and_model_unchanged_without_attrs(self, tmp_path):
        def render(attrs, name):
            tl = IncidentTimeline(
                _timeline(tmp_path, attrs, name), str(tmp_path / name), format="svg", render_engine="svg"
            )
            tl.build()
            return tl, (tmp_path / f"{name}.svg").read_text(encoding="utf-8")

        plain, plain_svg = render(None, "a")
        tagged, tagged_svg = render({"data-record": "s-1"}, "b")
        assert plain_svg == tagged_svg.replace(' data-record="s-1"', "")
        assert plain.interactive_model() == tagged.interactive_model()
