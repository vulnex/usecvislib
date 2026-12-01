#
# VULNEX -Universal Security Visualization Library-
#
# File: test_interactive_contract.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""The SVG engine's interactivity contract holds for every template [IV0.1-IV0.5].

Runs ``scripts/audit_interactive_contract.py`` over every SVG-engine module
(all views/modes plus the drift renders): nodes carry id/label/kind, edges
and rail entries name drawn nodes, groups carry ids, flows name drawn groups.
"""

import importlib.util
import json
import shutil
import xml.etree.ElementTree as ET
from importlib.resources import files
from pathlib import Path

import pytest

from usecvislib import registry
from usecvislib.svgengine import model, render_svg_text, shapes

REPO = Path(__file__).resolve().parent.parent
SVG_NS = "{http://www.w3.org/2000/svg}"
requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="graph painters lay out with Graphviz 'dot'")


def _audit_module():
    spec = importlib.util.spec_from_file_location(
        "audit_interactive_contract", REPO / "scripts" / "audit_interactive_contract.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


AUDIT = _audit_module()


@requires_dot
@pytest.mark.parametrize("module_key", sorted(AUDIT.MODULES))
def test_contract_clean(module_key):
    report = AUDIT.run([module_key])[module_key]
    assert report.renders > 0
    assert not report.failures, report.failures
    assert not report.issues, AUDIT.to_markdown({module_key: report})


def test_group_sanitizes_contract_ids():
    g = shapes.group(["usv-edge"], {"from": "Open Safe", "to": "AML.T0000", "label": "Open Safe"})
    assert g.get("data-from") == "Open_Safe"
    assert g.get("data-to") == "AML_T0000"
    assert g.get("data-label") == "Open Safe"  # display text is left alone


def test_group_sanitizing_is_idempotent():
    for raw in ("web.01", "1a", "n_1a", "already_clean", "Tier 2 / Workstations"):
        once = shapes.group(["usv-node"], {"node-id": raw}).get("data-node-id")
        assert shapes.group(["usv-node"], {"node-id": once}).get("data-node-id") == once


def test_audit_flags_broken_markup():
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg">'
        '<g class="usv-node" data-node-id="a" data-label="A"></g>'
        '<g class="usv-node" data-node-id="a" data-label="A" data-kind="host"></g>'
        '<g class="usv-edge" data-from="a" data-to="ghost"></g>'
        '<g class="usv-rail" data-edges="a&gt;nowhere"></g>'
        '<g class="usv-cluster"></g>'
        "</svg>"
    )
    report = AUDIT.ModuleReport()
    AUDIT.audit_svg(svg, "inline", report)
    assert set(report.issues) == {
        "node missing data-kind",
        "duplicate data-node-id",
        "edge endpoint is not a drawn node",
        "rail data-edges entry is not a drawn edge",
        "group missing data-group-id",
    }


# --------------------------------------------------------------------------
# Interactive model [IV0.21]: matches the picture, every drawn node has its
# module's details, the schema holds, views name drawn elements only.
# --------------------------------------------------------------------------

SCHEMA = json.loads(files("usecvislib").joinpath("models/interactive_model.schema.json").read_text())
SYNTHETIC = ("__group_", "security_summary")  # nodes the painters add themselves
VIEW_ENUM_MAX = 32  # non-id strings in views are short enums
MODEL_CASES = [
    (key, template, variant)
    for key, (pattern, variants) in AUDIT.MODULES.items()
    for template in sorted(AUDIT.TEMPLATES.glob(pattern))
    if template.suffix in AUDIT.SUFFIXES
    for variant in variants
]


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _strings(v)


@requires_dot
@pytest.mark.parametrize(
    "key,template,variant",
    MODEL_CASES,
    ids=[f"{k}:{t.name}{':' + ':'.join(map(str, v.values())) if v else ''}" for k, t, v in MODEL_CASES],
)
def test_model_matches_picture(key, template, variant, tmp_path):
    cls = registry.by_key(key).load()
    viz = cls(str(template), str(tmp_path / "out"), format="svg", styleid="sv_default", render_engine="svg", **variant)
    viz.load()
    svg = render_svg_text(viz)
    root = ET.fromstring(svg)

    drawn_nodes = {g.get("data-node-id") for g in root.iter(f"{SVG_NS}g") if "usv-node" in g.get("class", "").split()}
    skeleton = model.InteractiveModel.from_svg(svg)
    skeleton.set_metadata(viz.get_metadata())
    viz._enrich_model(skeleton)
    full = viz.interactive_model(svg=svg)
    minimal = viz.interactive_model(svg=svg, details="minimal")

    assert set(full["nodes"]) == drawn_nodes
    assert full["title"], "the model carries the picture's title"
    edge_ids = {e["id"] for e in full["edges"]}
    assert all(e["from"] in drawn_nodes and e["to"] in drawn_nodes for e in full["edges"])
    assert all(m in drawn_nodes for g in full["groups"].values() for m in g["members"])
    assert all(n["group"] in full["groups"] for n in full["nodes"].values() if "group" in n)
    assert all(g["parent"] in full["groups"] for g in full["groups"].values() if "parent" in g)

    missing = [n.id for n in skeleton.nodes.values() if not n.enriched and not n.id.startswith(SYNTHETIC)]
    assert not missing, f"drawn nodes without module details: {missing}"

    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(full, SCHEMA)
    jsonschema.validate(minimal, SCHEMA)
    assert minimal["views"] == full["views"]
    assert not any({"description", "fields", "lists", "tags"} & set(n) for n in minimal["nodes"].values())

    known = drawn_nodes | edge_ids | set(full["groups"])
    # facet_labels repeats wording the picture draws (legend entries, column headers), so
    # keeping it with details="minimal" shows nothing the shared picture does not
    checked = {k: v for k, v in full["views"].items() if k != "facet_labels"}
    loose = {s for s in _strings(checked) if s not in known and len(s) > VIEW_ENUM_MAX}
    assert not loose, f"views hold free text (keep ids, numbers, short enums): {sorted(loose)[:3]}"


@requires_dot
@pytest.mark.parametrize(
    "kind,old,new,options", AUDIT.DRIFT, ids=[f"{d[0]}{'-' + str(d[3]) if d[3] else ''}" for d in AUDIT.DRIFT]
)
def test_drift_picture_skeleton(kind, old, new, options, tmp_path):
    svg = AUDIT._render_drift(kind, old, new, tmp_path, options)
    full = model.InteractiveModel.from_svg(svg).to_dict()
    drawn = set(full["nodes"])
    assert all(e["from"] in drawn and e["to"] in drawn for e in full["edges"])
    assert {n.get("diff") for n in full["nodes"].values()} - {None} <= {
        "added",
        "removed",
        "modified",
        "changed",
        "unchanged",
    }


@requires_dot
@pytest.mark.parametrize(
    "kind,old,new,options", AUDIT.DRIFT, ids=[f"{d[0]}{'-' + str(d[3]) if d[3] else ''}" for d in AUDIT.DRIFT]
)
def test_interactive_drift(kind, old, new, options):
    """Drift pictures [IV7.1]: model == picture, a change facet on every node, the changes listed."""
    from usecvislib.diffrender import interactive_drift

    result = interactive_drift(str(AUDIT.TEMPLATES / old), str(AUDIT.TEMPLATES / new), kind, **options)
    full = result["model"]
    root = ET.fromstring(result["svg"])
    drawn = {g.get("data-node-id") for g in root.iter(f"{SVG_NS}g") if "usv-node" in g.get("class", "").split()}
    assert set(full["nodes"]) == drawn
    assert all("change" in n.get("facets", {}) for n in full["nodes"].values())
    drift = full["views"]["drift"]
    known = drawn | {e["id"] for e in full["edges"]} | set(full["groups"])
    listed = [i for key, ids in drift.items() if key != "inversions" for i in ids]
    assert listed and set(listed) <= known
    assert result["summary"]["total"] > 0
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.validate(full, SCHEMA)
