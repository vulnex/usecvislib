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
import shutil
from pathlib import Path

import pytest

from usecvislib.svgengine import shapes

REPO = Path(__file__).resolve().parent.parent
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
