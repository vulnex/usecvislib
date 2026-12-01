#
# VULNEX -Universal Security Visualization Library-
#
# File: test_interactive_reach.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Reachability in the browser follows the library's own graph.

``reach()`` in usv_interactive.js searches the model's directed edges plus
``views.implied`` (links the path search follows but the picture does not
draw). Here the same search over the model must give what the library's
adjacency gives, from every node of every attack-graph and
privilege-gradient template; a collapsed group's members are its summary
node, as drawn.
"""

import subprocess
import sys
from collections import deque
from pathlib import Path

import pytest

from usecvislib import AttackGraphs, PrivilegeGradient, ThreatModeling
from usecvislib.grouping import SUMMARY_PREFIX
from usecvislib.utils import sanitize_node_id

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"
CASES = [(AttackGraphs, p) for p in sorted((TEMPLATES / "attack-graphs").iterdir())] + [
    (PrivilegeGradient, p) for p in sorted((TEMPLATES / "privilege-gradient").iterdir())
]


def _reach(adjacency, start):
    """Hops from start to every node it reaches (the browser's breadth-first search)."""
    hops = {start: 0}
    queue = deque([start])
    while queue:
        current = queue.popleft()
        for nxt in sorted(adjacency.get(current, ())):
            if nxt not in hops:
                hops[nxt] = hops[current] + 1
                queue.append(nxt)
    return hops


def _model_adjacency(model):
    adjacency = {}
    for a, b in [(e["from"], e["to"]) for e in model["edges"]] + [tuple(p) for p in model["views"].get("implied", [])]:
        adjacency.setdefault(a, set()).add(b)
    return adjacency


def _library_adjacency(viz, model):
    """The library's adjacency with collapsed members mapped to their summary node."""
    summary = {}
    if isinstance(viz, PrivilegeGradient):
        for gid, info in viz.render_view().groups.items():
            if info.collapsed:
                summary.update(
                    {m: sanitize_node_id(SUMMARY_PREFIX + gid) for m in info.members if m not in model["nodes"]}
                )
    adjacency = {}
    for a, targets in viz._adjacency.items():
        for b in targets:
            a2, b2 = summary.get(a, a), summary.get(b, b)
            if a2 != b2:
                adjacency.setdefault(a2, set()).add(b2)
    return adjacency


@pytest.mark.parametrize("cls,template", CASES, ids=lambda c: getattr(c, "name", ""))
def test_model_reach_matches_library(cls, template, tmp_path):
    viz = cls(str(template), str(tmp_path / "out"), format="svg", render_engine="svg")
    model = viz.interactive_model()
    model_adj = _model_adjacency(model)
    library_adj = _library_adjacency(viz, model)
    assert model_adj == library_adj
    for node in model["nodes"]:
        assert _reach(model_adj, node) == _reach(library_adj, node)


def test_implied_links_are_privilege_to_host(tmp_path):
    viz = AttackGraphs(
        str(TEMPLATES / "attack-graphs" / "simple_network.tml"),
        str(tmp_path / "out"),
        format="svg",
        render_engine="svg",
    )
    model = viz.interactive_model()
    implied = model["views"]["implied"]
    assert ["priv_web_root", "webserver"] in implied
    assert all(model["nodes"][a]["kind"] == "privilege" and model["nodes"][b]["kind"] == "host" for a, b in implied)
    # Kept in the minimal model, like every view
    assert viz.interactive_model(details="minimal")["views"]["implied"] == implied


def test_path_fixture_is_current():
    """The browser's path search is tested against this fixture of the library's own results [IV7.4]."""
    script = Path(__file__).resolve().parent.parent / "scripts" / "make_path_fixture.py"
    result = subprocess.run([sys.executable, str(script), "--check"], capture_output=True, text=True)
    assert result.returncode == 0, result.stdout


def test_what_if_views(tmp_path):
    """Exploits name the vulnerability they need; the attack surfaces are the entry points [IV7.5]."""
    viz = AttackGraphs(
        str(TEMPLATES / "attack-graphs" / "simple_network.tml"),
        str(tmp_path / "out"),
        format="svg",
        render_engine="svg",
    )
    views = viz.interactive_model(details="minimal")["views"]
    assert views["requires"] == {
        "exploit_web_rce": ["vuln_web_rce"],
        "exploit_sqli": ["vuln_app_sqli"],
        "exploit_db_default": ["vuln_db_default"],
    }
    assert views["entries"] == ["attacker"]


def test_privilege_gradient_entries(tmp_path):
    """The lowest-trust components are the what-if entry points [IV7.6]."""
    viz = PrivilegeGradient(
        str(TEMPLATES / "privilege-gradient" / "corporate_network.tml"),
        str(tmp_path / "out"),
        format="svg",
        render_engine="svg",
    )
    views = viz.interactive_model(details="minimal")["views"]
    assert views["entries"] == ["ext_user", "attacker"]
    assert views["inversions"]


@pytest.mark.parametrize("template", sorted((TEMPLATES / "threat-models").iterdir()), ids=lambda p: p.name)
def test_threat_views_follow_the_threat_lists(template, tmp_path):
    """views.threats lists each element's threats in the order of its "Threats" list [IV7.7]."""
    model = ThreatModeling(str(template), str(tmp_path / "out"), format="svg", render_engine="svg").interactive_model()
    threats = model["views"]["threats"]
    assert len({t["id"] for t in threats}) == len(threats)
    elements = {**model["nodes"], **{e["id"]: e for e in model["edges"]}}
    for ref, element in elements.items():
        lines = next((li["items"] for li in element.get("lists", []) if li["label"] == "Threats"), [])
        assert [t["category"] for t in threats if t["ref"] == ref] == [line.split(" · ")[0] for line in lines]
    stride = {letter: set(refs) for letter, refs in model["views"]["stride"].items()}
    assert stride == {letter: {t["ref"] for t in threats if t["category"] == letter} for letter in stride}
