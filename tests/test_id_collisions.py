#
# VULNEX -Universal Security Visualization Library-
#
# File: test_id_collisions.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Node ids that collide once sanitized are a validation error [IV0.7, IV0.8].

Diagrams name nodes by ``utils.sanitize_node_id(id)``: anything outside
``[A-Za-z0-9_-]`` becomes ``_`` and a leading digit gets ``n_``. Before this
check, ``web.01`` and ``web_01`` (or one id used in two sections) silently
became one node: the Graphviz engine merged them, so one element vanished
from the picture (the last label won), and the SVG engine drew two nodes
with the same ``data-node-id``. ``validate()`` reported nothing.
"""

import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from usecvislib import registry, utils
from usecvislib.attackgraphs import AttackGraphs
from usecvislib.attacktrees import AttackTrees
from usecvislib.threatmodeling import ThreatModeling

REPO = Path(__file__).resolve().parent.parent
SVG_NS = "{http://www.w3.org/2000/svg}"
requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="graph painters lay out with Graphviz 'dot'")


class TestFindIdCollisions:
    def test_two_ids_sanitizing_alike(self):
        errors = utils.find_id_collisions([("web.01", "host"), ("web_01", "host"), ("db", "host")])
        assert errors == [
            "IDs 'web.01', 'web_01' both become 'web_01' in the diagram and would be drawn as one node; rename one"
        ]

    def test_three_ids_sanitizing_alike(self):
        (error,) = utils.find_id_collisions([("a.b", "n"), ("a b", "n"), ("a/b", "n")])
        assert "IDs 'a.b', 'a b', 'a/b' all become 'a_b'" in error and error.endswith("rename all but one")

    def test_leading_digit_prefix_collides(self):
        (error,) = utils.find_id_collisions([("1a", "node"), ("n_1a", "node")])
        assert "become 'n_1a'" in error

    def test_one_id_in_two_sections(self):
        (error,) = utils.find_id_collisions([("web", "host"), ("web", "vulnerability")])
        assert error == "ID 'web' is used by 2 elements (host, vulnerability); they would be drawn as one node"

    def test_same_element_listed_twice_is_fine(self):
        # e.g. an attack tree's root, which is also listed under [nodes]
        assert utils.find_id_collisions([("Goal", "node"), ("Goal", "node"), ("Leaf", "node")]) == []

    def test_no_collisions(self):
        assert utils.find_id_collisions([("a", "n"), ("b", "n"), ("A", "n")]) == []


class TestSectionIds:
    def test_dict_and_list_forms(self):
        assert utils.section_ids({"a": {}, "b": {}}) == ["a", "b"]
        assert utils.section_ids([{"id": "a"}, {"label": "no id"}, "junk"]) == ["a", "item_1"]
        assert utils.section_ids(None) == []


def _write(tmp_path: Path, name: str, text: str) -> str:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return str(path)


class TestValidate:
    def test_attack_graph(self, tmp_path):
        cfg = _write(
            tmp_path,
            "ag.toml",
            """
[graph]
name = "collision"
[[hosts]]
id = "web.01"
label = "Web dot"
[[hosts]]
id = "web_01"
label = "Web underscore"
""",
        )
        errors = AttackGraphs(cfg, str(tmp_path / "out")).validate()
        assert any("'web.01', 'web_01' both become 'web_01'" in e for e in errors)

    def test_attack_graph_id_shared_by_host_and_vulnerability(self, tmp_path):
        cfg = _write(
            tmp_path,
            "ag.toml",
            """
[graph]
name = "shared"
[[hosts]]
id = "web"
[[vulnerabilities]]
id = "web"
host = "web"
cvss = 5.0
""",
        )
        errors = AttackGraphs(cfg, str(tmp_path / "out")).validate()
        assert any("ID 'web' is used by 2 elements (host, vulnerability)" in e for e in errors)

    def test_attack_tree(self, tmp_path):
        cfg = _write(
            tmp_path,
            "at.toml",
            """
[tree]
name = "collision"
root = "Goal"
[nodes]
"Goal" = {}
"Screenshot/Photo" = {}
"Screenshot Photo" = {}
[edges]
"Goal" = [{to = "Screenshot/Photo"}, {to = "Screenshot Photo"}]
""",
        )
        errors = AttackTrees(cfg, str(tmp_path / "out")).validate()
        assert any("both become 'Screenshot_Photo'" in e for e in errors)

    def test_threat_model_across_sections(self, tmp_path):
        cfg = _write(
            tmp_path,
            "tm.toml",
            """
[model]
name = "collision"
[externals."user.app"]
label = "User"
[processes."user_app"]
label = "App"
""",
        )
        errors = ThreatModeling(cfg, str(tmp_path / "out")).validate()
        assert any("'user.app', 'user_app' both become 'user_app'" in e for e in errors)


MODULES = {
    "attack_tree": ("attack-trees/*", {}),
    "threat_model": ("threat-models/*", {}),
    "attack_graph": ("attack-graphs/*", {}),
    "privilege_gradient": ("privilege-gradient/*", {}),
    "component_diagram": ("architecture/component-*", {}),
    "dependency_graph": ("architecture/dependency-*", {}),
    "kill_chain": ("kill-chains/*", {}),
    "incident_timeline": ("timelines/*", {}),
    "vuln_tree": ("vuln-trees/*", {}),
    "maestro": ("maestro/*", {"view": "graph"}),
}
CASES = [
    (key, path)
    for key, (pattern, _) in MODULES.items()
    for path in sorted((REPO / "templates").glob(pattern))
    if path.suffix in (".toml", ".tml", ".json", ".yaml")
]


@pytest.mark.parametrize("key,template", CASES, ids=[f"{k}:{p.name}" for k, p in CASES])
def test_templates_have_no_collisions(key, template, tmp_path):
    viz = registry.by_key(key).load()(str(template), str(tmp_path / "out"), **MODULES[key][1])
    assert not [e for e in viz.validate() if "drawn as one node" in e]


@requires_dot
@pytest.mark.parametrize("key,template", CASES, ids=[f"{k}:{p.name}" for k, p in CASES])
def test_node_ids_hook_covers_every_drawn_node(key, template, tmp_path):
    """``_node_ids()`` lists every node the SVG engine draws, so the check sees them all.

    Only collapsed privilege-gradient group cards (``__group_*``, synthetic
    and named by the module) are drawn without being listed.
    """
    viz = registry.by_key(key).load()(
        str(template), str(tmp_path / "out"), format="svg", styleid="sv_default", render_engine="svg", **MODULES[key][1]
    )
    viz.build()
    root = ET.parse(tmp_path / "out.svg").getroot()
    drawn = {g.get("data-node-id") for g in root.iter(f"{SVG_NS}g") if "usv-node" in g.get("class", "").split()}
    listed = {utils.sanitize_node_id(node_id) for node_id, _ in viz._node_ids()}
    assert {i for i in drawn - listed if not str(i).startswith("__group_")} == set()
