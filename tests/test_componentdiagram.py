#
# VULNEX -Universal Security Visualization Library-
#
# File: test_componentdiagram.py
# Author: Simon Roses Femerling
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Component diagrams (mode 7) on the Graphviz engine: loading, validation, rendering."""

import json
import shutil

import pytest

from usecvislib.componentdiagram import ComponentDiagram, ComponentDiagramError

requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="Graphviz 'dot' not installed")

DIAGRAM = {
    "title": "Shop",
    "layers": [
        {
            "name": "Edge",
            "components": [
                {"id": "web", "name": "Web", "type": "frontend", "tech": "Vue <3>"},
                {"id": "odd", "name": "Odd", "type": "gizmo"},  # unknown type: drawn as a box
                {"name": "no id"},  # skipped
            ],
        },
        {"name": "Data", "components": [{"id": "db", "name": "Orders DB", "type": "database"}]},
    ],
    "connections": [
        {"from": "web", "to": "db", "label": "SQL", "style": "sync", "protocol": "TCP"},
        {"from": "odd", "to": "db", "style": "async"},
    ],
}


def _diagram(tmp_path, data=None, **kwargs):
    path = tmp_path / "diagram.json"
    path.write_text(json.dumps(data if data is not None else DIAGRAM), encoding="utf-8")
    return ComponentDiagram(str(path), str(tmp_path / "out"), **kwargs)


class TestLoading:
    def test_components_and_connections(self, tmp_path):
        cd = _diagram(tmp_path)
        cd.load()
        assert {"web", "odd", "db"} <= set(cd._components)
        assert [c["from"] for c in cd._connections] == ["web", "odd"]
        stats = cd.get_stats()
        assert (stats["total_layers"], stats["total_connections"]) == (2, 2)

    def test_connections_that_are_not_a_list_are_ignored(self, tmp_path):
        cd = _diagram(tmp_path, {**DIAGRAM, "connections": {"web": "db"}})
        cd.load()
        assert cd._connections == []

    def test_unreadable_file(self, tmp_path):
        path = tmp_path / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(ComponentDiagramError, match="Failed to load component diagram"):
            ComponentDiagram(str(path), str(tmp_path / "out")).load()


class TestValidation:
    def test_unknown_type_and_component_without_id(self, tmp_path):
        cd = _diagram(tmp_path)
        cd.load()
        assert cd.validate() == [
            "Component 2 of layer 'Edge' has no id: it is not drawn",
            "Component 'odd' has unknown type 'gizmo'",
        ]

    def test_every_problem_is_named(self, tmp_path):
        data = {
            "layers": [{"name": "L", "components": [{"id": "a", "type": "service"}]}],
            "connections": [
                {"to": "a"},
                {"from": "a"},
                {"from": "ghost", "to": "a"},
                {"from": "a", "to": "phantom", "style": "teleport"},
            ],
        }
        cd = _diagram(tmp_path, data)
        cd.load()
        assert cd.validate() == [
            "Connection 0 has no 'from' field",
            "Connection 1 has no 'to' field",
            "Connection from 'ghost' references undefined component",
            "Connection to 'phantom' references undefined component",
            "Connection 3 uses undefined style 'teleport'",
        ]

    def test_empty_diagram(self, tmp_path):
        cd = _diagram(tmp_path, {"title": "Empty", "layers": []})
        cd.load()
        assert cd.validate() == ["Missing or empty 'layers' section", "No components defined in any layer"]


@requires_dot
class TestGraphviz:
    def test_renders_layers_shapes_and_labels(self, tmp_path):
        cd = _diagram(tmp_path, format="svg")
        cd.BuildComponentDiagram()
        svg = (tmp_path / "out.svg").read_text(encoding="utf-8")
        assert "Orders DB" in svg and "Vue &lt;3&gt;" in svg  # the tech line, escaped
        assert "no id" not in svg
        assert "cluster" in svg  # one cluster per layer

    def test_draw_needs_render(self, tmp_path):
        cd = _diagram(tmp_path, format="svg")
        cd.load()
        with pytest.raises(ComponentDiagramError, match="Graph not rendered"):
            cd._draw_impl(str(tmp_path / "out"))
