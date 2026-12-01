#
# VULNEX -Universal Security Visualization Library-
#
# File: test_dependencygraph.py
# Author: Simon Roses Femerling
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Dependency graphs (mode 8) on the Graphviz engine: loading, validation, rendering."""

import json
import shutil

import pytest

from usecvislib.dependencygraph import DependencyGraph, DependencyGraphError

requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="Graphviz 'dot' not installed")

GRAPH = {
    "title": "App",
    "modules": [
        {"id": "api", "name": "api.main", "group": "api", "sloc": 300},
        {"id": "core", "name": "core.engine", "group": "core", "sloc": 900},
        {"id": "util", "name": "util"},  # ungrouped
        {"id": "requests", "name": "requests", "type": "external", "version": "2.32"},
        {"id": "yaml", "name": "pyyaml", "external": True},
    ],
    "dependencies": [
        {"from": "api", "to": "core", "type": "import", "weight": "heavy"},
        {"from": "core", "to": "util"},
        {"from": "util", "to": "core"},
        {"from": "core", "to": "requests"},
        {"from": "util", "to": "yaml"},
    ],
    "circular": [["core", "util"], {"cycle": ["api", "core"], "severity": "low"}],
}


def _graph(tmp_path, data=None, **kwargs):
    path = tmp_path / "graph.json"
    path.write_text(json.dumps(data if data is not None else GRAPH), encoding="utf-8")
    return DependencyGraph(str(path), str(tmp_path / "out"), **kwargs)


class TestLoading:
    def test_modules_dependencies_and_cycles(self, tmp_path):
        dg = _graph(tmp_path)
        dg.load()
        assert list(dg._modules) == ["api", "core", "util", "requests", "yaml"]
        assert dg._circular == [["core", "util"], ["api", "core"]]  # a list, or a table with "cycle"
        stats = dg.get_stats()
        assert (stats["internal_count"], stats["external_count"]) == (3, 2)

    def test_modules_as_a_table_and_odd_sections(self, tmp_path):
        data = {"modules": {"a": {"name": "A"}, "b": {"name": "B"}}, "dependencies": "a->b", "circular": "x"}
        dg = _graph(tmp_path, data)
        dg.load()
        assert list(dg._modules) == ["a", "b"]
        assert dg._dependencies == [] and dg._circular == []

    def test_unreadable_file(self, tmp_path):
        path = tmp_path / "broken.json"
        path.write_text("{not json", encoding="utf-8")
        with pytest.raises(DependencyGraphError, match="Failed to load dependency graph"):
            DependencyGraph(str(path), str(tmp_path / "out")).load()


class TestValidation:
    def test_a_declared_cycle_must_exist(self, tmp_path):
        dg = _graph(tmp_path)
        dg.load()
        # core <-> util is in the dependencies; api -> core -> api is not (no core -> api)
        assert dg.validate() == ["Circular reference (core -> api) not found in dependencies"]

    def test_every_problem_is_named(self, tmp_path):
        data = {"modules": [{"id": "a"}], "dependencies": [{"to": "a"}, {"from": "a"}, {"from": "x", "to": "y"}]}
        dg = _graph(tmp_path, data)
        dg.load()
        assert dg.validate() == [
            "Dependency 0 has no 'from' field",
            "Dependency 1 has no 'to' field",
            "Dependency from 'x' references undefined module",
            "Dependency to 'y' references undefined module",
        ]

    def test_no_modules(self, tmp_path):
        dg = _graph(tmp_path, {"title": "Empty", "modules": []})
        dg.load()
        assert dg.validate() == ["No modules defined"]


@requires_dot
class TestGraphviz:
    def test_renders_groups_externals_and_versions(self, tmp_path):
        dg = _graph(tmp_path, format="svg")
        dg.BuildDependencyGraph()
        svg = (tmp_path / "out.svg").read_text(encoding="utf-8")
        assert "core.engine" in svg and "util" in svg  # grouped and ungrouped modules
        assert "v2.32" in svg  # an external module's version
        assert "pyyaml" in svg  # external = true without a version

    def test_draw_needs_render(self, tmp_path):
        dg = _graph(tmp_path, format="svg")
        dg.load()
        with pytest.raises(DependencyGraphError, match="Graph not rendered"):
            dg._draw_impl(str(tmp_path / "out"))


@requires_dot
def test_html_label_characters_in_names_and_versions(tmp_path):
    """<, > and & in an HTML-like label must be entities, or Graphviz rejects the picture."""
    data = {
        "modules": [
            {"id": "a", "name": "List<T> & co", "sloc": 10},
            {"id": "b", "name": "lib<x>", "type": "external", "version": "1.0 <beta>"},
        ],
        "dependencies": [{"from": "a", "to": "b"}],
    }
    dg = _graph(tmp_path, data, format="svg")
    dg.BuildDependencyGraph()
    svg = (tmp_path / "out.svg").read_text(encoding="utf-8")
    assert "List&lt;T&gt; &amp; co" in svg and "v1.0 &lt;beta&gt;" in svg
