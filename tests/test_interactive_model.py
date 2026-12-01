#
# VULNEX -Universal Security Visualization Library-
#
# File: test_interactive_model.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""The interactive model: skeleton from the SVG, details, serialization [IV0.9-IV0.11]."""

import json
from importlib.resources import files

import pytest

from usecvislib.attacktrees import AttackTrees
from usecvislib.svgengine import model as M

SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" data-usv-engine="svg" data-usv-module="attackgraphs">'
    '<g class="usv-cluster" data-group-id="dmz" data-label="DMZ"></g>'
    '<g class="usv-node usv-sev--high" data-node-id="web_01" data-label="Web" data-kind="host" data-cvss="8.1"></g>'
    '<g class="usv-node usv-node--inferred" data-node-id="db" data-label="DB" data-kind="host" data-diff="added"></g>'
    '<g class="usv-node" data-node-id="db" data-label="duplicate" data-kind="host"></g>'
    '<g class="usv-edge usv-edge--network" data-from="web_01" data-to="db"></g>'
    '<g class="usv-edge usv-edge--network usv-edge--inferred" data-from="web_01" data-to="db"></g>'
    '<g class="usv-phase" data-group-id="recon" data-kind="phase" data-label="Recon"></g>'
    "</svg>"
)


@pytest.fixture
def model():
    return M.InteractiveModel.from_svg(SVG)


class TestSkeleton:
    def test_nodes(self, model):
        web, db = model.nodes["web_01"], model.nodes["db"]
        assert (web.label, web.kind, web.severity, web.cvss) == ("Web", "host", "high", 8.1)
        assert db.inferred and db.diff == "added"
        assert db.label == "DB"  # a duplicate id keeps the first node

    def test_edges_get_stable_ids_per_pair(self, model):
        assert [e.id for e in model.edges] == ["web_01>db#0", "web_01>db#1"]
        assert [e.kind for e in model.edges] == ["network", "network"]
        assert [e.inferred for e in model.edges] == [False, True]

    def test_groups(self, model):
        assert (model.groups["dmz"].kind, model.groups["dmz"].label) == ("cluster", "DMZ")
        assert model.groups["recon"].kind == "phase"

    def test_nested_group_parent(self):
        svg = SVG.replace(
            '<g class="usv-phase"',
            '<g class="usv-cluster" data-group-id="dmz_web" data-parent="dmz"></g><g class="usv-phase"',
        ).replace('data-group-id="recon"', 'data-group-id="recon" data-parent="not_drawn"')
        model = M.InteractiveModel.from_svg(svg)
        assert model.groups["dmz_web"].parent == "dmz"
        assert model.groups["recon"].parent is None  # parent not drawn
        assert model.to_dict()["groups"]["dmz_web"]["parent"] == "dmz"

    def test_rejects_non_engine_svg(self):
        with pytest.raises(ValueError, match="SVG-engine"):
            M.InteractiveModel.from_svg('<svg xmlns="http://www.w3.org/2000/svg"></svg>')


class TestEnrichment:
    def test_lookup_by_original_id(self, model):
        node = model.node("web.01")  # sanitized like the painters do
        assert node is model.nodes["web_01"] and node.enriched
        assert model.node("missing") is None
        assert len(model.edges_between("web.01", "db")) == 2
        assert model.group("dmz") is model.groups["dmz"]

    def test_assign(self, model):
        node = model.node("web_01")
        model.assign(node, "dmz")
        model.assign(node, "dmz")
        model.assign(model.node("db"), "not drawn")
        assert node.group == "dmz" and model.groups["dmz"].members == ["web_01"]
        assert model.nodes["db"].group is None

    def test_fields(self, model):
        node = model.node("web_01")
        for label, value in (("Empty", ""), ("None", None), ("List", []), ("OS", "Linux"), ("Admin", True),
                             ("Ports", [80, 443])):  # fmt: skip
            node.add_field(label, value)
        node.add_list("CVEs", ["CVE-1", "", None, "CVE-2"])
        node.add_list("Nothing", [])
        node.set_description("x" * (M.TEXT_CAP + 10))
        node.add_tags(["dmz", "dmz", ""])
        assert node.fields == [("OS", "Linux"), ("Admin", "yes"), ("Ports", "80, 443")]
        assert node.lists == [("CVEs", ["CVE-1", "CVE-2"])]
        assert len(node.description) == M.TEXT_CAP and node.description.endswith("…")
        assert node.tags == ["dmz"]


class TestSerialize:
    def test_full_and_minimal(self, model):
        node = model.node("web_01")
        node.add_field("OS", "Linux")
        node.set_description("Front door")
        model.set_metadata(type("Meta", (), {"name": "Net", "author": "VULNEX", "version": "1.0"})())
        full, minimal = model.to_dict("full"), model.to_dict("minimal")
        assert full["title"] == minimal["title"] == "Net"
        assert full["metadata"] == {"author": "VULNEX", "version": "1.0"} and "metadata" not in minimal
        assert full["nodes"]["web_01"]["fields"] == [{"label": "OS", "value": "Linux"}]
        assert minimal["nodes"]["web_01"] == {"label": "Web", "kind": "host", "severity": "high", "cvss": 8.1}
        assert full["edges"][1] == {
            "id": "web_01>db#1",
            "from": "web_01",
            "to": "db",
            "kind": "network",
            "inferred": True,
        }

    def test_list_cap(self, model):
        model.node("web_01").add_list("Many", [str(i) for i in range(M.LIST_CAP + 7)])
        items = model.to_dict()["nodes"]["web_01"]["lists"][0]["items"]
        assert len(items) == M.LIST_CAP + 1 and items[-1] == "+7 more"

    def test_facets(self, model):
        model.nodes["db"].severity = "critical"
        model.add_facet("zone", ["dmz", None, "dmz", "internal"])
        facets = model.to_dict()["facets"]
        assert facets["kind"] == ["host"]
        assert facets["severity"] == ["critical", "high"]  # severity order, not drawing order
        assert facets["group"] == ["dmz", "recon"]
        assert facets["zone"] == ["dmz", "internal"]

    def test_per_node_facet_values(self, model):
        model.add_facet("coverage", ["covered", "gap"])  # declared display order
        model.set_facet(model.node("db"), "coverage", "gap")
        model.set_facet(model.node("web_01"), "coverage", "partial")
        model.set_facet(model.node("web_01"), "stride", ["S", "", "T"])
        model.set_facet(model.node("db"), "zone", None)
        out = model.to_dict("minimal")  # facets drive filtering, so minimal keeps them
        assert out["nodes"]["web_01"]["facets"] == {"coverage": "partial", "stride": ["S", "T"]}
        assert out["nodes"]["db"]["facets"] == {"coverage": "gap"}
        assert out["facets"]["coverage"] == ["covered", "gap", "partial"]
        assert out["facets"]["stride"] == ["S", "T"] and "zone" not in out["facets"]

    def test_unknown_detail_level(self, model):
        with pytest.raises(ValueError, match="details"):
            model.to_dict("everything")


class TestSchema:
    def test_schema_ships_with_the_package(self):
        schema = json.loads(files("usecvislib").joinpath("models/interactive_model.schema.json").read_text())
        assert schema["properties"]["version"] == {"const": M.MODEL_VERSION}

    def test_model_validates(self, model):
        jsonschema = pytest.importorskip("jsonschema")
        schema = json.loads(files("usecvislib").joinpath("models/interactive_model.schema.json").read_text())
        model.node("web_01").add_list("CVEs", ["CVE-1"])
        model.assign(model.node("web_01"), "dmz")
        for details in M.DETAIL_LEVELS:
            jsonschema.validate(model.to_dict(details), schema)


class TestInteractiveModelApi:
    TEMPLATE = "templates/attack-trees/insider_threat.tml"

    def test_needs_svg_engine_unless_svg_given(self, tmp_path):
        at = AttackTrees(self.TEMPLATE, str(tmp_path / "out"))
        with pytest.raises(ValueError, match="render_engine='svg'"):
            at.interactive_model()

    def test_paints_in_memory(self, tmp_path):
        at = AttackTrees(self.TEMPLATE, str(tmp_path / "out"), format="svg", render_engine="svg")
        m = at.interactive_model()
        assert m["module"] == "attacktrees" and m["title"] == "Insider Threat"
        assert "Malicious_Insider" in m["nodes"] and not list(tmp_path.iterdir())  # nothing written

    def test_uses_given_svg(self, tmp_path):
        at = AttackTrees(self.TEMPLATE, str(tmp_path / "out"), format="svg", render_engine="svg")
        at.build()
        svg = (tmp_path / "out.svg").read_text(encoding="utf-8")
        assert (
            AttackTrees(self.TEMPLATE, str(tmp_path / "x")).interactive_model(svg=svg)["nodes"]
            == (at.interactive_model()["nodes"])
        )


class TestUsersOwnFields:
    """Scalar config keys a module doesn't read show as details [IV6.6]."""

    def test_extras(self, model):
        node = model.node("web_01")
        node.add_field("OS", "Linux")
        node.add_extras(
            {"owner": "SOC team", "ticket_id": "JIRA-123", "os": "Linux", "fillcolor": "#f00", "_layer": "x",
             "tags": ["a"], "meta": {"k": 1}, "empty": "", "OS": "dup"},
            known={"os"},
        )  # fmt: skip
        assert node.fields == [("OS", "Linux"), ("Owner", "SOC team"), ("Ticket id", "JIRA-123")]

    def test_from_a_module(self, tmp_path):
        from usecvislib.killchain import KillChain

        cfg = tmp_path / "kc.toml"
        cfg.write_text(
            '[killchain]\nname = "K"\nframework = "kill_chain"\n'
            '[techniques."T1566"]\nname = "Phish"\nphase = "Delivery"\nseverity = "high"\n'
            'owner = "SOC team"\nfillcolor = "#ff0000"\n'
        )
        model = KillChain(str(cfg), str(tmp_path / "o"), format="svg", render_engine="svg").interactive_model()
        fields = {f["label"]: f["value"] for f in model["nodes"]["T1566"]["fields"]}
        assert fields["Owner"] == "SOC team" and "Fillcolor" not in fields
