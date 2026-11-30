#
# VULNEX -Universal Security Visualization Library-
#
# File: test_report.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Report export: findings per module, branding, redaction and escaping [IV7.12]."""

import base64
import json
import re
from pathlib import Path

import pytest

from usecvislib import registry
from usecvislib.svgengine import html_export, render_svg_text
from usecvislib.svgengine.report import ReportOptions, findings, findings_html, redact

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"

# module key, template, the finding sections expected
CASES = [
    ("attack_tree", "attack-trees/insider_threat.tml", ["Steps by CVSS"]),
    ("threat_model", "threat-models/web_app.toml", ["STRIDE threats"]),
    ("attack_graph", "attack-graphs/simple_network.tml", ["Attack paths", "Critical nodes", "Vulnerabilities"]),
    ("privilege_gradient", "privilege-gradient/corporate_network.tml", ["Privilege inversions"]),
    ("component_diagram", "architecture/component-diagram-example.json", []),
    ("dependency_graph", "architecture/dependency-graph-example.json", ["Dependency cycles"]),
    ("kill_chain", "kill-chains/apt_intrusion.tml", ["Coverage gaps (neither detected nor mitigated)"]),
    ("incident_timeline", "timelines/ransomware_incident.tml", ["Response metrics", "Events"]),
    ("vuln_tree", "vuln-trees/java_log4shell.tml", ["Vulnerabilities and remediation", "Critical path"]),
    ("maestro", "maestro/multi-agent-support.toml", ["Threats by element", "Cross-layer chains"]),
]


def _viz(key, template, out, fmt="svg"):
    kwargs = {"view": "graph"} if key == "maestro" else {}
    return registry.by_key(key).load()(str(TEMPLATES / template), str(out), format=fmt, render_engine="svg", **kwargs)


@pytest.mark.parametrize("key,template,titles", CASES, ids=[c[0] for c in CASES])
def test_findings_per_module(key, template, titles, tmp_path):
    model = _viz(key, template, tmp_path / "out").interactive_model()
    sections = findings(model)
    assert [s["title"] for s in sections] == titles
    for section in sections:
        assert section["rows"]
        for row in section["rows"]:
            assert len(row["cells"]) == len(section["columns"])
            ref = row["ref"]
            if ref is not None:  # every row names a drawn element
                drawn = model["nodes"] if ref["type"] == "node" else {e["id"] for e in model["edges"]}
                assert ref["id"] in drawn


def test_threat_rows_carry_the_threat_text(tmp_path):
    model = _viz("threat_model", "threat-models/web_app.toml", tmp_path / "out").interactive_model()
    rows = findings(model)[0]["rows"]
    assert len(rows) == len(model["views"]["threats"])
    assert all(not re.search(r"\(CVSS [0-9.]+\)$", r["cells"][2]) for r in rows)  # the score has its own column
    assert [float(r["cells"][3] or 0) for r in rows] == sorted((float(r["cells"][3] or 0) for r in rows), reverse=True)
    # Minimal models have no threat texts: the ids stand in
    minimal = findings(
        _viz("threat_model", "threat-models/web_app.toml", tmp_path / "m").interactive_model(details="minimal")
    )
    assert {r["cells"][2] for r in minimal[0]["rows"]} <= {t["id"] for t in model["views"]["threats"]}


def test_threats_past_the_list_cap_show_their_id():
    # An element's "Threats" list keeps 50 lines then "+N more": threat 51 is not "+2 more"
    lines = [f"T · Threat {n}" for n in range(1, 51)] + ["+2 more"]
    model = {
        "module": "dfd",
        "nodes": {"db": {"label": "DB", "lists": [{"label": "Threats", "items": lines}]}},
        "edges": [],
        "views": {"threats": [{"id": f"T-{n}", "category": "T", "ref": "db"} for n in range(1, 53)]},
    }
    texts = [r["cells"][2] for r in findings(model)[0]["rows"]]
    assert texts[:50] == [f"Threat {n}" for n in range(1, 51)]
    assert texts[50:] == ["T-51", "T-52"]


def _page(tmp_path, options, key="attack_graph", template="attack-graphs/simple_network.tml"):
    viz = _viz(key, template, tmp_path / "out")
    viz.load()
    svg = render_svg_text(viz)
    return html_export.build(viz, svg, report=options)


def _embedded_model(page):
    text = re.search(r'id="usv-model">(.*?)</script>', page, re.S).group(1)
    return json.loads(text)


class TestPage:
    def test_branding_and_findings(self, tmp_path):
        page = _page(
            tmp_path, ReportOptions(title="ACME perimeter", classification="Confidential", footer="Client: ACME")
        )
        assert "<h1>ACME perimeter</h1>" in page
        assert page.count('<div class="classification">Confidential</div>') == 2  # top and bottom
        assert "Client: ACME" in page
        assert '<section id="findings"' in page and "<h3>Attack paths" in page
        assert 'data-ref-type="node" data-ref-id="priv_web_user"' in page
        assert "findings: document.getElementById('findings')" in page

    def test_no_findings_option_and_plain_export_unchanged(self, tmp_path):
        assert '<section id="findings"' not in _page(tmp_path, ReportOptions(findings=False))
        plain = _page(tmp_path, None)
        assert '<section id="findings"' not in plain and "classification" not in plain.split("<style>")[0]

    def test_text_is_escaped(self, tmp_path):
        evil = '<img src=x onerror=alert(1)>"'
        page = _page(tmp_path, ReportOptions(title=evil, classification=evil, footer=evil))
        assert "<img src=x" not in page
        assert "&lt;img src=x onerror=alert(1)&gt;" in page
        html = findings_html(
            [
                {
                    "title": evil,
                    "columns": [evil],
                    "rows": [{"ref": {"type": "node", "id": evil}, "cells": [evil]}],
                    "note": "",
                }
            ]
        )
        assert "<img" not in html and 'data-ref-id="&lt;img src=x onerror=alert(1)&gt;&quot;"' in html

    def test_redaction_reaches_details_findings_and_json(self, tmp_path):
        page = _page(
            tmp_path,
            ReportOptions(redact=["Host", "cvss vector", "description"]),
        )
        model = _embedded_model(page)
        labels = {f["label"] for n in model["nodes"].values() for f in n.get("fields", [])}
        assert not labels & {"Host", "CVSS vector"}
        assert not any("description" in n for n in model["nodes"].values())
        assert "Database using default credentials" not in page
        # Nor the picture's own description, in the page header
        assert "Basic attack graph example for learning" not in page
        assert "Basic attack graph example for learning" in _page(tmp_path, ReportOptions())
        # The Host column of the findings is empty once Host is redacted
        vulns = re.search(r"<h3>Vulnerabilities.*?</table>", page, re.S).group(0)
        assert "<td>Web Server</td>" not in vulns

    def test_redact_leaves_the_input_alone(self):
        model = {
            "nodes": {"a": {"label": "A", "fields": [{"label": "IP", "value": "10.0.0.1"}]}},
            "edges": [],
            "groups": {},
        }
        assert "fields" not in redact(model, ["ip"])["nodes"]["a"]
        assert model["nodes"]["a"]["fields"]


class TestLogo:
    def test_file_becomes_a_data_uri(self, tmp_path):
        logo = tmp_path / "logo.png"
        logo.write_bytes(b"\x89PNG\r\n\x1a\nfake")
        uri = ReportOptions(logo=str(logo)).logo_uri()
        assert uri == "data:image/png;base64," + base64.b64encode(logo.read_bytes()).decode()
        assert f'<img class="logo" alt="" src="{uri}">' in _page(tmp_path, ReportOptions(logo=str(logo)))

    @pytest.mark.parametrize(
        "logo,message",
        [
            ("data:text/html;base64,PGI+", "data:image URI"),
            ("data:image/png,raw", "data:image URI"),
            ("evil.exe", "Unsupported logo type"),
        ],
    )
    def test_rejected(self, logo, message):
        with pytest.raises(ValueError, match=message):
            ReportOptions(logo=logo).logo_uri()

    def test_size_limit(self, tmp_path):
        big = tmp_path / "big.png"
        big.write_bytes(b"0" * (512 * 1024 + 1))
        with pytest.raises(ValueError, match="larger than 512 KB"):
            ReportOptions(logo=str(big)).logo_uri()
