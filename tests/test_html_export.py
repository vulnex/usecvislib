#
# VULNEX -Universal Security Visualization Library-
#
# File: test_html_export.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Interactive HTML export: format="html" [IV4.1-IV4.7].

No byte-exact goldens: each page embeds the whole interaction core, so a
golden would change with every core edit and prove nothing the structural
checks below don't (one CSP-hashed script, the model as inert JSON, the
picture verbatim, nothing external, deterministic output).
"""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from usecvislib import registry, usecvis, utils
from usecvislib.attacktrees import AttackTrees
from usecvislib.base import VisualizationBase
from usecvislib.svgengine import html_export, render_svg_text

REPO = Path(__file__).resolve().parent.parent
TEMPLATES = REPO / "templates"
requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="graph modules lay out with Graphviz 'dot'")

# module key, template, constructor options, needs dot
CASES = [
    ("attack_tree", "attack-trees/insider_threat.tml", {}, False),
    ("threat_model", "threat-models/web_app.toml", {}, True),
    ("attack_graph", "attack-graphs/corporate_network.tml", {}, True),
    ("privilege_gradient", "privilege-gradient/corporate_network.tml", {}, True),
    ("component_diagram", "architecture/component-diagram-example.json", {}, True),
    ("dependency_graph", "architecture/dependency-graph-example.json", {}, True),
    ("kill_chain", "kill-chains/apt_intrusion.tml", {}, False),
    ("incident_timeline", "timelines/ransomware_incident.tml", {"mode": "swimlane"}, False),
    ("vuln_tree", "vuln-trees/npm_supply_chain.tml", {"mode": "tree"}, False),
    ("maestro", "maestro/multi-agent-support.toml", {"view": "graph"}, True),
]

MODULE_SCRIPT = re.compile(r'<script type="module">(.*?)</script>', re.S)
MODEL_BLOCK = re.compile(r'<script type="application/json" id="usv-model">(.*?)</script>', re.S)


def _export(tmp_path, key, template, options, details="full"):
    viz = registry.by_key(key).load()(
        str(TEMPLATES / template), str(tmp_path / "page"), format="html", render_engine="svg", **options
    )
    viz.interactive_details = details
    viz.build()
    return viz, (tmp_path / "page.html").read_text(encoding="utf-8")


def _check_page(page):
    scripts = re.findall(r"<script\b[^>]*>", page)
    assert scripts == ['<script type="application/json" id="usv-model">', '<script type="module">']
    (script,) = MODULE_SCRIPT.findall(page)
    csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', page).group(1)
    assert f"script-src {html_export.script_hash(script)};" in csp
    assert "default-src 'none'" in csp and "connect-src" not in csp
    assert "import {" not in script and "</script" not in script
    # Nothing is fetched: no external src / href (only fragment links and data: URIs)
    assert re.findall(r'\b(?:src|href)="(?!#|data:)[^"]*"', page) == []
    return script, json.loads(MODEL_BLOCK.search(page).group(1))


@pytest.mark.parametrize(
    "key,template,options",
    [pytest.param(k, t, o, marks=[requires_dot] if dot else [], id=k) for k, t, o, dot in CASES],
)
def test_page_per_module(tmp_path, key, template, options):
    viz, page = _export(tmp_path, key, template, options)
    _, model = _check_page(page)
    svg = render_svg_text(viz)
    assert model == viz.interactive_model(svg=svg)
    assert svg.split("?>", 1)[-1].strip() in page  # the picture, verbatim (XML declaration dropped)
    assert page.startswith("<!DOCTYPE html>") and "<title>" in page


def test_deterministic(tmp_path):
    _, first = _export(tmp_path / "a", "attack_tree", "attack-trees/insider_threat.tml", {})
    _, second = _export(tmp_path / "b", "attack_tree", "attack-trees/insider_threat.tml", {})
    assert first == second


def test_minimal_details(tmp_path):
    _, page = _export(tmp_path, "attack_tree", "attack-trees/insider_threat.tml", {}, details="minimal")
    _, model = _check_page(page)
    assert "metadata" not in model
    assert not any({"description", "fields", "lists", "tags"} & set(n) for n in model["nodes"].values())
    assert "details: minimal" in page


HOSTILE = [
    "</script><script>alert(1)</script>",
    '<img src=x onerror="alert(2)">',
    "\"' onload=alert(3) x='",
    "line\u2028separator & <b>bold</b>",
]


def test_hostile_labels_stay_inert(tmp_path):
    nodes = "\n".join(f'"{label}" = {{}}' for label in (h.replace('"', '\\"') for h in HOSTILE))
    edges = ", ".join(f'{{to = "{h}"}}' for h in (x.replace('"', '\\"') for x in HOSTILE))
    cfg = tmp_path / "evil.toml"
    cfg.write_text(
        f'[tree]\nname = "Evil"\nroot = "Goal"\n[nodes]\n"Goal" = {{}}\n{nodes}\n[edges]\n"Goal" = [{edges}]\n'
    )
    at = AttackTrees(str(cfg), str(tmp_path / "evil"), format="html", render_engine="svg")
    at.build()
    page = (tmp_path / "evil.html").read_text(encoding="utf-8")
    _, model = _check_page(page)  # still exactly two script tags, CSP hash intact
    assert sorted(n["label"] for n in model["nodes"].values()) == sorted(["Goal", *HOSTILE])  # round-trips exactly
    body = MODEL_BLOCK.sub("", MODULE_SCRIPT.sub("", page))
    for raw in ("<script>alert(1)", "<img src=x", "<b>bold</b>"):
        assert raw not in body  # escaped inside the SVG text, never markup
    assert "\u2028" not in MODEL_BLOCK.search(page).group(1)


def test_html_needs_the_svg_engine(tmp_path):
    with pytest.raises(utils.ConfigError, match="render_engine='svg'"):
        AttackTrees(str(TEMPLATES / "attack-trees/insider_threat.tml"), str(tmp_path / "x"), format="html")


def _cli(*args):
    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    return subprocess.run([sys.executable, "-m", "usecvislib.usecvis", *args], capture_output=True, text=True, env=env)


class TestCli:
    TEMPLATE = str(TEMPLATES / "attack-trees/insider_threat.tml")

    def test_html_and_details(self, tmp_path):
        out = tmp_path / "tree"
        done = _cli(
            "-i",
            self.TEMPLATE,
            "-o",
            str(out),
            "-m",
            "0",
            "-f",
            "html",
            "--render-engine",
            "svg",
            "--details",
            "minimal",
        )
        assert done.returncode == 0, done.stderr
        _, model = _check_page((tmp_path / "tree.html").read_text(encoding="utf-8"))
        assert not any("fields" in n for n in model["nodes"].values())

    @pytest.mark.parametrize(
        "args,message",
        [
            (["-f", "html"], "add --render-engine svg"),
            (["-f", "png", "--details", "minimal"], "--details applies to -f html only"),
            (["-f", "html", "--render-engine", "svg", "--details", "lots"], "Invalid --details"),
        ],
    )
    def test_rejects(self, tmp_path, args, message):
        done = _cli("-i", self.TEMPLATE, "-o", str(tmp_path / "x"), "-m", "0", *args)
        assert done.returncode != 0 and message in done.stdout + done.stderr

    def test_report(self, tmp_path):
        """--html-report and its options [IV7.13]."""
        logo = tmp_path / "logo.png"
        logo.write_bytes(b"\x89PNG\r\n\x1a\nfake")
        done = _cli(
            "-i", self.TEMPLATE, "-o", str(tmp_path / "tree"), "-m", "0", "-f", "html", "--render-engine", "svg",
            "--report-title", "Insider review", "--classification", "TLP:AMBER", "--report-footer", "ACME",
            "--report-logo", str(logo), "--redact", "CVSS vector",
        )  # fmt: skip
        assert done.returncode == 0, done.stderr
        page = (tmp_path / "tree.html").read_text(encoding="utf-8")
        assert "<h1>Insider review</h1>" in page and page.count("TLP:AMBER</div>") == 2
        assert '<section id="findings"' in page and "data:image/png;base64," in page
        _, model = _check_page(page)
        assert not any(f["label"] == "CVSS vector" for n in model["nodes"].values() for f in n.get("fields", []))

    @pytest.mark.parametrize(
        "args,message",
        [
            (["-f", "png", "--html-report"], "--html-report and its options apply to -f html only"),
            (["-f", "html", "--render-engine", "svg", "--report-logo", "logo.exe"], "Invalid --report-logo"),
        ],
    )
    def test_report_rejects(self, tmp_path, args, message):
        done = _cli("-i", self.TEMPLATE, "-o", str(tmp_path / "x"), "-m", "0", *args)
        assert done.returncode != 0 and message in done.stdout + done.stderr

    def test_report_options_do_not_outlive_the_run(self, tmp_path):
        """main() sets --details / --html-report as class defaults; a later run in the process sees none."""
        html = ["-m", "0", "-f", "html", "--render-engine", "svg"]
        assert usecvis.main(["-i", self.TEMPLATE, "-o", str(tmp_path / "r"), *html, "--html-report"]) == 0
        assert '<section id="findings"' in (tmp_path / "r.html").read_text(encoding="utf-8")
        assert VisualizationBase.report_options is None and VisualizationBase.interactive_details == "full"
        assert usecvis.main(["-i", self.TEMPLATE, "-o", str(tmp_path / "p"), *html]) == 0
        assert '<section id="findings"' not in (tmp_path / "p.html").read_text(encoding="utf-8")
