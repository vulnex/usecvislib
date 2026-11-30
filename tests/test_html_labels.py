#
# VULNEX -Universal Security Visualization Library-
#
# File: test_html_labels.py
# Author: Simon Roses Femerling
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Names with <, > or & in Graphviz HTML-like labels (they made Graphviz reject the whole picture)."""

import shutil
from pathlib import Path

import pytest

from usecvislib import utils
from usecvislib.maestro import MaestroThreatModel
from usecvislib.privilegegradient import PrivilegeGradient

requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="Graphviz 'dot' not installed")
TEMPLATES = Path(__file__).resolve().parent.parent / "templates"


def test_escape_html_label():
    assert utils.escape_html_label('Vue <3> & "x"\n\tnext') == "Vue &lt;3&gt; &amp; &quot;x&quot; next"
    assert utils.escape_html_label(None) == ""
    assert utils.escape_html_label("a" * 20, max_length=10) == "aaaaaaa..."


def _variant(tmp_path, template: str, replacements: dict[str, str]) -> str:
    text = (TEMPLATES / template).read_text(encoding="utf-8")
    for old, new in replacements.items():
        assert old in text, old
        text = text.replace(old, new)
    path = tmp_path / Path(template).name
    path.write_text(text, encoding="utf-8")
    return str(path)


@requires_dot
@pytest.mark.parametrize("view", ["layered", "graph"])
def test_maestro_agent_and_asset_names(tmp_path, view):
    config = _variant(
        tmp_path,
        "maestro/single-agent-rag.toml",
        {'name = "Support Agent"': 'name = "Support <prod> & co"', 'name = "Customer PII"': 'name = "PII <EU> & US"'},
    )
    MaestroThreatModel(config, str(tmp_path / "out"), format="svg", view=view).build()
    svg = (tmp_path / "out.svg").read_text(encoding="utf-8")
    assert "Support &lt;prod&gt; &amp; co" in svg
    if view == "layered":
        assert "PII &lt;EU&gt; &amp; US" in svg


@requires_dot
def test_privilege_gradient_legend_labels(tmp_path):
    config = _variant(
        tmp_path, "privilege-gradient/corporate_network.tml", {'label = "Data Flow"': 'label = "Data <in> & out"'}
    )
    PrivilegeGradient(config, str(tmp_path / "out"), format="svg").BuildPrivilegeGradient()
    assert "Data &lt;in&gt; &amp; out" in (tmp_path / "out.svg").read_text(encoding="utf-8")
