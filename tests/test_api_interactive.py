#
# VULNEX -Universal Security Visualization Library-
#
# File: test_api_interactive.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""POST /interactive/<module>: an SVG-engine picture and its interactive model [IV0.22-IV0.25].

Also covers /analyze/attack-paths taking drawn (sanitized) ids.
"""

import json
import os
import re
import shutil
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
os.environ["USECVISLIB_AUTH_ENABLED"] = "false"

from fastapi.testclient import TestClient

from api.config import MAX_CONFIG_FILE_SIZE, limiter
from api.main import app

client = TestClient(app)
TEMPLATES = Path(__file__).resolve().parent.parent / "templates"
requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="graph modules lay out with Graphviz 'dot'")

# route, template, needs dot (Graphviz layout oracle)
ROUTES = [
    ("attack-tree", "attack-trees/insider_threat.tml", False),
    ("threat-model", "threat-models/web_app.toml", True),
    ("attack-graph", "attack-graphs/corporate_network.tml", True),
    ("privilege-gradient", "privilege-gradient/corporate_network.tml", True),
    ("component-diagram", "architecture/component-diagram-example.json", True),
    ("dependency-graph", "architecture/dependency-graph-example.json", True),
    ("kill-chain", "kill-chains/apt_intrusion.tml", False),
    ("timeline", "timelines/ransomware_incident.tml", False),
    ("vuln-tree", "vuln-trees/npm_supply_chain.tml", False),
    ("maestro", "maestro/multi-agent-support.toml", True),
]


@pytest.fixture(autouse=True)
def reset_rate_limits():
    limiter.reset()
    yield
    limiter.reset()


def _post(route: str, template: str, **params):
    path = TEMPLATES / template
    files = {"file": (path.name, path.read_bytes(), "application/octet-stream")}
    return client.post(f"/interactive/{route}", files=files, params=params)


def _drawn_node_ids(svg: str) -> set[str]:
    ids = set()
    for group in re.findall(r"<g [^>]*>", svg):
        if re.search(r'class="[^"]*\busv-node\b', group):
            ids.add(re.search(r'data-node-id="([^"]*)"', group).group(1))
    return ids


@pytest.mark.parametrize(
    "route,template", [pytest.param(r, t, marks=[requires_dot] if dot else []) for r, t, dot in ROUTES]
)
def test_picture_and_model(route, template):
    response = _post(route, template)
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["svg"].startswith("<?xml") and 'data-usv-engine="svg"' in body["svg"]
    model = body["model"]
    assert model["version"] == 1 and model["title"]
    assert set(model["nodes"]) == _drawn_node_ids(body["svg"])  # one render: model == picture
    assert any("fields" in n or "lists" in n or "description" in n for n in model["nodes"].values())


def test_minimal_details():
    full = _post("attack-tree", "attack-trees/insider_threat.tml").json()["model"]
    minimal = _post("attack-tree", "attack-trees/insider_threat.tml", details="minimal").json()["model"]
    assert set(minimal["nodes"]) == set(full["nodes"])
    assert "metadata" not in minimal
    assert not any({"description", "fields", "lists", "tags"} & set(n) for n in minimal["nodes"].values())


def test_svg_style_preset():
    body = _post("kill-chain", "kill-chains/apt_intrusion.tml", style="sv_dark").json()
    assert 'data-usv-theme="sv_dark"' in body["svg"]


def test_graphviz_style_is_a_client_error():
    response = _post("kill-chain", "kill-chains/apt_intrusion.tml", style="kc_light")
    assert response.status_code == 400
    assert "sv_*" in response.json()["detail"]


def test_mode_reaches_the_module():
    tree = _post("vuln-tree", "vuln-trees/npm_supply_chain.tml").json()["model"]
    pruned = _post("vuln-tree", "vuln-trees/npm_supply_chain.tml", mode="vulnerable_only").json()["model"]
    assert 0 < len(pruned["nodes"]) < len(tree["nodes"])


@requires_dot
def test_grouping_reaches_the_module():
    model = _post("attack-graph", "attack-graphs/corporate_network.tml", group_by="zone").json()["model"]
    assert model["groups"] and any(g["members"] for g in model["groups"].values())


def test_unknown_detail_level_is_rejected():
    assert _post("attack-tree", "attack-trees/insider_threat.tml", details="everything").status_code == 422


def test_bad_extension_and_bad_content():
    bad_ext = client.post("/interactive/attack-tree", files={"file": ("tree.exe", b"x", "application/octet-stream")})
    assert bad_ext.status_code == 400
    bad_toml = client.post(
        "/interactive/attack-tree", files={"file": ("tree.toml", b"[[[", "application/octet-stream")}
    )
    assert bad_toml.status_code == 400


def test_upload_size_limit():
    big = b"#" * (MAX_CONFIG_FILE_SIZE + 1)
    response = client.post("/interactive/attack-tree", files={"file": ("tree.toml", big, "application/octet-stream")})
    assert response.status_code == 413


def test_requires_api_key_when_auth_is_on():
    with patch.dict(
        os.environ,
        {"USECVISLIB_AUTH_ENABLED": "true", "USECVISLIB_API_KEY": "test-api-key-12345", "USECVISLIB_API_KEYS": ""},
    ):
        import importlib

        import api.auth
        import api.main

        importlib.reload(api.auth)
        importlib.reload(api.main)
        secured = TestClient(api.main.app)
        path = TEMPLATES / "attack-trees/insider_threat.tml"
        files = {"file": (path.name, path.read_bytes(), "application/octet-stream")}
        assert secured.post("/interactive/attack-tree", files=files).status_code == 401
        ok = secured.post("/interactive/attack-tree", files=files, headers={"X-API-Key": "test-api-key-12345"})
        assert ok.status_code == 200
    importlib.reload(api.auth)
    importlib.reload(api.main)


ATTACK_GRAPH_WITH_DOTTED_IDS = b"""
[graph]
name = "dotted ids"
[[hosts]]
id = "internet"
label = "Internet"
[[hosts]]
id = "web.01"
label = "Web"
[[privileges]]
id = "db.root"
label = "DB root"
host = "web.01"
[[network_edges]]
from = "internet"
to = "web.01"
[[network_edges]]
from = "web.01"
to = "db.root"
"""


@pytest.mark.parametrize("source,target", [("internet", "db.root"), ("internet", "db_root")])
def test_attack_paths_accepts_drawn_ids(source, target):
    files = {"file": ("ag.toml", ATTACK_GRAPH_WITH_DOTTED_IDS, "application/octet-stream")}
    response = client.post("/analyze/attack-paths", files=files, params={"source": source, "target": target})
    assert response.status_code == 200, response.text
    (path,) = response.json()["paths"]
    assert path["path"] == ["internet", "web.01", "db.root"]  # ids as written in the file
    assert path["node_ids"] == ["internet", "web_01", "db_root"]  # ids as drawn / in the interactive model


# --------------------------------------------------------------------------
# format=html on /visualize: the interactive page [IV4.5]
# --------------------------------------------------------------------------


def _visualize(route: str, template: str, **params):
    path = TEMPLATES / template
    files = {"file": (path.name, path.read_bytes(), "application/octet-stream")}
    return client.post(f"/visualize/{route}", files=files, params=params)


def test_visualize_html_page():
    response = _visualize("attack-tree", "attack-trees/insider_threat.tml", format="html", render_engine="svg")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/html")
    page = response.text
    assert page.startswith("<!DOCTYPE html>") and 'id="usv-model"' in page and "Content-Security-Policy" in page
    assert '"fields"' in page


def test_visualize_html_minimal():
    page = _visualize(
        "kill-chain", "kill-chains/apt_intrusion.tml", format="html", render_engine="svg", details="minimal"
    ).text
    assert "details: minimal" in page and '"fields"' not in page


@pytest.mark.parametrize("route,template", [(r, t) for r, t, _ in ROUTES])
def test_visualize_html_needs_the_svg_engine(route, template):
    response = _visualize(route, template, format="html", render_engine="graphviz")
    assert response.status_code == 400, response.text
    assert "render_engine='svg'" in response.json()["detail"]


def test_html_rejected_without_an_svg_engine():
    path = next((TEMPLATES / "custom-diagrams").rglob("*.toml"))
    files = {"file": (path.name, path.read_bytes(), "application/octet-stream")}
    response = client.post("/custom-diagrams/visualize", files=files, params={"format": "html"})
    assert response.status_code == 400 and "no SVG engine" in response.json()["detail"]


def test_formats_lists_html():
    assert "html" in client.get("/formats").json()["formats"]


# --------------------------------------------------------------------------
# Drift [IV7.1]
# --------------------------------------------------------------------------


def _drift_files(kind="attack_graph"):
    old, new = (
        ("drift/attack_graph_week1.tml", "drift/attack_graph_week2.tml")
        if kind == "attack_graph"
        else ("drift/privilege_gradient_q1.tml", "drift/privilege_gradient_q2.tml")
    )
    return {
        "old_file": (Path(old).name, (TEMPLATES / old).read_bytes(), "application/octet-stream"),
        "new_file": (Path(new).name, (TEMPLATES / new).read_bytes(), "application/octet-stream"),
    }


@requires_dot
@pytest.mark.parametrize("kind", ["attack_graph", "privilege_gradient"])
def test_interactive_drift(kind):
    response = client.post("/interactive/drift", files=_drift_files(kind))
    assert response.status_code == 200, response.text
    body = response.json()
    assert set(body["model"]["nodes"]) == _drawn_node_ids(body["svg"])
    assert "drift" in body["model"]["views"] and body["summary"]["total"] > 0
    if kind == "privilege_gradient":
        assert body["inversions"]


@requires_dot
def test_drift_html_page():
    ok = client.post("/diff/render", files=_drift_files(), params={"format": "html", "render_engine": "svg"})
    assert ok.status_code == 200 and ok.headers["content-type"].startswith("text/html")
    assert '"drift"' in ok.text
    graphviz = client.post("/diff/render", files=_drift_files(), params={"format": "html"})
    assert graphviz.status_code == 400


# --- Engagements [IV7.10] ---------------------------------------------------

ENGAGEMENT = TEMPLATES / "engagements" / "log4shell_response"


def _engagement(manifest: bytes, configs: list[tuple[str, bytes]], **params):
    files = [("manifest", ("engagement.toml", manifest, "application/octet-stream"))]
    files += [("files", (name, content, "application/octet-stream")) for name, content in configs]
    return client.post("/interactive/engagement", files=files, params=params)


def _engagement_configs():
    return [(p.name, p.read_bytes()) for p in sorted(ENGAGEMENT.iterdir()) if p.name != "engagement.toml"]


@requires_dot
def test_engagement_pictures_and_links():
    response = _engagement((ENGAGEMENT / "engagement.toml").read_bytes(), _engagement_configs())
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["name"] == "Log4Shell response: payments-svc"
    assert [p["id"] for p in body["pictures"]] == ["dependencies", "attack_paths", "intrusion"]
    for picture in body["pictures"]:
        assert _drawn_node_ids(picture["svg"]) == set(picture["model"]["nodes"])
    keys = {link["key"] for link in body["links"]}
    assert {"cve:CVE-2021-44228", "attack:T1190", "label:payments-svc"} <= keys
    minimal = _engagement(
        (ENGAGEMENT / "engagement.toml").read_bytes(), _engagement_configs(), details="minimal"
    ).json()
    assert "cve:CVE-2021-44228" not in {link["key"] for link in minimal["links"]}


@pytest.mark.parametrize(
    "manifest,configs,message",
    [
        # The manifest names a file that was not uploaded
        (b'[[pictures]]\nid = "a"\nmodule = "vuln_tree"\nconfig = "missing.tml"\n', [], "not found"),
        # Folders are not uploads: config paths cannot leave the request's folder
        (b'[[pictures]]\nid = "a"\nmodule = "vuln_tree"\nconfig = "../x.tml"\n', [], "outside the manifest's folder"),
        (b'[[pictures]]\nid = "a"\nmodule = "binary"\nconfig = "a.tml"\n', [("a.tml", b"")], "unknown module"),
        # An option the module does not take is a 400, not a 500
        (
            b'[[pictures]]\nid = "a"\nmodule = "vuln_tree"\nconfig = "a.tml"\noptions = { group_by = "zone" }\n',
            [("a.tml", b"")],
            "does not take",
        ),
        (b"[engagement]\n", [], "lists no pictures"),
        (b"[[pictures]]\n", [(".hidden.tml", b"")], "Invalid config file name"),
        (b"[[pictures]]\n", [("a.exe", b"")], "Unsupported"),
        (b"[[pictures]]\n", [("a.tml", b""), ("a.tml", b"")], "uploaded twice"),
    ],
)
def test_engagement_rejects(manifest, configs, message):
    response = _engagement(manifest, configs or [("unused.tml", b"")])
    assert response.status_code == 400, response.text
    assert message.lower() in response.json()["detail"].lower()


@requires_dot
def test_engagement_resolves_image_ids():
    """A config's image_id draws its image, as when the picture is uploaded alone."""
    tree = b"""[tree]
name = "T"
root = "Goal"
[nodes.Goal]
label = "Goal"
image_id = "img-1"
[nodes.Step]
label = "Step"
[[edges.Goal]]
to = "Step"
"""
    manifest = b'[[pictures]]\nid = "t"\nmodule = "attack_tree"\nconfig = "tree.tml"\n'
    icon = "bundled:aws/Networking-Content-Delivery/CloudFront"
    with patch("api.helpers.resolve_image_id", return_value=icon) as resolve:
        response = _engagement(manifest, [("tree.tml", tree)])
    assert response.status_code == 200, response.text
    resolve.assert_called_once()
    assert "data:image/" in response.json()["pictures"][0]["svg"]


# --- Report export [IV7.13] -------------------------------------------------


@requires_dot
def test_visualize_report():
    path = TEMPLATES / "attack-graphs" / "simple_network.tml"
    files = {
        "file": (path.name, path.read_bytes(), "application/octet-stream"),
        "logo": ("logo.png", b"\x89PNG\r\n\x1a\nfake", "image/png"),
    }
    params = {
        "format": "html",
        "render_engine": "svg",
        "report_title": "ACME <review>",
        "classification": "Confidential",
        "report_footer": "Client: ACME",
        "redact": "Host, CVSS vector",
    }
    response = client.post("/visualize/attack-graph", files=files, params=params)
    assert response.status_code == 200, response.text
    page = response.text
    assert "<h1>ACME &lt;review&gt;</h1>" in page
    assert page.count('<div class="classification">Confidential</div>') == 2
    assert '<section id="findings"' in page and 'src="data:image/png;base64,' in page
    model = json.loads(re.search(r'id="usv-model">(.*?)</script>', page, re.S).group(1))
    assert not {f["label"] for n in model["nodes"].values() for f in n.get("fields", [])} & {"Host", "CVSS vector"}


def test_report_needs_html():
    response = _visualize("kill-chain", "kill-chains/apt_intrusion.tml", format="svg", render_engine="svg", report=True)
    assert response.status_code == 400
    assert "format=html" in response.json()["detail"]


@pytest.mark.parametrize(
    "logo,status",
    [
        (("evil.html", b"<script>", "text/html"), 400),
        (("big.png", b"0" * (512 * 1024 + 1), "image/png"), 413),
    ],
)
def test_report_rejects_bad_logos(logo, status):
    path = TEMPLATES / "kill-chains" / "apt_intrusion.tml"
    files = {"file": (path.name, path.read_bytes(), "application/octet-stream"), "logo": logo}
    response = client.post("/visualize/kill-chain", files=files, params={"format": "html", "render_engine": "svg"})
    assert response.status_code == status


def test_plain_html_has_no_report():
    response = _visualize("kill-chain", "kill-chains/apt_intrusion.tml", format="html", render_engine="svg")
    assert response.status_code == 200
    assert '<section id="findings"' not in response.text


@requires_dot
def test_engagement_page():
    response = _engagement((ENGAGEMENT / "engagement.toml").read_bytes(), _engagement_configs(), format="html")
    assert response.status_code == 200, response.text
    assert response.headers["content-type"].startswith("text/html")
    assert response.text.count('<template id="usv-picture-') == 6  # each picture light and dark
