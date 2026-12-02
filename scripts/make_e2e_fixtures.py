"""Write the browser end-to-end fixtures [IV7.14].

``frontend/e2e/fixtures/`` holds what the Playwright tests drive:

- ``pages/``: interactive HTML exports made by the library (opened from
  ``file://``, no server): an attack-graph report, a threat model, an
  attack tree and an engagement (a tab per picture).
- ``api/``: the API responses the web app needs for its tests (styles,
  formats, engines, every SVG-engine module's interactive picture and
  validation, an engagement), served by ``page.route`` instead of an API.

Everything comes from the API in-process (FastAPI TestClient), so the tests
run against what the library really produces. ``tests/test_e2e_fixtures.py``
fails while the fixtures are out of date (an interaction-core change, for
one, changes every page).

    python scripts/make_e2e_fixtures.py           # write
    python scripts/make_e2e_fixtures.py --check   # exit 1 if out of date
"""

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
os.environ["USECVISLIB_AUTH_ENABLED"] = "false"

FIXTURES = ROOT / "frontend" / "e2e" / "fixtures"
TEMPLATES = ROOT / "templates"
ENGAGEMENT = TEMPLATES / "engagements" / "log4shell_response"

# name -> (route, template, extra query)
PAGES = {
    "attack_graph_report.html": (
        "attack-graph",
        "attack-graphs/simple_network.tml",
        {"report": "true", "report_title": "Simple network review", "classification": "Confidential"},
    ),
    "threat_model.html": ("threat-model", "threat-models/web_app.toml", {}),
    "attack_tree.html": ("attack-tree", "attack-trees/insider_threat.tml", {}),
}

# Each module panel's template for the web app's smoke tests: /interactive and /validate responses
MODULES = {
    "attack-tree": "attack-trees/insider_threat.tml",
    "attack-graph": "attack-graphs/simple_network.tml",
    "threat-model": "threat-models/web_app.toml",
    "privilege-gradient": "privilege-gradient/corporate_network.tml",
    "component-diagram": "architecture/component-diagram-example.json",
    "dependency-graph": "architecture/dependency-graph-example.json",
    "kill-chain": "kill-chains/apt_intrusion.tml",
    "timeline": "timelines/ransomware_incident.tml",
    "vuln-tree": "vuln-trees/java_log4shell.tml",
    "maestro": "maestro/multi-agent-support.toml",
    "matrix": "matrices/control_coverage.toml",
    "control-flow": "control-flow/parse_packet_overflow.toml",
}

# Grouping fixtures: name -> (route, template, query)
GROUPING = [
    ("analyze_attack_graph", "analyze/attack-graph", "attack-graphs/simple_network.tml", {"group_by": "ip/24"}),
    (
        "interactive_attack_graph_collapsed",
        "interactive/attack-graph",
        "attack-graphs/simple_network.tml",
        {"group_by": "ip/24", "collapse": "all"},
    ),
    ("analyze_privilege_gradient", "analyze/privilege-gradient", "privilege-gradient/ad_tiers_grouped.tml", {}),
    (
        "interactive_privilege_gradient_grouped",
        "interactive/privilege-gradient",
        "privilege-gradient/ad_tiers_grouped.tml",
        {},
    ),
]


def _upload(path: Path) -> dict:
    return {"file": (path.name, path.read_bytes(), "application/octet-stream")}


def build() -> dict[str, str]:
    """Fixture path (relative to FIXTURES) -> content."""
    from fastapi.testclient import TestClient

    from api.main import app

    client = TestClient(app)

    def ok(response):
        if response.status_code != 200:
            raise RuntimeError(f"{response.request.url}: {response.status_code} {response.text[:200]}")
        return response

    out: dict[str, str] = {}
    for name, (route, template, extra) in PAGES.items():
        params = {"format": "html", "render_engine": "svg", **extra}
        out[f"pages/{name}"] = ok(
            client.post(f"/visualize/{route}", files=_upload(TEMPLATES / template), params=params)
        ).text

    def as_json(data) -> str:
        return json.dumps(data, indent=1, sort_keys=True, ensure_ascii=False) + "\n"

    for name in ("styles", "formats", "engines"):
        out[f"api/{name}.json"] = as_json(ok(client.get(f"/{name}")).json())
    for route, template in MODULES.items():
        name = route.replace("-", "_")
        picture = client.post(f"/interactive/{route}", files=_upload(TEMPLATES / template))
        out[f"api/interactive_{name}.json"] = as_json(ok(picture).json())
        if route != "threat-model":  # threat models have no /validate route
            validation = client.post(f"/validate/{route}", files=_upload(TEMPLATES / template))
            out[f"api/validate_{name}.json"] = as_json(ok(validation).json())
    # Trend chart (Matplotlib, no interactive view): its statistics and validation
    trend = TEMPLATES / "trends" / "engagement_metrics.toml"
    out["api/analyze_trend.json"] = as_json(ok(client.post("/analyze/trend", files=_upload(trend))).json())
    out["api/validate_trend.json"] = as_json(ok(client.post("/validate/trend", files=_upload(trend))).json())
    # Grouping: the groups /analyze lists, a collapsed attack graph, a grouped gradient
    for name, route, template, params in GROUPING:
        out[f"api/{name}.json"] = as_json(
            ok(client.post(f"/{route}", files=_upload(TEMPLATES / template), params=params)).json()
        )
    # Drift of a privilege gradient: picture, change summary and inversions
    drift = {
        "old_file": (
            "q1.tml",
            (TEMPLATES / "drift/privilege_gradient_q1.tml").read_bytes(),
            "application/octet-stream",
        ),
        "new_file": (
            "q2.tml",
            (TEMPLATES / "drift/privilege_gradient_q2.tml").read_bytes(),
            "application/octet-stream",
        ),
    }
    out["api/interactive_drift_privilege_gradient.json"] = as_json(
        ok(client.post("/interactive/drift", files=drift)).json()
    )
    q1, q2 = (
        (TEMPLATES / "drift/privilege_gradient_q1.tml").read_bytes(),
        (TEMPLATES / "drift/privilege_gradient_q2.tml").read_bytes(),
    )
    series = [
        ("files", (name, data, "application/octet-stream"))
        for name, data in (("q1.tml", q1), ("q2.tml", q2), ("q3.tml", q1))
    ]
    out["api/diff_series_privilege_gradient.json"] = as_json(ok(client.post("/diff/series", files=series)).json())
    out["api/diff_compare_privilege_gradient.json"] = as_json(
        ok(client.post("/diff/compare", files=drift, params={"generate_report": "true"})).json()
    )
    # Control flow: statistics, a server path search, and the drift of the two login builds
    parse = TEMPLATES / "control-flow" / "parse_packet_overflow.toml"
    out["api/analyze_control_flow.json"] = as_json(
        ok(client.post("/analyze/control-flow", files=_upload(parse))).json()
    )
    paths = {"function": "parse_packet", "source": "b0", "target": "b3"}
    out["api/control_flow_paths.json"] = as_json(
        ok(client.post("/control-flow/paths", files=_upload(parse), params=paths)).json()
    )
    builds = {
        f"{key}_file": (name, (TEMPLATES / "control-flow" / name).read_bytes(), "application/octet-stream")
        for key, name in (("old", "auth_check_v1.toml"), ("new", "auth_check_v2.toml"))
    }
    out["api/interactive_drift_control_flow.json"] = as_json(ok(client.post("/interactive/drift", files=builds)).json())
    out["api/diff_compare_control_flow.json"] = as_json(
        ok(client.post("/diff/compare", files=builds, params={"generate_report": "true"})).json()
    )
    files = [
        ("manifest", ("engagement.toml", (ENGAGEMENT / "engagement.toml").read_bytes(), "application/octet-stream"))
    ]
    files += [
        ("files", (p.name, p.read_bytes(), "application/octet-stream"))
        for p in sorted(ENGAGEMENT.iterdir())
        if p.name != "engagement.toml"
    ]
    out["api/engagement.json"] = as_json(ok(client.post("/interactive/engagement", files=files)).json())
    page = client.post("/interactive/engagement", files=files, params={"format": "html"})
    out["pages/engagement.html"] = ok(page).text
    return out


def main(argv: list[str]) -> int:
    fixtures = build()
    if "--check" in argv:
        stale = [
            name
            for name, text in fixtures.items()
            if not (FIXTURES / name).exists() or (FIXTURES / name).read_text(encoding="utf-8") != text
        ]
        if stale:
            print(f"Out of date: {', '.join(stale)}. Run python scripts/make_e2e_fixtures.py")
            return 1
        return 0
    for name, text in fixtures.items():
        path = FIXTURES / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    print(f"wrote {len(fixtures)} fixtures to {FIXTURES.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
