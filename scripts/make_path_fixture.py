"""Write the path-search fixture for the interaction core's tests [IV7.4].

The browser searches attack paths itself (what-if scenarios, reachability).
``frontend/src/interactive/fixtures/attack_paths.json`` holds real
attack-graph pictures, their interactive models and the library's own
``find_attack_paths`` results, without and with a scenario (nodes removed
from the library's adjacency), so ``usv_interactive.test.js`` can check the
browser finds the same paths. ``tests/test_interactive_reach.py`` fails
while the fixture is out of date.

    python scripts/make_path_fixture.py           # write
    python scripts/make_path_fixture.py --check   # exit 1 if out of date
"""

import json
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from usecvislib import AttackGraphs  # noqa: E402
from usecvislib.svgengine import render_svg_text  # noqa: E402

FIXTURE = ROOT / "frontend" / "src" / "interactive" / "fixtures" / "attack_paths.json"
TEMPLATES = ("simple_network.tml", "corporate_network.tml")


def _paths(viz, adjacency, pairs):
    viz._adjacency = adjacency
    return {f"{s}>{t}": sorted(viz.find_attack_paths(s, t)) for s, t in pairs}


def build() -> dict:
    cases = []
    for name in TEMPLATES:
        with tempfile.TemporaryDirectory() as tmp:
            viz = AttackGraphs(
                str(ROOT / "templates" / "attack-graphs" / name),
                str(Path(tmp) / "out"),
                format="svg",
                render_engine="svg",
            )
            viz.load()
            svg = render_svg_text(viz)
            model = viz.interactive_model(svg=svg)
        pairs = [(p["source"], p["target"]) for p in model["views"].get("attack_paths", [])]
        full = {a: set(b) for a, b in viz._adjacency.items()}
        before = _paths(viz, full, pairs)
        # Scenario: patch the node on most attack paths (not an end)
        counts = Counter(n for paths in before.values() for path in paths for n in path[1:-1])
        removed = min(counts, key=lambda n: (-counts[n], n))
        cut = {a: {b for b in bs if b != removed} for a, bs in full.items() if a != removed}
        cases.append(
            {
                "template": name,
                "svg": svg,
                "model": model,
                "remove": [removed],
                "before": before,
                "after": _paths(viz, cut, [(s, t) for s, t in pairs if removed not in (s, t)]),
            }
        )
    return {"cases": cases}


def main(argv: list[str]) -> int:
    text = json.dumps(build(), indent=1, sort_keys=True) + "\n"
    if "--check" in argv:
        if not FIXTURE.exists() or FIXTURE.read_text(encoding="utf-8") != text:
            print(f"{FIXTURE.relative_to(ROOT)} is out of date: run python scripts/make_path_fixture.py")
            return 1
        return 0
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_text(text, encoding="utf-8")
    print(f"wrote {FIXTURE.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
