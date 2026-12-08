#
# VULNEX -Universal Security Visualization Library-
#
# File: audit_interactive_contract.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Audit the SVG engine's interactivity contract over every template [IV0.1].

Renders every template of every SVG-engine module (all views/modes, plus the
drift renders) and checks the markup the interactive layer relies on:

- nodes: ``g.usv-node`` with ``data-node-id``, ``data-label``, ``data-kind``;
  node ids unique within one SVG
- edges: ``g.usv-edge`` with ``data-from`` / ``data-to`` naming drawn nodes
- rails: ``g.usv-rail`` with ``data-edges`` (shared attack-tree rails), each
  ``src>dst`` entry naming a drawn edge
- flows: ``g.usv-flow`` (kill chain phase progression) naming drawn groups
- badges: ``g.usv-badge`` with ``data-ref`` naming a drawn node; edge labels
  (``g.usv-edge-label``) with ``data-from`` / ``data-to`` naming a drawn edge
- groups: cluster / zone / phase / lane / layer / band groups with
  ``data-group-id``
- other: ``<g>`` elements carrying ``data-*`` that are none of the above
  (candidates the contract may be missing)

The report is the checklist for IV0.2-IV0.5 in
devnotes/INTERACTIVE_VISUALIZATIONS.md. The graph painters need ``dot``, so
run it in the API image with the repo mounted:

    docker run --rm -v "$PWD":/repo -w /repo -e PYTHONPATH=/repo/src \\
        --entrypoint python usecvislib-usecvislib-api \\
        scripts/audit_interactive_contract.py

Exits 1 when any contract issue is found (0 when clean).
"""

import argparse
import json
import sys
import tempfile
import traceback
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
TEMPLATES = REPO / "templates"
SUFFIXES = (".toml", ".tml", ".json", ".yaml", ".yml")
SVG_NS = "{http://www.w3.org/2000/svg}"

# Registry key -> (template glob, constructor variants). Each variant is the
# extra keyword arguments of one render; the SVG engine paints only these.
MODULES = {
    "attack_tree": ("attack-trees/*", [{}]),
    "threat_model": ("threat-models/*", [{}]),
    "attack_graph": ("attack-graphs/*", [{}]),
    "privilege_gradient": ("privilege-gradient/*", [{}]),
    "component_diagram": ("architecture/component-*", [{}]),
    "dependency_graph": ("architecture/dependency-*", [{}]),
    "kill_chain": ("kill-chains/*", [{}]),
    "incident_timeline": ("timelines/*", [{"mode": m} for m in ("swimlane", "gantt", "vertical", "compact")]),
    "vuln_tree": ("vuln-trees/*", [{"mode": m} for m in ("tree", "vulnerable_only", "critical_path")]),
    "matrix": ("matrices/*", [{}]),
    "maestro": ("maestro/*", [{"view": "graph"}]),
    "control_flow": ("control-flow/*", [{"view": "function"}, {"view": "callgraph"}]),
}

# Drift renders (diff marks): type, earlier, later, extra render_diff options
DRIFT = [
    ("attack_graph", "drift/attack_graph_week1.tml", "drift/attack_graph_week2.tml", {}),
    ("attack_graph", "drift/attack_graph_week1.tml", "drift/attack_graph_week2.tml", {"group_by": "zone"}),
    ("privilege_gradient", "drift/privilege_gradient_q1.tml", "drift/privilege_gradient_q2.tml", {}),
    ("control_flow", "control-flow/auth_check_v1.toml", "control-flow/auth_check_v2.toml", {}),
]

NODE_ATTRS = ("data-node-id", "data-label", "data-kind")
GROUP_CLASSES = {"usv-group", "usv-cluster", "usv-zone", "usv-phase", "usv-lane", "usv-layer", "usv-band"}
# Decoration that carries data-* but is not an interactive element on its own
DECORATION = {"usv-badge", "usv-edge-label", "usv-label", "usv-legend", "usv-junction", "usv-hop"}
EXAMPLES = 3  # example ids kept per issue


@dataclass
class ModuleReport:
    """Issues and inventory for one module, summed over its renders."""

    renders: int = 0
    failures: list[str] = field(default_factory=list)
    nodes: int = 0
    edges: int = 0
    groups: int = 0
    issues: dict[str, Counter] = field(default_factory=lambda: defaultdict(Counter))
    examples: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))
    inventory: Counter = field(default_factory=Counter)

    def flag(self, issue: str, where: str, example: str) -> None:
        self.issues[issue][where] += 1
        if len(self.examples[issue]) < EXAMPLES:
            self.examples[issue].append(f"{where}: {example}")

    @property
    def issue_count(self) -> int:
        return sum(sum(c.values()) for c in self.issues.values())


def _classes(el: ET.Element) -> list[str]:
    return el.get("class", "").split()


def _data(el: ET.Element) -> dict[str, str]:
    return {k: v for k, v in el.attrib.items() if k.startswith("data-")}


def audit_svg(svg_text: str, where: str, report: ModuleReport) -> None:
    """Check one rendered SVG against the contract and add to ``report``."""
    root = ET.fromstring(svg_text)  # noqa: S314 - our own render, not untrusted input
    node_ids: Counter = Counter()
    group_ids: set[str] = set()
    edges: list[tuple[str, str]] = []
    flows: list[tuple[str, str]] = []
    rail_edges: list[str] = []
    badge_refs: list[str] = []
    label_edges: list[str] = []

    for g in root.iter(f"{SVG_NS}g"):
        classes = _classes(g)
        if not classes:
            continue
        data = _data(g)
        report.inventory[classes[0]] += 1

        if "usv-node" in classes:
            report.nodes += 1
            missing = [a for a in NODE_ATTRS if not g.get(a)]
            if missing:
                report.flag(f"node missing {', '.join(missing)}", where, " ".join(classes))
            if g.get("data-node-id"):
                node_ids[g.get("data-node-id")] += 1
        elif "usv-edge" in classes:
            report.edges += 1
            src, dst = g.get("data-from"), g.get("data-to")
            if not src or not dst:
                report.flag("edge missing data-from/data-to", where, " ".join(classes))
            else:
                edges.append((src, dst))
        elif "usv-badge" in classes:
            if not g.get("data-ref"):
                report.flag("badge missing data-ref", where, " ".join(classes))
            else:
                badge_refs.append(g.get("data-ref"))
        elif "usv-edge-label" in classes:
            if not g.get("data-from") or not g.get("data-to"):
                report.flag("edge label missing data-from/data-to", where, " ".join(classes))
            else:
                label_edges.append(f"{g.get('data-from')}>{g.get('data-to')}")
        elif "usv-rail" in classes:
            if not g.get("data-edges"):
                report.flag("rail missing data-edges", where, " ".join(classes))
            rail_edges += g.get("data-edges", "").split()
        elif "usv-flow" in classes:
            if not g.get("data-from") or not g.get("data-to"):
                report.flag("flow missing data-from/data-to", where, " ".join(classes))
            else:
                flows.append((g.get("data-from"), g.get("data-to")))
        elif GROUP_CLASSES.intersection(classes):
            report.groups += 1
            if not g.get("data-group-id"):
                report.flag("group missing data-group-id", where, " ".join(classes))
            else:
                group_ids.add(g.get("data-group-id"))
        elif data and not DECORATION.intersection(classes):
            keys = ",".join(sorted(k[5:] for k in data))
            report.flag("unclassified element with data-*", where, f"{' '.join(classes)} [{keys}]")

    for node_id, count in node_ids.items():
        if count > 1:
            report.flag("duplicate data-node-id", where, f"{node_id} x{count}")
    for src, dst in edges:
        for end in (src, dst):
            if end not in node_ids:
                report.flag("edge endpoint is not a drawn node", where, f"{src} -> {dst} ({end})")
    drawn = {f"{src}>{dst}" for src, dst in edges}
    for entry in rail_edges:
        if entry not in drawn:
            report.flag("rail data-edges entry is not a drawn edge", where, entry)
    for ref in badge_refs:
        if ref not in node_ids:
            report.flag("badge data-ref is not a drawn node", where, ref)
    for entry in label_edges:
        if entry not in drawn:
            report.flag("edge label names no drawn edge", where, entry)
    for src, dst in flows:
        for end in (src, dst):
            if end not in group_ids:
                report.flag("flow endpoint is not a drawn group", where, f"{src} -> {dst} ({end})")


def _render(cls: type, template: Path, out_dir: Path, variant: dict) -> str:
    out = out_dir / "out"
    viz = cls(str(template), str(out), format="svg", styleid="sv_default", render_engine="svg", **variant)
    viz.build()
    return (out_dir / "out.svg").read_text(encoding="utf-8")


def _render_drift(kind: str, old: str, new: str, out_dir: Path, options: dict) -> str:
    from usecvislib.diffrender import render_diff

    out = out_dir / "drift"
    render_diff(
        str(TEMPLATES / old), str(TEMPLATES / new), kind, str(out), format="svg", render_engine="svg", **options
    )
    return (out_dir / "drift.svg").read_text(encoding="utf-8")


def _label(template: Path, variant: dict) -> str:
    name = template.relative_to(TEMPLATES).as_posix()
    return name + "".join(f" [{k}={v}]" for k, v in variant.items())


def run(only: list[str]) -> dict[str, ModuleReport]:
    from usecvislib import registry

    reports: dict[str, ModuleReport] = {}
    supported = {m.key: m for m in registry.svg_modules()}
    for key, (pattern, variants) in MODULES.items():
        if only and key not in only:
            continue
        if key not in supported:
            raise SystemExit(f"{key}: no SVG painter registered (update MODULES)")
        cls = supported[key].load()
        report = reports[key] = ModuleReport()
        templates = sorted(p for p in TEMPLATES.glob(pattern) if p.suffix in SUFFIXES)
        for template in templates:
            for variant in variants:
                where = _label(template, variant)
                with tempfile.TemporaryDirectory() as tmp:
                    try:
                        svg = _render(cls, template, Path(tmp), variant)
                    except Exception as exc:  # report every failure, keep going
                        report.failures.append(f"{where}: {type(exc).__name__}: {exc}")
                        continue
                report.renders += 1
                audit_svg(svg, where, report)

    for kind, old, new, options in DRIFT:
        if only and kind not in only:
            continue
        report = reports.setdefault(kind, ModuleReport())
        where = f"drift {Path(old).stem}->{Path(new).stem}" + "".join(f" [{k}={v}]" for k, v in options.items())
        with tempfile.TemporaryDirectory() as tmp:
            try:
                svg = _render_drift(kind, old, new, Path(tmp), options)
            except Exception as exc:
                report.failures.append(f"{where}: {type(exc).__name__}: {exc}")
                continue
        report.renders += 1
        audit_svg(svg, where, report)
    return reports


def to_markdown(reports: dict[str, ModuleReport]) -> str:
    lines = ["# Interactive contract audit", ""]
    lines += ["| Module | Renders | Failed | Nodes | Edges | Groups | Issues |", "|---|---|---|---|---|---|---|"]
    for key, r in reports.items():
        lines.append(
            f"| {key} | {r.renders} | {len(r.failures)} | {r.nodes} | {r.edges} | {r.groups} | {r.issue_count} |"
        )
    for key, r in reports.items():
        lines += ["", f"## {key}", ""]
        if not r.issues and not r.failures:
            lines.append("Clean.")
        for issue, per_render in sorted(r.issues.items()):
            lines.append(f"- **{issue}**: {sum(per_render.values())} in {len(per_render)} render(s)")
            lines += [f"  - e.g. `{ex}`" for ex in r.examples[issue]]
        for failure in r.failures:
            lines.append(f"- **render failed**: {failure}")
        inventory = ", ".join(f"`{c}` {n}" for c, n in r.inventory.most_common())
        lines += ["", f"<sub>`<g>` classes: {inventory}</sub>"]
    return "\n".join(lines) + "\n"


def to_json(reports: dict[str, ModuleReport]) -> str:
    return json.dumps(
        {
            key: {
                "renders": r.renders,
                "failures": r.failures,
                "nodes": r.nodes,
                "edges": r.edges,
                "groups": r.groups,
                "issues": {issue: dict(c) for issue, c in r.issues.items()},
                "examples": dict(r.examples),
                "inventory": dict(r.inventory),
            }
            for key, r in reports.items()
        },
        indent=2,
        sort_keys=True,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Audit the SVG engine's interactivity contract.")
    parser.add_argument(
        "--module", action="append", default=[], choices=sorted(MODULES), help="limit to a module (repeatable)"
    )
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    args = parser.parse_args(argv)
    try:
        reports = run(args.module)
    except Exception:
        traceback.print_exc()
        return 2
    print(to_json(reports) if args.json else to_markdown(reports))
    return 1 if any(r.issue_count or r.failures for r in reports.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
