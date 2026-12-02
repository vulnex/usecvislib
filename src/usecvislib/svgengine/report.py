#
# VULNEX -Universal Security Visualization Library-
#
# File: report.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Report export: the interactive page as a report [IV7.12].

A report is the interactive HTML page (``html_export``) with a title, an
optional logo, a classification banner (top and bottom), a footer, and the
picture's findings: one table per finding type of its module (STRIDE
threats, attack paths, critical nodes, vulnerabilities and remediation,
coverage gaps, inversions, cycles, events and response metrics, MAESTRO
threats and chains). Each row names a drawn element; in the page, clicking
it selects and shows that element.

Everything comes from the interactive model, so the findings match the
picture. Redaction removes the named fields (and lists) from the model
before anything is written: details, findings and the embedded JSON. It
does not change the drawn picture.

Findings are static, escaped HTML: the report reads and prints without its
script.
"""

from __future__ import annotations

import base64
import html
import mimetypes
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from .model import LIST_CAP

MAX_LOGO_BYTES = 512 * 1024
MAX_ROWS = 200
LOGO_TYPES = {"image/png", "image/jpeg", "image/gif", "image/svg+xml", "image/webp"}
_STRIDE_NAMES = {
    "S": "Spoofing",
    "T": "Tampering",
    "R": "Repudiation",
    "I": "Information Disclosure",
    "D": "Denial of Service",
    "E": "Elevation of Privilege",
}
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "none": 5}
_LINE_CVSS = re.compile(r"\s*\(CVSS [0-9.]+\)$")


@dataclass
class ReportOptions:
    """How a report looks and what it leaves out.

    Attributes:
        title: Report title (default: the picture's title).
        logo: An image file (PNG, JPEG, GIF, SVG, WebP; at most 512 KB) or a
            ``data:image/...`` URI, shown in the header.
        classification: Banner text at the top and bottom (e.g. "CONFIDENTIAL").
        footer: Footer text (e.g. client, engagement, date).
        redact: Field and list labels to remove ("IP", "Owner"...), any case;
            "description" removes descriptions.
        findings: False leaves the findings tables out.
    """

    title: Optional[str] = None
    logo: Optional[str] = None
    classification: Optional[str] = None
    footer: Optional[str] = None
    redact: list[str] = field(default_factory=list)
    findings: bool = True

    def logo_uri(self) -> Optional[str]:
        """The logo as a data: URI (validated), or None."""
        if not self.logo:
            return None
        if self.logo.startswith("data:"):
            mime = self.logo[5:].split(";", 1)[0].split(",", 1)[0]
            if mime not in LOGO_TYPES or ";base64," not in self.logo[:80]:
                raise ValueError("The logo must be a base64 data:image URI (PNG, JPEG, GIF, SVG or WebP)")
            if len(self.logo) > MAX_LOGO_BYTES * 4 // 3 + 100:
                raise ValueError(f"The logo is larger than {MAX_LOGO_BYTES // 1024} KB")
            return self.logo
        path = Path(self.logo)
        mime = mimetypes.guess_type(path.name)[0]
        if mime not in LOGO_TYPES:
            raise ValueError(f"Unsupported logo type '{path.suffix}' (PNG, JPEG, GIF, SVG or WebP)")
        data = path.read_bytes()
        if len(data) > MAX_LOGO_BYTES:
            raise ValueError(f"The logo is larger than {MAX_LOGO_BYTES // 1024} KB")
        return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


# --------------------------------------------------------------- redaction


def redact(model: dict[str, Any], labels: Iterable[str]) -> dict[str, Any]:
    """The model without the named fields / lists (and descriptions, if named); the input is not changed."""
    names = {str(label).strip().casefold() for label in labels if str(label).strip()}
    if not names:
        return model

    def clean(entry: dict[str, Any]) -> dict[str, Any]:
        out = dict(entry)
        if "fields" in out:
            out["fields"] = [f for f in out["fields"] if str(f.get("label", "")).casefold() not in names]
            if not out["fields"]:
                del out["fields"]
        if "lists" in out:
            out["lists"] = [li for li in out["lists"] if str(li.get("label", "")).casefold() not in names]
            if not out["lists"]:
                del out["lists"]
        if "description" in names:
            out.pop("description", None)
        return out

    result = dict(model)
    result["nodes"] = {k: clean(v) for k, v in model.get("nodes", {}).items()}
    result["edges"] = [clean(e) for e in model.get("edges", [])]
    result["groups"] = {k: clean(v) for k, v in model.get("groups", {}).items()}
    if isinstance(model.get("metadata"), dict):
        result["metadata"] = {k: v for k, v in model["metadata"].items() if str(k).casefold() not in names}
    return result


# ---------------------------------------------------------------- findings


def _label(model: dict[str, Any], ref: str) -> str:
    node = model.get("nodes", {}).get(ref)
    return str((node or {}).get("label") or ref)


def _field(entry: Optional[dict[str, Any]], label: str) -> str:
    for f in (entry or {}).get("fields", []):
        if f.get("label") == label:
            return str(f.get("value", ""))
    return ""


def _list(entry: Optional[dict[str, Any]], label: str) -> list[str]:
    for li in (entry or {}).get("lists", []):
        if li.get("label") == label:
            return [str(item) for item in li.get("items", [])]
    return []


def _edge(model: dict[str, Any], edge_id: str) -> Optional[dict[str, Any]]:
    return next((e for e in model.get("edges", []) if e.get("id") == edge_id), None)


def _cvss(value: Any) -> str:
    return f"{value:.1f}" if isinstance(value, int | float) and not isinstance(value, bool) else ""


def _section(
    title: str, columns: list[str], rows: Sequence[tuple[Optional[dict], Sequence[str]]], note: str = ""
) -> dict:
    return {
        "title": title,
        "columns": columns,
        "rows": [{"ref": ref, "cells": list(cells)} for ref, cells in rows[:MAX_ROWS]],
        "note": note or (f"First {MAX_ROWS} of {len(rows)}" if len(rows) > MAX_ROWS else ""),
    }


def _node(ref_id: str) -> dict:
    return {"type": "node", "id": ref_id}


def _threat_model(model: dict) -> list[dict]:
    threats = (model.get("views") or {}).get("threats") or []
    seen: dict[str, int] = {}
    rows = []
    for t in threats:
        ref = t["ref"]
        entry = model["nodes"].get(ref) or _edge(model, ref)
        index = seen[ref] = seen.get(ref, -1) + 1
        # The model keeps LIST_CAP lines per list, then "+N more": past that, the threat's id
        lines = _list(entry, "Threats")[:LIST_CAP]
        text = lines[index].split(" · ", 1)[-1] if index < len(lines) else t["id"]
        ref_type = "node" if ref in model["nodes"] else "edge"
        rows.append(
            (
                {"type": ref_type, "id": ref},
                [
                    _STRIDE_NAMES.get(t["category"], t["category"]),
                    str((entry or {}).get("label") or ref),
                    _LINE_CVSS.sub("", text),
                    _cvss(t.get("cvss")),
                ],
            )
        )
    rows.sort(key=lambda r: -float(r[1][3] or 0))
    return [_section("STRIDE threats", ["Category", "Element", "Threat", "CVSS"], rows)] if rows else []


def _host(model: dict, node: dict) -> str:
    """A vulnerability's host, by its label when it is drawn."""
    host = _field(node, "Host")
    return _label(model, host) if host else ""


def _attack_graph(model: dict) -> list[dict]:
    views = model.get("views") or {}
    out = []
    paths = []
    for pair in views.get("attack_paths") or []:
        found = pair.get("paths") or []
        shortest = min(found, key=len) if found else []
        paths.append(
            (
                _node(pair["target"]),
                [
                    _label(model, pair["source"]),
                    _label(model, pair["target"]),
                    str(len(found)),
                    " → ".join(_label(model, n) for n in shortest),
                ],
            )
        )
    if paths:
        out.append(_section("Attack paths", ["From", "To", "Paths", "Shortest"], paths))
    critical = [
        (
            _node(c["id"]),
            [_label(model, c["id"]), str(model["nodes"].get(c["id"], {}).get("kind", "")), f"{c['score']:g}"],
        )
        for c in views.get("critical") or []
    ]
    if critical:
        out.append(_section("Critical nodes", ["Element", "Kind", "Score"], critical))
    vulns = [
        (
            _node(node_id),
            [
                str(node.get("label") or node_id),
                _field(node, "CVE"),
                _host(model, node),
                _cvss(node.get("cvss")),
                str(node.get("severity") or ""),
            ],
        )
        for node_id, node in model["nodes"].items()
        if node.get("kind") == "vulnerability"
    ]
    vulns.sort(key=lambda r: -float(r[1][3] or 0))
    if vulns:
        out.append(_section("Vulnerabilities", ["Vulnerability", "CVE", "Host", "CVSS", "Severity"], vulns))
    return out


def _kill_chain(model: dict) -> list[dict]:
    gaps = ((model.get("views") or {}).get("coverage") or {}).get("gap") or []
    rows = [
        (
            _node(t),
            [
                _field(model["nodes"].get(t), "Technique") or t,
                _label(model, t),
                _field(model["nodes"].get(t), "Phase"),
                str(model["nodes"].get(t, {}).get("severity") or ""),
            ],
        )
        for t in gaps
        if t in model["nodes"]
    ]
    rows.sort(key=lambda r: _SEVERITY_ORDER.get(r[1][3], 9))
    # A kill chain with its own legend wording (e.g. "not observed") titles the section with it
    gap_label = (((model.get("views") or {}).get("facet_labels") or {}).get("coverage") or {}).get("gap")
    title = gap_label[:1].upper() + gap_label[1:] if gap_label else "Coverage gaps (neither detected nor mitigated)"
    return [_section(title, ["Technique", "Name", "Phase", "Severity"], rows)] if rows else []


def _privilege_gradient(model: dict) -> list[dict]:
    rows = []
    for item in (model.get("views") or {}).get("inversions") or []:
        edge = _edge(model, item["id"])
        if edge is None:
            continue
        rows.append(
            (
                {"type": "edge", "id": item["id"]},
                [
                    _label(model, edge["from"]),
                    _label(model, edge["to"]),
                    str(edge.get("label") or _field(edge, "Type")),
                    str(item.get("severity") or ""),
                    _field(edge, "Trust gap"),
                ],
            )
        )
    rows.sort(key=lambda r: _SEVERITY_ORDER.get(r[1][3], 9))
    return (
        [_section("Privilege inversions", ["From", "To", "Influence", "Severity", "Trust gap"], rows)] if rows else []
    )


def _vuln_tree(model: dict) -> list[dict]:
    rows = []
    for node_id, node in model["nodes"].items():
        for item in _list(node, "Vulnerabilities"):
            rows.append(
                (
                    _node(node_id),
                    [str(node.get("label") or node_id), _field(node, "Version"), item, _cvss(node.get("cvss"))],
                )
            )
    rows.sort(key=lambda r: -float(r[1][3] or 0))
    out = (
        [_section("Vulnerabilities and remediation", ["Package", "Version", "Vulnerability", "Package CVSS"], rows)]
        if rows
        else []
    )
    path = ((model.get("views") or {}).get("impact") or {}).get("critical_path") or []
    if path:
        out.append(
            _section(
                "Critical path",
                ["Package", "Severity"],
                [
                    (_node(p), [_label(model, p), str(model["nodes"].get(p, {}).get("severity") or "")])
                    for p in path
                    if p in model["nodes"]
                ],
            )
        )
    return out


def _dependency_graph(model: dict) -> list[dict]:
    rows = [
        (_node(cycle[0]), [" → ".join(_label(model, n) for n in [*cycle, cycle[0]]), str(len(cycle))])
        for cycle in (model.get("views") or {}).get("cycles") or []
        if cycle
    ]
    return [_section("Dependency cycles", ["Cycle", "Modules"], rows)] if rows else []


def _timeline(model: dict) -> list[dict]:
    out = []
    metrics = (model.get("views") or {}).get("metrics") or {}
    names = {
        "time_to_detect_min": "Time to detect",
        "time_to_contain_min": "Time to contain",
        "time_to_resolve_min": "Time to resolve",
    }
    rows = [(None, [names[k], _minutes(metrics[k])]) for k in names if isinstance(metrics.get(k), int | float)]
    if rows:
        out.append(_section("Response metrics", ["Metric", "Value"], rows))
    nodes = sorted(
        ((node_id, node) for node_id, node in model["nodes"].items() if node.get("kind") == "event"),
        key=lambda item: _field(item[1], "Time"),
    )
    # A short run (relative axis or labels) lists offsets from the first event instead of clock times
    offsets = any(_field(node, "Offset") for _, node in nodes)
    events = [
        (
            _node(node_id),
            [
                _field(node, "Offset" if offsets else "Time"),
                str(node.get("label") or node_id),
                _field(node, "Lane"),
                str(node.get("severity") or ""),
            ],
        )
        for node_id, node in nodes
    ]
    if events:
        out.append(_section("Events", ["Offset" if offsets else "Time", "Event", "Lane", "Severity"], events))
    return out


def _minutes(value: float) -> str:
    hours, minutes = divmod(round(value), 60)
    return f"{hours}h {minutes}m" if hours else f"{minutes}m"


def _maestro(model: dict) -> list[dict]:
    rows = []
    for node_id, node in model["nodes"].items():
        for item in _list(node, "Threats"):
            severity, _, text = item.partition(" · ")
            rows.append((_node(node_id), [str(node.get("label") or node_id), text or item, severity if text else ""]))
    rows.sort(key=lambda r: _SEVERITY_ORDER.get(r[1][2], 9))
    out = [_section("Threats by element", ["Element", "Threat", "Severity"], rows)] if rows else []
    chains = [
        (
            _node(c["path"][0]) if c.get("path") else None,
            [
                str(c.get("id", "")),
                " → ".join(_label(model, n) for n in c.get("path") or []),
                str(c.get("severity") or ""),
            ],
        )
        for c in (model.get("views") or {}).get("chains") or []
    ]
    if chains:
        out.append(_section("Cross-layer chains", ["Chain", "Path", "Severity"], chains))
    return out


def _attack_tree(model: dict) -> list[dict]:
    rows = [
        (_node(node_id), [str(node.get("label") or node_id), _cvss(node.get("cvss")), str(node.get("severity") or "")])
        for node_id, node in model["nodes"].items()
        if isinstance(node.get("cvss"), int | float)
    ]
    rows.sort(key=lambda r: -float(r[1][1] or 0))
    return [_section("Steps by CVSS", ["Step", "CVSS", "Severity"], rows)] if rows else []


def _matrix(model: dict) -> list[dict]:
    views = model.get("views") or {}
    worst = views.get("worst_state")
    label = ((views.get("facet_labels") or {}).get("state") or {}).get(worst, worst)
    rows = []
    for node_id in (views.get("state") or {}).get(worst) or []:
        node = model["nodes"].get(node_id)
        if node is None:
            continue
        fields = node.get("fields") or []
        row_label = str(fields[0].get("value", "")) if fields else ""  # the row heading's field comes first
        rows.append((_node(node_id), [_field(node, "Column"), row_label, str(node.get("description") or "")]))
    rows.sort(key=lambda r: (r[1][0], r[1][1]))
    return [_section(f"Cells {label}", ["Column", "Row", "Detail"], rows)] if rows else []


def _section_map(model: dict) -> list[dict]:
    views = model.get("views") or {}
    top = views.get("top_band")
    rows = [
        (
            _node(node_id),
            [
                str(model["nodes"][node_id].get("label") or node_id),
                _field(model["nodes"][node_id], "Kind"),
                _field(model["nodes"][node_id], "Offset"),
                _field(model["nodes"][node_id], "Size"),
                _field(model["nodes"][node_id], "Entropy"),
            ],
        )
        for node_id in ((views.get("band") or {}).get(top) or [])
        if node_id in model["nodes"]
    ]
    rows.sort(key=lambda r: -float(r[1][4].rstrip("*") or 0))
    title = f"Regions in the top entropy band ({top})"
    return [_section(title, ["Region", "Kind", "Offset", "Size", "Entropy"], rows)] if rows else []


_CF_NOTE = "A call to one of these APIs is not a bug by itself; paths are control-flow reachability, not data flow."


def _control_flow(model: dict) -> list[dict]:
    views = model.get("views") or {}
    nodes = model.get("nodes") or {}
    label = lambda node_id: str(nodes.get(node_id, {}).get("label") or node_id)  # noqa: E731
    sections = []
    path_counts: dict[str, int] = {}
    for pair in views.get("paths") or []:
        path_counts[pair.get("target", "")] = path_counts.get(pair.get("target", ""), 0) + len(pair.get("paths") or [])

    if "complexity" in views:  # call graph
        rows = [
            (
                _node(item["id"]),
                [
                    label(item["id"]),
                    str(int(item.get("score", 0))),
                    _field(nodes.get(item["id"], {}), "Blocks"),
                    _field(nodes.get(item["id"], {}), "Loops"),
                    "; ".join(_list(nodes.get(item["id"], {}), "Sinks")),
                ],
            )
            for item in sorted(views["complexity"], key=lambda i: -float(i.get("score", 0)))
            if item.get("id") in nodes
        ]
        if rows:
            sections.append(
                _section("Functions by complexity", ["Function", "Complexity", "Blocks", "Loops", "Sink calls"], rows)
            )
        exposure = views.get("exposure") or {}
        both = exposure.get("reach an input and a sink") or []
        rows = [(_node(i), [label(i)]) for i in both if i in nodes]
        if rows:
            sections.append(
                _section(
                    "Functions that reach an input and a sink",
                    ["Function"],
                    rows,
                    note="Themselves or through their callees; the order and the data flow are not known.",
                )
            )
        return sections

    rows = []
    for api, ids in (views.get("sinks") or {}).items():
        for node_id in ids:
            if node_id not in nodes:
                continue
            detail = next((d for d in _list(nodes[node_id], "Sinks") if d.startswith(f"{api} (")), api)
            rows.append((_node(node_id), [label(node_id), detail, str(path_counts.get(node_id, 0))]))
    if rows:
        sections.append(_section("Sink calls", ["Block", "Call", "Paths from the entry"], rows, note=_CF_NOTE))
    rows = [
        (_node(node_id), [label(node_id), api])
        for api, ids in (views.get("sources") or {}).items()
        for node_id in ids
        if node_id in nodes
    ]
    if rows:
        sections.append(_section("Input calls", ["Block", "Call"], rows))
    rows = [
        (_node(ids[0]), [name, str(len(ids))])
        for name, ids in (views.get("loops") or {}).items()
        if ids and ids[0] in nodes
    ]
    if rows:
        sections.append(_section("Loops", ["Loop", "Blocks"], rows))
    rows = [
        (_node(node_id), [label(node_id)])
        for ids in (views.get("unreachable") or {}).values()
        for node_id in ids
        if node_id in nodes
    ]
    if rows:
        sections.append(_section("Unreachable blocks", ["Block"], rows))
    rows = [
        (_node(node_id), [label(node_id), _field(node, "Ends with")])
        for node_id, node in nodes.items()
        if _field(node, "Ends with")
    ]
    if rows:
        sections.append(
            _section(
                "Indirect jumps", ["Block", "Note"], rows, note="The CFG may be incomplete where targets are unknown."
            )
        )
    return sections


_FINDINGS = {
    "dfd": _threat_model,
    "attackgraph": _attack_graph,
    "killchain": _kill_chain,
    "privilegegradient": _privilege_gradient,
    "vulntree": _vuln_tree,
    "dependencygraph": _dependency_graph,
    "timeline": _timeline,
    "maestro": _maestro,
    "attacktrees": _attack_tree,
    "sectionmap": _section_map,
    "matrix": _matrix,
    "controlflow": _control_flow,
}


def findings(model: dict[str, Any]) -> list[dict[str, Any]]:
    """The picture's findings: ``[{title, columns, rows: [{ref: {type, id} | None, cells}], note}]``."""
    builder = _FINDINGS.get(str(model.get("module", "")))
    return builder(model) if builder else []


def findings_html(sections: list[dict[str, Any]]) -> str:
    """Findings as escaped HTML tables; a row naming an element carries data-ref-type / data-ref-id."""
    esc = html.escape
    parts = ['<section id="findings" aria-label="Findings">', "<h2>Findings</h2>"]
    if not sections:
        parts.append('<p class="muted">No findings for this picture.</p>')
    for section in sections:
        parts.append(f'<h3>{esc(section["title"])} <span class="count">{len(section["rows"])}</span></h3>')
        if section.get("note"):
            parts.append(f'<p class="muted">{esc(section["note"])}</p>')
        parts.append(
            "<table><thead><tr>" + "".join(f"<th>{esc(c)}</th>" for c in section["columns"]) + "</tr></thead><tbody>"
        )
        for row in section["rows"]:
            ref = row.get("ref")
            attrs = (
                f' data-ref-type="{esc(ref["type"])}" data-ref-id="{esc(ref["id"])}" tabindex="0" title="Show in the picture"'
                if ref
                else ""
            )
            parts.append(f"<tr{attrs}>" + "".join(f"<td>{esc(str(c))}</td>" for c in row["cells"]) + "</tr>")
        parts.append("</tbody></table>")
    parts.append("</section>")
    return "\n".join(parts)
