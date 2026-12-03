#
# VULNEX -Universal Security Visualization Library-
#
# File: svgengine/painters/controlflow.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.2
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Control Flow Graph painter for the SVG engine (mode 14).

Translates ``ControlFlowGraph`` data into a ``Scene`` and paints it with the
shared :func:`.graph.render_graph_svg` (Graphviz JSON layout oracle):

- **function** view: each drawn block is a card of left-aligned rows (the
  address and id, notes, then the instructions in the theme's monospace
  font), top to bottom; edges colored by type (true / false labelled T / F,
  switch cases labelled, exception edges dotted, loop back edges dashed).
- **callgraph** view: functions as cards (imports smaller), calls as edges
  with a count, imports grouped by library (or ``group_by``) as clusters.

All the module's semantics (what is drawn, code levels, focus, notes)
come from the module class, so both engines draw the same blocks.
"""

from typing import Any

from ... import utils
from ...controlflow import CONDITIONAL, normalize_api_name
from ...grouping import SUMMARY_PREFIX
from .. import metrics, themes
from ..scene import Scene, SceneEdge, SceneGroup, SceneNode, TextRow
from .graph import render_graph_svg

MODULE_SLUG = "controlflow"

# Theme section defaults (a preset's ``controlflow`` table overrides them)
DEFAULTS: dict[str, Any] = {
    "block_fill": "#ffffff",
    "block_border": "#94a3b8",
    "block_text": "#0f172a",
    "code_color": "#334155",
    "note_color": "#475569",
    "entry_border": "#0f766e",
    "exit_border": "#334155",
    "edge_border_width": 2.2,
    "sink_fill": "#fee2e2",
    "sink_border": "#b91c1c",
    "sink_note": "#b91c1c",
    "source_fill": "#dbeafe",
    "source_border": "#1d4ed8",
    "source_note": "#1d4ed8",
    "unreachable_fill": "#f1f5f9",
    "unreachable_text": "#64748b",
    "function_fill": "#e2e8f0",
    "external_fill": "#ffffff",
    "external_text": "#475569",
    "edge_true": "#15803d",
    "edge_false": "#b91c1c",
    "edge_jump": "#2563eb",
    "edge_fall": "#64748b",
    "edge_switch": "#7c3aed",
    "edge_exception": "#94a3b8",
    "edge_call": "#475569",
    "max_lines": 8,
    "max_chars": 48,
    "code_scale": 0.78,
    "note_scale": 0.76,
    "header_scale": 0.9,
    "min_width": 120,
    "nodesep": 0.35,
    "ranksep": 0.45,
}


def _cfg(theme: dict[str, Any]) -> dict[str, Any]:
    return {**DEFAULTS, **(theme.get("controlflow") or {})}


def _note_color(note: str, cf: dict[str, Any]) -> str:
    if note.startswith("sink:"):
        return cf["sink_note"]
    if note.startswith("source:"):
        return cf["source_note"]
    return cf["note_color"]


def _block_rows(viz, func, block, hits, level, cf, size, hidden) -> list[TextRow]:
    """Header (address, id), notes, then the instruction lines."""
    header = block.address or block.id
    if block.address and block.id != block.address:
        header += f"   {block.id}"
    rows = [TextRow(header, size * float(cf["header_scale"]), bold=True)]
    notes = viz.block_badges(func, block, hits) + ([f"-> {hidden} hidden"] if hidden else [])
    for note in notes:
        rows.append(TextRow(note, size * float(cf["note_scale"]), color=_note_color(note, cf)))
    code = viz.code_lines(block, level, int(cf["max_lines"]), int(cf["max_chars"]))
    for i, line in enumerate(code):
        rows.append(
            TextRow(
                line or " ",
                size * float(cf["code_scale"]),
                color=cf["code_color"],
                mono=True,
                gap_before=size * 0.25 if i == 0 else 0.0,
            )
        )
    return rows


def _function_scene(viz, theme: dict[str, Any]) -> Scene:
    cf = _cfg(theme)
    font, card = theme["font"], theme["card"]
    size = float(font["size"])
    pad_x, pad_y = float(card["padding_x"]), float(card["padding_y"])

    func = viz._shown_function()
    analysis = viz.analyze_function(func.id)
    found = viz.api_calls()
    hits: dict[str, list[dict[str, Any]]] = {}
    for hit in found["sinks"] + found["sources"]:
        hits.setdefault(hit["gid"], []).append(hit)
    shown = viz.shown_blocks(func)
    shown_set = set(shown)
    level = viz.code_level(func, len(shown))
    unreachable = set(analysis["unreachable"])
    back = {tuple(e) for e in analysis["back_edges"]}
    loop_depth: dict[str, int] = {}
    for loop in analysis["loops"]:
        for b in loop["blocks"]:
            loop_depth[b] = max(loop_depth.get(b, 0), loop["depth"])
    hidden_out = dict.fromkeys(shown, 0)
    for edge in func.edges:
        if edge.source in shown_set and edge.target not in shown_set:
            hidden_out[edge.source] += 1

    # The function, not the config's name: a long title is cut at the picture's width
    title = func.label + (f" @ {func.address}" if func.address else "")
    if len(shown) < len(func.blocks):
        title += f" · {len(shown)} of {len(func.blocks)} blocks ({viz._focus_text()})"
    scene = Scene(module=MODULE_SLUG, meta={"name": title})

    def nid(block_id: str) -> str:
        return utils.sanitize_node_id(func.blocks[block_id].gid)

    for block_id in shown:
        block = func.blocks[block_id]
        rows = _block_rows(viz, func, block, hits, level, cf, size, hidden_out[block_id])
        text_w, text_h = metrics.measure_rows(rows, font["family"])
        kinds = {h["kind"] for h in hits.get(block.gid, [])}
        fill, border, text = cf["block_fill"], cf["block_border"], cf["block_text"]
        if "sink" in kinds:
            fill, border = cf["sink_fill"], cf["sink_border"]
        elif "source" in kinds:
            fill, border = cf["source_fill"], cf["source_border"]
        if block_id in unreachable:
            fill, text = cf["unreachable_fill"], cf["unreachable_text"]
        if block.kind == "entry":
            border = cf["entry_border"]
        elif block.kind == "exit" and "sink" not in kinds:
            border = cf["exit_border"]
        data = {
            "node-id": nid(block_id),
            "label": block.address or block.id,
            "kind": block.kind,
            "function": func.id,
            "block": block.id,
        }
        if block.address:
            data["address"] = block.address
        if loop_depth.get(block_id):
            data["loop-depth"] = str(loop_depth[block_id])
        if block_id in unreachable:
            data["unreachable"] = "true"
        sink_apis = [h["api"] for h in hits.get(block.gid, []) if h["kind"] == "sink"]
        if sink_apis:
            data["sink"] = ",".join(dict.fromkeys(sink_apis))
        source_apis = [h["api"] for h in hits.get(block.gid, []) if h["kind"] == "source"]
        if source_apis:
            data["source"] = ",".join(dict.fromkeys(source_apis))
        scene.nodes.append(
            SceneNode(
                id=nid(block_id),
                label=block.address or block.id,
                rows=rows,
                width=max(float(cf["min_width"]), text_w + 2 * pad_x),
                height=text_h + 2 * pad_y,
                shape="card",
                fill=fill,
                border=border,
                text_color=text,
                diff=viz.node_change(block.gid),
                data=data,
            )
        )

    for edge in func.edges:
        if edge.source not in shown_set or edge.target not in shown_set:
            continue
        color = cf.get(f"edge_{edge.type}", cf["edge_jump"])
        label = ("T" if edge.type == "true" else "F") if edge.type in CONDITIONAL else (edge.label or None)
        is_back = (edge.source, edge.target) in back
        scene.edges.append(
            SceneEdge(
                src=nid(edge.source),
                dst=nid(edge.target),
                kind=f"cf-{edge.type}",
                color=color,
                label=label,
                label_color=color,
                dashed=is_back,
                dash="1.5 4" if edge.type == "exception" else None,
                diff=viz.edge_change((func.blocks[edge.source].gid, func.blocks[edge.target].gid, edge.type)),
                data={"type": edge.type, **({"back": "true"} if is_back else {})},
            )
        )

    types = {e.data["type"] for e in scene.edges}
    legend = [
        (label, cf[f"edge_{t}"], {"width": 2.0})
        for t, label in (
            ("true", "taken (T)"),
            ("false", "not taken (F)"),
            ("jump", "jump"),
            ("fall", "fall-through"),
            ("switch", "switch case"),
        )
        if t in types
    ]
    if "exception" in types:
        legend.append(("exception", cf["edge_exception"], {"width": 2.0, "dash": "1.5 4"}))
    if any(e.dashed for e in scene.edges):
        legend.append(("loop back edge", cf["edge_jump"], {"width": 2.0, "dashed": True}))
    if any(h["kind"] == "sink" for v in hits.values() for h in v if h["gid"] in {func.blocks[b].gid for b in shown}):
        legend.append(("calls a sink", cf["sink_border"], {"swatch": "box", "fill": cf["sink_fill"]}))
    if any(h["kind"] == "source" for v in hits.values() for h in v if h["gid"] in {func.blocks[b].gid for b in shown}):
        legend.append(("calls an input", cf["source_border"], {"swatch": "box", "fill": cf["source_fill"]}))
    scene.meta["legend"] = legend
    return scene


def _callgraph_scene(viz, theme: dict[str, Any]) -> Scene:
    cf = _cfg(theme)
    font, card = theme["font"], theme["card"]
    size = float(font["size"])
    pad_x, pad_y = float(card["padding_x"]), float(card["padding_y"])
    found = viz.api_calls()
    sink_apis = {normalize_api_name(h["called_as"])[0].lower() for h in found["sinks"]}
    source_apis = {normalize_api_name(h["called_as"])[0].lower() for h in found["sources"]}
    sink_callers = {h["function"] for h in found["sinks"]}
    source_callers = {h["function"] for h in found["sources"]}

    scene = Scene(module=MODULE_SLUG, meta={"name": f"{viz._title()} · call graph"})
    members: dict[str, list[str]] = {}
    layout = viz.callgraph_layout()
    shown = layout["shown"]
    for group in layout["collapsed"]:
        info = layout["groups"][group]
        funcs = [viz.functions[m] for m in info.members]
        externals = all(f.external for f in funcs)
        ids = set(info.members)
        fill, border = (
            (cf["external_fill"], cf["block_border"]) if externals else (cf["function_fill"], cf["block_border"])
        )
        data = {"node-id": utils.sanitize_node_id(f"{SUMMARY_PREFIX}{group}"), "label": group, "kind": "group"}
        if ids & sink_callers or any(normalize_api_name(f.id)[0].lower() in sink_apis for f in funcs):
            fill, border = cf["sink_fill"], cf["sink_border"]
            data["calls-sink"] = "true"
        elif ids & source_callers or any(normalize_api_name(f.id)[0].lower() in source_apis for f in funcs):
            fill, border = cf["source_fill"], cf["source_border"]
            data["calls-source"] = "true"
        noun = "import" if externals else "function"
        rows = [
            TextRow(group, size, bold=True),
            TextRow(
                f"{len(funcs)} {noun}{'' if len(funcs) == 1 else 's'} · collapsed",
                size * float(cf["note_scale"]),
                color=cf["note_color"],
            ),
        ]
        data.update({"group": group, "members": str(len(funcs))})
        text_w, text_h = metrics.measure_rows(rows, font["family"])
        scene.nodes.append(
            SceneNode(
                id=data["node-id"],
                label=group,
                rows=rows,
                width=max(float(cf["min_width"]), text_w + 2 * pad_x),
                height=text_h + 2 * pad_y,
                shape="card",
                fill=fill,
                border=border,
                text_color=cf["block_text"],
                diff=viz.group_change(info),
                data=data,
            )
        )
    for func in viz.functions.values():
        if func.id not in shown or func.id in layout["owner"]:
            continue
        nid = utils.sanitize_node_id(func.id)
        data = {
            "node-id": nid,
            "label": func.label,
            "kind": "external" if func.external else "function",
            "function": func.id,
        }
        if func.external:
            rows = [TextRow(func.label, size * 0.82, color=cf["external_text"])]
            fill, border, text = cf["external_fill"], cf["block_border"], cf["external_text"]
            base = normalize_api_name(func.id)[0].lower()
            if base in sink_apis:
                fill, border = cf["sink_fill"], cf["sink_border"]
                data["sink"] = base
            elif base in source_apis:
                fill, border = cf["source_fill"], cf["source_border"]
                data["source"] = base
            if func.library:
                data["library"] = func.library
        else:
            details = "no blocks"
            if func.blocks:
                a = viz.analyze_function(func.id)
                details = f"{a['blocks']} block{'' if a['blocks'] == 1 else 's'} · M={a['complexity']}"
                if a["loops"]:
                    details += f" · {len(a['loops'])} loop{'' if len(a['loops']) == 1 else 's'}"
                data["complexity"] = str(a["complexity"])
            rows = [
                TextRow(func.label, size, bold=True),
                TextRow(details, size * float(cf["note_scale"]), color=cf["note_color"]),
            ]
            fill, border, text = cf["function_fill"], cf["block_border"], cf["block_text"]
            if func.id in sink_callers:
                border = cf["sink_border"]
                data["calls-sink"] = "true"
            elif func.id in source_callers:
                border = cf["source_border"]
                data["calls-source"] = "true"
            if func.id == viz.entry_function:
                border = cf["entry_border"]
                data["entry"] = "true"
        text_w, text_h = metrics.measure_rows(rows, font["family"])
        scene.nodes.append(
            SceneNode(
                id=nid,
                label=func.label,
                rows=rows,
                width=max(float(cf["min_width"]) * (0.8 if func.external else 1.0), text_w + 2 * pad_x),
                height=text_h + 2 * pad_y,
                shape="pill" if func.external else "card",
                fill=fill,
                border=border,
                text_color=text,
                diff=viz.node_change(func.id),
                data=data,
            )
        )
        group = viz._group_of(func)
        if group:
            data["group"] = group
            members.setdefault(group, []).append(nid)
    for group, ids in members.items():
        scene.groups.append(SceneGroup(id=utils.sanitize_node_id(f"group_{group}"), label=group, members=ids))

    for (src, dst), attrs in layout["edges"].items():
        scene.edges.append(
            SceneEdge(
                src=utils.sanitize_node_id(src),
                dst=utils.sanitize_node_id(dst),
                kind="cf-call",
                color=cf["edge_call"],
                label=f"x{attrs['count']}" if attrs["count"] > 1 else None,
                diff=viz.calls_change(attrs["calls"]),
                data={"type": "call", "count": str(attrs["count"])},
            )
        )
    legend = []
    if sink_callers or sink_apis:
        legend.append(("sink (or calls one)", cf["sink_border"], {"swatch": "box", "fill": cf["sink_fill"]}))
    if source_callers or source_apis:
        legend.append(("input (or calls one)", cf["source_border"], {"swatch": "box", "fill": cf["source_fill"]}))
    scene.meta["legend"] = legend
    return scene


def render_svg(viz) -> str:
    """Render a control flow graph visualization instance to SVG text."""
    theme = themes.resolve(viz.style)
    if getattr(viz, "diff_colors", None):
        theme["diff"] = {**theme["diff"], **viz.diff_colors}
    cf = _cfg(theme)
    if viz.view == "callgraph":
        scene = _callgraph_scene(viz, theme)
        rankdir = "LR"
    else:
        scene = _function_scene(viz, theme)
        rankdir = "TB"
    if getattr(viz, "diff_marks", None) is not None:
        diff = theme["diff"]
        scene.meta["legend"] = [
            ("+ added", diff["added"]),
            ("\u2212 removed", diff["removed"]),
            ("~ modified", diff["modified"]),
        ]
    return render_graph_svg(
        viz, scene, theme, MODULE_SLUG, rankdir=rankdir, nodesep=float(cf["nodesep"]), ranksep=float(cf["ranksep"])
    )
