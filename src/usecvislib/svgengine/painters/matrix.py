#
# VULNEX -Universal Security Visualization Library-
#
# File: matrix.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Matrix / scorecard painter for the SVG engine (mode 13).

A grid of cards: one row per ``[[rows]]`` entry, one column per column id,
each cell filled with its state's color and labelled with the state (or its
first letter). Column headers turn -45 degrees when any is wider than a
cell. A legend lists the states the cells use. Every cell and row carries a
``<title>`` tooltip and the input's own ``attrs``.
"""

import math
import xml.etree.ElementTree as ET
from typing import Any, Optional

from ... import utils
from .. import metrics, shapes, themes
from ..canvas import SvgCanvas, fmt

MODULE_SLUG = "matrix"
_ELLIPSIS = "…"
_HEADER_PAD = 8.0  # px between the headers and the first row
_COS45 = math.cos(math.radians(45))


class _Bounds:
    """Running envelope of everything drawn, for the final viewBox."""

    def __init__(self) -> None:
        self.min_x = self.min_y = math.inf
        self.max_x = self.max_y = -math.inf

    def rect(self, x: float, y: float, w: float, h: float) -> None:
        self.min_x, self.min_y = min(self.min_x, x), min(self.min_y, y)
        self.max_x, self.max_y = max(self.max_x, x + w), max(self.max_y, y + h)


def _fit(text: str, family: str, size: float, max_w: float, bold: bool = False) -> str:
    """``text`` cut with an ellipsis to fit ``max_w`` px (unchanged when it fits)."""
    if metrics.measure_text(text, family, size, bold) <= max_w:
        return text
    cut = text
    while cut and metrics.measure_text(cut + _ELLIPSIS, family, size, bold) > max_w:
        cut = cut[:-1]
    return cut.rstrip() + _ELLIPSIS


def _tooltip(element: ET.Element, text: str) -> None:
    """A native tooltip: ``<title>`` as the element's first child."""
    if text:
        title = ET.Element("title")
        title.text = text
        element.insert(0, title)


def _cell_text(viz, sid: Optional[str]) -> str:
    if sid is None or viz.cell_text == "none":
        return ""
    label = viz.state_label(sid)
    return label[:1].upper() if viz.cell_text == "letter" else label


def _state_colors(viz, sid: Optional[str], mt: dict[str, Any], page_text: str) -> tuple[str, str, str]:
    """(fill, border, text color) of a cell in state ``sid`` (None: empty)."""
    if sid is None:
        return mt["empty_fill"], mt["empty_border"], page_text
    state = viz.states[sid]
    text = state.text_color or utils.readable_text_color(state.color) or page_text
    return state.color, "none", text


def render_svg(viz) -> str:
    """Render a matrix chart instance to SVG text."""
    theme = themes.resolve(viz.style)
    mt = theme["matrix"]
    page, font = theme["page"], theme["font"]
    family = font["family"]
    size = float(font["size"]) * 0.92
    head_size = float(font["size"]) * 0.88
    text_color = page["text"]
    cell_h, gap, radius = float(mt["cell_height"]), float(mt["gap"]), float(mt["radius"])

    # Cells are wide enough for the longest state label they show
    shown = [_cell_text(viz, s) for s in viz.used_states()]
    # (letters or no text: compact, near-square cells)
    base_w = float(mt["cell_width"]) if viz.cell_text == "label" else cell_h * 1.25
    cell_w = max([base_w] + [metrics.measure_text(t, family, size) + 14.0 for t in shown])

    # Row-label column: the widest label (or the heading), capped; longer labels are cut
    label_max = float(mt["row_label_width"])
    row_labels = [_fit(row.label, family, size, label_max) for row in viz.rows]
    widths = [metrics.measure_text(t, family, size) for t in row_labels]
    widths.append(metrics.measure_text(viz.row_header, family, head_size, bold=True))
    head_w = min(max(widths, default=0.0), label_max) + 16.0

    # Column headers: level when they fit a cell, else turned -45 degrees
    col_labels = [viz.column_label(c) for c in viz.columns]
    widest = max((metrics.measure_text(t, family, head_size) for t in col_labels), default=0.0)
    rotate = widest > cell_w - 8.0
    header_h = (widest * _COS45 + head_size) if rotate else head_size * 1.6
    grid_x, grid_y = head_w, header_h + _HEADER_PAD
    step_x, step_y = cell_w + gap, cell_h + gap

    canvas = SvgCanvas(MODULE_SLUG, viz.styleid)
    css = [f".usv-{MODULE_SLUG} text {{ font-family: {family}; }}"]
    if theme["effects"]["hover_glow"]:
        css.append(f".usv-{MODULE_SLUG} .usv-cell:hover rect {{ stroke: {text_color}; stroke-width: 1.6; }}")
    canvas.set_css("\n".join(css))
    bounds = _Bounds()
    bounds.rect(0.0, 0.0, grid_x + step_x * max(len(viz.columns), 1) - gap, grid_y)

    labels: list[ET.Element] = []
    # Row heading over the label column
    if viz.row_header:
        labels.append(
            shapes.anchored_text(0.0, grid_y - _HEADER_PAD, viz.row_header, head_size, mt["header_text"], bold=True)
        )

    for j, col in enumerate(viz.columns):
        cx = grid_x + j * step_x + cell_w / 2
        g = shapes.group(["usv-label", "usv-colhead"], {"column": col})
        base_y = grid_y - _HEADER_PAD
        text = shapes.anchored_text(
            cx, base_y, col_labels[j], head_size, mt["header_text"], "start" if rotate else "middle"
        )
        if rotate:
            text.set("transform", f"rotate(-45 {fmt(cx)} {fmt(base_y)})")
            w = metrics.measure_text(col_labels[j], family, head_size)
            bounds.rect(cx, base_y - w * _COS45 - head_size, w * _COS45 + head_size, w * _COS45 + head_size)
        g.append(text)
        tip = viz.column_tooltips.get(col, "")
        _tooltip(g, f"{col_labels[j]}\n{tip}" if tip else "")
        labels.append(g)

    rows: list[ET.Element] = []
    for i, row in enumerate(viz.rows):
        y = grid_y + i * step_y
        g = shapes.group(["usv-group", "usv-row"], {"group-id": row.id, "label": row.label, "kind": "row"})
        shapes.apply_user_attrs(g, row.attrs)
        g.append(shapes.anchored_text(0.0, y + cell_h / 2 + size * 0.35, row_labels[i], size, text_color))
        for j, col in enumerate(viz.columns):
            cell = row.cells[col]
            x = grid_x + j * step_x
            sid = cell.state
            fill, border, fg = _state_colors(viz, sid, mt, text_color)
            node = shapes.group(
                ["usv-node", "usv-cell", f"usv-state--{utils.sanitize_node_id(sid or 'empty')}"],
                {
                    "node-id": cell.id,
                    "label": f"{row.label} · {col_labels[j]}",
                    "kind": "cell",
                    "state": sid or "empty",
                    "row": row.id,
                    "column": col,
                },
            )
            shapes.apply_user_attrs(node, cell.attrs)
            node.append(shapes.card(x, y, cell_w, cell_h, radius, fill, border, 0.8 if border != "none" else 0.0))
            shown_text = _cell_text(viz, sid)
            if shown_text:
                shown_text = _fit(shown_text, family, size, cell_w - 8.0)
                node.append(
                    shapes.anchored_text(x + cell_w / 2, y + cell_h / 2 + size * 0.35, shown_text, size, fg, "middle")
                )
            state_text = viz.state_label(sid) or "empty"
            tip = f"{row.label} · {col_labels[j]}: {state_text}" + (f"\n{cell.tooltip}" if cell.tooltip else "")
            _tooltip(node, tip)
            g.append(node)
        # A row's tooltip: its full label (when cut) and its own text
        full = row.label if row_labels[i] != row.label else ""
        _tooltip(g, "\n".join(t for t in (full, row.tooltip) if t))
        rows.append(g)
        bounds.rect(0.0, y, grid_x + step_x * max(len(viz.columns), 1) - gap, cell_h)

    # Legend: the states the cells use, in declared order (plus "empty")
    grid_bottom = grid_y + step_y * max(len(viz.rows), 1) - gap
    if theme["legend"]["show"]:
        entries = [(viz.states[s].color, "none", viz.state_label(s)) for s in viz.used_states()]
        if any(cell.state is None for row in viz.rows for cell in row.cells.values()):
            entries.append((mt["empty_fill"], mt["empty_border"], "no value"))
        lx, ly, sw = 0.0, grid_bottom + 26.0, size
        legend = shapes.group(["usv-legend"])
        for fill, border, label in entries:
            legend.append(shapes.card(lx, ly - sw * 0.85, sw, sw, 3.0, fill, border, 0.8 if border != "none" else 0.0))
            legend.append(shapes.anchored_text(lx + sw + 6.0, ly, label, size * 0.92, text_color))
            lx += sw + 6.0 + metrics.measure_text(label, family, size * 0.92) + 20.0
        bounds.rect(0.0, ly - sw, lx, sw + 4.0)
        labels.append(legend)

    pad = float(page["padding"])
    title_cfg = theme["title"]
    title_h = float(title_cfg["size"]) * 1.8 if title_cfg["show"] and viz.name else 0.0
    min_x, min_y = bounds.min_x - pad, bounds.min_y - pad - title_h
    width = (bounds.max_x + pad) - min_x
    height = (bounds.max_y + pad) - min_y
    canvas.finalize(min_x, min_y, width, height)

    canvas.add(
        "groups", shapes.card(min_x, min_y, width, height, 0, fill=page["background"], stroke="none", stroke_width=0)
    )
    if title_h:
        canvas.add(
            "labels",
            shapes.title_text(
                min_x + pad * 0.5,
                min_y + pad * 0.55 + float(title_cfg["size"]) * 0.4,
                viz.name,
                float(title_cfg["size"]),
                text_color,
            ),
        )
    for element in rows:
        canvas.add("nodes", element)
    for element in labels:
        canvas.add("labels", element)
    return canvas.to_string()
