#
# VULNEX -Universal Security Visualization Library-
#
# File: sectionmap.py
# Author: Simon Roses Femerling
# Created: 2026-12-01
# Last Modified: 2026-12-01
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Section map painter for the SVG engine.

A table of a binary's regions under a verdict line: name (segments bold),
offset, size, flags and an entropy bar on a 0-8 track colored by band, with
the value. A small sample is drawn lighter and marked ``*``; a region with no
value says "too small". A legend lists the bands shown, and a footnote
explains ``*`` and "too small" when they occur.
"""

import xml.etree.ElementTree as ET

from ... import utils
from ...sectionmap import MAX_ENTROPY, format_size
from .. import metrics, shapes, themes
from ..canvas import SvgCanvas

MODULE_SLUG = "sectionmap"
_ELLIPSIS = "…"
_COL_GAP = 18.0
_SMALL_OPACITY = "0.45"


def _fit(text: str, family: str, size: float, max_w: float, bold: bool = False) -> str:
    if metrics.measure_text(text, family, size, bold) <= max_w:
        return text
    cut = text
    while cut and metrics.measure_text(cut + _ELLIPSIS, family, size, bold) > max_w:
        cut = cut[:-1]
    return cut.rstrip() + _ELLIPSIS


def _tooltip(element: ET.Element, text: str) -> None:
    if text:
        title = ET.Element("title")
        title.text = text
        element.insert(0, title)


def render_svg(viz) -> str:
    """Render a section map instance to SVG text."""
    theme = themes.resolve(viz.style)
    sm = theme["sectionmap"]
    page, font = theme["page"], theme["font"]
    family, size = font["family"], float(font["size"])
    text_color = page["text"]
    row_h, bar_w = float(sm["row_height"]), float(sm["bar_width"])
    regions = viz.shown_regions()
    hidden = len(viz.regions) - len(regions)

    # Column widths from the widest cell (names capped and cut)
    names = [_fit(r.name, family, size, float(sm["name_width"]), bold=r.kind == "segment") for r in regions]
    offsets = [f"{r.offset:#x}" for r in regions]
    sizes = [format_size(r.size, viz.size_format) for r in regions]
    heads = ["name", "offset", "size", "flags", "entropy (0-8 bits/byte)"]
    head_size = size * 0.92

    def col_w(values: list[str], head: str, bold: bool = False) -> float:
        widest = max((metrics.measure_text(v, family, size, bold) for v in values), default=0.0)
        return max(widest, metrics.measure_text(head, family, head_size))

    xs = [0.0]
    xs.append(xs[-1] + col_w(names, heads[0], bold=True) + _COL_GAP)
    xs.append(xs[-1] + col_w(offsets, heads[1]) + _COL_GAP)
    xs.append(xs[-1] + col_w(sizes, heads[2]) + _COL_GAP)
    xs.append(xs[-1] + col_w([r.flags for r in regions], heads[3]) + _COL_GAP)
    bar_x = xs[4]
    value_x = bar_x + bar_w + 8.0
    value_w = max((metrics.measure_text(viz.entropy_text(r), family, size) for r in regions), default=0.0)
    right = max(value_x + value_w, bar_x + metrics.measure_text(heads[4], family, head_size))

    canvas = SvgCanvas(MODULE_SLUG, viz.styleid)
    css = [f".usv-{MODULE_SLUG} text {{ font-family: {family}; }}"]
    if theme["effects"]["hover_glow"]:
        css.append(f".usv-{MODULE_SLUG} .usv-region:hover text {{ font-weight: bold; }}")
    canvas.set_css("\n".join(css))

    labels: list[ET.Element] = []
    title_cfg = theme["title"]
    title_size = float(title_cfg["size"])
    y = 0.0
    if title_cfg["show"] and viz.title:
        labels.append(shapes.title_text(0.0, y + title_size, viz.title, title_size, text_color))
        y += title_size * 1.9
    if viz.verdict and viz.verdict.text:
        color = sm.get(viz.verdict.status, text_color) if viz.verdict.status != "info" else text_color
        g = shapes.group(["usv-label", "usv-verdict"], {"status": viz.verdict.status})
        shapes.apply_user_attrs(g, viz.verdict.attrs)
        g.append(shapes.anchored_text(0.0, y + size, viz.verdict.text, size * 1.05, color, bold=True))
        _tooltip(g, viz.verdict.tooltip)
        labels.append(g)
        right = max(right, metrics.measure_text(viz.verdict.text, family, size * 1.05, bold=True))
        y += size * 2.4

    # Column headings
    y += head_size
    for x, head in zip(xs, heads, strict=True):
        labels.append(shapes.anchored_text(x, y, head, head_size, sm["header_text"]))
    y += row_h * 0.5

    rows: list[ET.Element] = []
    for i, region in enumerate(regions):
        top = y + i * row_h
        base = top + row_h / 2 + size * 0.35
        band = viz.band_of(region.entropy)
        data = {
            "node-id": region.id,
            "label": region.name,
            "kind": region.kind,
            "offset": str(region.offset),
            "size": str(region.size),
            "flags": region.flags,
            "band": band.label if band else "too small",
        }
        if region.entropy is not None:
            data["entropy"] = f"{region.entropy:g}"
        if region.small_sample and region.entropy is not None:
            data["small-sample"] = "true"
        g = shapes.group(["usv-node", "usv-region", f"usv-kind--{utils.sanitize_node_id(region.kind)}"], data)
        shapes.apply_user_attrs(g, region.attrs)
        bold = region.kind == "segment"
        for x, text in zip(xs[:4], (names[i], offsets[i], sizes[i], region.flags), strict=True):
            if text:
                g.append(shapes.anchored_text(x, base, text, size, text_color, bold=bold))
        bar_y, bar_h = top + row_h * 0.22, row_h * 0.56
        g.append(shapes.card(bar_x, bar_y, bar_w, bar_h, 3.0, sm["track"], "none", 0.0))
        if band is not None and region.entropy is not None:
            bar = shapes.card(bar_x, bar_y, bar_w * region.entropy / MAX_ENTROPY, bar_h, 3.0, band.color, "none", 0.0)
            if region.small_sample:
                bar.set("fill-opacity", _SMALL_OPACITY)
            g.append(bar)
        muted = region.entropy is None or region.small_sample
        g.append(
            shapes.anchored_text(value_x, base, viz.entropy_text(region), size, sm["muted"] if muted else text_color)
        )
        _tooltip(g, viz.region_tooltip(region))
        rows.append(g)
    y += row_h * max(len(regions), 1)

    if hidden:
        labels.append(shapes.anchored_text(0.0, y + size, f"+{hidden} more", size, sm["muted"]))
        y += size * 1.8

    # Legend: the bands of the rows shown; footnote for * and "too small"
    if theme["legend"]["show"] and regions:
        shown_bands = {id(viz.band_of(r.entropy)) for r in regions if r.entropy is not None}
        legend = shapes.group(["usv-legend"])
        lx, ly, sw = 0.0, y + size * 1.6, size
        for band in viz.bands:
            if id(band) not in shown_bands:
                continue
            legend.append(shapes.card(lx, ly - sw * 0.85, sw, sw, 3.0, band.color, "none", 0.0))
            legend.append(shapes.anchored_text(lx + sw + 6.0, ly, band.label, size * 0.92, text_color))
            lx += sw + 6.0 + metrics.measure_text(band.label, family, size * 0.92) + 20.0
        right = max(right, lx)
        labels.append(legend)
        y = ly + size * 0.6
        notes = []
        if any(r.small_sample and r.entropy is not None for r in regions):
            notes.append(f"* {viz.notes['small_sample']}")
        if any(r.entropy is None for r in regions):
            notes.append(f"too small: {viz.notes['too_small']}")
        if notes:
            text = " · ".join(notes)
            labels.append(shapes.anchored_text(0.0, y + size * 1.4, text, size * 0.9, sm["header_text"]))
            right = max(right, metrics.measure_text(text, family, size * 0.9))
            y += size * 1.8

    pad = float(page["padding"])
    min_x, min_y = -pad, -pad
    width, height = right + 2 * pad, y + 2 * pad
    canvas.finalize(min_x, min_y, width, height)
    canvas.add(
        "groups", shapes.card(min_x, min_y, width, height, 0, fill=page["background"], stroke="none", stroke_width=0)
    )
    for element in rows:
        canvas.add("nodes", element)
    for element in labels:
        canvas.add("labels", element)
    return canvas.to_string()
