#
# VULNEX -Universal Security Visualization Library-
#
# File: __init__.py
# Author: Simon Roses Femerling
# Created: 2026-08-08
# Last Modified: 2026-08-08
# Version: 0.4.1
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""SVG rendering engine: modern hand-painted SVG as a second engine.

Selectable via ``render_engine="svg"`` on supported modules (Graphviz
remains the default engine). The package also ships the Phase 0 shine
pack, a post-processor for Graphviz SVG output.

Design and task tracker: devnotes/SVG_ENGINE_DESIGN.md.
"""

import importlib
from pathlib import Path

from .scene import EngineNotSupportedError, StyleEngineMismatchError
from .shinepack import ShineError, apply_shine, apply_shine_file

__all__ = [
    "EngineNotSupportedError",
    "ShineError",
    "StyleEngineMismatchError",
    "apply_shine",
    "apply_shine_file",
    "is_supported",
    "paint",
    "register_painter",
    "render_svg_text",
    "supported_modules",
]

# Visualization class name -> painter module path
_PAINTERS: dict[str, str] = {
    "AttackTrees": "usecvislib.svgengine.painters.attacktrees",
    "AttackGraphs": "usecvislib.svgengine.painters.attackgraphs",
    "ComponentDiagram": "usecvislib.svgengine.painters.componentdiagram",
    "PrivilegeGradient": "usecvislib.svgengine.painters.privilegegradient",
    "DependencyGraph": "usecvislib.svgengine.painters.dependencygraph",
    "KillChain": "usecvislib.svgengine.painters.killchain",
    "MaestroThreatModel": "usecvislib.svgengine.painters.maestro",
    "ThreatModeling": "usecvislib.svgengine.painters.threatmodeling",
    "VulnDependencyTree": "usecvislib.svgengine.painters.vulntree",
    "IncidentTimeline": "usecvislib.svgengine.painters.timeline",
    "MatrixChart": "usecvislib.svgengine.painters.matrix",
    "SectionMap": "usecvislib.svgengine.painters.sectionmap",
    "ControlFlowGraph": "usecvislib.svgengine.painters.controlflow",
}


def register_painter(class_name: str, module_path: str) -> None:
    """Register a painter module for a visualization class name.

    The module must expose ``render_svg(viz) -> str``.
    """
    _PAINTERS[class_name] = module_path


def supported_modules() -> list[str]:
    """Visualization class names the SVG engine can paint."""
    return sorted(_PAINTERS)


def is_supported(class_name: str) -> bool:
    """Check whether a visualization class has a registered painter."""
    return class_name in _PAINTERS


def _require_painter(viz) -> str:
    """The painter module path for ``viz``; EngineNotSupportedError if none."""
    class_name = type(viz).__name__
    if not is_supported(class_name):
        raise EngineNotSupportedError(
            f"render_engine='svg' does not support {class_name} yet. Supported: {', '.join(supported_modules())}"
        )
    return _PAINTERS[class_name]


def render_svg_text(viz) -> str:
    """Paint a loaded visualization (``render_engine="svg"``) and return the SVG text.

    Raises:
        EngineNotSupportedError: If the module has no painter.
    """
    return importlib.import_module(_require_painter(viz)).render_svg(viz)


# Presets the other colour scheme is painted with (every SVG-engine module has both)
SCHEME_PRESETS = {"light": "sv_default", "dark": "sv_dark"}


def render_other_scheme(viz) -> tuple[str, str | None]:
    """The colour scheme of ``viz``'s preset and its picture in the other scheme.

    Returns:
        ``(scheme, svg_text)``: "light" or "dark", and the picture painted
        with ``SCHEME_PRESETS`` of the other one (``None`` when the module's
        style file has no such preset).
    """
    from .. import utils
    from .themes import is_dark

    scheme = "dark" if is_dark(viz.style) else "light"
    other = SCHEME_PRESETS["light" if scheme == "dark" else "dark"]
    try:
        style = utils.ConfigModel(viz.STYLE_FILE).get(other)
    except (KeyError, utils.FileError):
        return scheme, None
    saved = viz.style, viz.styleid
    viz.style, viz.styleid = style, other
    try:
        return scheme, render_svg_text(viz)
    finally:
        viz.style, viz.styleid = saved


def paint(viz, outputfile: str) -> str:
    """Paint a visualization instance with the SVG engine.

    Writes ``<outputfile>.<format>``: SVG natively, PNG/PDF via cairosvg
    conversion of the same bytes, HTML as the interactive page
    (``html_export``; detail level from ``viz.interactive_details``).

    Args:
        viz: A loaded visualization instance (``render_engine="svg"``).
        outputfile: Output path without extension.

    Returns:
        The written file path.

    Raises:
        EngineNotSupportedError: If the module has no painter or the
            format is Graphviz-specific ("dot") / unknown.
    """
    _require_painter(viz)
    if viz.format not in ("svg", "png", "pdf", "html"):
        raise EngineNotSupportedError(
            f"Format '{viz.format}' is not supported by render_engine='svg'. Use svg, png, pdf, or html."
        )

    svg_text = render_svg_text(viz)

    out_path = Path(f"{outputfile}.{viz.format}")
    if viz.format == "svg":
        out_path.write_text(svg_text, encoding="utf-8")
    elif viz.format == "html":
        # Interactive page: the picture, its model and the interaction core in one offline file
        from . import html_export

        details = getattr(viz, "interactive_details", None) or "full"
        report = getattr(viz, "report_options", None)  # a report.ReportOptions makes the page a report
        out_path.write_text(html_export.build(viz, svg_text, details, report=report), encoding="utf-8")
    else:
        try:
            import cairosvg
        except ImportError as e:
            raise EngineNotSupportedError(
                f"'{viz.format}' output with render_engine='svg' requires cairosvg "
                f"(pip install cairosvg). SVG output works without it."
            ) from e

        if viz.format == "png":
            # 2x raster for crisp display on high-DPI screens
            cairosvg.svg2png(bytestring=svg_text.encode("utf-8"), write_to=str(out_path), scale=2.0)
        else:
            cairosvg.svg2pdf(bytestring=svg_text.encode("utf-8"), write_to=str(out_path))
    return str(out_path)
