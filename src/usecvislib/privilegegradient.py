#
# VULNEX -Universal Security Visualization Library-
#
# File: privilegegradient.py
# Author: Simon Roses Femerling
# Created: 2026-02-14
# Last Modified: 2026-02-14
# Version: 0.4.1
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Privilege Gradient Graph Visualization Module.

This module provides visualization and analysis tools for privilege gradient
graphs. Components are placed within trust zones (vertical colored columns
from low to high trust), connected by typed influence edges (Data, Feedback,
Resource, Control). It automatically detects and highlights privilege gradient
inversions where a lower-trust component has influence over a higher-trust
component.

Synthesized from CISA TIC 3.0, IEC 62443, and NIST Zero Trust frameworks.

Supports TOML, JSON, and YAML input formats.
"""

from collections import deque
from typing import Any, Optional

import networkx as nx
from graphviz import Digraph

from . import utils
from .base import VisualizationBase
from .drift import DIFF_SIGNS, DriftStylingMixin, ElementMark, faded
from .grouping import DEFAULT_MAX_NODES, merged_label
from .privilegegradient_view import (
    SCHEMA_FIELDS,
    GradientView,
    apply_grouping,
    group_stats,
    inversion_counts_label,
    summary_label_lines,
)

# The render view's former name (drift only), kept for callers that import it
DriftView = GradientView


def detect_inversions(
    zones: dict[str, dict], components: dict[str, dict], influences: list[dict]
) -> list[dict[str, Any]]:
    """Influences from a lower-trust zone into a higher-trust one, with their severity.

    Severity follows the trust gap: 3 or more is critical, 2 high, 1 medium.
    """
    inversions = []
    for influence in influences:
        source_id = influence.get("from")
        target_id = influence.get("to")
        if not source_id or not target_id:
            continue
        source_comp = components.get(source_id)
        target_comp = components.get(target_id)
        if not source_comp or not target_comp:
            continue
        source_zone_id = source_comp.get("zone")
        target_zone_id = target_comp.get("zone")
        if not source_zone_id or not target_zone_id:
            continue
        source_zone = zones.get(source_zone_id)
        target_zone = zones.get(target_zone_id)
        if not source_zone or not target_zone:
            continue
        source_trust = source_zone.get("trust_level", 0)
        target_trust = target_zone.get("trust_level", 0)
        if source_trust < target_trust:
            trust_gap = target_trust - source_trust
            if trust_gap >= 3:
                severity = "critical"
            elif trust_gap >= 2:
                severity = "high"
            else:
                severity = "medium"
            inversions.append(
                {
                    "from": source_id,
                    "to": target_id,
                    "from_zone": source_zone_id,
                    "to_zone": target_zone_id,
                    "from_trust": source_trust,
                    "to_trust": target_trust,
                    "trust_gap": trust_gap,
                    "severity": severity,
                    "influence_type": influence.get("type", "unknown"),
                    "label": influence.get("label", ""),
                }
            )
    return inversions


class PrivilegeGradientError(utils.RenderError):
    """Exception raised for privilege gradient graph generation errors."""

    pass


class PrivilegeGradient(DriftStylingMixin, VisualizationBase):
    """Privilege gradient graph visualization and analysis class.

    Creates visual representations of trust zone architectures using
    Graphviz directed graphs with clustered trust zones. Supports
    inversion detection and influence path analysis.

    Supports TOML, JSON, and YAML input formats.

    Attributes:
        inputfile: Path to the configuration file (TOML, JSON, or YAML).
        outputfile: Path for the output visualization.
        format: Output format (png, pdf, svg, dot).
        styleid: Style identifier for visualization theming.
        inputdata: Parsed privilege gradient data.
        style: Style configuration dictionary.
        graph: Graphviz Digraph object.
    """

    STYLE_FILE = "config_privilegegradient.tml"
    DEFAULT_STYLE_ID = "pg_default"
    ALLOWED_EXTENSIONS = [".toml", ".tml", ".json", ".yaml", ".yml"]
    MAX_INPUT_SIZE = 10 * 1024 * 1024  # 10 MB

    DEFAULT_ZONES = [
        {
            "id": "Z0",
            "label": "Untrusted / External",
            "trust_level": 0,
            "color": "#ffcccc",
            "border_color": "#cc0000",
            "font_color": "#660000",
        },
        {
            "id": "Z1",
            "label": "Edge / DMZ",
            "trust_level": 1,
            "color": "#ffe0b2",
            "border_color": "#e65100",
            "font_color": "#663300",
        },
        {
            "id": "Z2",
            "label": "Application Tier",
            "trust_level": 2,
            "color": "#fff9c4",
            "border_color": "#f9a825",
            "font_color": "#665500",
        },
        {
            "id": "Z3",
            "label": "Control Plane",
            "trust_level": 3,
            "color": "#c8e6c9",
            "border_color": "#2e7d32",
            "font_color": "#1b5e20",
        },
        {
            "id": "Z4",
            "label": "Root of Trust",
            "trust_level": 4,
            "color": "#bbdefb",
            "border_color": "#1565c0",
            "font_color": "#0d47a1",
        },
    ]

    DEFAULT_INFLUENCE_TYPES = [
        {
            "id": "data",
            "label": "Data Flow",
            "color": "#3498db",
            "style": "solid",
            "arrowhead": "vee",
            "penwidth": "1.5",
        },
        {
            "id": "feedback",
            "label": "Feedback",
            "color": "#e67e22",
            "style": "dashed",
            "arrowhead": "vee",
            "penwidth": "1.5",
        },
        {
            "id": "resource",
            "label": "Resource",
            "color": "#27ae60",
            "style": "dotted",
            "arrowhead": "diamond",
            "penwidth": "2",
        },
        {"id": "control", "label": "Control", "color": "#8e44ad", "style": "bold", "arrowhead": "dot", "penwidth": "2"},
    ]

    def __init__(
        self,
        inputfile: str,
        outputfile: str,
        format: str = "",
        styleid: str = "",
        validate_paths: bool = True,
        render_engine: str = "graphviz",
        group_by: Optional[str] = None,
        collapse: Any = None,
        max_nodes: Optional[int] = None,
        keep: Optional[str] = None,
        keep_ids: Any = None,
    ) -> None:
        """
        Args:
            group_by: Group components within their zone by this component field
                (a component's own ``group`` wins). Overrides ``gradient.group_by``.
            collapse: False / "none", True / "all", "auto", or group ids
                (``<zone>/<value>``). Overrides ``gradient.collapse``.
            max_nodes: Component target for ``collapse="auto"`` (default 300).
                Overrides ``gradient.max_nodes``.
            keep: ``"inversions"`` keeps the members taking part in an inversion
                drawn individually inside a collapsed group. Overrides ``gradient.keep``.
            keep_ids: Component ids kept the same way (a list, or comma-separated).
                Overrides ``gradient.keep_ids``.
        """
        if format == "":
            format = "png"
        if styleid == "":
            styleid = None

        super().__init__(
            inputfile=inputfile,
            outputfile=outputfile,
            format=format,
            styleid=styleid,
            validate_paths=validate_paths,
            render_engine=render_engine,
        )

        self.graph: Optional[Digraph] = None
        self._zones: dict[str, dict] = {}
        self._components: dict[str, dict] = {}
        self._influence_types: dict[str, dict] = {}
        self._influences: list[dict] = []
        self._inversions: list[dict] = []
        self._adjacency: dict[str, list[str]] = {}
        self._reverse_adjacency: dict[str, list[str]] = {}
        self._nx_graph: Optional[nx.DiGraph] = None

        # Grouping and collapse (render options; None falls back to the gradient section)
        self.group_by = group_by
        self.collapse = collapse
        self.max_nodes = max_nodes
        self.keep = keep
        self.keep_ids = keep_ids

        # Drift view, set by render_diff(): change marks, colors, changes-only
        self.diff_marks: Optional[Any] = None
        self.diff_colors: Optional[dict[str, str]] = None
        self.show_unchanged = True

    def _default_style(self) -> dict[str, Any]:
        return {
            "graph": {
                "rankdir": "LR",
                "bgcolor": "white",
                "fontname": "Arial",
                "splines": "spline",
                "compound": "true",
                "nodesep": "0.6",
                "ranksep": "1.2",
            },
            "zone": {
                "style": "filled,rounded",
                "fontname": "Arial Bold",
                "fontsize": "13",
                "fontcolor": "#333333",
                "penwidth": "2",
            },
            "component": {
                "shape": "box",
                "style": "filled,rounded",
                "fontname": "Arial",
                "fontsize": "10",
                "fontcolor": "white",
                "margin": "0.15,0.08",
                "penwidth": "1.5",
            },
            "inversion": {
                "color": "#cc0000",
                "style": "bold",
                "fontname": "Arial Bold",
                "fontsize": "9",
                "fontcolor": "#cc0000",
                "penwidth": "3",
                "arrowhead": "normal",
                "arrowsize": "1.2",
            },
            "data_influence": {
                "color": "#3498db",
                "style": "solid",
                "fontname": "Arial",
                "fontsize": "9",
                "fontcolor": "#3498db",
                "penwidth": "1.5",
                "arrowhead": "vee",
            },
            "feedback_influence": {
                "color": "#e67e22",
                "style": "dashed",
                "fontname": "Arial",
                "fontsize": "9",
                "fontcolor": "#e67e22",
                "penwidth": "1.5",
                "arrowhead": "vee",
            },
            "resource_influence": {
                "color": "#27ae60",
                "style": "dotted",
                "fontname": "Arial",
                "fontsize": "9",
                "fontcolor": "#27ae60",
                "penwidth": "2",
                "arrowhead": "diamond",
            },
            "control_influence": {
                "color": "#8e44ad",
                "style": "bold",
                "fontname": "Arial",
                "fontsize": "9",
                "fontcolor": "#8e44ad",
                "penwidth": "2",
                "arrowhead": "dot",
            },
        }

    def _get_metadata_root_key(self) -> str:
        return "gradient"

    def _load_impl(self) -> dict[str, Any]:
        try:
            data = utils.ReadConfigFile(self.inputfile)
        except (utils.FileError, utils.ConfigError) as e:
            self.logger.error(f"Failed to load privilege gradient from {self.inputfile}: {e}")
            raise PrivilegeGradientError(f"Failed to load privilege gradient: {e}") from e
        except FileNotFoundError as e:
            self.logger.error(f"Input file not found: {self.inputfile}")
            raise PrivilegeGradientError(f"Input file not found: {e}") from e

        self.inputdata = data
        self._normalize_data()
        self._build_adjacency()
        self._detect_inversions()
        self.logger.debug(
            f"Loaded privilege gradient with {len(self._components)} components, "
            f"{len(self._influences)} influences, {len(self._inversions)} inversions"
        )
        return data

    def _normalize_data(self) -> None:
        """Normalize array-of-tables to dicts keyed by 'id'."""
        # Zones
        zones_raw = self.inputdata.get("zones", [])
        if isinstance(zones_raw, list):
            self._zones = {}
            for item in zones_raw:
                if isinstance(item, dict):
                    zone_id = item.get("id", f"zone_{len(self._zones)}")
                    self._zones[zone_id] = item
        elif isinstance(zones_raw, dict):
            self._zones = zones_raw
        else:
            self._zones = {}

        if not self._zones:
            for z in self.DEFAULT_ZONES:
                self._zones[z["id"]] = z.copy()

        # Components
        comps_raw = self.inputdata.get("components", [])
        if isinstance(comps_raw, list):
            self._components = {}
            for item in comps_raw:
                if isinstance(item, dict):
                    comp_id = item.get("id", f"comp_{len(self._components)}")
                    self._components[comp_id] = item
        elif isinstance(comps_raw, dict):
            self._components = comps_raw
        else:
            self._components = {}

        # Influence types
        types_raw = self.inputdata.get("influence_types", [])
        if isinstance(types_raw, list):
            self._influence_types = {}
            for item in types_raw:
                if isinstance(item, dict):
                    type_id = item.get("id", f"type_{len(self._influence_types)}")
                    self._influence_types[type_id] = item
        elif isinstance(types_raw, dict):
            self._influence_types = types_raw
        else:
            self._influence_types = {}

        if not self._influence_types:
            for it in self.DEFAULT_INFLUENCE_TYPES:
                self._influence_types[it["id"]] = it.copy()

        # Influences (edges) - keep as list
        influences_raw = self.inputdata.get("influences", [])
        if isinstance(influences_raw, list):
            self._influences = influences_raw
        else:
            self._influences = []

    def _build_adjacency(self) -> None:
        """Build adjacency lists from loaded data."""
        self._adjacency = {}
        self._reverse_adjacency = {}

        for comp_id in self._components:
            self._adjacency[comp_id] = []
            self._reverse_adjacency[comp_id] = []

        for influence in self._influences:
            source = influence.get("from")
            target = influence.get("to")
            if source and target:
                if source not in self._adjacency:
                    self._adjacency[source] = []
                if target not in self._adjacency:
                    self._adjacency[target] = []
                if source not in self._reverse_adjacency:
                    self._reverse_adjacency[source] = []
                if target not in self._reverse_adjacency:
                    self._reverse_adjacency[target] = []
                self._adjacency[source].append(target)
                self._reverse_adjacency[target].append(source)

        self._build_nx_graph()

    def _build_nx_graph(self) -> None:
        """Build NetworkX DiGraph from adjacency data."""
        self._nx_graph = nx.DiGraph()

        for comp_id, comp_data in self._components.items():
            self._nx_graph.add_node(comp_id, **{k: v for k, v in comp_data.items() if k != "id"})

        for source, targets in self._adjacency.items():
            for target in targets:
                self._nx_graph.add_edge(source, target)

    def _detect_inversions(self) -> None:
        """Detect privilege gradient inversions."""
        self._inversions = detect_inversions(self._zones, self._components, self._influences)

    def _grouping_options(self) -> tuple[Optional[str], Any, int, dict[str, Any]]:
        """group_by, collapse, max_nodes and per-group settings: render options, then the file."""
        meta = self.inputdata.get("gradient", {}) if isinstance(self.inputdata, dict) else {}
        meta = meta if isinstance(meta, dict) else {}
        group_by = self.group_by if self.group_by is not None else meta.get("group_by")
        collapse = self.collapse if self.collapse is not None else meta.get("collapse")
        max_nodes = int(self.max_nodes if self.max_nodes is not None else meta.get("max_nodes", DEFAULT_MAX_NODES))
        groups = self.inputdata.get("groups", {}) if isinstance(self.inputdata, dict) else {}
        if isinstance(groups, list):  # [[groups]] tables with ids
            groups = {g["id"]: g for g in groups if isinstance(g, dict) and g.get("id")}
        return group_by, collapse, max_nodes, groups if isinstance(groups, dict) else {}

    def _keep_options(self) -> tuple[Optional[str], list[str]]:
        """keep and keep_ids: render options, then the gradient section."""
        meta = self.inputdata.get("gradient", {}) if isinstance(self.inputdata, dict) else {}
        meta = meta if isinstance(meta, dict) else {}
        keep = self.keep if self.keep is not None else meta.get("keep")
        keep_ids = self.keep_ids if self.keep_ids is not None else meta.get("keep_ids")
        if isinstance(keep_ids, str):
            keep_ids = [part.strip() for part in keep_ids.split(",") if part.strip()]
        return keep, [str(cid) for cid in keep_ids or []]

    def render_view(self) -> GradientView:
        """The sections to draw, with their groups and change marks (both engines read this).

        Without grouping or a drift it is the loaded data itself. Grouping
        (``group_by`` / ``collapse``) folds collapsed groups into summary
        components. With a drift (``render_diff``) and ``show_unchanged=False``
        it keeps changed zones, components and influences (new, fixed and
        changed inversions count), their direct neighbours and the zones
        holding what is kept; inversions are re-detected on that.

        Raises:
            PrivilegeGradientError: If what would be drawn exceeds the graph size limit.
        """
        view = GradientView(self._zones, self._components, self._influences, self._inversions)
        if self.diff_marks is not None:
            view.marks = {
                key: ElementMark(diff=status, changed=list(changed))
                for key, (status, changed) in self.diff_marks.nodes.items()
            }
            view.edge_marks = {key: ElementMark(diff=status) for key, status in self.diff_marks.edges.items()}
            view.inversion_status = dict(self.diff_marks.extra.get("inversions", {}))
            view.inversions_before = dict(self.diff_marks.extra.get("inversions_before", {}))
        group_by, collapse, max_nodes, groups = self._grouping_options()
        apply_grouping(view, group_by, collapse, max_nodes, groups, *self._keep_options())
        if self.diff_marks is not None and not self.show_unchanged:
            self._changes_only(view)
        # The size limit applies to what is drawn, so a large gradient grouped and collapsed renders
        try:
            utils.check_graph_complexity(len(view.components), len(view.influences))
        except ValueError as e:
            raise PrivilegeGradientError(f"{e} Group components (group_by) and collapse them.") from e
        return view

    def drift_view(self) -> GradientView:
        """Former name of :meth:`render_view`."""
        return self.render_view()

    @staticmethod
    def _changes_only(view: GradientView) -> None:
        def changed(mark: Optional[ElementMark]) -> bool:
            return mark is not None and mark.diff not in (None, "unchanged")

        hot = {cid for cid in view.components if changed(view.marks.get(cid))}
        for influence in view.influences:
            if changed(view.influence_mark(influence)) or view.inversion_of(influence) in ("new", "fixed", "changed"):
                hot.update((influence.get("from"), influence.get("to")))
        hot_zones = {zid for zid in view.zones if changed(view.marks.get(f"zone:{zid}"))}
        if not hot and not hot_zones:
            return  # nothing changed: draw everything
        keep = set(hot)
        for influence in view.influences:
            if influence.get("from") in hot:
                keep.add(influence.get("to"))
            if influence.get("to") in hot:
                keep.add(influence.get("from"))
        view.components = {cid: c for cid, c in view.components.items() if cid in keep}
        zones_used = {c.get("zone") for c in view.components.values()}
        view.zones = {zid: z for zid, z in view.zones.items() if zid in zones_used or zid in hot_zones}
        view.influences = [
            i for i in view.influences if i.get("from") in view.components and i.get("to") in view.components
        ]
        view.inversions = detect_inversions(view.zones, view.components, view.influences)

    @staticmethod
    def inversion_label(view: GradientView, influence: dict, severity: Optional[str]) -> Optional[str]:
        """An influence's inversion label in the drift view (None when it shows no inversion).

        ``severity`` is the inversion's in the drawn data, or None if it is not one there.
        A changed inversion reads ``~ INVERSION (high \u2192 critical)``, or with the
        trust gap when only that changed: ``~ INVERSION (critical, gap 3 \u2192 4)``.
        """
        status = view.inversion_of(influence)
        if status == "fixed":
            return "FIXED INVERSION"
        if severity is None:
            return None
        before = view.inversion_before(influence) if status == "changed" else None
        if before is not None:
            if before["severity"] != severity:
                return f"~ INVERSION ({before['severity']} \u2192 {severity})"
            gap = next(
                (
                    i["trust_gap"]
                    for i in view.inversions
                    if (i["from"], i["to"]) == (influence.get("from"), influence.get("to"))
                ),
                "?",
            )
            return f"~ INVERSION ({severity}, gap {before['trust_gap']} \u2192 {gap})"
        marker = {"critical": "!!!", "high": "!!", "medium": "!"}.get(severity, "!")
        return f"{marker} NEW INVERSION {marker}" if status == "new" else f"{marker} INVERSION {marker}"

    def _render_impl(self) -> None:
        """Build the privilege gradient graph from loaded data."""
        if "gradient" not in self.inputdata:
            raise PrivilegeGradientError("Missing 'gradient' section in privilege gradient configuration")

        graph_meta = self.inputdata.get("gradient", {})
        view = self.render_view()
        palette = self.diff_palette() if self.diff_marks is not None else {}
        # Schema fields never reach DOT; with grouping, the group_by field is schema too
        group_by = self._grouping_options()[0] if view.groups else None
        schema_fields = (*SCHEMA_FIELDS, group_by) if group_by else SCHEMA_FIELDS

        # Get styles
        graph_style = self.style.get("graph", self._default_style()["graph"])
        zone_style = self.style.get("zone", self._default_style()["zone"])
        component_style = self.style.get("component", self._default_style()["component"])
        inversion_style = self.style.get("inversion", self._default_style()["inversion"])

        # Create main graph
        self.graph = Digraph(name=graph_meta.get("name", "Privilege Gradient Graph"), format=self.format)

        graph_attrs = utils.stringify_dict(graph_style)
        self.graph.attr(**graph_attrs)
        # Template zone/influence colors are tuned for light pages; a dark
        # preset's own colors take precedence (see zones and edges below).
        dark_theme = utils.is_dark_color(str(graph_style.get("bgcolor", "white")))

        if graph_meta.get("name"):
            self.graph.attr(label=graph_meta["name"], labelloc="t")
        if self.diff_marks is not None:
            self.graph.attr(label=self._diff_title(graph_meta.get("name", "")), labelloc="t")

        # Sort zones by trust_level ascending (low trust left, high trust right)
        sorted_zones = sorted(view.zones.values(), key=lambda z: z.get("trust_level", 0))

        # Build zone subgraphs
        zone_anchors = []
        for zone_data in sorted_zones:
            zone_id = zone_data.get("id", "unknown")
            zone_label = zone_data.get("label", zone_id)
            zone_color = zone_data.get("color", "#f0f0f0")
            zone_border = zone_data.get("border_color", "#999999")
            zone_font_color = zone_data.get("font_color", "#333333")
            trust_level = zone_data.get("trust_level", 0)

            # Zone identity stays in the border; a preset that defines its own
            # zone fill / text (dark themes) overrides the template's pastels.
            if "fillcolor" in zone_style:
                zone_color = zone_style["fillcolor"]
            if "fontcolor" in zone_style and (dark_theme or "font_color" not in zone_data):
                zone_font_color = zone_style["fontcolor"]

            cluster_border = zone_border  # drift may recolor the cluster, never its cards
            zone_mark = view.marks.get(f"zone:{zone_id}")
            zone_status = zone_mark.diff if zone_mark is not None else None
            if zone_status in DIFF_SIGNS:
                # Drift: the zone's border takes the change color; a removed zone fades
                zone_label = f"{DIFF_SIGNS[zone_status]} {zone_label}"
                cluster_border = palette[zone_status]
                if zone_status == "removed":
                    zone_color = faded(str(zone_color))

            with self.graph.subgraph(name=f"cluster_{zone_id}") as sub:
                sub_attrs = utils.stringify_dict(zone_style.copy())
                sub.attr(
                    label=f"{zone_label}\\n(Trust Level {trust_level})",
                    labelloc="t",
                    fillcolor=zone_color,
                    color=cluster_border,
                    fontcolor=zone_font_color,
                    **{k: v for k, v in sub_attrs.items() if k not in ("fillcolor", "color", "fontcolor", "label")},
                )

                # Add invisible anchor node for ordering
                anchor_id = f"_anchor_{utils.sanitize_node_id(zone_id)}"
                sub.node(anchor_id, "", shape="point", style="invis", width="0", height="0")
                zone_anchors.append(anchor_id)

                # Add components in this zone; members of an expanded group go into
                # its cluster, nested in the zone's, and so do a collapsed group's
                # summary card and its kept members
                nested: dict[str, list[tuple[str, str, dict]]] = {}
                for comp_id, comp_data in view.components.items():
                    if comp_data.get("zone") == zone_id:
                        facts = view.summary_facts(comp_id)
                        if facts is not None:
                            label, node_attrs = self._summary_node(
                                comp_id, facts, view, component_style, inversion_style, zone_border
                            )
                            if facts.get("kept"):
                                nested.setdefault(view.group_of(comp_id), []).append((comp_id, label, node_attrs))
                            else:
                                sub.node(utils.sanitize_node_id(comp_id), label, **node_attrs)
                            continue
                        node_attrs = comp_data.copy()
                        # Check for images
                        has_image = "image" in node_attrs and node_attrs["image"]
                        user_shape = comp_data.get("shape", "")
                        user_style_attr = comp_data.get("style", "")
                        user_fillcolor = comp_data.get("fillcolor", "")
                        wants_no_bg = user_shape in ("none", "plaintext", "point")
                        wants_bg = ("filled" in str(user_style_attr).lower()) or bool(user_fillcolor)
                        has_visible_shape = bool(user_shape) and not wants_no_bg
                        user_set_shape = (has_visible_shape or wants_bg) and not wants_no_bg

                        node_attrs = utils.merge_dicts(node_attrs, component_style)

                        # Fill from the preset when it defines one (dark themes, with
                        # the zone color moved to the border), else the zone border.
                        if "fillcolor" not in comp_data:
                            if "fillcolor" in component_style:
                                node_attrs["fillcolor"] = component_style["fillcolor"]
                                if "color" not in comp_data:
                                    node_attrs["color"] = zone_border
                            else:
                                node_attrs["fillcolor"] = zone_border
                                # White on light zone borders (amber, orange)
                                # was unreadable
                                if "fontcolor" not in comp_data:
                                    node_attrs["fontcolor"] = utils.readable_text_color(zone_border) or node_attrs.get(
                                        "fontcolor"
                                    )

                        utils.process_node_image(node_attrs, comp_id, self.logger, preserve_shape=user_set_shape)

                        if has_image and "fontcolor" not in comp_data:
                            node_attrs["fontcolor"] = "black"

                        node_attrs = utils.stringify_dict(node_attrs)
                        label = node_attrs.pop("label", comp_id)
                        # Remove non-graphviz keys
                        for key in schema_fields:
                            node_attrs.pop(key, None)
                        label = self._style_diff_node(node_attrs, label, view.marks.get(comp_id))
                        group_id = view.group_of(comp_id)
                        if group_id is not None and (not view.groups[group_id].collapsed or comp_id in view.kept):
                            nested.setdefault(group_id, []).append((comp_id, label, node_attrs))
                        else:
                            sub.node(utils.sanitize_node_id(comp_id), label, **node_attrs)

                for group_id, members in nested.items():
                    info = view.groups[group_id]
                    with sub.subgraph(name=f"cluster_{utils.sanitize_node_id(group_id)}") as group_sub:
                        group_sub.attr(
                            label=info.label,
                            labelloc="t",
                            style="rounded,dashed,filled",
                            fillcolor=info.color or zone_color,
                            color=zone_border,
                            fontcolor=zone_font_color,
                            fontname=str(zone_style.get("fontname", "Arial")),
                            fontsize="11",
                        )
                        for comp_id, label, node_attrs in members:
                            group_sub.node(utils.sanitize_node_id(comp_id), label, **node_attrs)

        # Add invisible edges between zone anchors for ordering
        for i in range(len(zone_anchors) - 1):
            self.graph.edge(zone_anchors[i], zone_anchors[i + 1], style="invis", weight="100")

        # Build inversion lookup for quick checking
        inversion_set = set()
        for inv in view.inversions:
            inversion_set.add((inv["from"], inv["to"]))

        # Draw influence edges
        for influence in view.influences:
            source = influence.get("from")
            target = influence.get("to")
            if not source or not target:
                continue

            inf_type = influence.get("type", "data")
            # Influences merged by a collapse read "\u00d7N"
            inf_label = merged_label(view.influence_mark(influence), influence.get("label", ""))

            is_inversion = (source, target) in inversion_set

            if is_inversion:
                # Use inversion style
                edge_attrs = utils.stringify_dict(inversion_style.copy())
                # Find severity for this inversion
                inv_severity = "medium"
                for inv in view.inversions:
                    if inv["from"] == source and inv["to"] == target:
                        inv_severity = inv["severity"]
                        break
                if self.diff_marks is not None:
                    # Drift: NEW / FIXED / changed inversions; a removed influence keeps its removed styling
                    text = self.inversion_label(view, influence, inv_severity)
                    # A merged edge (collapse) counts its new / fixed / changed inversions
                    if counts := inversion_counts_label(view.inversion_counts_of(influence)):
                        text = f"{text} {counts}"
                    edge_attrs["label"] = f" {text}\\n{inf_label}" if inf_label else f" {text}"
                    mark = view.influence_mark(influence)
                    removed = mark is not None and mark.diff == "removed"
                    if view.inversion_of(influence) == "fixed" or removed:
                        self._style_diff_edge(edge_attrs, mark if removed else ElementMark(diff="removed"))
                        edge_attrs["fontcolor"] = palette["removed"]
                    elif view.inversion_of(influence) == "new":
                        edge_attrs["penwidth"] = str(float(edge_attrs.get("penwidth", 3)) + 1.5)
                        edge_attrs["fontcolor"] = palette["added"]
                    elif view.inversion_of(influence) == "changed":
                        edge_attrs["color"] = edge_attrs["fontcolor"] = palette["modified"]
                else:
                    severity_marker = {"critical": "!!!", "high": "!!", "medium": "!"}.get(inv_severity, "!")
                    edge_attrs["label"] = (
                        f" {severity_marker} INVERSION {severity_marker}\\n{inf_label}"
                        if inf_label
                        else f" {severity_marker} INVERSION {severity_marker}"
                    )
            else:
                # Use influence type style
                style_key = f"{inf_type}_influence"
                type_style = self.style.get(style_key, self._default_style().get(style_key, {}))

                # Also check influence_types config for custom colors
                inf_type_config = self._influence_types.get(inf_type, {})
                edge_attrs = {}
                if type_style:
                    edge_attrs = utils.stringify_dict(type_style.copy())
                # Override with influence type config (light themes only for
                # color: template colors can vanish on a dark preset's page)
                if inf_type_config.get("color") and not (dark_theme and type_style.get("color")):
                    edge_attrs["color"] = inf_type_config["color"]
                    edge_attrs["fontcolor"] = inf_type_config["color"]
                if inf_type_config.get("style"):
                    edge_attrs["style"] = inf_type_config["style"]
                if inf_type_config.get("arrowhead"):
                    edge_attrs["arrowhead"] = inf_type_config["arrowhead"]
                if inf_type_config.get("penwidth"):
                    edge_attrs["penwidth"] = str(inf_type_config["penwidth"])

                if inf_label:
                    edge_attrs["label"] = f" {inf_label}"
                if self.diff_marks is not None:
                    self._style_diff_edge(edge_attrs, view.influence_mark(influence))
                    if view.inversion_of(influence) == "fixed":
                        # Fixed by a zone move: drawn as an ordinary influence, marked fixed
                        text = " ".join(
                            filter(
                                None, ("FIXED INVERSION", inversion_counts_label(view.inversion_counts_of(influence)))
                            )
                        )
                        edge_attrs["label"] = f" {text}\\n{inf_label}" if inf_label else f" {text}"
                        edge_attrs["fontcolor"] = palette["removed"]

            self.graph.edge(utils.sanitize_node_id(source), utils.sanitize_node_id(target), **edge_attrs)

        # Add legend
        self._add_legend()

        self.logger.debug(
            f"Rendered privilege gradient with {len(self._zones)} zones, "
            f"{len(self._components)} components, {len(self._inversions)} inversions"
        )

    def _summary_node(
        self,
        node_id: str,
        facts: dict[str, Any],
        view: GradientView,
        component_style: dict[str, Any],
        inversion_style: dict[str, Any],
        zone_border: str,
    ) -> tuple[str, dict[str, str]]:
        """A collapsed group's summary card (label, attributes): folder shape in the zone's
        color, counts, and the inversion color on the border when its members take part in
        inversions."""
        attrs = utils.stringify_dict(component_style.copy())
        attrs.pop("label", None)
        attrs["shape"] = "folder"
        if "fillcolor" not in component_style:
            attrs["fillcolor"] = zone_border
            attrs["fontcolor"] = utils.readable_text_color(zone_border) or attrs.get("fontcolor", "white")
        else:
            attrs.setdefault("color", zone_border)
        if facts.get("inversions"):
            attrs["color"] = str(inversion_style.get("color", "#cc0000"))
            attrs["penwidth"] = "2.5"
        label = self._style_diff_node(attrs, "\\n".join(summary_label_lines(facts)), view.marks.get(node_id))
        return label, attrs

    def _add_legend(self) -> None:
        """Add a compact HTML-table legend at the bottom of the graph."""
        graph_style = self.style.get("graph", self._default_style()["graph"])
        bg = graph_style.get("bgcolor", "white")
        is_dark = utils.is_dark_color(str(bg))
        font_color = "#e0e0e0" if is_dark else "#333333"
        legend_bg = "#2a2a3e" if is_dark else "#f8f8f8"
        legend_border = "#555555" if is_dark else "#cccccc"

        inv_style = self.style.get("inversion", self._default_style()["inversion"])
        inv_color = inv_style.get("color", "#cc0000")

        # Build legend as a single HTML table node
        rows = []
        for type_id, inf_type in self._influence_types.items():
            type_label = utils.escape_html_label(inf_type.get("label", inf_type.get("id", "")))
            type_color = inf_type.get("color", "#333333")
            # Match the drawn edges: dark presets keep their own type colors
            preset_style = self.style.get(f"{type_id}_influence", {})
            if is_dark and preset_style.get("color"):
                type_color = preset_style["color"]
            line_style = inf_type.get("style", "solid")
            # Use a colored line character to represent the edge style
            if line_style == "dashed":
                line_repr = "- - - -"
            elif line_style == "dotted":
                line_repr = "&#8226; &#8226; &#8226; &#8226;"
            else:
                line_repr = "&#8212;&#8212;&#8212;&#8212;"
            rows.append(
                f'<TD><FONT COLOR="{type_color}">{line_repr} &#9654;</FONT></TD>'
                f'<TD><FONT COLOR="{font_color}" POINT-SIZE="8">{type_label}</FONT></TD>'
            )

        # Inversion entry
        rows.append(
            f'<TD><FONT COLOR="{inv_color}"><B>&#8212;&#8212;&#8212;&#8212; &#9654;</B></FONT></TD>'
            f'<TD><FONT COLOR="{inv_color}" POINT-SIZE="8"><B>INVERSION</B></FONT></TD>'
        )

        # Build horizontal table: all entries in one row
        cells = "".join(f"<TD> </TD>{r}" for r in rows)
        html_label = (
            f'<<TABLE BORDER="1" CELLBORDER="0" CELLSPACING="4" CELLPADDING="2" '
            f'BGCOLOR="{legend_bg}" COLOR="{legend_border}" STYLE="ROUNDED">'
            f'<TR><TD COLSPAN="{len(rows) * 3}"><B><FONT COLOR="{font_color}" POINT-SIZE="9">'
            f"Legend</FONT></B></TD></TR>"
            f"<TR>{cells}</TR></TABLE>>"
        )

        self.graph.node(
            "_legend",
            label=html_label,
            shape="none",
            margin="0",
            fontname=str(graph_style.get("fontname", "Arial")),
        )

    def _draw_impl(self, outputfile: str) -> None:
        if self.graph is None:
            raise PrivilegeGradientError("Graph not rendered. Call render() first.")

        try:
            utils.ortho_edge_xlabels(self.graph)
            utils.render_graph(self.graph, outputfile)
            self.logger.debug("Successfully wrote privilege gradient visualization")
        except Exception as e:
            self.logger.error(f"Failed to render graph to {outputfile}: {e}")
            raise PrivilegeGradientError(f"Failed to render graph: {e}") from e

    def _model_extras(self) -> list[tuple[Any, dict, frozenset]]:
        known = frozenset({"zone", "role", "type", "group", "trust_level"})
        return [(i, e, known) for i, e in self._components.items() if isinstance(e, dict)]

    def _node_ids(self) -> list[tuple[Any, str]]:
        return [(comp_id, "component") for comp_id in self._components]

    def _enrich_model(self, model: Any) -> None:
        view = self.render_view()  # what is drawn: grouping, collapse and drift applied
        for zone_id, zone in view.zones.items():
            group = model.group(zone_id)
            if group is not None:
                group.set_description(zone.get("description"))
                group.add_field("Trust level", zone.get("trust_level"))
        for group_id, info in view.groups.items():
            group = model.group(group_id)
            if group is not None:
                group.add_field("Components", len(info.members))
                group.add_field("Collapsed", info.collapsed)

        for comp_id, comp in view.components.items():
            node = model.node(comp_id)
            if node is None:
                continue
            zone = view.zones.get(comp.get("zone"), {})
            node.set_description(comp.get("description"))
            node.add_field("Zone", zone.get("label", comp.get("zone")))
            node.add_field("Trust level", zone.get("trust_level"))
            node.add_field("Role", comp.get("role"))
            node.add_field("Type", comp.get("type"))
            facts = view.summary_facts(comp_id)
            if facts is not None:  # a collapsed group's card
                node.add_field("Components", facts["members"])
                node.add_field("Inversions", facts["inversions"])
                node.add_field("Worst inversion", facts.get("max_severity"))
            # Drawn in its group's frame when the group is (expanded, or kept members), else in the zone
            group_id = view.group_of(comp_id)
            model.assign(node, group_id if group_id and model.group(group_id) else comp.get("zone"))
            if comp.get("role"):
                model.set_facet(node, "role", comp["role"])

        # Parallel influences between two components are drawn in view order
        inversions = {(inv["from"], inv["to"]): inv for inv in view.inversions}
        seen: dict[tuple, int] = {}
        flagged = []
        for influence in view.influences:
            pair = (influence.get("from"), influence.get("to"))
            index = seen[pair] = seen.get(pair, -1) + 1
            edges = model.edges_between(*pair)
            if index >= len(edges):
                continue
            edge = edges[index]
            type_id = influence.get("type", "data")
            edge.label = influence.get("label") or edge.label
            edge.add_field("Type", self._influence_types.get(type_id, {}).get("label", type_id))
            mark = view.influence_mark(influence)
            if mark is not None and mark.count > 1:
                edge.add_field("Merged influences", mark.count)
            inversion = inversions.get(pair)
            if inversion is not None and edge.kind == "inversion":
                edge.severity = inversion["severity"]
                edge.add_field("Inversion", inversion["severity"])
                edge.add_field("Trust gap", inversion["trust_gap"])
                flagged.append({"id": edge.id, "severity": inversion["severity"]})
        if flagged:
            model.views["inversions"] = flagged
        # What-if: the components in the lowest trust zone are the entry points
        levels = {}
        for comp_id, comp in view.components.items():
            node = model.node(comp_id)
            level = view.zones.get(comp.get("zone"), {}).get("trust_level")
            if node is not None and isinstance(level, int | float) and not isinstance(level, bool):
                levels[node.id] = level
        if len(set(levels.values())) > 1:
            lowest = min(levels.values())
            model.views["entries"] = [node_id for node_id, level in levels.items() if level == lowest]

    def _validate_impl(self) -> list[str]:
        errors = []

        if "gradient" not in self.inputdata:
            errors.append("Missing 'gradient' section in privilege gradient configuration")

        # Check zones
        if len(self._zones) < 2:
            errors.append("At least 2 trust zones are required")

        # Check for duplicate zone IDs (already handled by dict keying, but check trust levels)
        trust_levels = {}
        for zone_id, zone_data in self._zones.items():
            tl = zone_data.get("trust_level")
            if tl is not None and tl in trust_levels:
                errors.append(f"Duplicate trust_level {tl} in zones '{trust_levels[tl]}' and '{zone_id}'")
            if tl is not None:
                trust_levels[tl] = zone_id

        # Check component zone references
        for comp_id, comp_data in self._components.items():
            zone_ref = comp_data.get("zone")
            if not zone_ref:
                errors.append(f"Component '{comp_id}' has no zone reference")
            elif zone_ref not in self._zones:
                errors.append(f"Component '{comp_id}' references undefined zone '{zone_ref}'")

        # Check influence references
        all_comp_ids = set(self._components.keys())
        for i, influence in enumerate(self._influences):
            source = influence.get("from")
            target = influence.get("to")
            inf_type = influence.get("type", "data")

            if not source:
                errors.append(f"Influence {i} has no 'from' field")
            elif source not in all_comp_ids:
                errors.append(f"Influence from '{source}' references undefined component")

            if not target:
                errors.append(f"Influence {i} has no 'to' field")
            elif target not in all_comp_ids:
                errors.append(f"Influence to '{target}' references undefined component")

            if inf_type not in self._influence_types:
                errors.append(f"Influence {i} uses undefined type '{inf_type}'")

        return errors

    def _get_stats_impl(self) -> dict[str, Any]:
        graph_meta = self.inputdata.get("gradient", {})

        components_per_zone: dict[str, int] = {}
        for comp_data in self._components.values():
            zone = comp_data.get("zone", "unknown")
            components_per_zone[zone] = components_per_zone.get(zone, 0) + 1

        max_trust_gap = 0
        for inv in self._inversions:
            gap = inv.get("trust_gap", 0)
            if gap > max_trust_gap:
                max_trust_gap = gap

        stats = {
            "name": graph_meta.get("name", "Unknown"),
            "total_zones": len(self._zones),
            "total_components": len(self._components),
            "total_influences": len(self._influences),
            "total_inversions": len(self._inversions),
            "inversions": self._inversions,
            "components_per_zone": components_per_zone,
            "max_trust_gap": max_trust_gap,
        }
        # Per-group counts when components are grouped (render option or gradient.group_by)
        group_by, _, _, groups_meta = self._grouping_options()
        view = GradientView(self._zones, self._components, self._influences, self._inversions)
        apply_grouping(view, group_by, False, DEFAULT_MAX_NODES, {})
        if view.groups:
            for group_id, info in view.groups.items():
                meta = groups_meta.get(group_id)
                if isinstance(meta, dict) and meta.get("label"):
                    info.label = str(meta["label"])
                if isinstance(meta, dict) and "collapsed" in meta:
                    view.group_collapsed_in_file[group_id] = bool(meta["collapsed"])
            stats["groups"] = group_stats(view)
        return stats

    # Public analysis methods

    def detect_inversions(self) -> list[dict]:
        """Return the list of detected privilege gradient inversions."""
        if not self._loaded:
            self.load()
        return self._inversions

    def get_inversion_summary(self) -> dict[str, Any]:
        """Get inversion counts by severity."""
        if not self._loaded:
            self.load()

        counts = {"critical": 0, "high": 0, "medium": 0}
        for inv in self._inversions:
            severity = inv.get("severity", "medium")
            if severity in counts:
                counts[severity] += 1

        return {
            "total": len(self._inversions),
            "by_severity": counts,
        }

    def get_zone_influence_matrix(self) -> dict[str, dict[str, int]]:
        """Get matrix of influence counts between zones."""
        if not self._loaded:
            self.load()

        zone_ids = list(self._zones.keys())
        matrix: dict[str, dict[str, int]] = {}
        for z in zone_ids:
            matrix[z] = dict.fromkeys(zone_ids, 0)

        for influence in self._influences:
            source_id = influence.get("from")
            target_id = influence.get("to")
            if not source_id or not target_id:
                continue
            source_comp = self._components.get(source_id)
            target_comp = self._components.get(target_id)
            if not source_comp or not target_comp:
                continue
            src_zone = source_comp.get("zone")
            tgt_zone = target_comp.get("zone")
            if src_zone in matrix and tgt_zone in matrix[src_zone]:
                matrix[src_zone][tgt_zone] += 1

        return matrix

    def find_influence_paths(self, source: str, target: str, max_paths: int = 10) -> list[list[str]]:
        """Find influence paths between two components using BFS."""
        if not self._loaded:
            self.load()

        if source not in self._adjacency or target not in self._adjacency:
            return []

        paths: list[list[str]] = []
        queue: deque = deque([(source, [source])])
        visited_paths: set[tuple[str, ...]] = set()

        while queue and len(paths) < max_paths:
            current, path = queue.popleft()

            if current == target and len(path) > 1:
                path_tuple = tuple(path)
                if path_tuple not in visited_paths:
                    visited_paths.add(path_tuple)
                    paths.append(path)
                continue

            if len(path) > 20:  # depth limit
                continue

            for neighbor in self._adjacency.get(current, []):
                if neighbor not in path:  # avoid cycles
                    queue.append((neighbor, [*path, neighbor]))

        return paths

    def analyze_critical_components(self, top_n: int = 10) -> list[dict[str, Any]]:
        """Analyze components by degree centrality."""
        if not self._loaded:
            self.load()

        if self._nx_graph is None:
            self._build_nx_graph()

        centrality = nx.degree_centrality(self._nx_graph)
        results = []

        for comp_id, score in centrality.items():
            comp_data = self._components.get(comp_id, {})
            in_deg = len(self._reverse_adjacency.get(comp_id, []))
            out_deg = len(self._adjacency.get(comp_id, []))

            results.append(
                {
                    "id": comp_id,
                    "label": comp_data.get("label", comp_id),
                    "zone": comp_data.get("zone", "unknown"),
                    "in_degree": in_deg,
                    "out_degree": out_deg,
                    "degree_centrality": round(score, 6),
                }
            )

        results.sort(key=lambda x: x["degree_centrality"], reverse=True)
        return results[:top_n]

    # Backward compatibility

    def BuildPrivilegeGradient(self) -> None:
        """Deprecated: Use build() instead."""
        self.build()
