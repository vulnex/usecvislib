#
# VULNEX -Universal Security Visualization Library-
#
# File: model.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Interactive model: the JSON sidecar that explains an SVG-engine picture [IV0.9].

The model has two layers:

- **Skeleton**, read from the rendered SVG's interactivity contract: every
  drawn node (``g.usv-node``), edge (``g.usv-edge``) and group (clusters,
  zones, phases) with its id, label, kind, severity, CVSS, inferred and
  drift marks. Built from what was actually drawn, it matches the picture by
  construction, whatever the view, mode, pruning, grouping or drift.
- **Details**, added by the module (``VisualizationBase._enrich_model``)
  from its own data, looked up by the element's original id: description,
  fields, lists, tags, group membership, extra facets and overlay ``views``.

``to_dict()`` serializes it (schema: ``models/interactive_model.schema.json``)
with list caps and a ``details`` level: ``"full"`` or ``"minimal"`` (label,
kind, severity and structure only, for sharing a picture without the data
behind it).
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Optional

from .. import utils

MODEL_VERSION = 1
DETAIL_LEVELS = ("full", "minimal")

LIST_CAP = 50  # items per list before "+N more"

# Config keys that style a picture rather than describe an element: never shown as details
PRESENTATION_KEYS = frozenset(
    {
        "id", "label", "name", "title", "description",
        "style", "shape", "color", "colour", "fillcolor", "fontcolor", "fontname", "fontsize",
        "border_color", "font_color", "penwidth", "arrowhead", "width", "height",
        "image", "icon", "icon_shape", "image_id", "x", "y", "rank", "order",
    }
)  # fmt: skip
TEXT_CAP = 2000  # characters per field value / description
SEVERITY_ORDER = ("critical", "high", "medium", "low", "none", "info")

_SVG_NS = "{http://www.w3.org/2000/svg}"
_GROUP_CLASSES = ("usv-cluster", "usv-group", "usv-phase", "usv-zone", "usv-lane", "usv-layer", "usv-band")


def _text(value: Any) -> str:
    text = str(value)
    return text if len(text) <= TEXT_CAP else text[: TEXT_CAP - 1] + "…"


@dataclass
class Detail:
    """Display-ready details shared by nodes, edges and groups."""

    description: Optional[str] = None
    fields: list[tuple[str, str]] = field(default_factory=list)
    lists: list[tuple[str, list[str]]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    def add_field(self, label: str, value: Any) -> None:
        """Add a ``label: value`` row; empty values (None, "", []) are skipped."""
        if value is None or value == "" or value == []:
            return
        if isinstance(value, bool):
            value = "yes" if value else "no"
        elif isinstance(value, list | tuple | set):
            value = ", ".join(str(v) for v in value)
        self.fields.append((label, _text(value)))

    def add_list(self, label: str, items: Any) -> None:
        """Add a titled list; empty lists are skipped."""
        items = [_text(i) for i in (items or []) if i is not None and i != ""]
        if items:
            self.lists.append((label, items))

    def set_description(self, text: Any) -> None:
        if text:
            self.description = _text(text)

    def add_extras(self, entry: Any, known: Any) -> None:
        """Users' own config fields: scalar keys the module doesn't interpret (IV6.6).

        Presentation keys (colours, shapes, icons) and lists / tables are skipped;
        ``known`` are the keys the module already reads for this element.
        """
        if not isinstance(entry, dict):
            return
        skip = PRESENTATION_KEYS | set(known)
        for key, value in entry.items():
            internal = str(key).startswith("_")  # set by the library while loading (e.g. _layer)
            if internal or key in skip or isinstance(value, dict | list | tuple) or value is None or value == "":
                continue
            label = str(key).replace("_", " ").strip()
            label = label[:1].upper() + label[1:]
            if not any(existing == label for existing, _ in self.fields):
                self.add_field(label, value)

    def add_tags(self, tags: Any) -> None:
        for tag in tags or []:
            if tag and str(tag) not in self.tags:
                self.tags.append(str(tag))

    def _detail_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {}
        if self.description:
            out["description"] = self.description
        if self.fields:
            out["fields"] = [{"label": label, "value": value} for label, value in self.fields]
        if self.lists:
            out["lists"] = [{"label": label, "items": _capped(items)} for label, items in self.lists]
        if self.tags:
            out["tags"] = list(self.tags)
        return out


def _capped(items: list[str]) -> list[str]:
    if len(items) <= LIST_CAP:
        return list(items)
    return items[:LIST_CAP] + [f"+{len(items) - LIST_CAP} more"]


@dataclass
class ModelNode(Detail):
    id: str = ""
    label: str = ""
    kind: str = ""
    severity: Optional[str] = None
    cvss: Optional[float] = None
    group: Optional[str] = None
    inferred: bool = False
    diff: Optional[str] = None
    facets: dict[str, Any] = field(default_factory=dict)  # facet name -> value (or list for multi-valued)
    enriched: bool = False  # set once a module added its details

    def to_dict(self, details: str) -> dict[str, Any]:
        out: dict[str, Any] = {"label": self.label, "kind": self.kind}
        for key in ("severity", "cvss", "group", "diff"):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        if self.inferred:
            out["inferred"] = True
        if self.facets:
            out["facets"] = dict(self.facets)
        if details == "full":
            out.update(self._detail_dict())
        return out


@dataclass
class ModelEdge(Detail):
    id: str = ""
    source: str = ""
    target: str = ""
    kind: str = ""
    label: Optional[str] = None
    severity: Optional[str] = None
    inferred: bool = False
    diff: Optional[str] = None
    attrs: dict[str, str] = field(default_factory=dict)  # the SVG group's other data-* (not serialized)

    def to_dict(self, details: str) -> dict[str, Any]:
        out: dict[str, Any] = {"id": self.id, "from": self.source, "to": self.target, "kind": self.kind}
        for key in ("label", "severity", "diff"):
            value = getattr(self, key)
            if value is not None:
                out[key] = value
        if self.inferred:
            out["inferred"] = True
        if details == "full":
            out.update(self._detail_dict())
        return out


@dataclass
class ModelGroup(Detail):
    id: str = ""
    label: str = ""
    kind: str = ""
    members: list[str] = field(default_factory=list)
    parent: Optional[str] = None  # enclosing group (nested clusters)
    diff: Optional[str] = None

    def to_dict(self, details: str) -> dict[str, Any]:
        out: dict[str, Any] = {"label": self.label, "kind": self.kind, "members": list(self.members)}
        if self.parent is not None:
            out["parent"] = self.parent
        if self.diff is not None:
            out["diff"] = self.diff
        if details == "full":
            out.update(self._detail_dict())
        return out


class InteractiveModel:
    """Nodes, edges and groups of one rendered picture, plus their details."""

    def __init__(self, module: str, title: str = "") -> None:
        self.module = module
        self.title = title
        self.metadata: dict[str, str] = {}
        self.nodes: dict[str, ModelNode] = {}
        self.edges: list[ModelEdge] = []
        self.groups: dict[str, ModelGroup] = {}
        self.facets: dict[str, list[str]] = {}
        self.views: dict[str, Any] = {}

    # ------------------------------------------------------------------ build

    @classmethod
    def from_svg(cls, svg_text: str) -> InteractiveModel:
        """Read the skeleton from an SVG-engine picture's interactivity contract."""
        root = ET.fromstring(svg_text)  # noqa: S314 - SVG produced by our own engine
        if root.get("data-usv-engine") != "svg":
            raise ValueError("not an SVG-engine picture (missing data-usv-engine='svg')")
        model = cls(root.get("data-usv-module", ""))
        pair_counts: dict[tuple[str, str], int] = {}

        for g in root.iter(f"{_SVG_NS}g"):
            classes = g.get("class", "").split()
            if "usv-node" in classes:
                node_id = g.get("data-node-id", "")
                if node_id in model.nodes:
                    continue  # validate() reports id collisions; keep the first
                model.nodes[node_id] = ModelNode(
                    id=node_id,
                    label=g.get("data-label", node_id),
                    kind=g.get("data-kind", ""),
                    severity=g.get("data-severity") or _class_value(classes, "usv-sev--"),
                    cvss=_float(g.get("data-cvss")),
                    inferred=g.get("data-inferred") == "true" or "usv-node--inferred" in classes,
                    diff=g.get("data-diff"),
                )
            elif "usv-edge" in classes:
                src, dst = g.get("data-from", ""), g.get("data-to", "")
                n = pair_counts.get((src, dst), 0)
                pair_counts[(src, dst)] = n + 1
                model.edges.append(
                    ModelEdge(
                        id=f"{src}>{dst}#{n}",
                        source=src,
                        target=dst,
                        kind=_edge_kind(classes),
                        label=g.get("data-label"),
                        severity=g.get("data-severity"),
                        inferred="usv-edge--inferred" in classes,
                        diff=g.get("data-diff"),
                        attrs={k[5:]: v for k, v in g.attrib.items() if k.startswith("data-")},
                    )
                )
            elif any(c in classes for c in _GROUP_CLASSES) and g.get("data-group-id"):
                group_id = g.get("data-group-id", "")
                if group_id not in model.groups:
                    model.groups[group_id] = ModelGroup(
                        id=group_id,
                        label=g.get("data-label", group_id),
                        kind=g.get("data-kind") or _group_kind(classes),
                        parent=g.get("data-parent"),
                        diff=g.get("data-diff"),
                    )
        for group in model.groups.values():  # a parent that isn't drawn is dropped
            if group.parent not in model.groups:
                group.parent = None
        return model

    # ----------------------------------------------------------- enrichment

    def node(self, raw_id: Any) -> Optional[ModelNode]:
        """The drawn node for an element's original id (None if not drawn).

        Marks the node ``enriched``: the contract test checks every drawn
        node was looked up by its module (synthetic nodes excepted).
        """
        found = self.nodes.get(utils.sanitize_node_id(raw_id))
        if found is not None:
            found.enriched = True
        return found

    def edges_between(self, raw_src: Any, raw_dst: Any) -> list[ModelEdge]:
        """Drawn edges from one element to another (parallel edges included)."""
        src, dst = utils.sanitize_node_id(raw_src), utils.sanitize_node_id(raw_dst)
        return [e for e in self.edges if e.source == src and e.target == dst]

    def group(self, raw_id: Any) -> Optional[ModelGroup]:
        """The drawn group for an original group id (None if not drawn)."""
        return self.groups.get(utils.sanitize_node_id(raw_id))

    def assign(self, node: ModelNode, raw_group_id: Any) -> None:
        """Put a node in a drawn group (no-op when the group isn't drawn)."""
        group = self.group(raw_group_id)
        if group is not None:
            node.group = group.id
            if node.id not in group.members:
                group.members.append(node.id)

    def add_facet(self, name: str, values: Any) -> None:
        """Declare a filter dimension beyond kind/severity/group and its values in display order.

        Optional: :meth:`set_facet` collects values on its own; declare first
        to fix the order (e.g. covered, partial, gap).
        """
        seen = [str(v) for v in dict.fromkeys(values) if v not in (None, "")]
        if seen:
            self.facets[name] = seen

    def set_facet(self, node: ModelNode, name: str, value: Any) -> None:
        """Give a node its value of a facet (a list for multi-valued facets such as STRIDE)."""
        multi = isinstance(value, list | tuple | set)
        values = [str(v) for v in (value if multi else [value]) if v not in (None, "")]
        if not values:
            return
        node.facets[name] = values if multi else values[0]
        known = self.facets.setdefault(name, [])
        known.extend(v for v in values if v not in known)

    def set_metadata(self, meta: Any) -> None:
        """Header fields from ``get_metadata()`` (TemplateMetadata)."""
        for key in ("description", "version", "author", "date", "last_modified", "type"):
            value = getattr(meta, key, "")
            if value:
                self.metadata[key] = _text(value)
        if not self.title and getattr(meta, "name", ""):
            self.title = str(meta.name)

    # ------------------------------------------------------------ serialize

    def to_dict(self, details: str = "full") -> dict[str, Any]:
        if details not in DETAIL_LEVELS:
            raise ValueError(f"details must be one of {', '.join(DETAIL_LEVELS)}, not {details!r}")
        facets: dict[str, list[str]] = {}
        kinds = list(dict.fromkeys(n.kind for n in self.nodes.values() if n.kind))
        if kinds:
            facets["kind"] = kinds
        present = {n.severity for n in self.nodes.values() if n.severity}
        severities = [s for s in SEVERITY_ORDER if s in present] + sorted(present - set(SEVERITY_ORDER))
        if severities:
            facets["severity"] = severities
        if self.groups:
            facets["group"] = list(self.groups)
        facets.update(self.facets)

        out: dict[str, Any] = {"version": MODEL_VERSION, "module": self.module, "title": self.title}
        if details == "full" and self.metadata:
            out["metadata"] = dict(self.metadata)
        out["nodes"] = {node_id: node.to_dict(details) for node_id, node in self.nodes.items()}
        out["edges"] = [edge.to_dict(details) for edge in self.edges]
        out["groups"] = {group_id: group.to_dict(details) for group_id, group in self.groups.items()}
        out["facets"] = facets
        out["views"] = self.views
        return out


def _float(value: Optional[str]) -> Optional[float]:
    try:
        return float(value) if value not in (None, "") else None
    except ValueError:
        return None


def _class_value(classes: list[str], prefix: str) -> Optional[str]:
    for c in classes:
        if c.startswith(prefix) and len(c) > len(prefix):
            return c[len(prefix) :]
    return None


def _edge_kind(classes: list[str]) -> str:
    for c in classes:
        if c.startswith("usv-edge--") and c != "usv-edge--inferred":
            return c[len("usv-edge--") :]
    return "edge"


def _group_kind(classes: list[str]) -> str:
    for c in _GROUP_CLASSES:
        if c in classes:
            return c[len("usv-") :]
    return "group"


DRIFT_ORDER = ("added", "modified", "changed", "removed", "unchanged")


def _drift_view(model: InteractiveModel) -> None:
    """Drift pictures [IV7.1]: a ``change`` facet on every node and ``views.drift``.

    Reads the diff marks the picture carries; inversions (privilege
    gradients) come from the edges' ``data-inversion``.
    """
    elements = [*model.nodes.values(), *model.edges, *model.groups.values()]
    if not any(e.diff for e in elements):
        return
    present = {n.diff or "unchanged" for n in model.nodes.values()}
    model.add_facet("change", [c for c in DRIFT_ORDER if c in present])
    for node in model.nodes.values():
        model.set_facet(node, "change", node.diff or "unchanged")
    drift: dict[str, Any] = {}
    for element in elements:
        if element.diff and element.diff != "unchanged":
            drift.setdefault(element.diff, []).append(element.id)
    inversions: dict[str, list[str]] = {}
    for edge in model.edges:
        status = edge.attrs.get("inversion")
        if status in ("new", "fixed", "changed"):
            inversions.setdefault(status, []).append(edge.id)
    if inversions:
        drift["inversions"] = inversions
    model.views["drift"] = drift


def build(viz: Any, svg_text: Optional[str] = None, details: str = "full") -> dict[str, Any]:
    """Build the interactive model of a visualization (see ``interactive_model()``)."""
    if details not in DETAIL_LEVELS:
        raise ValueError(f"details must be one of {', '.join(DETAIL_LEVELS)}, not {details!r}")
    if svg_text is None:
        from . import render_svg_text

        svg_text = render_svg_text(viz)
    model = InteractiveModel.from_svg(svg_text)
    model.set_metadata(viz.get_metadata())
    if not model.title:  # files whose name sits at the top level (component / dependency diagrams)
        data = getattr(viz, "inputdata", None) or {}
        model.title = str(data.get("title") or data.get("name") or "")
    viz._enrich_model(model)
    _drift_view(model)
    # Users' own fields on the elements drawn as nodes
    for raw_id, entry, known in viz._model_extras():
        node = model.nodes.get(utils.sanitize_node_id(raw_id))
        if node is not None:
            node.add_extras(entry, known)
    return model.to_dict(details)
