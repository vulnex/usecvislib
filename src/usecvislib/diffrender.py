#
# VULNEX -Universal Security Visualization Library-
#
# File: diffrender.py
# Author: Simon Roses Femerling
# Created: 2026-10-15
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Drift renderer: draw what changed between two versions of a visualization.

``render_diff(old, new, ...)`` merges both versions (so removed elements can
still be drawn), marks every element added / removed / modified / unchanged,
and renders the merged graph with the change shown as borders, fading and a
``+`` / ``-`` / ``~`` chip. It returns the :class:`~usecvislib.diff.DiffResult`
it computed, so one call gives the picture and the change list.

Supported: the attack graph. Other modules raise ``NotImplementedError``.
"""

import contextlib
import copy
import json
import logging
import os
import re
import tempfile
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Optional, Union

from .attackgraph_view import NODE_SECTIONS, _exploit_conditions, _section_items, iter_edges
from .diff import DiffResult, VisualizationDiff
from .drift import DiffMarks
from .privilegegradient_view import influence_key

logger = logging.getLogger(__name__)

# Modules render_diff() supports; filled in below the adapters (see _ADAPTERS)
SUPPORTED_TYPES: tuple[str, ...] = ()
DIFF_KEYS = ("added", "removed", "modified")

_HEX_COLOR = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


def resolve_diff_colors(diff_colors: Optional[dict[str, str]]) -> dict[str, str]:
    """Validate user diff colors: keys added / removed / modified, values #rgb or #rrggbb.

    Returns the colors as lowercase ``#rrggbb`` (Graphviz appends an alpha
    channel to them). Keys not given are left to the theme.

    Raises:
        ValueError: On an unknown key or a value that is not a hex color.
    """
    if not diff_colors:
        return {}
    if not isinstance(diff_colors, dict):
        raise ValueError("diff_colors must be a mapping of added / removed / modified to colors")
    unknown = sorted(set(diff_colors) - set(DIFF_KEYS))
    if unknown:
        raise ValueError(f"diff_colors: unknown key(s) {', '.join(unknown)}; use added, removed, modified")
    resolved = {}
    for key, value in diff_colors.items():
        color = str(value).strip()
        if not _HEX_COLOR.match(color):
            raise ValueError(f"diff_colors['{key}']: '{value}' is not a #rrggbb or #rgb color")
        if len(color) == 4:
            color = "#" + "".join(c * 2 for c in color[1:])
        resolved[key] = color.lower()
    return resolved


def parse_diff_colors(text: str) -> dict[str, str]:
    """Parse ``added=#e8590c,modified=#0ea5e9`` (CLI form) and validate it."""
    colors = {}
    for item in filter(None, (part.strip() for part in text.split(","))):
        key, sep, value = item.partition("=")
        if not sep:
            raise ValueError(f"diff colors: expected key=#color, got '{item}'")
        colors[key.strip()] = value.strip()
    return resolve_diff_colors(colors)


def render_diff(
    old: Union[str, Any],
    new: Union[str, Any],
    visualization_type: str = "attack_graph",
    output: str = "drift",
    format: str = "png",
    render_engine: str = "graphviz",
    style: str = "",
    diff_colors: Optional[dict[str, str]] = None,
    ignore_paths: Optional[list[str]] = None,
    show_unchanged: bool = True,
    group_by: Optional[str] = None,
    collapse: Any = None,
    max_nodes: Optional[int] = None,
    keep: Optional[str] = None,
    keep_ids: Optional[list[str]] = None,
    module_options: Optional[dict[str, Any]] = None,
) -> DiffResult:
    """Render the drift between two versions and return the computed diff.

    Args:
        old: The earlier version: a file path or a loaded visualization instance.
        new: The later version, same forms.
        visualization_type: "attack_graph", "privilege_gradient" or "control_flow".
        output: Output path without extension.
        format: png, svg or pdf.
        render_engine: "graphviz" (default) or "svg".
        style: Style preset of the module ("" for the engine default).
        diff_colors: Override any of {"added", "removed", "modified"} (hex colors).
        ignore_paths: Path prefixes to ignore, as in ``compare_files()``.
        show_unchanged: False draws only changed elements and their direct neighbours.
        group_by, collapse, max_nodes: Grouping/collapse of the merged graph.
        keep, keep_ids: Privilege gradient: components kept drawn in collapsed
            groups; ``keep="inversions"`` also keeps the endpoints of new, fixed
            and changed inversions.
        module_options: The module's own drawing options (control flow:
            ``view``, ``function``, ``code``...).

    Returns:
        The DiffResult between the two versions, computed on the same
        normalized data the picture shows (exploit pre/postcondition lists
        compare as sets; network edges are identified by their endpoints).

    Raises:
        NotImplementedError: For an unsupported visualization type.
        ValueError: For invalid diff_colors.
    """
    with _merged_visualization(
        old,
        new,
        visualization_type,
        output,
        format=format,
        render_engine=render_engine,
        style=style,
        diff_colors=diff_colors,
        ignore_paths=ignore_paths,
        show_unchanged=show_unchanged,
        group_by=group_by,
        collapse=collapse,
        max_nodes=max_nodes,
        keep=keep,
        keep_ids=keep_ids,
        module_options=module_options,
    ) as (viz, result):
        viz.build()
    return result


@contextlib.contextmanager
def _merged_visualization(
    old: Union[str, Any],
    new: Union[str, Any],
    visualization_type: str,
    output: str,
    *,
    format: str,
    render_engine: str,
    style: str,
    diff_colors: Optional[dict[str, str]],
    ignore_paths: Optional[list[str]],
    show_unchanged: bool,
    group_by: Optional[str],
    collapse: Any,
    max_nodes: Optional[int],
    keep: Optional[str],
    keep_ids: Optional[list[str]],
    module_options: Optional[dict[str, Any]] = None,
) -> Iterator[tuple[Any, DiffResult]]:
    """The drift visualization of two versions (not drawn yet) and their DiffResult.

    The merged data lives in a temporary file until the ``with`` block ends.
    """
    adapter = _ADAPTERS.get(visualization_type)
    if adapter is None:
        raise NotImplementedError(
            f"render_diff() supports {', '.join(SUPPORTED_TYPES)}; '{visualization_type}' is not supported yet"
        )
    colors = resolve_diff_colors(diff_colors)
    ignore = list(ignore_paths or [])

    old_data = adapter.normalize(adapter.load(old))
    new_data = adapter.normalize(adapter.load(new))
    result = VisualizationDiff(
        SimpleNamespace(inputdata=old_data, _loaded=True, inputfile=_source(old)),
        SimpleNamespace(inputdata=new_data, _loaded=True, inputfile=_source(new)),
    ).compare(ignore_paths=ignore)
    if adapter.metadata is not None:
        result.metadata.update(adapter.metadata(old_data, new_data))
    merged, marks = adapter.merge(old_data, new_data, ignore)

    fd, merged_path = tempfile.mkstemp(suffix=".json", prefix="usecvislib_drift_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(merged, f, default=str)  # TOML dates load as date objects
        viz = adapter.make(
            merged_path,
            output,
            format=format,
            styleid=style,
            render_engine=render_engine,
            group_by=group_by,
            keep=keep,
            keep_ids=keep_ids,
            collapse=collapse,
            max_nodes=max_nodes,
            **(module_options or {}),
        )
        viz.diff_marks = marks
        viz.diff_colors = colors
        viz.show_unchanged = show_unchanged
        yield viz, result
    finally:
        os.unlink(merged_path)


def interactive_drift(
    old: Union[str, Any],
    new: Union[str, Any],
    visualization_type: str = "attack_graph",
    style: str = "",
    details: str = "full",
    diff_colors: Optional[dict[str, str]] = None,
    ignore_paths: Optional[list[str]] = None,
    show_unchanged: bool = True,
    group_by: Optional[str] = None,
    collapse: Any = None,
    max_nodes: Optional[int] = None,
    keep: Optional[str] = None,
    keep_ids: Optional[list[str]] = None,
    module_options: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    """The drift picture (SVG engine) with its interactive model, from one render [IV7.1].

    Same inputs as :func:`render_diff`. The model marks every element's
    change (facet ``change``) and lists the changes in ``views.drift``.

    Returns:
        ``{"svg": ..., "model": ..., "summary": {...}, "inversions": {...} | None}``
    """
    from .svgengine import render_svg_text

    with (
        tempfile.TemporaryDirectory() as tmp,
        _merged_visualization(
            old,
            new,
            visualization_type,
            os.path.join(tmp, "drift"),
            format="svg",
            render_engine="svg",
            style=style,
            diff_colors=diff_colors,
            ignore_paths=ignore_paths,
            show_unchanged=show_unchanged,
            group_by=group_by,
            collapse=collapse,
            max_nodes=max_nodes,
            keep=keep,
            keep_ids=keep_ids,
            module_options=module_options,
        ) as (viz, result),
    ):
        viz.load()
        svg = render_svg_text(viz)
        model = viz.interactive_model(svg=svg, details=details)
    return {
        "svg": svg,
        "model": model,
        "summary": result.summary,
        "inversions": result.metadata.get("inversions"),
    }


@dataclass(frozen=True)
class _DriftAdapter:
    """What render_diff() needs from a module.

    load: a version (path or instance) -> its loaded data
    normalize: data -> canonical data for comparing (a copy)
    merge: (old, new, ignore_paths) -> (merged data, DiffMarks)
    make: (merged file, output, **render options) -> a visualization instance
        with ``diff_marks`` / ``diff_colors`` / ``show_unchanged`` attributes
    metadata: optional (old, new) -> extra DiffResult metadata
    """

    load: Callable[[Any], dict[str, Any]]
    normalize: Callable[[dict[str, Any]], dict[str, Any]]
    merge: Callable[[dict[str, Any], dict[str, Any], Optional[list[str]]], tuple[dict[str, Any], DiffMarks]]
    make: Callable[..., Any]
    metadata: Optional[Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]] = None


def _make_attack_graph(path: str, output: str, **options: Any) -> Any:
    from .attackgraphs import AttackGraphs

    keep = {k: options.pop(k) for k in ("keep", "keep_ids") if k in options}
    if any(v for v in keep.values()):
        logger.warning("keep / keep_ids apply to privilege gradients only; ignored")
    return AttackGraphs(path, output, **options)


def _attack_graph_data(version: Union[str, Any]) -> dict[str, Any]:
    """Normalized attack-graph data of a file path or a (loaded or not) AttackGraphs instance."""
    if isinstance(version, str | os.PathLike):
        from .attackgraphs import AttackGraphs

        version = AttackGraphs(str(version), "unused", validate_paths=False)
    if not getattr(version, "_loaded", False):
        version.load()
    version._normalize_data()
    return version.inputdata


def _source(version: Union[str, Any]) -> Optional[str]:
    return str(version) if isinstance(version, str | os.PathLike) else getattr(version, "inputfile", None)


def normalize_attack_graph(data: dict[str, Any]) -> dict[str, Any]:
    """A copy of attack-graph data in one canonical form, for comparing two versions.

    - Exploit pre/postconditions become sorted lists (``preconditions`` /
      ``postconditions``), so reordering or switching forms is not drift.
    - Legacy ``network`` lists become network edges, and every network edge is
      keyed ``"from->to"`` (by its endpoints, not its entry id).
    """
    data = copy.deepcopy(data)
    for section in NODE_SECTIONS:
        data[section] = dict(_section_items(data.get(section, {})))
    for exploit_id, exploit in data["exploits"].items():
        if isinstance(exploit, dict):
            pres = sorted(set(map(str, _exploit_conditions(exploit, "precondition"))))
            posts = sorted(set(map(str, _exploit_conditions(exploit, "postcondition"))))
            exploit.pop("precondition", None)
            exploit.pop("postcondition", None)
            exploit["preconditions"], exploit["postconditions"] = pres, posts
            data["exploits"][exploit_id] = exploit
    edges: dict[str, dict[str, Any]] = {}
    for _, edge in _section_items(data.get("network_edges", {})):
        if isinstance(edge, dict) and edge.get("from") and edge.get("to"):
            edges.setdefault(f"{edge['from']}->{edge['to']}", edge)
    legacy = data.get("network", {})
    if isinstance(legacy, dict):
        for source, targets in legacy.items():
            for target in targets if isinstance(targets, list) else []:
                edges.setdefault(f"{source}->{target}", {"from": source, "to": target})
    data["network_edges"] = edges
    data["network"] = {}
    return data


def merge_attack_graphs(
    old: dict[str, Any], new: dict[str, Any], ignore_paths: Optional[list[str]] = None
) -> tuple[dict[str, Any], DiffMarks]:
    """Union of two normalized attack graphs, and the change status of each element and edge.

    Elements are drawn from the new version, removed ones from the old. A
    modified exploit keeps its old and new pre/postconditions, so removed
    edges are still drawn. Paths matching ``ignore_paths`` count as unchanged.
    """
    ignore = list(ignore_paths or [])

    def ignored(path: str) -> bool:
        return any(path.startswith(prefix) for prefix in ignore)

    merged: dict[str, Any] = {key: value for key, value in new.items() if key not in (*NODE_SECTIONS, "network_edges")}
    merged.setdefault("graph", old.get("graph", {"name": "Attack Graph"}))
    marks = DiffMarks()
    for section in NODE_SECTIONS:
        out, statuses = _merge_elements(section, old.get(section, {}), new.get(section, {}), ignore)
        if section == "exploits":
            # A modified exploit keeps its old pre/postconditions too, so removed edges are drawn
            for exploit_id, element in out.items():
                old_el = old.get("exploits", {}).get(exploit_id)
                if statuses[exploit_id][0] == "modified" and isinstance(element, dict) and isinstance(old_el, dict):
                    for key in ("preconditions", "postconditions"):
                        kept = list(element.get(key, []))
                        element[key] = kept + [e for e in old_el.get(key, []) if e not in kept]
        marks.nodes.update(statuses)
        merged[section] = out

    edges_new, edges_old = new.get("network_edges", {}), old.get("network_edges", {})
    merged["network_edges"] = {
        **edges_new,
        **{key: edge for key, edge in edges_old.items() if key not in edges_new},
    }
    merged["network"] = {}

    keys_old, keys_new = set(iter_edges(old)), set(iter_edges(new))
    for key in iter_edges(merged):
        if _edge_ignored(key, merged, ignored) or (key in keys_old and key in keys_new):
            marks.edges[key] = "unchanged"
        else:
            marks.edges[key] = "added" if key in keys_new else "removed"
    return merged, marks


def _merge_elements(
    section: str, section_old: dict[str, Any], section_new: dict[str, Any], ignore: list[str]
) -> tuple[dict[str, Any], dict[str, tuple[str, list[str]]]]:
    """Union of one section's elements (new order, then removed ones) and each one's status.

    Elements present in both are compared field by field under the path
    ``<section>.<id>``, so ``ignore_paths`` work as in ``compare_files()``.
    """
    comparer = VisualizationDiff(
        SimpleNamespace(inputdata={}, _loaded=True), SimpleNamespace(inputdata={}, _loaded=True)
    )

    def ignored(path: str) -> bool:
        return any(path.startswith(prefix) for prefix in ignore)

    out: dict[str, Any] = {}
    statuses: dict[str, tuple[str, list[str]]] = {}
    for element_id in [*section_new, *(i for i in section_old if i not in section_new)]:
        path = f"{section}.{element_id}"
        in_old, in_new = element_id in section_old, element_id in section_new
        element = copy.deepcopy(section_new[element_id] if in_new else section_old[element_id])
        changed: list[str] = []
        if ignored(path):
            status = "unchanged"
        elif not in_old:
            status = "added"
        elif not in_new:
            status = "removed"
        else:
            old_el, new_el = section_old[element_id], section_new[element_id]
            changes = [
                c
                for c in comparer._compare_dicts(
                    old_el if isinstance(old_el, dict) else {"value": old_el},
                    new_el if isinstance(new_el, dict) else {"value": new_el},
                    path,
                )
                if not ignored(c.path)
            ]
            changed = list(dict.fromkeys(re.split(r"[.\[]", c.path[len(path) + 1 :])[0] for c in changes))
            status = "modified" if changes else "unchanged"
        out[element_id] = element
        statuses[element_id] = (status, changed)
    return out, statuses


def _edge_ignored(key: tuple[str, str, str], merged: dict[str, Any], ignored) -> bool:
    """Whether an ignore path covers the section an edge comes from."""
    src, dst, kind = key
    if kind == "network":
        return ignored("network_edges") or ignored(f"network_edges.{src}->{dst}")
    if kind == "exploit":
        exploit_id = dst if dst in merged.get("exploits", {}) else src
        return ignored(f"exploits.{exploit_id}")
    section = "vulnerabilities" if dst in merged.get("vulnerabilities", {}) else "services"
    return ignored(f"{section}.{dst}")


# --------------------------------------------------------------------------
# Privilege gradient


def _privilege_gradient_data(version: Union[str, Any]) -> dict[str, Any]:
    """A privilege gradient's sections, as the module normalized them (default zones filled in)."""
    if isinstance(version, str | os.PathLike):
        from .privilegegradient import PrivilegeGradient

        version = PrivilegeGradient(str(version), "unused", validate_paths=False)
    if not getattr(version, "_loaded", False):
        version.load()
    data = version.inputdata if isinstance(version.inputdata, dict) else {}
    gradient = data.get("gradient", {})
    groups = data.get("groups", {})
    if isinstance(groups, list):  # [[groups]] tables with ids
        groups = {g["id"]: g for g in groups if isinstance(g, dict) and g.get("id")}
    return {
        "gradient": gradient if isinstance(gradient, dict) else {},
        "groups": groups if isinstance(groups, dict) else {},
        "zones": version._zones,
        "components": version._components,
        "influence_types": version._influence_types,
        "influences": version._influences,
    }


def normalize_privilege_gradient(data: dict[str, Any]) -> dict[str, Any]:
    """A copy of privilege-gradient data in one canonical form, for comparing two versions.

    Takes the loaded sections (as ``render_diff`` does) or the file form. Zones and components are keyed by id (with ``id`` set); influences are keyed
    ``from->to:type`` (type defaults to ``data``). A repeated key keeps the
    first influence, with a warning.
    """
    data = copy.deepcopy(data)
    for section in ("zones", "components", "influence_types"):
        items = data.get(section) or {}
        if isinstance(items, list):  # file form: a list of tables with ids
            items = {item["id"]: item for item in items if isinstance(item, dict) and item.get("id")}
        data[section] = {key: {**value, "id": key} for key, value in dict(items).items()}
    influences: dict[str, dict[str, Any]] = {}
    for influence in data.get("influences") or []:
        if not isinstance(influence, dict) or not influence.get("from") or not influence.get("to"):
            continue
        influence = {**influence, "type": influence.get("type") or "data"}
        key = influence_key(influence)
        if key in influences:
            logger.warning(f"Influence {key} is defined more than once; the diff keeps the first")
            continue
        influences[key] = influence
    data["influences"] = influences
    return data


def _inversion_keys(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Inversions of normalized privilege-gradient data, keyed like their influence.

    Normalized influences always carry a type, which the detection reports as
    ``influence_type``, so each inversion maps to exactly one influence key.
    """
    from .privilegegradient import detect_inversions

    found = detect_inversions(data["zones"], data["components"], list(data["influences"].values()))
    return {f"{inv['from']}->{inv['to']}:{inv['influence_type']}": inv for inv in found}


def _inversion_changed(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """An inversion in both versions whose severity or trust gap differs."""
    return before["severity"] != after["severity"] or before["trust_gap"] != after["trust_gap"]


def privilege_gradient_inversion_changes(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Tiering violations that appeared ("new"), disappeared ("fixed") or persist with
    another severity or trust gap ("changed") between two versions."""
    before, after = _inversion_keys(old), _inversion_keys(new)
    changed = [
        {
            "from": after[k]["from"],
            "to": after[k]["to"],
            "influence_type": after[k]["influence_type"],
            "from_zone": after[k]["from_zone"],
            "to_zone": after[k]["to_zone"],
            "old_severity": before[k]["severity"],
            "new_severity": after[k]["severity"],
            "old_trust_gap": before[k]["trust_gap"],
            "new_trust_gap": after[k]["trust_gap"],
            "label": after[k]["label"],
        }
        for k in after
        if k in before and _inversion_changed(before[k], after[k])
    ]
    return {
        "inversions": {
            "new": [after[k] for k in after if k not in before],
            "fixed": [before[k] for k in before if k not in after],
            "changed": changed,
        }
    }


def merge_privilege_gradients(
    old: dict[str, Any], new: dict[str, Any], ignore_paths: Optional[list[str]] = None
) -> tuple[dict[str, Any], DiffMarks]:
    """Union of two normalized privilege gradients, and the change status of everything in it.

    Zones are marked ``zone:<id>`` (their ids may repeat component ids),
    components by id, influences as edges ``(from, to, type)``. Each
    influence's inversion status goes in ``marks.extra["inversions"]``:
    "new", "fixed", "changed" or "unchanged"; a changed one's earlier severity
    and trust gap in ``marks.extra["inversions_before"]``.
    """
    ignore = list(ignore_paths or [])
    marks = DiffMarks()
    merged: dict[str, Any] = {"gradient": copy.deepcopy(new.get("gradient") or old.get("gradient") or {})}
    merged["gradient"].setdefault("name", "Privilege Gradient Graph")
    # Group settings of the later version, else the earlier one's
    merged["groups"] = copy.deepcopy(new.get("groups") or old.get("groups") or {})

    zones, zone_statuses = _merge_elements("zones", old["zones"], new["zones"], ignore)
    merged["zones"] = list(zones.values())
    marks.nodes.update({f"zone:{zone_id}": status for zone_id, status in zone_statuses.items()})

    components, component_statuses = _merge_elements("components", old["components"], new["components"], ignore)
    merged["components"] = list(components.values())
    marks.nodes.update(component_statuses)

    merged["influence_types"] = list({**old.get("influence_types", {}), **new.get("influence_types", {})}.values())

    influences, influence_statuses = _merge_elements("influences", old["influences"], new["influences"], ignore)
    merged["influences"] = list(influences.values())
    for key, influence in influences.items():
        marks.edges[(influence["from"], influence["to"], influence["type"])] = influence_statuses[key][0]

    before, after = _inversion_keys(old), _inversion_keys(new)
    inversion_status, inversions_before = {}, {}
    for key in {**before, **after}:
        if key not in before:
            inversion_status[key] = "new"
        elif key not in after:
            inversion_status[key] = "fixed"
        elif _inversion_changed(before[key], after[key]):
            inversion_status[key] = "changed"
            inversions_before[key] = {"severity": before[key]["severity"], "trust_gap": before[key]["trust_gap"]}
        else:
            inversion_status[key] = "unchanged"
    marks.extra["inversions"] = inversion_status
    marks.extra["inversions_before"] = inversions_before
    return merged, marks


def _make_privilege_gradient(path: str, output: str, **options: Any) -> Any:
    from .privilegegradient import PrivilegeGradient

    # group_by / collapse / max_nodes group the merged gradient
    return PrivilegeGradient(path, output, **options)


# ------------------------------------------------------------- control flow


def _control_flow_data(version: Union[str, Any]) -> dict[str, Any]:
    """A control flow graph's loaded data (file path or ControlFlowGraph instance)."""
    if isinstance(version, str | os.PathLike):
        from .controlflow import ControlFlowGraph

        version = ControlFlowGraph(str(version), "unused", validate_paths=False)
    if not getattr(version, "_loaded", False):
        version.load()
    return version.inputdata if isinstance(version.inputdata, dict) else {}


def _block_key(block: dict[str, Any]) -> str:
    """A block's identity across versions: its address, else its id."""
    from .controlflow import _address

    return _address(block.get("address")) or str(block.get("id") or "")


_CF_FUNCTION_FIELDS = ("name", "address", "size", "signature", "external", "library", "section", "tags")
_CF_BLOCK_FIELDS = ("id", "address", "size", "instructions", "calls", "indirect", "tail_call", "section")


def normalize_control_flow(data: dict[str, Any]) -> dict[str, Any]:
    """A copy of control-flow data keyed for comparing two builds.

    Functions by id; their blocks by address (else id), so a block keeps
    its identity when its id changes; edges by ``"<from>-><to>:<type>"``
    over those keys; top-level calls by ``"<from>-><to>"``.
    """
    data = copy.deepcopy(data)
    raw = data.get("functions", [])
    if isinstance(raw, dict):
        raw = [{"id": k, **(v if isinstance(v, dict) else {})} for k, v in raw.items()]
    functions: dict[str, Any] = {}
    for entry in raw if isinstance(raw, list) else []:
        if not isinstance(entry, dict) or not (entry.get("id") or entry.get("name")):
            continue
        fid = str(entry.get("id") or entry.get("name"))
        blocks: dict[str, Any] = {}
        ids: dict[str, str] = {}
        for block in entry.get("blocks", []) or []:
            if isinstance(block, dict):
                key = _block_key(block)
                if key:
                    blocks[key] = {k: block[k] for k in _CF_BLOCK_FIELDS if k in block}
                    ids[str(block.get("id") or key)] = key
                    ids[key] = key
        edges: dict[str, Any] = {}
        for edge in entry.get("edges", []) or []:
            if not isinstance(edge, dict):
                continue
            src = ids.get(str(edge.get("from")), _block_key({"address": edge.get("from")}))
            dst = ids.get(str(edge.get("to")), _block_key({"address": edge.get("to")}))
            etype = str(edge.get("type") or "jump")
            edges[f"{src}->{dst}:{etype}"] = {
                "from": src,
                "to": dst,
                "type": etype,
                **({"label": edge["label"]} if edge.get("label") else {}),
            }
        functions[fid] = {
            "fields": {k: entry[k] for k in _CF_FUNCTION_FIELDS if k in entry},
            "blocks": blocks,
            "edges": edges,
        }
    calls = {}
    for call in data.get("calls", []) or []:
        if isinstance(call, dict) and call.get("from") and call.get("to"):
            calls[f"{call['from']}->{call['to']}"] = {"from": str(call["from"]), "to": str(call["to"])}
    return {
        "cfg": data.get("cfg") if isinstance(data.get("cfg"), dict) else {},
        "functions": functions,
        "calls": calls,
        "analysis": data.get("analysis") if isinstance(data.get("analysis"), dict) else {},
    }


def merge_control_flows(
    old: dict[str, Any], new: dict[str, Any], ignore_paths: Optional[list[str]] = None
) -> tuple[dict[str, Any], DiffMarks]:
    """Both builds as one control flow config, and each block's, function's and edge's change.

    Blocks present in both are compared by their fields (``ignore_paths``
    under ``functions.<id>.blocks.<key>`` as in ``compare_files()``); a
    function is modified when any of its blocks or edges changed.
    """
    ignore = list(ignore_paths or [])
    marks = DiffMarks()
    merged_functions = []
    for fid in [*new["functions"], *(f for f in old["functions"] if f not in new["functions"])]:
        fn_new, fn_old = new["functions"].get(fid), old["functions"].get(fid)
        base = fn_new or fn_old
        blocks_out, statuses = _merge_elements(
            f"functions.{fid}.blocks", (fn_old or {}).get("blocks", {}), (fn_new or {}).get("blocks", {}), ignore
        )
        # Block ids as drawn: the version's own id unless two blocks would share it
        used: dict[str, int] = {}
        for block in blocks_out.values():
            used[str(block.get("id") or "")] = used.get(str(block.get("id") or ""), 0) + 1
        drawn_id = {
            key: (str(block.get("id")) if block.get("id") and used[str(block["id"])] == 1 else key)
            for key, block in blocks_out.items()
        }
        blocks = []
        for key, block in blocks_out.items():
            blocks.append({**block, "id": drawn_id[key]})
            status, changed = statuses[key]
            if fn_new is None:
                status = "removed"
            elif fn_old is None:
                status = "added"
            marks.nodes[f"{fid}::{drawn_id[key]}"] = (status, changed)
        edges_new, edges_old = (fn_new or {}).get("edges", {}), (fn_old or {}).get("edges", {})
        edges = []
        for key, edge in {**edges_old, **edges_new}.items():
            if edge["from"] not in drawn_id or edge["to"] not in drawn_id:
                continue
            out = {**edge, "from": drawn_id[edge["from"]], "to": drawn_id[edge["to"]]}
            edges.append(out)
            status = (
                "unchanged" if key in edges_new and key in edges_old else "added" if key in edges_new else "removed"
            )
            marks.edges[(f"{fid}::{out['from']}", f"{fid}::{out['to']}", out["type"])] = status
        function = {"id": fid, **base["fields"]}
        if not base["fields"].get("external"):
            function["blocks"], function["edges"] = blocks, edges
        merged_functions.append(function)
        changed: list[str] = []
        if fn_new is None or fn_old is None:
            fn_status = "removed" if fn_new is None else "added"
        else:
            changed_parts = [k for k, (st, _) in statuses.items() if st != "unchanged"]
            edge_changes = set(edges_new) ^ set(edges_old)
            field_changes = [k for k in _CF_FUNCTION_FIELDS if fn_new["fields"].get(k) != fn_old["fields"].get(k)]
            fn_status = "modified" if changed_parts or edge_changes or field_changes else "unchanged"
            changed = field_changes + (["blocks"] if changed_parts else []) + (["edges"] if edge_changes else [])
        marks.nodes[fid] = (fn_status, changed if fn_status == "modified" else [])

    calls = [*new["calls"].values(), *(c for k, c in old["calls"].items() if k not in new["calls"])]
    for key in {**old["calls"], **new["calls"]}:
        a, b = key.split("->", 1)
        marks.edges[(a, b, "call")] = (
            "unchanged"
            if key in new["calls"] and key in old["calls"]
            else "added"
            if key in new["calls"]
            else "removed"
        )
    merged = {"cfg": new.get("cfg") or old.get("cfg") or {}, "functions": merged_functions}
    if calls:
        merged["calls"] = calls
    if new.get("analysis"):
        merged["analysis"] = new["analysis"]
    return merged, marks


def _make_control_flow(path: str, output: str, **options: Any) -> Any:
    from .controlflow import ControlFlowGraph

    for key in ("keep", "keep_ids", "collapse", "max_nodes"):
        if options.pop(key, None):
            logger.warning(f"{key} does not apply to control flow graphs; ignored")
    return ControlFlowGraph(path, output, **options)


_ADAPTERS: dict[str, _DriftAdapter] = {
    "attack_graph": _DriftAdapter(
        load=_attack_graph_data,
        normalize=normalize_attack_graph,
        merge=merge_attack_graphs,
        make=_make_attack_graph,
    ),
    "privilege_gradient": _DriftAdapter(
        load=_privilege_gradient_data,
        normalize=normalize_privilege_gradient,
        merge=merge_privilege_gradients,
        make=_make_privilege_gradient,
        metadata=privilege_gradient_inversion_changes,
    ),
    "control_flow": _DriftAdapter(
        load=_control_flow_data,
        normalize=normalize_control_flow,
        merge=merge_control_flows,
        make=_make_control_flow,
    ),
}
SUPPORTED_TYPES = tuple(_ADAPTERS)
