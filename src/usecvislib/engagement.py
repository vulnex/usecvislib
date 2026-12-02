#
# VULNEX -Universal Security Visualization Library-
#
# File: engagement.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""
Engagements: the pictures of one assessment, built together [IV7.9].

An engagement manifest (TOML, JSON or YAML) names the pictures of an
assessment, each an SVG-engine visualization of one configuration file::

    [engagement]
    name = "ACME external assessment"
    description = "Q4 perimeter test"
    ignore_labels = ["Internet"]      # optional: names that are not the same thing
                                      # across pictures; link_labels = false for none

    [[pictures]]
    id = "network"
    module = "attack_graph"           # a registry key with an SVG painter
    config = "network.tml"            # relative to the manifest's folder
    title = "Network attack graph"    # optional (default: the picture's title)
    style = "sv_default"              # optional
    options = { group_by = "zone" }   # optional, those the module takes: mode, view,
                                      # group_by, collapse, max_nodes, keep, keep_ids

``Engagement.build()`` renders every picture with its interactive model and
indexes what the pictures share: CVE, CWE, MITRE ATT&CK and ATLAS
identifiers found in an element's text, and elements with the same label.
A UI uses the index for "Also in: <picture> · <element>" links. Within one
assessment, a name in two pictures is usually one element (the web server of
the threat model is the attack graph's web server); where a name is reused for
different things, ``ignore_labels`` skips it and ``link_labels = false`` links
by identifiers only.

Config paths must be relative and stay inside the manifest's folder, so a
manifest is portable and safe to accept with uploaded files.
"""

from __future__ import annotations

import inspect
import re
import tempfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Optional, Union

from . import registry, utils
from .svgengine import render_other_scheme, render_svg_text

MAX_PICTURES = 25
# Drawing options a picture may set (passed to the module's class)
OPTION_KEYS = frozenset({"mode", "view", "group_by", "collapse", "max_nodes", "keep", "keep_ids"})
DETAIL_LEVELS = frozenset({"full", "minimal"})
_PICTURE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
# The identifiers the interactive views link (usv_interactive.js REF_PATTERN, same order)
_REF_PATTERN = re.compile(r"\b(AML\.T\d{4}(?:\.\d{3})?)|\b(CVE-\d{4}-\d{4,})\b|\b(CWE-\d+)\b|\b(T\d{4}(?:\.\d{3})?)\b")
_REF_KINDS = ("atlas", "cve", "cwe", "attack")
MIN_LABEL_LENGTH = 3


def _svg_modules() -> dict[str, registry.ModuleInfo]:
    return {m.key: m for m in registry.svg_modules()}


def _module_options(info: registry.ModuleInfo) -> frozenset[str]:
    """The options a module's constructor takes (attack trees take none, a timeline only ``mode``...)."""
    return OPTION_KEYS & set(inspect.signature(info.load().__init__).parameters)


def _texts(value: Any):
    """Every string inside a model entry (labels, descriptions, fields, lists)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _texts(item)
    elif isinstance(value, list):
        for item in value:
            yield from _texts(item)


def shared_references(
    pictures: list[dict[str, Any]], link_labels: bool = True, ignore_labels: Iterable[str] = ()
) -> list[dict[str, Any]]:
    """What the pictures share: identifiers and labels found in two or more of them.

    Args:
        pictures: ``[{"id": ..., "model": ...}]`` (interactive models).
        link_labels: Link elements with the same label (else identifiers only).
        ignore_labels: Labels not to link (any case).

    Returns:
        ``[{"key", "kind", "value", "refs": [{"picture", "type", "id"}]}]``,
        kind one of cve, cwe, attack, atlas, label; sorted by kind and value.
    """
    index: dict[str, dict[str, Any]] = {}
    ignored = {" ".join(str(label).split()).lower() for label in ignore_labels}

    def add(kind: str, value: str, picture: str, ref_type: str, ref_id: str) -> None:
        key = f"{kind}:{value.lower() if kind == 'label' else value}"
        entry = index.setdefault(key, {"key": key, "kind": kind, "value": value, "refs": []})
        ref = {"picture": picture, "type": ref_type, "id": ref_id}
        if ref not in entry["refs"]:
            entry["refs"].append(ref)

    for picture in pictures:
        model = picture["model"]
        # A node's id and text; an edge's own text (not its id or ends, which name nodes)
        elements = [("node", node_id, [node_id, node]) for node_id, node in model.get("nodes", {}).items()]
        elements += [
            ("edge", edge["id"], [edge.get(key) for key in ("label", "description", "fields", "lists")])
            for edge in model.get("edges", [])
        ]
        for ref_type, ref_id, content in elements:
            for text in _texts(content):
                for match in _REF_PATTERN.finditer(text):
                    kind = next(k for k, group in zip(_REF_KINDS, match.groups(), strict=True) if group)
                    add(kind, match.group(0), picture["id"], ref_type, ref_id)
            label = " ".join(str(content[1].get("label") or "").split()) if ref_type == "node" else ""
            if link_labels and len(label) >= MIN_LABEL_LENGTH and label.lower() not in ignored:
                add("label", label, picture["id"], ref_type, ref_id)

    shared = [e for e in index.values() if len({r["picture"] for r in e["refs"]}) > 1]
    order = {kind: i for i, kind in enumerate((*_REF_KINDS, "label"))}
    return sorted(shared, key=lambda e: (order[e["kind"]], e["key"]))


class Engagement:
    """The pictures of one assessment, from an engagement manifest."""

    def __init__(self, manifest: Union[str, Path, dict], base_dir: Optional[Union[str, Path]] = None) -> None:
        """
        Args:
            manifest: Path to the manifest (TOML, JSON or YAML), or its data.
            base_dir: Folder config paths are relative to (default: the
                manifest's folder; required with manifest data).
        """
        if isinstance(manifest, dict):
            if base_dir is None:
                raise ValueError("base_dir is required with manifest data")
            self.data = manifest
        else:
            path = Path(manifest)
            self.data = utils.ReadConfigFile(str(path))
            base_dir = path.parent if base_dir is None else base_dir
        self.base_dir = Path(base_dir).resolve()
        meta = self.data.get("engagement", {}) if isinstance(self.data, dict) else {}
        meta = meta if isinstance(meta, dict) else {}
        self.name = str(meta.get("name") or "Engagement")
        self.description = str(meta.get("description") or "")
        self.link_labels = meta.get("link_labels", True)
        self.ignore_labels = meta.get("ignore_labels", [])

    @property
    def pictures(self) -> list[dict[str, Any]]:
        """The manifest's pictures (a list, or tables keyed by id)."""
        raw = self.data.get("pictures", []) if isinstance(self.data, dict) else []
        if isinstance(raw, dict):
            raw = [{"id": key, **value} if isinstance(value, dict) else value for key, value in raw.items()]
        return list(raw) if isinstance(raw, list) else []

    def config_path(self, picture: dict[str, Any]) -> Path:
        """A picture's config file, checked to be a relative path inside the base folder."""
        config = picture.get("config")
        if not isinstance(config, str) or not config.strip():
            raise ValueError("has no config")
        if Path(config).is_absolute():
            raise ValueError(f"config '{config}' must be a path relative to the manifest")
        path = (self.base_dir / config).resolve()
        if not path.is_relative_to(self.base_dir):
            raise ValueError(f"config '{config}' is outside the manifest's folder")
        if not path.is_file():
            raise ValueError(f"config '{config}' not found")
        return path

    def _structure_errors(self) -> list[str]:
        errors: list[str] = []
        if not isinstance(self.link_labels, bool):
            errors.append("[engagement] link_labels must be true or false")
        if not isinstance(self.ignore_labels, list) or not all(isinstance(x, str) for x in self.ignore_labels):
            errors.append("[engagement] ignore_labels must be a list of names")
        pictures = self.pictures
        if not pictures:
            return ["The manifest lists no pictures"]
        if len(pictures) > MAX_PICTURES:
            errors.append(f"The manifest lists {len(pictures)} pictures (at most {MAX_PICTURES})")
        modules = _svg_modules()
        seen: set[str] = set()
        for n, picture in enumerate(pictures, 1):
            if not isinstance(picture, dict):
                errors.append(f"Picture {n} is not a table")
                continue
            pid = picture.get("id")
            name = f"Picture '{pid}'" if pid else f"Picture {n}"
            if not isinstance(pid, str) or not _PICTURE_ID.match(pid):
                errors.append(f"{name} needs an id of letters, digits, '_' or '-'")
            elif pid in seen:
                errors.append(f"{name} is listed twice")
            else:
                seen.add(pid)
            if picture.get("module") not in modules:
                errors.append(
                    f"{name} has unknown module '{picture.get('module')}' (one of: {', '.join(sorted(modules))})"
                )
            try:
                self.config_path(picture)
            except ValueError as e:
                errors.append(f"{name} {e}")
            options = picture.get("options", {})
            if not isinstance(options, dict):
                errors.append(f"{name} options must be a table")
            elif set(options) - OPTION_KEYS:
                unknown = ", ".join(sorted(set(options) - OPTION_KEYS))
                errors.append(f"{name} has unknown option(s) {unknown} (allowed: {', '.join(sorted(OPTION_KEYS))})")
            elif picture.get("module") in modules:
                allowed = _module_options(modules[picture["module"]])
                if set(options) - allowed:
                    unsupported = ", ".join(sorted(set(options) - allowed))
                    errors.append(
                        f"{name} has option(s) {unsupported} that module '{picture['module']}' does not take"
                        f" (it takes: {', '.join(sorted(allowed)) or 'none'})"
                    )
            if "style" in picture and not isinstance(picture["style"], str):
                errors.append(f"{name} style must be a string")
        return errors

    def _visualization(self, picture: dict[str, Any], outputfile: str) -> Any:
        info = _svg_modules()[picture["module"]]
        options = dict(picture.get("options") or {})
        if picture["module"] == "maestro":
            options["view"] = "graph"  # the SVG engine paints the agent graph view
        return info.load()(
            inputfile=str(self.config_path(picture)),
            outputfile=outputfile,
            format="svg",
            styleid=picture.get("style") or None,
            validate_paths=False,
            render_engine="svg",
            **options,
        )

    def validate(self) -> list[str]:
        """Problems with the manifest and with each picture's configuration."""
        errors = self._structure_errors()
        if errors:
            return errors
        with tempfile.TemporaryDirectory() as tmp:
            for picture in self.pictures:
                try:
                    viz = self._visualization(picture, str(Path(tmp) / picture["id"]))
                    viz.load()
                    problems = viz.validate()
                except Exception as e:  # a config the module cannot read
                    problems = [str(e)]
                errors += [f"Picture '{picture['id']}': {p}" for p in problems]
        return errors

    def build(self, details: str = "full", schemes: bool = False) -> dict[str, Any]:
        """Render every picture with its interactive model, and what they share.

        Args:
            details: Interactive model detail level ("full" | "minimal").
            schemes: Also paint each picture in the other colour scheme
                (for the HTML page): adds ``scheme`` ("light" | "dark", that
                of the picture's preset) and ``other_svg`` to each picture.

        Returns:
            ``{"name", "description", "pictures": [{"id", "module", "title",
            "svg", "model"}], "links": shared_references(...)}``

        Raises:
            ValueError: If the manifest has problems (see ``validate()``).
        """
        if details not in DETAIL_LEVELS:
            raise ValueError(f"Invalid details '{details}'. Allowed: {', '.join(sorted(DETAIL_LEVELS))}")
        errors = self._structure_errors()
        if errors:
            raise ValueError("; ".join(errors))
        built = []
        with tempfile.TemporaryDirectory() as tmp:
            for picture in self.pictures:
                viz = self._visualization(picture, str(Path(tmp) / picture["id"]))
                viz.load()
                svg = render_svg_text(viz)
                model = viz.interactive_model(svg=svg, details=details)
                entry = {
                    "id": picture["id"],
                    "module": picture["module"],
                    "title": str(picture.get("title") or model.get("title") or picture["id"]),
                    "svg": svg,
                    "model": model,
                }
                if schemes:
                    entry["scheme"], entry["other_svg"] = render_other_scheme(viz)
                built.append(entry)
        return {
            "name": self.name,
            "description": self.description,
            "pictures": built,
            "links": shared_references(built, link_labels=self.link_labels, ignore_labels=self.ignore_labels),
        }

    def build_html(self, details: str = "full") -> str:
        """One offline interactive page: a tab per picture, "Also in" links between them."""
        from .svgengine.html_export import build_engagement_page

        return build_engagement_page(self.build(details=details, schemes=True))
