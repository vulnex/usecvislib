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

"""Section map: a binary's sections and segments with their entropy.

One row per region (ELF / PE / Mach-O section or load segment): name,
file offset, size, flags and a 0-8 bits/byte entropy bar colored by band,
under a verdict line (e.g. "not packed"). The data comes from the caller,
which measured the entropy itself; the library never reads the binary.
Drawn by the SVG engine only (library and API; no CLI mode).

Input schema (TOML/JSON/YAML)::

    [sections]
    title = "Sections and entropy"
    verdict = "not packed · file entropy 2.239 bits/byte"     # or a table:
    # verdict = { text = "PACKED (signature): UPX", status = "bad", tooltip = "...", attrs = {...} }
    max_rows = 60                  # optional: rows drawn ("+N more" past it)
    size_format = "bytes"          # bytes | human
    [sections.notes]               # optional footnote wording
    small_sample = "small sample: approximate"
    too_small = "too small to measure"

    bands = [[4.0, "padding, tables, strings", "#93c5fd"],   # optional: [upper bound, label, color],
             [6.5, "code and data", "#2563eb"],              # ascending, the last one 8.0
             [7.2, "near-compressed", "#d97706"],
             [8.0, "compressed or encrypted", "#b91c1c"]]

    [[regions]]
    name = ".text"
    kind = "section"               # section | segment (bold) | any other word
    offset = 4432
    size = 852
    flags = "rx"
    entropy = 5.63                 # bits/byte; omit or null: "too small"
    small_sample = true            # drawn lighter, value marked *
    tooltip = "..."                # optional (default: built from the fields)
    attrs = { "data-record" = "s-sec-0014" }   # optional: your own data-* on the row
"""

import math
from dataclasses import dataclass, field
from typing import Any, Optional

from . import utils
from .base import VisualizationBase
from .svgengine.shapes import clean_user_attrs


class SectionMapError(utils.RenderError):
    """Raised when a section map cannot be loaded or drawn."""


# Entropy bands (upper bound, label, color): padding and tables, code and data,
# near-compressed, compressed or encrypted
DEFAULT_BANDS: list[tuple[float, str, str]] = [
    (4.0, "padding, tables, strings", "#93c5fd"),
    (6.5, "code and data", "#2563eb"),
    (7.2, "near-compressed", "#d97706"),
    (8.0, "compressed or encrypted", "#b91c1c"),
]
DEFAULT_NOTES = {"small_sample": "small sample: approximate", "too_small": "too small to measure"}
VERDICT_STATUSES = ("ok", "warn", "bad", "info")
SIZE_FORMATS = ("bytes", "human")
MAX_ENTROPY = 8.0
# data-* names the painter sets on a region (users' attrs may not reuse them)
REGION_DATA_KEYS = ("entropy", "band", "offset", "size", "flags", "small-sample")


@dataclass
class EntropyBand:
    """Entropy below ``upper`` (up to 8 for the last band) gets ``label`` and ``color``."""

    upper: float
    label: str
    color: str


@dataclass
class Region:
    """One section or segment of the binary."""

    id: str
    name: str
    kind: str = "section"
    offset: int = 0
    size: int = 0
    flags: str = ""
    entropy: Optional[float] = None
    small_sample: bool = False
    tooltip: str = ""
    attrs: dict[str, str] = field(default_factory=dict)


@dataclass
class Verdict:
    """The line under the title (e.g. the packing verdict)."""

    text: str
    status: str = "info"
    tooltip: str = ""
    attrs: dict[str, str] = field(default_factory=dict)


def format_size(size: int, how: str = "bytes") -> str:
    """A region size as shown: plain bytes, or human-readable (1.2 KiB)."""
    if how != "human" or size < 1024:
        return str(size)
    value = float(size)
    for unit in ("KiB", "MiB", "GiB"):
        value /= 1024
        if value < 1024:
            return f"{value:.1f} {unit}"
    return f"{value:.1f} TiB"


class SectionMap(VisualizationBase):
    """Sections and segments of a binary with their entropy (SVG engine only)."""

    STYLE_FILE = "config_sectionmap.tml"
    DEFAULT_STYLE_ID = "sv_default"
    SVG_DEFAULT_STYLE_ID = "sv_default"

    def __init__(
        self,
        inputfile: str,
        outputfile: str,
        format: str = "png",
        styleid: Optional[str] = None,
        validate_paths: bool = True,
        render_engine: str = "svg",
    ) -> None:
        # Drawn by the SVG engine only; "graphviz" (the API's default) is drawn the same way
        if render_engine not in ("graphviz", "svg"):
            raise utils.ConfigError(f"Invalid render_engine: {render_engine!r}. Must be 'graphviz' or 'svg'.")
        super().__init__(
            inputfile,
            outputfile,
            format=format or "png",
            styleid=styleid,
            validate_paths=validate_paths,
            render_engine="svg",
        )
        self.title = "Sections and entropy"
        self.verdict: Optional[Verdict] = None
        self.max_rows = 0  # 0: all
        self.size_format = "bytes"
        self.notes = dict(DEFAULT_NOTES)
        self.bands: list[EntropyBand] = [EntropyBand(*b) for b in DEFAULT_BANDS]
        self.regions: list[Region] = []
        self.warnings: list[str] = []

    # --------------------------------------------------------- VisualizationBase

    def _default_style(self) -> dict[str, Any]:
        return {"meta": {"engine": "svg"}}

    def _load_impl(self) -> dict[str, Any]:
        data = utils.ReadConfigFile(self.inputfile)
        if not isinstance(data, dict):
            raise SectionMapError("Section map input must be a mapping")
        self.warnings = []
        meta = data.get("sections", {})
        if not isinstance(meta, dict):
            raise SectionMapError("'sections' must be a table")
        self.title = str(meta.get("title", "Sections and entropy"))
        self.verdict = self._parse_verdict(meta.get("verdict"))
        max_rows = meta.get("max_rows", 0)
        if not isinstance(max_rows, int) or isinstance(max_rows, bool) or max_rows < 0:
            self.warnings.append("sections.max_rows must be a whole number (0: all); drawing all")
            max_rows = 0
        self.max_rows = max_rows
        size_format = str(meta.get("size_format", "bytes")).lower()
        if size_format not in SIZE_FORMATS:
            self.warnings.append(f"sections.size_format '{size_format}' unknown (use bytes or human); using bytes")
            size_format = "bytes"
        self.size_format = size_format
        notes = meta.get("notes", {})
        self.notes = {
            **DEFAULT_NOTES,
            **({k: str(v) for k, v in notes.items() if k in DEFAULT_NOTES} if isinstance(notes, dict) else {}),
        }
        self.bands = self._parse_bands(data.get("bands", meta.get("bands")))
        self.regions = self._parse_regions(data.get("regions", []))
        utils.check_graph_complexity(len(self.regions), 0)
        return data

    def _parse_verdict(self, raw: Any) -> Optional[Verdict]:
        if raw is None or raw == "":
            return None
        if not isinstance(raw, dict):
            return Verdict(str(raw))
        status = str(raw.get("status", "info")).lower()
        if status not in VERDICT_STATUSES:
            self.warnings.append(f"sections.verdict.status '{status}' unknown (use {', '.join(VERDICT_STATUSES)})")
            status = "info"
        attrs, attr_warnings = clean_user_attrs(raw.get("attrs"))
        self.warnings.extend(f"Verdict: {w}" for w in attr_warnings)
        return Verdict(str(raw.get("text", "")), status, str(raw.get("tooltip", "")), attrs)

    def _parse_bands(self, raw: Any) -> list[EntropyBand]:
        if raw is None:
            return [EntropyBand(*b) for b in DEFAULT_BANDS]
        bands: list[EntropyBand] = []
        if isinstance(raw, list):
            for item in raw:
                if isinstance(item, list | tuple) and len(item) == 3:
                    upper, label, color = item
                elif isinstance(item, dict):
                    upper, label, color = item.get("upper"), item.get("label", ""), item.get("color", "#9ca3af")
                else:
                    upper, label, color = None, "", ""
                if not isinstance(upper, int | float) or isinstance(upper, bool):
                    self.warnings.append(f"Band {item!r}: expected [upper bound, label, color]; ignored")
                    continue
                bands.append(EntropyBand(float(upper), str(label), str(color)))
        uppers = [b.upper for b in bands]
        if not bands or uppers != sorted(uppers) or len(set(uppers)) != len(uppers) or uppers[-1] != MAX_ENTROPY:
            self.warnings.append("bands must ascend and end at 8.0; using the default bands")
            return [EntropyBand(*b) for b in DEFAULT_BANDS]
        return bands

    def _parse_regions(self, raw: Any) -> list[Region]:
        if not isinstance(raw, list):
            raise SectionMapError("'regions' must be a list of region definitions")
        regions: list[Region] = []
        seen: dict[str, int] = {}
        for idx, item in enumerate(raw):
            if not isinstance(item, dict):
                self.warnings.append(f"Region #{idx + 1} is not a table; skipped")
                continue
            name = str(item.get("name", f"region-{idx + 1}"))
            rid = str(item.get("id", name))
            seen[rid] = seen.get(rid, 0) + 1
            if seen[rid] > 1:  # a repeated name (Mach-O sections in two segments): keep both, apart
                rid = f"{rid}#{seen[rid]}"
            where = f"Region '{name}'"
            entropy = item.get("entropy")
            if entropy is not None:
                if isinstance(entropy, bool) or not isinstance(entropy, int | float) or math.isnan(entropy):
                    self.warnings.append(f"{where}: entropy must be a number or null; shown as too small")
                    entropy = None
                elif not 0.0 <= entropy <= MAX_ENTROPY:
                    self.warnings.append(f"{where}: entropy {entropy} outside 0-8; clamped")
                    entropy = min(max(float(entropy), 0.0), MAX_ENTROPY)
            attrs, attr_warnings = clean_user_attrs(item.get("attrs"), REGION_DATA_KEYS)
            self.warnings.extend(f"{where}: {w}" for w in attr_warnings)
            regions.append(
                Region(
                    id=rid,
                    name=name,
                    kind=str(item.get("kind", "section")),
                    offset=_whole(item.get("offset", 0), where, "offset", self.warnings),
                    size=_whole(item.get("size", 0), where, "size", self.warnings),
                    flags=str(item.get("flags", "")),
                    entropy=None if entropy is None else float(entropy),
                    small_sample=bool(item.get("small_sample", False)),
                    tooltip=str(item.get("tooltip", "")),
                    attrs=attrs,
                )
            )
        return regions

    def _render_impl(self) -> None:
        """Nothing to build: the SVG engine paints from the loaded data."""

    def _draw_impl(self, outputfile: str) -> None:  # pragma: no cover - render_engine is always "svg"
        raise SectionMapError("The section map is drawn by the SVG engine only")

    def _validate_impl(self) -> list[str]:
        errors = list(self.warnings)
        if not self.regions:
            errors.append("No regions defined")
        return errors

    def _node_ids(self) -> list[tuple[Any, str]]:
        return [(r.id, "region") for r in self.regions]

    def _get_metadata_root_key(self) -> str:
        return "sections"

    # ------------------------------------------------------------------ helpers

    def band_of(self, entropy: Optional[float]) -> Optional[EntropyBand]:
        """The band an entropy value falls in (None for no value)."""
        if entropy is None:
            return None
        for band in self.bands:
            if entropy < band.upper:
                return band
        return self.bands[-1]

    def shown_regions(self) -> list[Region]:
        """The regions drawn (the first ``max_rows`` when set)."""
        return self.regions[: self.max_rows] if self.max_rows else list(self.regions)

    def entropy_text(self, region: Region) -> str:
        """The value as shown: "5.63", "5.63*" (small sample) or "too small"."""
        if region.entropy is None:
            return "too small"
        return f"{region.entropy:.2f}" + ("*" if region.small_sample else "")

    def region_tooltip(self, region: Region) -> str:
        """The row's tooltip: the input's, else one built from the fields."""
        if region.tooltip:
            return region.tooltip
        value = self.entropy_text(region)
        if region.small_sample and region.entropy is not None:
            value += f" ({self.notes['small_sample']})"
        if region.entropy is None:
            value += f" ({self.notes['too_small']})"
        return (
            f"{region.name} ({region.kind})\noffset {region.offset:#x} size {format_size(region.size, self.size_format)}"
            f"\nflags {region.flags or '-'}\nentropy {value}"
        )

    def _get_stats_impl(self) -> dict[str, Any]:
        per_band = {b.label: 0 for b in self.bands}
        for region in self.regions:
            band = self.band_of(region.entropy)
            if band is not None:
                per_band[band.label] += 1
        measured = [r for r in self.regions if r.entropy is not None]
        top = max(measured, key=lambda r: r.entropy or 0.0, default=None)
        return {
            "title": self.title,
            "verdict": self.verdict.text if self.verdict else "",
            "regions": len(self.regions),
            "sections": sum(1 for r in self.regions if r.kind == "section"),
            "segments": sum(1 for r in self.regions if r.kind == "segment"),
            "per_band": per_band,
            "small_sample": sum(1 for r in measured if r.small_sample),
            "too_small": len(self.regions) - len(measured),
            "max_entropy": {"region": top.name, "entropy": top.entropy} if top else None,
            "top_band": self.bands[-1].label,
            "top_band_regions": [r.name for r in measured if self.band_of(r.entropy) is self.bands[-1]],
            "warnings": list(self.warnings),
        }

    # ------------------------------------------------------------ interactive

    def _enrich_model(self, model: Any) -> None:
        by_band: dict[str, list[str]] = {}
        for region in self.shown_regions():
            node = model.node(region.id)
            if node is None:
                continue
            band = self.band_of(region.entropy)
            node.set_description(region.tooltip)
            node.add_field("Kind", region.kind)
            node.add_field("Offset", f"{region.offset:#x}")
            node.add_field("Size", format_size(region.size, self.size_format))
            node.add_field("Flags", region.flags)
            node.add_field("Entropy", self.entropy_text(region))
            node.add_field("Band", band.label if band else None)
            if region.small_sample and region.entropy is not None:
                node.add_field("Note", self.notes["small_sample"])
            label = band.label if band else "too small"
            model.set_facet(node, "band", label)
            by_band.setdefault(label, []).append(node.id)
        order = [b.label for b in self.bands] + ["too small"]
        model.add_facet("band", [b for b in order if b in by_band])
        # Overlay: the regions in each entropy band; the report lists the top band
        model.views["band"] = {b: by_band[b] for b in order if b in by_band}
        model.views["top_band"] = self.bands[-1].label


def _whole(value: Any, where: str, name: str, warnings: list[str]) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        warnings.append(f"{where}: {name} must be a whole number of bytes; using 0")
        return 0
    return value
