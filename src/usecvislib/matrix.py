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

"""Matrix / scorecard chart (CLI mode 13).

Rows by columns, each cell in one of a few named states with its own color:
a hardening scorecard (binaries by mitigations: present, partial, absent,
unknown, n/a), control coverage, compliance or ATT&CK mitigation by asset
grids. Drawn by the SVG engine only.

Input schema (TOML/JSON/YAML)::

    [matrix]
    name = "Hardening scorecard"   # title ("" for none)
    row_header = "binary"          # heading over the row labels
    columns = ["pie", "nx"]        # optional: order; default = the rows' cells, first seen first
    default_state = "na"           # optional: state of a cell a row leaves out (default: empty)
    worst_state = "absent"         # optional: the state findings count (default: the last
                                   # state that is not unknown or n/a)
    cell_text = "label"            # label | letter | none

    [matrix.column_labels]         # optional display labels and tooltips
    pie = "PIE"
    [matrix.column_tooltips]
    pie = "Position-independent executable"

    [states.present]               # optional: listed best to worst (default: present,
    label = "present"              # partial, absent, unknown, n/a)
    color = "#15803d"
    text_color = "#ffffff"         # optional: default = the more readable of white / dark

    [[rows]]
    id = "bin-1"
    label = "agent-a (x86_64)"
    tooltip = "/usr/bin/agent-a"
    attrs = { "data-record" = "b-1" }       # optional: your own data-* on the row
    [rows.cells]
    nx = "present"                          # a state, or a table:
    pie = { state = "absent", tooltip = "ET_EXEC", attrs = { "data-record" = "f-1" } }
"""

from dataclasses import dataclass, field
from typing import Any, Optional

from . import utils
from .base import VisualizationBase
from .svgengine.shapes import clean_user_attrs


class MatrixError(utils.RenderError):
    """Raised when a matrix chart cannot be loaded or drawn."""


# Hardening-scorecard states, best to worst (text colors chosen for contrast)
DEFAULT_STATES: dict[str, dict[str, str]] = {
    "present": {"label": "present", "color": "#15803d", "text_color": "#ffffff"},
    "partial": {"label": "partial", "color": "#d97706", "text_color": "#111827"},
    "absent": {"label": "absent", "color": "#b91c1c", "text_color": "#ffffff"},
    "unknown": {"label": "unknown", "color": "#6b7280", "text_color": "#ffffff"},
    "na": {"label": "n/a", "color": "#e5e7eb", "text_color": "#374151"},
}
# Other spellings of a state id accepted in cells ("n/a" is not a bare TOML key)
STATE_ALIASES = {"n/a": "na", "n.a.": "na", "not applicable": "na"}
# States that say nothing about the subject; never the "worst" state
_NEUTRAL_STATES = ("unknown", "na")
CELL_TEXT_MODES = ("label", "letter", "none")
# data-* names the painter sets on a cell / row (users' attrs may not reuse them)
CELL_DATA_KEYS = ("state", "row", "column")
ROW_DATA_KEYS = ("row",)


@dataclass
class MatrixState:
    """A cell state: its label, fill color and label color."""

    id: str
    label: str
    color: str
    text_color: Optional[str] = None
    description: str = ""


@dataclass
class MatrixCell:
    """One cell: a state (None = empty) with an optional tooltip and user attributes."""

    row: str
    column: str
    state: Optional[str]
    tooltip: str = ""
    attrs: dict[str, str] = field(default_factory=dict)

    @property
    def id(self) -> str:
        """The cell's node id (drawn sanitized)."""
        return f"{self.row}__{self.column}"


@dataclass
class MatrixRow:
    """A row: its label, tooltip, user attributes and cells by column id."""

    id: str
    label: str
    tooltip: str = ""
    attrs: dict[str, str] = field(default_factory=dict)
    cells: dict[str, MatrixCell] = field(default_factory=dict)


class MatrixChart(VisualizationBase):
    """Matrix / scorecard chart (SVG engine only)."""

    STYLE_FILE = "config_matrix.tml"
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
        # Drawn by the SVG engine only. Callers default to render_engine="graphviz"
        # (CLI, API, batch, web UI), so that value is accepted and drawn the same way.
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
        self.name = "Matrix"
        self.row_header = ""
        self.columns: list[str] = []
        self.column_labels: dict[str, str] = {}
        self.column_tooltips: dict[str, str] = {}
        self.states: dict[str, MatrixState] = {}
        self.rows: list[MatrixRow] = []
        self.default_state: Optional[str] = None
        self.worst_state: Optional[str] = None
        self.cell_text = "label"
        self.warnings: list[str] = []

    # --------------------------------------------------------- VisualizationBase

    def _default_style(self) -> dict[str, Any]:
        return {"meta": {"engine": "svg"}}

    def _load_impl(self) -> dict[str, Any]:
        data = utils.ReadConfigFile(self.inputfile)
        if not isinstance(data, dict):
            raise MatrixError("Matrix input must be a mapping")
        self.warnings = []
        meta = data.get("matrix", {})
        if not isinstance(meta, dict):
            raise MatrixError("'matrix' must be a table")

        self.name = str(meta.get("name", "Matrix"))
        self.row_header = str(meta.get("row_header", ""))
        self.column_labels = {str(k): str(v) for k, v in _table(meta.get("column_labels")).items()}
        self.column_tooltips = {str(k): str(v) for k, v in _table(meta.get("column_tooltips")).items()}
        self.states = self._parse_states(data.get("states"))
        self.default_state = self._state_id(meta.get("default_state"), "matrix.default_state")
        self.worst_state = self._resolve_worst(meta.get("worst_state"))
        cell_text = str(meta.get("cell_text", "label")).lower()
        if cell_text not in CELL_TEXT_MODES:
            self.warnings.append(
                f"matrix.cell_text '{cell_text}' unknown (use {', '.join(CELL_TEXT_MODES)}); using label"
            )
            cell_text = "label"
        self.cell_text = cell_text

        declared = meta.get("columns")
        if declared is not None and not isinstance(declared, list):
            raise MatrixError("matrix.columns must be a list of column ids")
        self.columns = list(dict.fromkeys(str(c) for c in declared)) if declared else []
        self.rows = self._parse_rows(data.get("rows", []), fixed_columns=bool(declared))

        # Cells a row leaves out take the default state (or stay empty)
        for row in self.rows:
            for col in self.columns:
                if col not in row.cells:
                    row.cells[col] = MatrixCell(row.id, col, self.default_state)
            row.cells = {col: row.cells[col] for col in self.columns}

        utils.check_graph_complexity(len(self.rows) * len(self.columns), 0)
        return data

    def _parse_states(self, raw: Any) -> dict[str, MatrixState]:
        if raw is None:
            return {sid: MatrixState(sid, **spec) for sid, spec in DEFAULT_STATES.items()}
        if not isinstance(raw, dict) or not raw:
            raise MatrixError("'states' must be a table of state definitions")
        states: dict[str, MatrixState] = {}
        for sid, spec in raw.items():
            spec = spec if isinstance(spec, dict) else {}
            color = str(spec.get("color", "#9ca3af"))
            if "color" not in spec:
                self.warnings.append(f"State '{sid}' has no color; using grey")
            states[str(sid)] = MatrixState(
                id=str(sid),
                label=str(spec.get("label", sid)),
                color=color,
                text_color=str(spec["text_color"]) if spec.get("text_color") else None,
                description=str(spec.get("description", "")),
            )
        return states

    def _state_id(self, value: Any, where: str) -> Optional[str]:
        """A state id as declared (aliases resolved); None when unset or unknown (with a warning)."""
        if value is None or value == "":
            return None
        sid = str(value)
        if sid not in self.states and sid.lower() in STATE_ALIASES and STATE_ALIASES[sid.lower()] in self.states:
            sid = STATE_ALIASES[sid.lower()]
        if sid not in self.states:
            self.warnings.append(f"{where}: unknown state '{value}' (states: {', '.join(self.states)})")
            return None
        return sid

    def _resolve_worst(self, value: Any) -> Optional[str]:
        if value not in (None, ""):
            return self._state_id(value, "matrix.worst_state")
        candidates = [sid for sid in self.states if sid not in _NEUTRAL_STATES]
        return candidates[-1] if candidates else None

    def _parse_rows(self, raw: Any, fixed_columns: bool) -> list[MatrixRow]:
        if not isinstance(raw, list):
            raise MatrixError("'rows' must be a list of row definitions")
        rows: list[MatrixRow] = []
        seen: set[str] = set()
        for idx, item in enumerate(raw):
            if not isinstance(item, dict):
                self.warnings.append(f"Row #{idx + 1} is not a table; skipped")
                continue
            rid = str(item.get("id", f"row-{idx + 1}"))
            if rid in seen:
                self.warnings.append(f"Duplicate row id '{rid}'; the later row is skipped")
                continue
            seen.add(rid)
            attrs, attr_warnings = clean_user_attrs(item.get("attrs"), ROW_DATA_KEYS)
            self.warnings.extend(f"Row '{rid}': {w}" for w in attr_warnings)
            row = MatrixRow(rid, str(item.get("label", rid)), str(item.get("tooltip", "")), attrs)
            cells = item.get("cells", {})
            if not isinstance(cells, dict):
                self.warnings.append(f"Row '{rid}': cells must be a table; ignored")
                cells = {}
            for col, spec in cells.items():
                col = str(col)
                if fixed_columns and col not in self.columns:
                    self.warnings.append(f"Row '{rid}': column '{col}' is not in matrix.columns; ignored")
                    continue
                if col not in self.columns:
                    self.columns.append(col)
                row.cells[col] = self._parse_cell(rid, col, spec)
            rows.append(row)
        return rows

    def _parse_cell(self, rid: str, col: str, spec: Any) -> MatrixCell:
        if not isinstance(spec, dict):
            spec = {"state": spec}
        state = self._state_id(spec.get("state"), f"Row '{rid}', column '{col}'")
        attrs, attr_warnings = clean_user_attrs(spec.get("attrs"), CELL_DATA_KEYS)
        self.warnings.extend(f"Row '{rid}', column '{col}': {w}" for w in attr_warnings)
        return MatrixCell(rid, col, state, str(spec.get("tooltip", "")), attrs)

    def _render_impl(self) -> None:
        """Nothing to build: the SVG engine paints from the loaded data."""

    def _draw_impl(self, outputfile: str) -> None:  # pragma: no cover - render_engine is always "svg"
        raise MatrixError("The matrix chart is drawn by the SVG engine only")

    def _validate_impl(self) -> list[str]:
        errors = list(self.warnings)
        if not self.rows:
            errors.append("No rows defined")
        if not self.columns:
            errors.append("No columns: give matrix.columns or cells in the rows")
        return errors

    def _node_ids(self) -> list[tuple[Any, str]]:
        return [(cell.id, "cell") for row in self.rows for cell in row.cells.values()]

    def _get_metadata_root_key(self) -> str:
        return "matrix"

    # ------------------------------------------------------------------ helpers

    def column_label(self, col: str) -> str:
        return self.column_labels.get(col, col)

    def state_label(self, sid: Optional[str]) -> str:
        return self.states[sid].label if sid in self.states else ""

    def used_states(self) -> list[str]:
        """States that occur in the cells, in the declared order."""
        used = {cell.state for row in self.rows for cell in row.cells.values()}
        return [sid for sid in self.states if sid in used]

    def _counts(self, cells) -> dict[str, int]:
        counts = dict.fromkeys(self.states, 0)
        empty = 0
        for cell in cells:
            if cell.state is None:
                empty += 1
            else:
                counts[cell.state] += 1
        if empty:
            counts["empty"] = empty
        return counts

    def _get_stats_impl(self) -> dict[str, Any]:
        cells = [cell for row in self.rows for cell in row.cells.values()]
        worst = self.worst_state
        per_column = {col: self._counts(row.cells[col] for row in self.rows) for col in self.columns}
        weakest = sorted(
            ((col, counts.get(worst, 0)) for col, counts in per_column.items() if worst and counts.get(worst)),
            key=lambda item: -item[1],
        )
        return {
            "name": self.name,
            "rows": len(self.rows),
            "columns": len(self.columns),
            "cells": len(cells),
            "state_counts": self._counts(cells),
            "per_column": per_column,
            "per_row": {row.id: self._counts(row.cells.values()) for row in self.rows},
            "worst_state": worst,
            "worst_cells": sum(1 for cell in cells if worst and cell.state == worst),
            "weakest_columns": [{"column": col, "count": n} for col, n in weakest],
            "warnings": list(self.warnings),
        }

    # ------------------------------------------------------------ interactive

    def _enrich_model(self, model: Any) -> None:
        by_state: dict[str, list[str]] = {}
        for row in self.rows:
            group = model.group(row.id)
            if group is not None:
                group.set_description(row.tooltip)
            for cell in row.cells.values():
                node = model.node(cell.id)
                if node is None:
                    continue
                state = cell.state or "empty"
                node.set_description(cell.tooltip)
                node.add_field(self.row_header or "Row", row.label)
                node.add_field("Column", self.column_label(cell.column))
                node.add_field("State", self.state_label(cell.state) or "empty")
                if cell.column in self.column_tooltips:
                    node.add_field("Column detail", self.column_tooltips[cell.column])
                model.assign(node, row.id)
                model.set_facet(node, "state", state)
                model.set_facet(node, "column", cell.column)
                by_state.setdefault(state, []).append(node.id)
        order = [*self.states, "empty"]
        model.add_facet("state", [s for s in order if s in by_state])
        # Overlay: the cells in each state (worst first is the reader's question)
        model.views["state"] = {s: by_state[s] for s in order if s in by_state}
        if self.worst_state:
            model.views["worst_state"] = self.worst_state
        labels = {sid: st.label for sid, st in self.states.items() if st.label != sid}
        column_labels = {c: self.column_label(c) for c in self.columns if self.column_label(c) != c}
        facet_labels = {name: values for name, values in (("state", labels), ("column", column_labels)) if values}
        if facet_labels:
            model.views["facet_labels"] = facet_labels


def _table(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}
