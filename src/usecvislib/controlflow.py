#
# VULNEX -Universal Security Visualization Library-
#
# File: controlflow.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.2
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Control Flow Graph visualization module (CLI mode 14).

Draws and analyzes a control flow graph it is given: functions made of basic
blocks joined by typed edges, and the calls between functions. It does not
disassemble anything; importers turn tool exports (radare2, Ghidra) into this
input. Two views:

- **function** (default): one function's blocks and edges, top to bottom,
  with the instructions as monospace text.
- **callgraph**: functions as nodes and calls as edges, imports grouped by
  library.

Analysis: cyclomatic complexity, natural loops (dominators), irreducible
cycles, unreachable blocks, indirect jumps and tail calls, calls to APIs in a
catalog of sinks (dangerous calls) and sources (input), and bounded path
search. Paths are control-flow reachability, not data flow: a path from an
input call to a sink says the sink can run after the input, not that the
input reaches it.

Input schema (TOML/JSON/YAML)::

    [cfg]
    name = "parse_packet"
    binary = "libnet.so.2.3"
    arch = "x86_64"
    entry = "parse_packet"          # function shown first

    [[functions]]
    id = "parse_packet"
    address = "0x401000"

      [[functions.blocks]]
      id = "b0"                     # default: the address
      address = "0x401000"
      instructions = ["cmp dword [rdi+4], 0x40", "ja 0x401040"]

      [[functions.blocks]]
      id = "b1"
      calls = ["memcpy"]
      instructions = ["call memcpy"]

      [[functions.edges]]
      from = "b0"
      to = "b1"
      type = "false"                # true | false | jump | fall | switch | exception

    [[functions]]
    id = "memcpy"
    external = true
    library = "libc.so.6"

    [[calls]]                       # optional, calls no block names
    from = "main"
    to = "parse_packet"

    [analysis]
    sinks = ["custom_copy"]         # added to the catalog
    sources = ["recv_frame"]
    ignore = ["memset"]
    report_fortified = false
"""

import json
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional

import networkx as nx

from . import utils
from .base import VisualizationBase
from .drift import DriftStylingMixin, ElementMark, GroupInfo
from .grouping import DEFAULT_MAX_NODES, SUMMARY_PREFIX, collapse_requested, combined_status, groups_to_collapse

try:  # Graphviz is optional at import time
    from graphviz import Digraph
except ImportError:  # pragma: no cover
    Digraph = None  # type: ignore[assignment,misc]


class ControlFlowError(utils.RenderError):
    """Raised when control flow graph loading, analysis or rendering fails."""


SUPPORTED_VIEWS = ("function", "callgraph")
CODE_LEVELS = ("auto", "full", "short", "none")
EDGE_TYPES = ("true", "false", "jump", "fall", "switch", "exception")
CONDITIONAL = ("true", "false")
GROUP_BY = ("library", "section", "prefix")
CATALOG_FILE = "controlflow_apis.json"
PATHS_NOTE = "control-flow reachability (not data flow)"

# code = "auto": full instructions up to this many blocks, first/last line up to the next.
# Checked on real radare2 exports: past ~40 blocks with full code a function no longer fits
# a raster image (cairo caps PNG height at 32767 px); SVG stays usable when zoomed.
AUTO_FULL_BLOCKS = 40
AUTO_SHORT_BLOCKS = 150
# Callee names listed in a block's "calls" note
MAX_CALLS_SHOWN = 3
DEFAULT_RADIUS = 2
# Precomputed paths: per sink block from its function's entry, and entry function -> sink functions
SINK_PATHS_PER_BLOCK = 3
ENTRY_SINK_PATHS = 10
DEFAULT_MAX_PATHS = 10
DEFAULT_MAX_LENGTH = 200
DEFAULT_TIMEOUT = 2.0  # seconds per path search
PRECOMPUTE_BUDGET = 5.0  # seconds for all the precomputed paths of a picture
PRECOMPUTE_SINK_BLOCKS = 50  # sink blocks given precomputed paths

GLOBAL_SEP = "::"


# ----------------------------------------------------------------- API names


_PREFIXES = ("sym.imp.", "imp.", "reloc.", "sym.", "__imp__", "__imp_", "j_")
_FORTIFIED = re.compile(r"^__(?P<base>[A-Za-z0-9_]+?)_chk$")
# Windows ANSI / wide: CreateProcessA, lstrcpyW (a capital A / W after a lower-case letter or digit)
_WIDE_ANSI = re.compile(r"^(?P<base>[A-Za-z][A-Za-z0-9_]*[a-z0-9])[AW]$")


def normalize_api_name(name: Any) -> tuple[str, bool]:
    """The plain API name behind a decorated symbol, and whether it is fortified.

    Strips import and thunk prefixes (radare2 ``sym.imp.``, ``imp.``,
    ``reloc.``, ``sym.``; PE ``__imp_``; IDA ``j_``), symbol versions and
    PLT / GOT suffixes (``@plt``, ``@@GLIBC_2.2.5``, stdcall ``@8``), one
    leading underscore (Mach-O, cdecl) and a Windows ``A`` / ``W`` suffix.
    ``__memcpy_chk`` is the fortified ``memcpy``.
    """
    text = str(name or "").strip()
    changed = True
    while changed:
        changed = False
        for prefix in _PREFIXES:
            if text.startswith(prefix) and len(text) > len(prefix):
                text = text[len(prefix) :]
                changed = True
    text = text.split("@", 1)[0] if not text.startswith("@") else text
    fortified = False
    match = _FORTIFIED.match(text)
    if match:
        text, fortified = match.group("base"), True
    if text.startswith("_") and not text.startswith("__") and len(text) > 1:
        text = text[1:]
    match = _WIDE_ANSI.match(text)
    if match:
        text = match.group("base")
    return text, fortified


def load_catalog() -> dict[str, Any]:
    """The built-in API catalog (``models/controlflow_apis.json``)."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "models", CATALOG_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        raise ControlFlowError(f"Failed to read the control-flow API catalog: {e}") from e


# ------------------------------------------------------------------- model


@dataclass
class Block:
    """A basic block of one function."""

    id: str
    function: str
    address: str = ""
    size: Optional[int] = None
    instructions: list[str] = field(default_factory=list)
    calls: list[str] = field(default_factory=list)
    kind: str = "normal"  # entry | exit | normal
    indirect: bool = False
    tail_call: str = ""
    section: str = ""
    attrs: dict[str, Any] = field(default_factory=dict)

    @property
    def gid(self) -> str:
        """Global id: ``<function>::<block>``."""
        return f"{self.function}{GLOBAL_SEP}{self.id}"


@dataclass
class Edge:
    """A control-flow edge between two blocks of the same function."""

    source: str
    target: str
    type: str = "jump"
    label: str = ""


@dataclass
class Function:
    """A function: its blocks and edges, or an external import."""

    id: str
    name: str = ""
    address: str = ""
    size: Optional[int] = None
    signature: str = ""
    external: bool = False
    implicit: bool = False  # called but never declared
    library: str = ""
    section: str = ""
    tags: dict[str, list[str]] = field(default_factory=dict)
    attrs: dict[str, Any] = field(default_factory=dict)
    blocks: dict[str, Block] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    entry: str = ""

    @property
    def label(self) -> str:
        return self.name or self.id


def _address(value: Any) -> str:
    """An address as a lower-case hex string (``0x401000``), or the text as given."""
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, int):
        return hex(value)
    text = str(value).strip()
    try:
        return hex(int(text, 0))
    except ValueError:
        return text


def _int_or_none(value: Any) -> Optional[int]:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        return int(value, 0) if isinstance(value, str) else int(value)
    except (TypeError, ValueError):
        return None


def _str_list(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if v is not None and str(v) != ""]
    return []


# ------------------------------------------------------------- the module


class ControlFlowGraph(DriftStylingMixin, VisualizationBase):
    """Control flow graph: one function's blocks, or the call graph (Graphviz)."""

    STYLE_FILE = "config_controlflow.tml"
    DEFAULT_STYLE_ID = "cf_default"
    SVG_DEFAULT_STYLE_ID = "sv_default"

    def __init__(
        self,
        inputfile: str,
        outputfile: str,
        format: str = "png",
        styleid: Optional[str] = None,
        validate_paths: bool = True,
        view: str = "function",
        function: Optional[str] = None,
        code: str = "auto",
        group_by: Optional[str] = None,
        focus: str = "all",
        radius: int = DEFAULT_RADIUS,
        render_engine: str = "graphviz",
        collapse: Any = None,
        max_nodes: int = DEFAULT_MAX_NODES,
    ) -> None:
        super().__init__(
            inputfile,
            outputfile,
            format=format or "png",
            styleid=styleid,
            validate_paths=validate_paths,
            render_engine=render_engine,
        )
        if view not in SUPPORTED_VIEWS:
            raise ControlFlowError(f"Invalid view '{view}'. Allowed: {', '.join(SUPPORTED_VIEWS)}")
        if code not in CODE_LEVELS:
            raise ControlFlowError(f"Invalid code level '{code}'. Allowed: {', '.join(CODE_LEVELS)}")
        if group_by is not None and group_by not in GROUP_BY:
            raise ControlFlowError(f"Invalid group_by '{group_by}'. Allowed: {', '.join(GROUP_BY)}")
        self.view = view
        self.function = function
        self.code = code
        self.group_by = group_by
        # Call graph: groups drawn as one summary node (none / all / auto / group names)
        self.collapse = collapse
        if not isinstance(max_nodes, int) or isinstance(max_nodes, bool) or max_nodes < 1:
            raise ControlFlowError("max_nodes must be a positive integer")
        self.max_nodes = max_nodes
        # Function view: "all" blocks, the blocks on the paths to the "sinks", or a block's neighbourhood
        self.focus = str(focus or "all")
        if not isinstance(radius, int) or isinstance(radius, bool) or radius < 0:
            raise ControlFlowError("radius must be a non-negative integer")
        self.radius = radius
        self.dot: Optional[Any] = None
        # Drift view (diffrender): change marks of a merged pair of builds
        self.diff_marks: Optional[Any] = None
        self.show_unchanged = True
        self.functions: dict[str, Function] = {}
        self.calls: list[tuple[str, str]] = []  # (caller, callee) in order, repeats kept
        self.entry_function = ""
        self.warnings: list[str] = []
        self.errors: list[str] = []
        self._catalog: Optional[dict[str, Any]] = None
        self._api_index: dict[str, tuple[str, dict[str, Any]]] = {}
        self._analysis_cache: dict[str, dict[str, Any]] = {}

    # --------------------------------------------------------- VisualizationBase

    def _default_style(self) -> dict[str, Any]:
        """Fallback style if the config file is unavailable (clean, light)."""
        return {
            "graph": {
                "bgcolor": "#f8fafc",
                "fontname": "Helvetica",
                "fontcolor": "#1e293b",
                "fontsize": "14",
                "pad": "0.35",
                "nodesep": "0.35",
                "ranksep": "0.45",
            },
            "block": {
                "shape": "box",
                "style": "rounded,filled",
                "fillcolor": "#ffffff",
                "color": "#64748b",
                "fontname": "Helvetica",
                "fontcolor": "#0f172a",
                "fontsize": "10",
                "penwidth": "1",
            },
            "code": {"fontname": "Courier", "fontsize": "9", "color": "#334155", "max_lines": 8, "max_chars": 48},
            "badge": {"fontsize": "8", "color": "#475569"},
            "entry": {"color": "#0f766e", "penwidth": "2"},
            "exit": {"color": "#1e293b", "penwidth": "2"},
            "sink": {"fillcolor": "#fee2e2", "color": "#b91c1c", "badge": "#b91c1c"},
            "source": {"fillcolor": "#dbeafe", "color": "#1d4ed8", "badge": "#1d4ed8"},
            "unreachable": {"fillcolor": "#f1f5f9", "fontcolor": "#64748b", "style": "rounded,filled,dashed"},
            "edges": {
                "true": "#15803d",
                "false": "#b91c1c",
                "jump": "#2563eb",
                "fall": "#64748b",
                "switch": "#7c3aed",
                "exception": "#94a3b8",
                "call": "#475569",
            },
            "edge": {"penwidth": "1.3", "arrowsize": "0.7", "fontname": "Helvetica", "fontsize": "9"},
            "function": {
                "shape": "box",
                "style": "rounded,filled",
                "fillcolor": "#e2e8f0",
                "color": "#475569",
                "fontname": "Helvetica",
                "fontcolor": "#0f172a",
                "fontsize": "11",
            },
            "external": {
                "shape": "box",
                "style": "rounded,filled",
                "fillcolor": "#ffffff",
                "color": "#94a3b8",
                "fontname": "Helvetica",
                "fontcolor": "#475569",
                "fontsize": "9",
            },
            "cluster": {"color": "#cbd5e1", "fontcolor": "#475569", "fontsize": "10", "style": "rounded"},
        }

    def _load_impl(self) -> dict[str, Any]:
        """Load and parse the control flow graph configuration."""
        data = utils.ReadConfigFile(self.inputfile)
        if not isinstance(data, dict):
            raise ControlFlowError("Control flow graph input must be a mapping")

        self.functions.clear()
        self.calls.clear()
        self.warnings.clear()
        self.errors.clear()
        self._analysis_cache.clear()

        raw_functions = data.get("functions", [])
        if isinstance(raw_functions, dict):  # a table keyed by id
            raw_functions = [{"id": k, **(v if isinstance(v, dict) else {})} for k, v in raw_functions.items()]
        if not isinstance(raw_functions, list):
            raise ControlFlowError("'functions' must be a list of functions")
        for index, entry in enumerate(raw_functions):
            if not isinstance(entry, dict):
                raise ControlFlowError(f"Function #{index + 1} must be a mapping")
            self._parse_function(entry, index)

        self._collect_calls(data)
        cfg = data.get("cfg") if isinstance(data.get("cfg"), dict) else {}
        entry = str(cfg.get("entry") or "")
        if entry and entry not in self.functions:
            self.errors.append(f"cfg.entry '{entry}' is not a function")
            entry = ""
        internal = [f.id for f in self.functions.values() if not f.external]
        self.entry_function = entry or (internal[0] if internal else next(iter(self.functions), ""))

        blocks = sum(len(f.blocks) for f in self.functions.values())
        edges = sum(len(f.edges) for f in self.functions.values())
        utils.check_graph_complexity(blocks + len(self.functions), edges + len(self.calls))
        return data

    def _parse_function(self, entry: dict[str, Any], index: int) -> None:
        fid = str(entry.get("id") or entry.get("name") or "").strip()
        if not fid:
            self.errors.append(f"Function #{index + 1} has no id")
            return
        if fid in self.functions and not self.functions[fid].implicit:
            self.errors.append(f"Duplicate function id: {fid}")
            return
        tags = entry.get("tags") if isinstance(entry.get("tags"), dict) else {}
        func = Function(
            id=fid,
            name=str(entry.get("name") or ""),
            address=_address(entry.get("address")),
            size=_int_or_none(entry.get("size")),
            signature=str(entry.get("signature") or ""),
            external=bool(entry.get("external", False)),
            library=str(entry.get("library") or ""),
            section=str(entry.get("section") or ""),
            tags={str(k): _str_list(v) for k, v in tags.items()},
            attrs=entry.get("attrs") if isinstance(entry.get("attrs"), dict) else {},
        )
        self.functions[fid] = func

        raw_blocks = entry.get("blocks", []) or []
        if not isinstance(raw_blocks, list):
            self.errors.append(f"Function '{fid}': 'blocks' must be a list")
            raw_blocks = []
        if func.external and raw_blocks:
            self.warnings.append(f"Function '{fid}' is external; its blocks are ignored")
            raw_blocks = []
        for bindex, braw in enumerate(raw_blocks):
            if not isinstance(braw, dict):
                self.errors.append(f"Function '{fid}': block #{bindex + 1} must be a mapping")
                continue
            address = _address(braw.get("address"))
            bid = str(braw.get("id") or address or "").strip()
            if not bid:
                self.errors.append(f"Function '{fid}': block #{bindex + 1} has no id or address")
                continue
            if bid in func.blocks:
                self.errors.append(f"Function '{fid}': duplicate block id: {bid}")
                continue
            kind = str(braw.get("kind") or "").lower()
            if kind and kind not in ("entry", "exit", "normal"):
                self.warnings.append(f"Block '{fid}{GLOBAL_SEP}{bid}': unknown kind '{kind}', inferred instead")
                kind = ""
            func.blocks[bid] = Block(
                id=bid,
                function=fid,
                address=address,
                size=_int_or_none(braw.get("size")),
                instructions=_str_list(braw.get("instructions")),
                calls=_str_list(braw.get("calls")),
                kind=kind,
                indirect=bool(braw.get("indirect", False)),
                tail_call=str(braw.get("tail_call") or ""),
                section=str(braw.get("section") or func.section),
                attrs=braw.get("attrs") if isinstance(braw.get("attrs"), dict) else {},
            )

        by_address = {b.address: b.id for b in func.blocks.values() if b.address}
        for eindex, eraw in enumerate(entry.get("edges", []) or []):
            if not isinstance(eraw, dict):
                self.errors.append(f"Function '{fid}': edge #{eindex + 1} must be a mapping")
                continue
            source = self._block_ref(func, eraw.get("from"), by_address)
            target = self._block_ref(func, eraw.get("to"), by_address)
            etype = str(eraw.get("type") or "jump").lower()
            where = f"Function '{fid}': edge {eraw.get('from')} -> {eraw.get('to')}"
            if etype in ("call", "return"):
                self.errors.append(
                    f"{where}: '{etype}' is not a block edge; list callees in the block's 'calls' (or 'tail_call')"
                )
                continue
            if etype not in EDGE_TYPES:
                self.warnings.append(f"{where}: unknown type '{etype}', using jump")
                etype = "jump"
            if source is None or target is None:
                missing = eraw.get("from") if source is None else eraw.get("to")
                self.errors.append(f"{where}: unknown block '{missing}' (edges join blocks of the same function)")
                continue
            func.edges.append(Edge(source=source, target=target, type=etype, label=str(eraw.get("label") or "")))

        self._infer_kinds(func)

    @staticmethod
    def _block_ref(func: Function, ref: Any, by_address: dict[str, str]) -> Optional[str]:
        """A block id from an edge end: the id, or the block's address."""
        if ref is None:
            return None
        text = str(ref).strip()
        if text in func.blocks:
            return text
        address = _address(ref)
        return by_address.get(address)

    @staticmethod
    def _infer_kinds(func: Function) -> None:
        """Entry: the declared one, else the block at the function address, else the first."""
        if not func.blocks:
            return
        declared = [b.id for b in func.blocks.values() if b.kind == "entry"]
        if declared:
            func.entry = declared[0]
        else:
            at_address = [b.id for b in func.blocks.values() if func.address and b.address == func.address]
            func.entry = at_address[0] if at_address else next(iter(func.blocks))
        successors = {e.source for e in func.edges}
        for block in func.blocks.values():
            if block.id == func.entry and block.kind in ("", "normal"):
                block.kind = "entry"
            elif not block.kind:
                block.kind = "normal" if block.id in successors or block.tail_call else "exit"

    def _collect_calls(self, data: dict[str, Any]) -> None:
        """Calls from blocks, tail calls and top-level ``[[calls]]``; undeclared callees become externals."""
        for func in list(self.functions.values()):
            for block in func.blocks.values():
                for callee in block.calls:
                    self._add_call(func.id, callee)
                if block.tail_call:
                    self._add_call(func.id, block.tail_call)
        for index, craw in enumerate(data.get("calls", []) or []):
            if not isinstance(craw, dict) or not craw.get("from") or not craw.get("to"):
                self.errors.append(f"Call #{index + 1} needs 'from' and 'to'")
                continue
            caller = str(craw["from"])
            if caller not in self.functions:
                self.warnings.append(f"Call #{index + 1}: caller '{caller}' is not declared; added as a function")
                self.functions[caller] = Function(id=caller, implicit=True)
            self._add_call(caller, str(craw["to"]))

    def _add_call(self, caller: str, callee: str) -> None:
        if callee not in self.functions:
            self.functions[callee] = Function(id=callee, external=True, implicit=True)
            self.warnings.append(f"'{callee}' is called but not declared; treated as external")
        self.calls.append((caller, callee))

    # ------------------------------------------------------------------ catalog

    def _api_index_for(self) -> dict[str, tuple[str, dict[str, Any]]]:
        """Lower-case API name -> (category id, category), with ``[analysis]`` additions and removals."""
        if self._api_index:
            return self._api_index
        if self._catalog is None:
            self._catalog = load_catalog()
        index: dict[str, tuple[str, dict[str, Any]]] = {}
        for cid, cat in self._catalog.get("categories", {}).items():
            for api in cat.get("apis", []):
                index[api.lower()] = (cid, cat)
        analysis = self.inputdata.get("analysis") if isinstance(self.inputdata.get("analysis"), dict) else {}
        for api in _str_list(analysis.get("sinks")):
            index[normalize_api_name(api)[0].lower()] = (
                "user_sink",
                {"label": "Listed sink", "kind": "sink", "cwe": [], "attack": []},
            )
        for api in _str_list(analysis.get("sources")):
            index[normalize_api_name(api)[0].lower()] = (
                "user_source",
                {"label": "Listed source", "kind": "source", "cwe": [], "attack": []},
            )
        for api in _str_list(analysis.get("ignore")):
            index.pop(normalize_api_name(api)[0].lower(), None)
        self._api_index = index
        return index

    def classify_api(self, name: str) -> Optional[dict[str, Any]]:
        """What a called name is in the catalog: ``{api, called_as, category, label, kind, cwe, attack, fortified}``."""
        base, fortified = normalize_api_name(name)
        index = self._api_index_for()
        # Names whose real spelling starts with "_" (_popen, _mbscpy) lose it in normalization
        found = index.get(base.lower()) or index.get(f"_{base}".lower())
        if not found:
            return None
        cid, cat = found
        return {
            "api": base,
            "called_as": name,
            "category": cid,
            "label": cat.get("label", cid),
            "kind": cat.get("kind", "sink"),
            "cwe": list(cat.get("cwe", [])),
            "attack": list(cat.get("attack", [])),
            "fortified": fortified,
        }

    def _entry_points(self) -> Optional[dict[str, Any]]:
        """The catalog's entry functions (their arguments are input), unless ``[analysis] ignore`` lists argv."""
        if self._catalog is None:
            self._catalog = load_catalog()
        entry = self._catalog.get("entry_points")
        if not isinstance(entry, dict):
            return None
        analysis = self.inputdata.get("analysis") if isinstance(self.inputdata.get("analysis"), dict) else {}
        if entry.get("api", "argv").lower() in {a.lower() for a in _str_list(analysis.get("ignore"))}:
            return None
        names = {normalize_api_name(n)[0].lower() for n in entry.get("functions", [])}
        return {**entry, "names": names}

    def _report_fortified(self) -> bool:
        analysis = self.inputdata.get("analysis") if isinstance(self.inputdata.get("analysis"), dict) else {}
        return bool(analysis.get("report_fortified", False))

    def api_calls(self) -> dict[str, list[dict[str, Any]]]:
        """Catalog matches in every block: ``{"sinks": [...], "sources": [...], "fortified": [...]}``."""
        found: dict[str, list[dict[str, Any]]] = {"sinks": [], "sources": [], "fortified": []}
        report_fortified = self._report_fortified()
        entry_points = self._entry_points()
        for func in self.functions.values():
            entry = func.blocks.get(func.entry) if entry_points and func.entry else None
            if entry is not None and normalize_api_name(func.name or func.id)[0].lower() in entry_points["names"]:
                # main / WinMain: the program's arguments arrive at the entry block
                found["sources"].append(
                    {
                        "api": entry_points["api"],
                        "called_as": func.name or func.id,
                        "category": "entry_points",
                        "label": entry_points["label"],
                        "kind": "source",
                        "cwe": list(entry_points.get("cwe", [])),
                        "attack": list(entry_points.get("attack", [])),
                        "fortified": False,
                        "function": func.id,
                        "block": entry.id,
                        "gid": entry.gid,
                        "address": entry.address,
                    }
                )
            for block in func.blocks.values():
                for callee in block.calls:
                    hit = self.classify_api(callee)
                    if not hit:
                        continue
                    hit = {
                        **hit,
                        "function": func.id,
                        "block": block.id,
                        "gid": block.gid,
                        "address": block.address,
                    }
                    if hit["kind"] == "source":
                        found["sources"].append(hit)
                    elif hit["fortified"] and not report_fortified:
                        found["fortified"].append(hit)
                    else:
                        found["sinks"].append(hit)
        return found

    # ----------------------------------------------------------------- analysis

    def block_graph(self, function: str) -> "nx.DiGraph":
        """The function's blocks as a networkx digraph (nodes in declaration order)."""
        func = self._function(function)
        graph = nx.DiGraph()
        graph.add_nodes_from(func.blocks)
        for edge in func.edges:
            graph.add_edge(edge.source, edge.target)
        return graph

    def call_graph(self) -> "nx.DiGraph":
        """Functions as a networkx digraph, an edge per caller -> callee pair (``count`` attribute)."""
        graph = nx.DiGraph()
        graph.add_nodes_from(self.functions)
        for caller, callee in self.calls:
            if graph.has_edge(caller, callee):
                graph[caller][callee]["count"] += 1
            else:
                graph.add_edge(caller, callee, count=1)
        return graph

    def _function(self, function: str) -> Function:
        if function not in self.functions:
            raise ControlFlowError(f"Unknown function: {function}")
        return self.functions[function]

    def analyze_function(self, function: str) -> dict[str, Any]:
        """Complexity, loops, irreducible cycles, unreachable blocks, indirect jumps and tail calls."""
        if function in self._analysis_cache:
            return self._analysis_cache[function]
        func = self._function(function)
        graph = self.block_graph(function)
        result: dict[str, Any] = {
            "blocks": graph.number_of_nodes(),
            "edges": graph.number_of_edges(),
            "instructions": sum(len(b.instructions) for b in func.blocks.values()),
            "complexity": 0,
            "loops": [],
            "irreducible": [],
            "unreachable": [],
            "back_edges": [],
            "indirect_jumps": [b.id for b in func.blocks.values() if b.indirect],
            "tail_calls": [{"block": b.id, "to": b.tail_call} for b in func.blocks.values() if b.tail_call],
            "entry": func.entry,
            "exits": [b.id for b in func.blocks.values() if b.kind == "exit"],
        }
        if not graph.number_of_nodes():
            self._analysis_cache[function] = result
            return result

        # Cyclomatic complexity as decisions + 1 per component: McCabe with every exit block joined
        # to one virtual exit, so a function with several returns is not undercounted. It equals
        # E - N + 2P for single-exit functions, and E - N + X + P with X exit blocks.
        components = nx.number_weakly_connected_components(graph)
        decisions = sum(max(graph.out_degree(n) - 1, 0) for n in graph)
        result["complexity"] = decisions + components

        reachable = nx.descendants(graph, func.entry) | {func.entry}
        result["unreachable"] = [n for n in graph if n not in reachable]
        sub = graph.subgraph(reachable)
        idom = nx.immediate_dominators(sub, func.entry)

        def dominates(a: str, b: str) -> bool:
            node = b
            while True:
                if node == a:
                    return True
                parent = idom.get(node)
                if parent is None or parent == node:
                    return False
                node = parent

        back_edges = [(u, v) for u, v in sub.edges() if dominates(v, u)]
        result["back_edges"] = [list(e) for e in back_edges]

        # Natural loops, one per header (back edges to the same header merged)
        bodies: dict[str, set[str]] = {}
        for tail, header in back_edges:
            body = bodies.setdefault(header, {header})
            stack = [tail]
            while stack:
                node = stack.pop()
                if node in body:
                    continue
                body.add(node)
                stack.extend(p for p in sub.predecessors(node) if p not in body)
        order = {node: i for i, node in enumerate(graph)}
        loops = []
        for header, body in bodies.items():
            depth = 1 + sum(1 for other, obody in bodies.items() if other != header and body < obody)
            loops.append(
                {"header": header, "blocks": sorted(body, key=order.__getitem__), "depth": depth, "size": len(body)}
            )
        loops.sort(key=lambda loop: order[loop["header"]])
        result["loops"] = loops

        # Cycles that no back edge explains: irreducible control flow
        reduced = sub.copy()
        reduced.remove_edges_from(back_edges)
        result["irreducible"] = [
            sorted(scc, key=order.__getitem__)
            for scc in nx.strongly_connected_components(reduced)
            if len(scc) > 1 or any(reduced.has_edge(n, n) for n in scc)
        ]
        result["irreducible"].sort(key=lambda scc: order[scc[0]])

        self._analysis_cache[function] = result
        return result

    def _resolve_block(self, func: Function, ref: str) -> str:
        """A block id from an id, a global id or an address."""
        text = str(ref).strip()
        if text.startswith(f"{func.id}{GLOBAL_SEP}"):
            text = text[len(func.id) + len(GLOBAL_SEP) :]
        if text in func.blocks:
            return text
        address = _address(text)
        for block in func.blocks.values():
            if block.address and block.address == address:
                return block.id
        raise ControlFlowError(f"Function '{func.id}' has no block '{ref}'")

    @staticmethod
    def _bounded_paths(graph, source, target, max_paths: int, max_length: int, timeout: float) -> dict[str, Any]:
        """Simple paths shortest first (Yen's algorithm), within the bounds.

        ``all_simple_paths`` only yields when it finds a path, so on a large
        graph it can search for minutes before a time check runs; shortest
        first costs a shortest-path search per path, and stops cleanly at
        the length bound.
        """
        deadline = time.monotonic() + timeout
        paths: list[list[str]] = []
        truncated = False
        if source in graph and target in graph:
            if source == target:
                paths = [[source]]
            elif nx.has_path(graph, source, target):
                for path in nx.shortest_simple_paths(graph, source, target):
                    if len(path) > max_length:
                        truncated = True
                        break
                    paths.append(list(path))
                    if len(paths) >= max_paths:
                        break
                    if time.monotonic() > deadline:
                        truncated = True
                        break
        return {"paths": paths, "truncated": truncated, "kind": PATHS_NOTE}

    def find_paths(
        self,
        function: str,
        source: str,
        target: str,
        avoid: Optional[list[str]] = None,
        max_paths: int = DEFAULT_MAX_PATHS,
        max_length: int = DEFAULT_MAX_LENGTH,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> dict[str, Any]:
        """Simple block paths from ``source`` to ``target`` in one function, not passing ``avoid``.

        Blocks are given by id, global id or address. Each block appears at
        most once in a path (loops are taken at most once). Bounded by
        ``max_paths``, ``max_length`` (blocks) and ``timeout`` (seconds);
        ``truncated`` says a bound was hit.
        """
        func = self._function(function)
        src = self._resolve_block(func, source)
        dst = self._resolve_block(func, target)
        avoided = {self._resolve_block(func, a) for a in (avoid or [])} - {src, dst}
        graph = self.block_graph(function)
        graph.remove_nodes_from(avoided)
        result = self._bounded_paths(graph, src, dst, max_paths, max_length, timeout)
        result.update({"function": function, "source": src, "target": dst, "avoid": sorted(avoided)})
        return result

    def find_function_paths(
        self,
        source: str,
        target: str,
        avoid: Optional[list[str]] = None,
        max_paths: int = DEFAULT_MAX_PATHS,
        max_length: int = DEFAULT_MAX_LENGTH,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> dict[str, Any]:
        """Call-graph paths (function ids) from ``source`` to ``target``, not passing ``avoid``."""
        for name in (source, target):
            self._function(name)
        avoided = set(avoid or []) - {source, target}
        graph = self.call_graph()
        graph.remove_nodes_from(avoided)
        result = self._bounded_paths(graph, source, target, max_paths, max_length, timeout)
        result.update({"source": source, "target": target, "avoid": sorted(avoided)})
        return result

    def exposure(self, found: Optional[dict[str, list[dict[str, Any]]]] = None) -> dict[str, list[str]]:
        """Which functions reach a source call, a sink call, or both (themselves or through their callees).

        A function reaching both reads input and makes a dangerous call
        somewhere below it: worth a look, though the order and the data flow
        are not known here.
        """
        found = found if found is not None else self.api_calls()
        graph = self.call_graph()
        source_fns = {hit["function"] for hit in found["sources"]}
        sink_fns = {hit["function"] for hit in found["sinks"]}
        order = list(self.functions)

        def reaching(targets: set[str]) -> list[str]:
            hit = set(targets)
            for target in targets:
                hit |= nx.ancestors(graph, target)
            return [f for f in order if f in hit and not self.functions[f].external]

        sources, sinks = reaching(source_fns), reaching(sink_fns)
        both = [f for f in sources if f in set(sinks)]
        return {"reach_source": sources, "reach_sink": sinks, "reach_both": both}

    def precomputed_paths(self, found: Optional[dict[str, list[dict[str, Any]]]] = None) -> dict[str, Any]:
        """Paths for the picture: per sink block from its function's entry, and entry function -> sink functions."""
        found = found if found is not None else self.api_calls()
        deadline = time.monotonic() + PRECOMPUTE_BUDGET
        sink_paths = []
        seen: set[str] = set()
        for hit in found["sinks"]:
            func = self.functions[hit["function"]]
            if not func.entry or hit["gid"] in seen:
                continue
            seen.add(hit["gid"])
            left = deadline - time.monotonic()
            if len(seen) > PRECOMPUTE_SINK_BLOCKS or left <= 0:
                break
            res = self.find_paths(
                func.id, func.entry, hit["block"], max_paths=SINK_PATHS_PER_BLOCK, timeout=min(DEFAULT_TIMEOUT, left)
            )
            sink_paths.append(
                {
                    "function": func.id,
                    "sink": hit["block"],
                    "api": hit["api"],
                    "paths": res["paths"],
                    "truncated": res["truncated"],
                }
            )
        function_paths: list[list[str]] = []
        if self.entry_function:
            for dst in dict.fromkeys(hit["function"] for hit in found["sinks"]):
                left = deadline - time.monotonic()
                if len(function_paths) >= ENTRY_SINK_PATHS or left <= 0:
                    break
                res = self.find_function_paths(
                    self.entry_function,
                    dst,
                    max_paths=ENTRY_SINK_PATHS - len(function_paths),
                    timeout=min(DEFAULT_TIMEOUT, left),
                )
                function_paths.extend(res["paths"])
        return {"kind": PATHS_NOTE, "sink_paths": sink_paths, "entry_to_sink": function_paths}

    def call_graph_stats(self) -> dict[str, Any]:
        graph = self.call_graph()
        recursive = sorted(
            {n for scc in nx.strongly_connected_components(graph) for n in scc if len(scc) > 1}
            | {n for n in graph if graph.has_edge(n, n)}
        )
        by_library: dict[str, list[str]] = {}
        for func in self.functions.values():
            if func.external:
                by_library.setdefault(func.library or "(unknown)", []).append(func.id)
        return {
            "calls": len(self.calls),
            "call_pairs": graph.number_of_edges(),
            "fan_in": {n: graph.in_degree(n) for n in graph},
            "fan_out": {n: graph.out_degree(n) for n in graph},
            "recursive": recursive,
            "externals_by_library": by_library,
        }

    # ------------------------------------------------------------------ render

    def _style(self) -> dict[str, Any]:
        default = self._default_style()
        style = self.style if isinstance(self.style, dict) else {}
        return {
            key: {**value, **style.get(key, {})} if isinstance(value, dict) else value for key, value in default.items()
        }

    def _shown_function(self) -> Function:
        name = self.function or self.entry_function
        if not name:
            raise ControlFlowError("No functions to draw")
        func = self._function(name)
        if func.external or not func.blocks:
            raise ControlFlowError(f"Function '{name}' has no blocks to draw (try view='callgraph')")
        return func

    def code_level(self, func: Function, shown: Optional[int] = None) -> str:
        """The code detail drawn: the chosen level, or by the number of blocks drawn for auto."""
        if self.code != "auto":
            return self.code
        count = len(func.blocks) if shown is None else shown
        return "full" if count <= AUTO_FULL_BLOCKS else "short" if count <= AUTO_SHORT_BLOCKS else "none"

    def code_lines(self, block: Block, level: str, max_lines: int, max_chars: int) -> list[str]:
        """The instruction lines a block shows at a code level ("+N more" when cut)."""
        lines = block.instructions
        if level == "none" or not lines:
            return []
        if level == "short":
            shown = lines[:1] + (["…", *lines[-1:]] if len(lines) > 2 else lines[1:])
        elif len(lines) > max_lines:
            shown = [*lines[: max_lines - 1], f"… +{len(lines) - max_lines + 1} more"]
        else:
            shown = list(lines)
        return [line if len(line) <= max_chars else line[: max_chars - 1] + "…" for line in shown]

    def shown_blocks(self, func: Function) -> list[str]:
        """The blocks the function view draws for ``focus``, in declaration order.

        ``all``: every block. ``sinks``: the blocks on the shortest path from
        the entry to each of the function's sink calls (all blocks when it has
        none). A block id or address: the blocks within ``radius`` edges of
        it, either direction.
        """
        if self.diff_marks is not None and not self.show_unchanged:
            changed = {b for b in func.blocks if self.node_change(func.blocks[b].gid) not in (None, "unchanged")}
            graph = self.block_graph(func.id)
            near = set(changed)
            for b in changed:
                near.update(graph.predecessors(b))
                near.update(graph.successors(b))
            return [b for b in func.blocks if b in near] or list(func.blocks)
        if self.focus == "all":
            return list(func.blocks)
        if self.focus == "sinks":
            keep: set[str] = set()
            for entry in self.precomputed_paths()["sink_paths"]:
                if entry["function"] == func.id and entry["paths"]:
                    keep.update(entry["paths"][0])  # the shortest way to each sink call
            return [b for b in func.blocks if b in keep] or list(func.blocks)
        center = self._resolve_block(func, self.focus)
        graph = self.block_graph(func.id).to_undirected()
        near = nx.single_source_shortest_path_length(graph, center, cutoff=self.radius)
        return [b for b in func.blocks if b in near]

    def shown_functions(self) -> set[str]:
        """The functions the call graph draws: all, or with a drift and ``show_unchanged`` off,
        the changed ones (the function, one of its blocks or one of its calls) and their callers
        and callees."""
        if self.diff_marks is None or self.show_unchanged:
            return set(self.functions)
        graph = self.call_graph()
        changed = set()
        for func in self.functions.values():
            if self.node_change(func.id) not in (None, "unchanged") or any(
                self.node_change(b.gid) not in (None, "unchanged") for b in func.blocks.values()
            ):
                changed.add(func.id)
        for caller, callee in graph.edges():
            if self.edge_change((caller, callee, "call")) not in (None, "unchanged"):
                changed.update((caller, callee))
        near = set(changed)
        for fid in changed:
            if fid in graph:
                near.update(graph.predecessors(fid))
                near.update(graph.successors(fid))
        return near or set(self.functions)

    def callgraph_layout(self) -> dict[str, Any]:
        """What the call graph draws: functions, groups (``collapse`` folds a group into one summary
        node), and calls merged per drawn pair.

        Returns ``{"shown", "groups", "collapsed", "owner", "edges"}``: ``owner`` maps a folded
        function to its summary node id (``__group_<group>``); ``edges`` maps (from, to) drawn ids
        to ``{"count", "calls"}``, the calls being (caller, callee) pairs.
        """
        shown = self.shown_functions()
        groups: dict[str, GroupInfo] = {}
        for func in self.functions.values():
            group = self._group_of(func) if func.id in shown else ""
            if group:
                groups.setdefault(group, GroupInfo(id=group, label=group)).members.append(func.id)
        collapsed = (
            groups_to_collapse(groups, {}, self.collapse, self.max_nodes, len(shown))
            if collapse_requested(self.collapse)
            else []
        )
        owner = {m: f"{SUMMARY_PREFIX}{g}" for g in collapsed for m in groups[g].members}
        edges: dict[tuple[str, str], dict[str, Any]] = {}
        for caller, callee, data in self.call_graph().edges(data=True):
            if caller not in shown or callee not in shown:
                continue
            src, dst = owner.get(caller, caller), owner.get(callee, callee)
            if src == dst and src.startswith(SUMMARY_PREFIX):
                continue  # a call inside a collapsed group
            entry = edges.setdefault((src, dst), {"count": 0, "calls": []})
            entry["count"] += data["count"]
            entry["calls"].append((caller, callee))
        return {"shown": shown, "groups": groups, "collapsed": collapsed, "owner": owner, "edges": edges}

    def group_change(self, group: GroupInfo) -> Optional[str]:
        """Drift status of a collapsed group: its members', when they agree."""
        return combined_status([self.node_change(m) for m in group.members])

    def calls_change(self, calls: list[tuple[str, str]]) -> Optional[str]:
        """Drift status of calls merged into one drawn edge."""
        return combined_status([self.edge_change((a, b, "call")) for a, b in calls])

    def node_change(self, node_id: str) -> Optional[str]:
        """Drift status of a block (global id) or a function: added, removed, modified, unchanged."""
        if self.diff_marks is None:
            return None
        mark = self.diff_marks.nodes.get(node_id)
        return mark[0] if mark else None

    def _node_mark(self, node_id: str) -> Optional[ElementMark]:
        if self.diff_marks is None or node_id not in self.diff_marks.nodes:
            return None
        status, changed = self.diff_marks.nodes[node_id]
        return ElementMark(diff=status, changed=list(changed))

    def edge_change(self, key: tuple[str, str, str]) -> Optional[str]:
        """Drift status of an edge ``(from global id, to global id, type)`` or a call ``(a, b, "call")``."""
        if self.diff_marks is None:
            return None
        return self.diff_marks.edges.get(key)

    @staticmethod
    def _callee_label(name: str) -> str:
        """A callee as shown in a note: without the import / symbol prefixes tools add."""
        for prefix in ("sym.imp.", "sym.", "imp.", "reloc."):
            if name.startswith(prefix) and len(name) > len(prefix):
                return name[len(prefix) :]
        return name

    def block_badges(self, func: Function, block: Block, hits: dict[str, list[dict[str, Any]]]) -> list[str]:
        """Short notes drawn under a block's header."""
        analysis = self.analyze_function(func.id)
        badges = []
        depth = max((loop["depth"] for loop in analysis["loops"] if block.id in loop["blocks"]), default=0)
        if any(loop["header"] == block.id for loop in analysis["loops"]):
            badges.append(f"loop header (depth {depth})")
        for hit in hits.get(block.gid, []):
            badges.append(f"{'source' if hit['kind'] == 'source' else 'sink'}: {hit['api']}")
        other_calls = list(
            dict.fromkeys(
                self._callee_label(c)
                for c in block.calls
                if not any(h["called_as"] == c for h in hits.get(block.gid, []))
            )
        )
        if other_calls:
            more = len(other_calls) - MAX_CALLS_SHOWN
            badges.append("calls " + ", ".join(other_calls[:MAX_CALLS_SHOWN]) + (f" +{more} more" if more > 0 else ""))
        if block.indirect:
            badges.append("indirect jump")
        if block.tail_call:
            badges.append(f"tail call -> {block.tail_call}")
        if block.id in analysis["unreachable"]:
            badges.append("unreachable")
        return badges

    def _render_impl(self) -> None:
        if Digraph is None:  # pragma: no cover
            raise ControlFlowError("graphviz is required to render the control flow graph")
        if self.view == "callgraph":
            self._render_callgraph()
        else:
            self._render_function()

    def _title(self) -> str:
        cfg = self.inputdata.get("cfg") if isinstance(self.inputdata.get("cfg"), dict) else {}
        return str(cfg.get("name") or "Control Flow Graph")

    def _render_function(self) -> None:
        style = self._style()
        func = self._shown_function()
        analysis = self.analyze_function(func.id)
        found = self.api_calls()
        hits: dict[str, list[dict[str, Any]]] = {}
        for hit in found["sinks"] + found["sources"]:
            hits.setdefault(hit["gid"], []).append(hit)
        level = self.code_level(func, len(self.shown_blocks(func)))
        code = style["code"]
        max_lines, max_chars = int(code.get("max_lines", 8)), int(code.get("max_chars", 48))

        title = f"{func.label}" + (f" @ {func.address}" if func.address else "")
        self.dot = Digraph(name=self._title(), format=self.format)
        self.dot.attr(**utils.stringify_dict(style["graph"]))
        self.dot.attr(rankdir="TB", label=f"{self._title()}\n{title}", labelloc="t")

        back = {tuple(e) for e in analysis["back_edges"]}
        unreachable = set(analysis["unreachable"])
        shown = self.shown_blocks(func)
        shown_set = set(shown)
        hidden_out = dict.fromkeys(shown, 0)
        for edge in func.edges:
            if edge.source in shown_set and edge.target not in shown_set:
                hidden_out[edge.source] += 1
        if len(shown) < len(func.blocks):
            self.dot.attr(
                label=f"{self._title()}\n{title}\n{len(shown)} of {len(func.blocks)} blocks ({self._focus_text()})"
            )
        if self.diff_marks is not None:
            self.dot.attr(label=self._diff_title(f"{self._title()} · {title}"))
        for block in (func.blocks[b] for b in shown):
            attrs = dict(style["block"])
            kinds = {h["kind"] for h in hits.get(block.gid, [])}
            if "sink" in kinds:
                attrs.update({k: v for k, v in style["sink"].items() if k != "badge"})
            elif "source" in kinds:
                attrs.update({k: v for k, v in style["source"].items() if k != "badge"})
            if block.id in unreachable:
                attrs.update(style["unreachable"])
            if block.kind == "entry":
                attrs.update(style["entry"])
            elif block.kind == "exit":
                attrs.update(style["exit"])
            label = self._block_label(func, block, hits, level, max_lines, max_chars, style, hidden_out[block.id])
            label = self._style_diff_node(attrs, label, self._node_mark(block.gid))
            self.dot.node(utils.sanitize_node_id(block.gid), label=label, **utils.stringify_dict(attrs))

        colors = style["edges"]
        for edge in func.edges:
            if edge.source not in shown_set or edge.target not in shown_set:
                continue
            attrs = dict(style["edge"])
            attrs["color"] = colors.get(edge.type, colors.get("jump"))
            attrs["fontcolor"] = attrs["color"]
            if edge.type in CONDITIONAL:
                attrs["label"] = "T" if edge.type == "true" else "F"
            elif (edge.type == "switch" and edge.label) or edge.label:
                attrs["label"] = edge.label
            if edge.source == edge.target and attrs.get("label"):
                attrs["label"] = f"  {attrs['label']}"  # clear of the loop Graphviz draws beside the block
            if edge.type == "exception":
                attrs["style"] = "dotted"
            if (edge.source, edge.target) in back:
                attrs["style"] = "dashed"
                attrs["constraint"] = "false"
            change = self.edge_change(
                (f"{func.id}{GLOBAL_SEP}{edge.source}", f"{func.id}{GLOBAL_SEP}{edge.target}", edge.type)
            )
            if change:
                self._style_diff_edge(attrs, ElementMark(diff=change))
            self.dot.edge(
                utils.sanitize_node_id(f"{func.id}{GLOBAL_SEP}{edge.source}"),
                utils.sanitize_node_id(f"{func.id}{GLOBAL_SEP}{edge.target}"),
                **utils.stringify_dict(attrs),
            )

    def _focus_text(self) -> str:
        if self.focus == "sinks":
            return "paths to the sink calls"
        return f"within {self.radius} of {self.focus}"

    def _block_label(self, func, block, hits, level, max_lines, max_chars, style, hidden: int = 0) -> str:
        """HTML-like label: a bold header, badges, then left-aligned monospace code."""
        esc = _html_escape
        header = esc(block.address or block.id)
        if block.address and block.id != block.address:
            header += f'  <FONT POINT-SIZE="8">{esc(block.id)}</FONT>'
        rows = [f'<TR><TD ALIGN="LEFT"><B>{header}</B></TD></TR>']
        badge = style["badge"]
        sink_color = style["sink"].get("badge", "#b91c1c")
        source_color = style["source"].get("badge", "#1d4ed8")
        notes = self.block_badges(func, block, hits) + ([f"-> {hidden} hidden"] if hidden else [])
        for note in notes:
            color = (
                sink_color
                if note.startswith("sink:")
                else source_color
                if note.startswith("source:")
                else badge.get("color", "#475569")
            )
            rows.append(
                f'<TR><TD ALIGN="LEFT"><FONT POINT-SIZE="{badge.get("fontsize", "8")}" COLOR="{color}">'
                f"{esc(note)}</FONT></TD></TR>"
            )
        code = style["code"]
        lines = self.code_lines(block, level, max_lines, max_chars)
        if lines:
            body = "".join(f'{esc(line) or " "}<BR ALIGN="LEFT"/>' for line in lines)
            rows.append(
                f'<TR><TD ALIGN="LEFT" BALIGN="LEFT"><FONT FACE="{esc(code.get("fontname", "Courier"))}" '
                f'POINT-SIZE="{code.get("fontsize", "9")}" COLOR="{code.get("color", "#334155")}">{body}</FONT></TD></TR>'
            )
        return f'<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="2">{"".join(rows)}</TABLE>>'

    def _group_of(self, func: Function) -> str:
        if self.group_by == "library":
            return func.library if func.external else ""
        if self.group_by == "section":
            return func.section
        if self.group_by == "prefix":
            match = re.match(r"^(.+?)(?:::|_)", func.label)
            return match.group(1) if match else ""
        # Default: imports grouped by library
        return func.library if func.external and func.library else ""

    def _render_callgraph(self) -> None:
        style = self._style()
        found = self.api_calls()
        sink_apis = {normalize_api_name(h["called_as"])[0].lower() for h in found["sinks"]}
        source_apis = {normalize_api_name(h["called_as"])[0].lower() for h in found["sources"]}
        sink_callers = {h["function"] for h in found["sinks"]}
        source_callers = {h["function"] for h in found["sources"]}

        self.dot = Digraph(name=self._title(), format=self.format)
        self.dot.attr(**utils.stringify_dict(style["graph"]))
        self.dot.attr(rankdir="LR", label=f"{self._title()}\ncall graph", labelloc="t")

        layout = self.callgraph_layout()
        shown, collapsed = layout["shown"], set(layout["collapsed"])
        groups: dict[str, list[Function]] = {}
        for func in self.functions.values():
            if func.id in shown:
                groups.setdefault(self._group_of(func), []).append(func)

        def add_node(target, func: Function) -> None:
            if func.external:
                attrs = dict(style["external"])
                label = func.label
                base = normalize_api_name(func.id)[0].lower()
                if base in sink_apis:
                    attrs.update({k: v for k, v in style["sink"].items() if k != "badge"})
                elif base in source_apis:
                    attrs.update({k: v for k, v in style["source"].items() if k != "badge"})
            else:
                attrs = dict(style["function"])
                analysis = self.analyze_function(func.id) if func.blocks else None
                details = (
                    f"{analysis['blocks']} block{'' if analysis['blocks'] == 1 else 's'}, M={analysis['complexity']}"
                    + (
                        f", {len(analysis['loops'])} loop{'' if len(analysis['loops']) == 1 else 's'}"
                        if analysis["loops"]
                        else ""
                    )
                    if analysis
                    else "no blocks"
                )
                label = f"{func.label}\n{details}"
                if func.id in sink_callers:
                    attrs["color"] = style["sink"].get("color", "#b91c1c")
                    attrs["penwidth"] = "2"
                elif func.id in source_callers:
                    attrs["color"] = style["source"].get("color", "#1d4ed8")
                    attrs["penwidth"] = "2"
                if func.id == self.entry_function:
                    attrs.update(style["entry"])
            label = self._style_diff_node(attrs, label, self._node_mark(func.id))
            target.node(utils.sanitize_node_id(func.id), label=label, **utils.stringify_dict(attrs))

        def add_summary(group: str, members: list[Function]) -> None:
            externals = all(f.external for f in members)
            attrs = dict(style["external"] if externals else style["function"])
            attrs["style"] = f"{attrs.get('style', 'filled')},dashed"
            ids = {f.id for f in members}
            if ids & sink_callers or any(normalize_api_name(f.id)[0].lower() in sink_apis for f in members):
                attrs["color"] = style["sink"].get("color", "#b91c1c")
            elif ids & source_callers or any(normalize_api_name(f.id)[0].lower() in source_apis for f in members):
                attrs["color"] = style["source"].get("color", "#1d4ed8")
            noun = "import" if externals else "function"
            label = f"{group}\n{len(members)} {noun}{'' if len(members) == 1 else 's'} (collapsed)"
            mark = layout["groups"][group]
            change = self.group_change(mark)
            label = self._style_diff_node(attrs, label, ElementMark(diff=change) if change else None)
            self.dot.node(
                utils.sanitize_node_id(f"{SUMMARY_PREFIX}{group}"), label=label, **utils.stringify_dict(attrs)
            )

        for index, (group, members) in enumerate(groups.items()):
            if not group:
                for func in members:
                    add_node(self.dot, func)
                continue
            if group in collapsed:
                add_summary(group, members)
                continue
            with self.dot.subgraph(name=f"cluster_{index}") as cluster:
                cluster.attr(label=group, **utils.stringify_dict(style["cluster"]))
                for func in members:
                    add_node(cluster, func)

        edge_style = dict(style["edge"])
        edge_style["color"] = style["edges"].get("call", "#475569")
        for (src, dst), data in layout["edges"].items():
            attrs = dict(edge_style)
            if data["count"] > 1:
                attrs["label"] = f"x{data['count']}"
            change = self.calls_change(data["calls"])
            if change:
                self._style_diff_edge(attrs, ElementMark(diff=change))
            self.dot.edge(utils.sanitize_node_id(src), utils.sanitize_node_id(dst), **utils.stringify_dict(attrs))

    def _draw_impl(self, outputfile: str) -> None:
        if self.dot is None:
            raise ControlFlowError("Graph not rendered; call render() first")
        utils.render_graph(self.dot, outputfile)

    # -------------------------------------------------------- interactive model

    _BLOCK_KEYS = frozenset(
        {"id", "address", "size", "instructions", "calls", "kind", "indirect", "tail_call", "section", "attrs"}
    )
    _FUNCTION_KEYS = frozenset(
        {
            "id",
            "name",
            "address",
            "size",
            "signature",
            "external",
            "library",
            "section",
            "tags",
            "attrs",
            "blocks",
            "edges",
        }
    )

    def _model_extras(self) -> list[tuple[Any, dict, frozenset]]:
        """Users' own fields on blocks (function view) or functions (call graph)."""
        raw = self.inputdata.get("functions", [])
        if isinstance(raw, dict):
            raw = [{"id": k, **(v if isinstance(v, dict) else {})} for k, v in raw.items()]
        extras: list[tuple[Any, dict, frozenset]] = []
        for entry in raw if isinstance(raw, list) else []:
            if not isinstance(entry, dict):
                continue
            fid = str(entry.get("id") or entry.get("name") or "")
            if self.view == "callgraph":
                extras.append((fid, entry, self._FUNCTION_KEYS))
                continue
            for block in entry.get("blocks", []) or []:
                if isinstance(block, dict):
                    bid = str(block.get("id") or _address(block.get("address")) or "")
                    extras.append((f"{fid}{GLOBAL_SEP}{bid}", block, self._BLOCK_KEYS))
        return extras

    def _enrich_model(self, model: Any) -> None:
        """Block or function details, facets, and the overlay and path views."""
        found = self.api_calls()
        if self.view == "callgraph":
            self._enrich_callgraph(model, found)
        else:
            self._enrich_function(model, found)

    @staticmethod
    def _hit_text(hit: dict[str, Any]) -> str:
        ids = hit["cwe"] + hit["attack"]
        return f"{hit['api']} ({hit['label']}{', ' + ', '.join(ids) if ids else ''})"

    def _enrich_function(self, model: Any, found: dict[str, list[dict[str, Any]]]) -> None:
        func = self._shown_function()
        analysis = self.analyze_function(func.id)
        shown = self.shown_blocks(func)
        hits: dict[str, list[dict[str, Any]]] = {}
        for hit in found["sinks"] + found["sources"]:
            hits.setdefault(hit["gid"], []).append(hit)
        in_loop: dict[str, int] = {}
        for loop in analysis["loops"]:
            for b in loop["blocks"]:
                in_loop[b] = max(in_loop.get(b, 0), loop["depth"])
        unreachable = set(analysis["unreachable"])
        model.add_facet("loop", ["in a loop", "not in a loop"])
        model.add_facet("calls", ["sink", "input", "other calls", "no calls"])

        def node_id(block_id: str) -> Optional[str]:
            node = model.node(func.blocks[block_id].gid)
            return node.id if node is not None else None

        for block_id in shown:
            block = func.blocks[block_id]
            node = model.node(block.gid)
            if node is None:
                continue
            node.add_field("Function", func.label)
            node.add_field("Address", block.address)
            node.add_field("Block", block.id)
            node.add_field("Size", block.size)
            node.add_field("Kind", block.kind)
            if in_loop.get(block_id):
                node.add_field("Loop depth", in_loop[block_id])
            if block_id in unreachable:
                node.add_field("Reachable", "no (not reachable from the entry)")
            if block.indirect:
                node.add_field("Ends with", "an indirect jump (targets unknown)")
            if block.tail_call:
                node.add_field("Tail call", block.tail_call)
            node.add_field("Section", block.section)
            block_hits = hits.get(block.gid, [])
            node.add_list("Sinks", [self._hit_text(h) for h in block_hits if h["kind"] == "sink"])
            node.add_list("Inputs", [self._hit_text(h) for h in block_hits if h["kind"] == "source"])
            node.add_list("Calls", list(dict.fromkeys(self._callee_label(c) for c in block.calls)))
            node.add_list("Instructions", block.instructions)
            node.add_tags(
                [i for h in block_hits for i in h["cwe"] + h["attack"]]
                + func.tags.get("cwe", [])
                + func.tags.get("attack", [])
            )
            model.set_facet(node, "loop", "in a loop" if in_loop.get(block_id) else "not in a loop")
            kinds = {h["kind"] for h in block_hits}
            model.set_facet(
                node,
                "calls",
                "sink"
                if "sink" in kinds
                else "input"
                if "source" in kinds
                else "other calls"
                if block.calls
                else "no calls",
            )
            for hit in block_hits:
                if hit["kind"] == "sink":
                    model.set_facet(node, "sink category", hit["label"])
        for edge in func.edges:
            for drawn in model.edges_between(func.blocks[edge.source].gid, func.blocks[edge.target].gid):
                drawn.add_field("Type", edge.type + (f" ({edge.label})" if edge.label else ""))

        loops = {}
        for i, loop in enumerate(analysis["loops"], start=1):
            ids = [n for n in (node_id(b) for b in loop["blocks"] if b in func.blocks) if n]
            if ids:
                header = func.blocks[loop["header"]]
                loops[f"loop {i} at {header.address or header.id} (depth {loop['depth']})"] = ids
        if loops:
            model.views["loops"] = loops
        sinks: dict[str, list[str]] = {}
        sources: dict[str, list[str]] = {}
        for hit in found["sinks"] + found["sources"]:
            if hit["function"] != func.id:
                continue
            nid = node_id(hit["block"])
            if nid:
                target = sinks if hit["kind"] == "sink" else sources
                target.setdefault(hit["api"], [])
                if nid not in target[hit["api"]]:
                    target[hit["api"]].append(nid)
        if sinks:
            model.views["sinks"] = sinks
        if sources:
            model.views["sources"] = sources
        gone = [n for n in (node_id(b) for b in analysis["unreachable"]) if n]
        if gone:
            model.views["unreachable"] = {"unreachable from the entry": gone}
        paths = []
        for entry in self.precomputed_paths(found)["sink_paths"]:
            if entry["function"] != func.id:
                continue
            drawn = [[node_id(b) for b in path] for path in entry["paths"]]
            drawn = [p for p in drawn if all(p)]
            if drawn:
                paths.append(
                    {"source": drawn[0][0], "target": drawn[0][-1], "label": f"to {entry['api']}", "paths": drawn}
                )
        if paths:
            model.views["paths"] = paths
        model.views["path_search"] = True
        entry_node = node_id(func.entry) if func.entry else None
        if entry_node:
            model.views["entries"] = [entry_node]

    def _enrich_callgraph(self, model: Any, found: dict[str, list[dict[str, Any]]]) -> None:
        sink_fns = {h["function"] for h in found["sinks"]}
        source_fns = {h["function"] for h in found["sources"]}
        model.add_facet("role", ["calls a sink", "calls an input", "external", "other"])
        complexity = []
        for func in self.functions.values():
            node = model.node(func.id)
            if node is None:
                continue
            node.add_field("Address", func.address)
            node.add_field("Signature", func.signature)
            node.add_field("Library", func.library)
            node.add_field("Section", func.section)
            if func.external:
                hit = self.classify_api(func.id)
                if hit:
                    node.add_field("Catalog", self._hit_text(hit))
                    node.add_tags(hit["cwe"] + hit["attack"])
                model.set_facet(node, "role", "external")
            else:
                if func.blocks:
                    a = self.analyze_function(func.id)
                    node.add_field("Blocks", a["blocks"])
                    node.add_field("Complexity", a["complexity"])
                    node.add_field("Loops", len(a["loops"]))
                    complexity.append({"id": node.id, "score": float(a["complexity"])})
                node.add_list("Sinks", [self._hit_text(h) for h in found["sinks"] if h["function"] == func.id])
                node.add_list("Inputs", [self._hit_text(h) for h in found["sources"] if h["function"] == func.id])
                node.add_tags(func.tags.get("cwe", []) + func.tags.get("attack", []))
                role = "calls a sink" if func.id in sink_fns else "calls an input" if func.id in source_fns else "other"
                model.set_facet(node, "role", role)
            if func.library or (func.external and not func.library):
                model.set_facet(node, "library", func.library or "(unknown)")
        layout = self.callgraph_layout()
        for group in layout["collapsed"]:
            node = model.node(f"{SUMMARY_PREFIX}{group}")
            if node is None:
                continue
            members = [self.functions[m] for m in layout["groups"][group].members]
            node.add_list("Members", [f.label for f in members])
            node.add_list(
                "Sinks", [self._hit_text(h) for h in found["sinks"] if h["function"] in layout["groups"][group].members]
            )
            all_external = all(f.external for f in members)
            model.set_facet(node, "role", "external" if all_external else "other")
            if all_external and members[0].library:
                model.set_facet(node, "library", members[0].library)
        if complexity:
            model.views["complexity"] = complexity
        exposure = self.exposure(found)
        view = {}
        for key, title in (
            ("reach_both", "reach an input and a sink"),
            ("reach_sink", "reach a sink"),
            ("reach_source", "reach an input"),
        ):
            ids = [n.id for n in (model.node(f) for f in exposure[key]) if n is not None]
            if ids:
                view[title] = ids
        if view:
            model.views["exposure"] = view
        by_target: dict[str, dict[str, Any]] = {}
        for path in self.precomputed_paths(found)["entry_to_sink"]:
            ids = [n.id if n else None for n in (model.node(f) for f in path)]
            if all(ids) and len(ids) > 1:
                # One picker entry per target, with every route to it
                entry = by_target.setdefault(ids[-1], {"source": ids[0], "target": ids[-1], "paths": []})
                entry["paths"].append(ids)
        paths = list(by_target.values())
        if paths:
            model.views["paths"] = paths
        model.views["path_search"] = True
        entry = model.node(self.entry_function) if self.entry_function else None
        if entry is not None:
            model.views["entries"] = [entry.id]

    def _node_ids(self) -> list[tuple[Any, str]]:
        ids: list[tuple[Any, str]] = [(fid, "function") for fid in self.functions]
        ids += [(b.gid, "block") for f in self.functions.values() for b in f.blocks.values()]
        return ids

    # ---------------------------------------------------------- validate, stats

    def _validate_impl(self) -> list[str]:
        problems = list(self.errors) + list(self.warnings)
        internal = [f for f in self.functions.values() if not f.external]
        if not internal:
            problems.append("No functions with blocks defined")
        for func in internal:
            if not func.blocks and not func.implicit:
                problems.append(f"Function '{func.id}' has no blocks")
                continue
            if not func.blocks:
                continue
            unreachable = self.analyze_function(func.id)["unreachable"]
            if unreachable:
                problems.append(
                    f"Function '{func.id}': {len(unreachable)} block(s) unreachable from the entry: "
                    + ", ".join(unreachable[:10])
                    + (" ..." if len(unreachable) > 10 else "")
                )
        return problems

    def _get_stats_impl(self) -> dict[str, Any]:
        cfg = self.inputdata.get("cfg") if isinstance(self.inputdata.get("cfg"), dict) else {}
        found = self.api_calls()
        functions: dict[str, Any] = {}
        loops: list[dict[str, Any]] = []
        totals = {"blocks": 0, "edges": 0, "instructions": 0}
        for func in self.functions.values():
            if func.external or not func.blocks:
                continue
            analysis = self.analyze_function(func.id)
            for key in totals:
                totals[key] += analysis[key]
            functions[func.id] = {
                "name": func.label,
                "address": func.address,
                "blocks": analysis["blocks"],
                "edges": analysis["edges"],
                "instructions": analysis["instructions"],
                "complexity": analysis["complexity"],
                "loops": len(analysis["loops"]),
                "max_loop_depth": max((loop["depth"] for loop in analysis["loops"]), default=0),
                "irreducible": bool(analysis["irreducible"]),
                "unreachable": analysis["unreachable"],
                "indirect_jumps": analysis["indirect_jumps"],
                "tail_calls": analysis["tail_calls"],
                "sinks": sum(1 for h in found["sinks"] if h["function"] == func.id),
                "sources": sum(1 for h in found["sources"] if h["function"] == func.id),
            }
            loops += [{"function": func.id, **loop} for loop in analysis["loops"]]
        paths = self.precomputed_paths(found)
        catalog = self._catalog or {}
        return {
            "name": str(cfg.get("name") or "Control Flow Graph"),
            "binary": str(cfg.get("binary") or ""),
            "arch": str(cfg.get("arch") or ""),
            "entry": self.entry_function,
            "total_functions": len(self.functions),
            "internal_functions": sum(1 for f in self.functions.values() if not f.external),
            "external_functions": sum(1 for f in self.functions.values() if f.external),
            "total_blocks": totals["blocks"],
            "total_edges": totals["edges"],
            "total_instructions": totals["instructions"],
            "max_complexity": max((f["complexity"] for f in functions.values()), default=0),
            "functions": functions,
            "loops": loops,
            "sinks": found["sinks"],
            "sources": found["sources"],
            "fortified": found["fortified"],
            "call_graph": self.call_graph_stats(),
            "exposure": self.exposure(found),
            "paths": {
                "kind": paths["kind"],
                "sink_paths": sum(len(p["paths"]) for p in paths["sink_paths"]),
                "entry_to_sink": paths["entry_to_sink"],
            },
            "catalog_version": str(catalog.get("version", "")),
            "warnings": list(self.warnings),
        }

    def _get_metadata_root_key(self) -> str:
        return "cfg"

    # Convenience wrapper mirroring the other modules' Build* entry points.
    def BuildControlFlowGraph(self) -> "ControlFlowGraph":
        """Load, render, and draw in one call."""
        self.build()
        return self


def _html_escape(text: Any) -> str:
    """Escape text for use inside a Graphviz HTML-like label."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
