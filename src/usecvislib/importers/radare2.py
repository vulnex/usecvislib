#
# VULNEX -Universal Security Visualization Library-
#
# File: importers/radare2.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.2
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""radare2 / rizin exports to a Control Flow Graph configuration.

The tools are never run here; their JSON output is parsed. One recipe works
for both (rizin 0.9 has no ``agfj``)::

    r2 -q -c 'aaa; aflj; afbj @@F; pdfj @@F' ./binary > export.json
    rizin -q -c 'aaa; aflj; afbj @@F; pdfj @@F' ./binary > export.json

``parse_exports`` reads such output (several JSON documents, one after the
other) and sorts the documents by shape: ``aflj`` (the function list),
radare2 ``agfj`` (blocks with their ops), ``afbj`` + ``pdfj`` of the same
function (blocks, and the ops assigned to them by address), and the call
graph (radare2 ``agCj``, rizin ``agC json``). ``import_exports`` turns the
text into a config in one call; ``from_radare2`` takes the parsed documents.

Mapping: a block's ``jump`` with a ``fail`` is a conditional branch (jump =
true, fail = false); a ``jump`` alone is a jump after a jmp, else a
fall-through; switch cases (radare2 ``switchop`` / ``defval``, rizin and
``afbj`` ``switch_op`` / ``def_val``) become switch edges labelled by case;
a jump out of the function is a tail call; ``ujmp`` / ``rjmp`` marks an
indirect jump; ``call`` ops give the block's callees (by the symbol in the
disassembly, else the target address). Imports (``sym.imp.*``) are
external functions, without blocks.
"""

import contextlib
import json
import re
from typing import Any, Optional

_CALL_TYPES = ("call", "ucall", "rcall", "icall", "ircall")
_INDIRECT_JUMPS = ("ujmp", "rjmp", "ijmp", "irjmp", "mjmp")
_IMPORT_PREFIXES = ("sym.imp.", "imp.")
_ENTRY_NAMES = ("main", "sym.main", "sym._main", "entry0")
# C runtime start-up and tear-down code (glibc / gcc): left out unless asked for
RUNTIME_FUNCTIONS = frozenset(
    {
        "_init",
        "_fini",
        "_start",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "frame_dummy",
        "__libc_csu_init",
        "__libc_csu_fini",
        "_dl_relocate_static_pie",
    }
)
# Names made from an address (radare2 / rizin aliases of a function): renamed to the known name
_ADDRESS_NAME = re.compile(r"^(?:sym\.func|fcn|func|sub)\.(?:0x)?([0-9a-fA-F]+)$")


def _hex(value: Any) -> str:
    return hex(int(value)) if isinstance(value, int) and not isinstance(value, bool) else str(value or "")


def _addr(item: dict[str, Any]) -> Any:
    """A block's or function's address: ``offset`` (agfj, aflj) or ``addr`` (afbj, pdfj)."""
    return item.get("offset", item.get("addr"))


def _display(name: str) -> str:
    """A function's display name: the radare2 flag without its ``sym.`` / ``sym.imp.`` prefix."""
    for prefix in ("sym.imp.", "sym.", "imp."):
        if name.startswith(prefix) and len(name) > len(prefix):
            return name[len(prefix) :]
    return name


def _call_target(op: dict[str, Any]) -> Optional[str]:
    """The callee of a call op: the symbol in the disassembly, else the target address."""
    text = str(op.get("disasm") or op.get("opcode") or "")
    operand = text.split(None, 1)[1].strip() if " " in text.strip() else ""
    operand = operand.split(";", 1)[0].strip()
    if operand and not operand.startswith(("0x", "[", "#")) and " " not in operand and "," not in operand:
        return operand
    if isinstance(op.get("jump"), int):
        return _hex(op["jump"])
    return None


def _flatten(functions: Any) -> list[dict[str, Any]]:
    """agfj output: a function, a list of functions, or a list of such lists."""
    if isinstance(functions, dict):
        return [functions]
    out: list[dict[str, Any]] = []
    for item in functions or []:
        out.extend(_flatten(item) if isinstance(item, list) else [item] if isinstance(item, dict) else [])
    return out


def _switch(block: dict[str, Any]) -> Optional[dict[str, Any]]:
    switch = block.get("switch_op", block.get("switchop"))
    return switch if isinstance(switch, dict) else None


def _is_runtime(fn: dict[str, Any], has_main: bool) -> bool:
    """C runtime start-up code, or a PLT stub radare2 made a function of (``fcn.<addr>``)."""
    name = fn["name"]
    if name in RUNTIME_FUNCTIONS or name.startswith(("entry.init", "entry.fini")):
        return True  # entry.init0 / entry.fini0: frame_dummy and __do_global_dtors_aux
    if name == "entry0" and has_main:
        return True  # _start on ELF (with no main, entry0 is rizin's name for a Mach-O main)
    blocks = fn["blocks"]
    if len(blocks) == 1 and blocks[0].get("indirect") and len(blocks[0]["instructions"]) <= 3:
        return any("reloc." in line for line in blocks[0]["instructions"])  # jmp [reloc.<import>]
    return False


def _function(raw: dict[str, Any], known: dict[int, str]) -> dict[str, Any]:
    name = str(raw.get("name") or _hex(_addr(raw)))
    blocks_raw = [b for b in raw.get("blocks", []) or [] if isinstance(b, dict) and isinstance(_addr(b), int)]
    starts = {_addr(b) for b in blocks_raw}
    blocks, edges = [], []
    for block in blocks_raw:
        ops = [op for op in block.get("ops", []) or [] if isinstance(op, dict)]
        bid = _hex(_addr(block))
        entry: dict[str, Any] = {"id": bid, "address": bid}
        if isinstance(block.get("size"), int):
            entry["size"] = block["size"]
        entry["instructions"] = [str(op.get("disasm") or op.get("opcode") or "") for op in ops]
        calls = [t for t in (_call_target(op) for op in ops if op.get("type") in _CALL_TYPES) if t]
        if calls:
            entry["calls"] = calls
        last = ops[-1].get("type") if ops else ""
        if last in _INDIRECT_JUMPS:
            entry["indirect"] = True

        jump, fail = block.get("jump"), block.get("fail")
        switch = _switch(block)
        if isinstance(jump, int) and jump not in starts:
            # Out of the function: a tail call (to a known function, or by address)
            entry["tail_call"] = known.get(jump, _hex(jump))
            jump = None
        if isinstance(jump, int):
            if isinstance(fail, int) and fail in starts:
                edges.append({"from": bid, "to": _hex(jump), "type": "true"})
            else:
                edges.append({"from": bid, "to": _hex(jump), "type": "jump" if last == "jmp" else "fall"})
        if isinstance(fail, int) and fail in starts:
            edges.append({"from": bid, "to": _hex(fail), "type": "false" if isinstance(jump, int) else "fall"})
        if switch:
            seen = set()
            for case in switch.get("cases", []) or []:
                target = case.get("jump", _addr(case)) if isinstance(case, dict) else None
                if isinstance(target, int) and target in starts:
                    value = case.get("value", case.get("case"))
                    edges.append({"from": bid, "to": _hex(target), "type": "switch", "label": f"case {value}"})
                    seen.add(target)
            default = switch.get("defval", switch.get("def_val"))
            # 0 (or a case target) is what both tools write when the table has no default
            if isinstance(default, int) and default in starts and default not in seen:
                edges.append({"from": bid, "to": _hex(default), "type": "switch", "label": "default"})
        blocks.append(entry)
    func: dict[str, Any] = {"id": name, "name": _display(name), "address": _hex(_addr(raw))}
    if isinstance(raw.get("size"), int):
        func["size"] = raw["size"]
    func["blocks"] = blocks
    func["edges"] = edges
    return func


# ------------------------------------------------------------------ parsing


def _documents(text: str) -> list[Any]:
    """The JSON documents of a tool's output, one after the other (``aflj; afbj @@F; ...``)."""
    decoder = json.JSONDecoder()
    docs, i, n = [], 0, len(text)
    while True:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            return docs
        try:
            doc, i = decoder.raw_decode(text, i)
        except json.JSONDecodeError as e:
            raise ValueError(f"not JSON at line {e.lineno}, column {e.colno}: {e.msg}") from None
        docs.append(doc)


def _merge_blocks(blocks: list[dict[str, Any]], listing: dict[str, Any]) -> dict[str, Any]:
    """afbj blocks + the pdfj listing of the same function: an agfj-shaped function."""
    ops = [op for op in listing.get("ops", []) or [] if isinstance(op, dict) and isinstance(op.get("offset"), int)]
    out = []
    for block in blocks:
        start, size = _addr(block), block.get("size") or 0
        instrs = block.get("instrs")
        if isinstance(instrs, list) and instrs:  # radare2 lists the block's op addresses
            wanted = set(instrs)
            mine = [op for op in ops if op["offset"] in wanted]
        else:
            mine = [op for op in ops if start <= op["offset"] < start + size]
        merged = {k: v for k, v in block.items() if k not in ("instrs", "ops")}
        merged["ops"] = mine
        out.append(merged)
    return {"name": listing.get("name"), "offset": _addr(listing), "size": listing.get("size"), "blocks": out}


def _graph_calls(graph: dict[str, Any]) -> list[dict[str, Any]]:
    """rizin ``agC json`` (nodes with ``out_nodes``) as agCj rows, keeping offsets for renaming."""
    nodes = {n.get("id"): n for n in graph.get("nodes", []) or [] if isinstance(n, dict)}
    rows = []
    for node in nodes.values():
        callees = [nodes[i] for i in node.get("out_nodes", []) or [] if i in nodes]
        if node.get("title") and callees:
            rows.append(
                {
                    "name": str(node["title"]),
                    "offset": node.get("offset"),
                    "imports": [str(c.get("title")) for c in callees],
                    "import_offsets": [c.get("offset") for c in callees],
                }
            )
    return rows


def parse_exports(text: str) -> dict[str, Any]:
    """Sort radare2 / rizin JSON output into ``from_radare2`` arguments.

    Returns:
        ``{"functions": [...], "function_list": [...], "call_graph": [...]}``.

    Raises:
        ValueError: Not JSON, the rizin ``agf json`` text graph (it has no
            branch types: export ``afbj`` + ``pdfj`` instead), or no function
            with blocks.
    """
    functions: list[dict[str, Any]] = []
    function_list: list[dict[str, Any]] = []
    call_graph: list[dict[str, Any]] = []
    block_lists: list[list[dict[str, Any]]] = []
    listings: list[dict[str, Any]] = []

    def visit(doc: Any) -> None:
        if isinstance(doc, dict):
            if isinstance(doc.get("nodes"), list):
                if any(isinstance(n, dict) and "body" in n for n in doc["nodes"]):
                    raise ValueError(
                        "this is a text graph (rizin 'agf json'), without branch types; "
                        "export 'afbj @@F; pdfj @@F' instead"
                    )
                call_graph.extend(_graph_calls(doc))
            elif "blocks" in doc:
                functions.append(doc)
            elif "ops" in doc and isinstance(_addr(doc), int):
                listings.append(doc)
            return
        if not isinstance(doc, list) or not doc:
            return
        items = [x for x in doc if isinstance(x, dict)]
        if not items:
            for x in doc:
                visit(x)
            return
        first = items[0]
        if "blocks" in first:
            functions.extend(items)
        elif "imports" in first:
            call_graph.extend(items)
        elif "name" in first and isinstance(first.get("offset"), int):
            function_list.extend(items)
        elif isinstance(first.get("addr"), int) and ("ninstr" in first or "jump" in first or "outputs" in first):
            block_lists.append(items)

    for doc in _documents(text):
        visit(doc)

    by_entry = {}
    for blocks in block_lists:
        for block in blocks:
            by_entry.setdefault(block["addr"], blocks)
    done = {_addr(f) for f in functions}
    for listing in listings:
        start = _addr(listing)
        if start in by_entry and start not in done:
            functions.append(_merge_blocks(by_entry[start], listing))
            done.add(start)
    if not functions:
        raise ValueError(
            "no function blocks found: export 'agfj' (radare2) or 'afbj' + 'pdfj' (radare2 and rizin), "
            "e.g. -c 'aaa; aflj; afbj @@F; pdfj @@F'"
        )
    return {"functions": functions, "function_list": function_list, "call_graph": call_graph}


def import_exports(text: str, **header: Any) -> dict[str, Any]:
    """A Control Flow Graph config from radare2 / rizin JSON output (``parse_exports``, then ``from_radare2``).

    ``header`` takes ``from_radare2``'s ``name``, ``binary``, ``arch``, ``entry``, ``only`` and ``runtime``.
    """
    return from_radare2(**parse_exports(text), **header)


def from_radare2(
    functions: Any,
    function_list: Optional[list[dict[str, Any]]] = None,
    call_graph: Optional[list[dict[str, Any]]] = None,
    name: str = "",
    binary: str = "",
    arch: str = "",
    entry: str = "",
    only: Optional[list[str]] = None,
    runtime: bool = False,
) -> dict[str, Any]:
    """A Control Flow Graph config from radare2 / rizin JSON exports.

    Args:
        functions: ``agfj`` output (one function, or a list / concatenated
            lists), or the merged ``afbj`` + ``pdfj`` functions of
            ``parse_exports``. Imports among them are kept external.
        function_list: Optional ``aflj`` output: names the addresses of tail
            calls and calls by address.
        call_graph: Optional ``agCj`` output: ``[{"name", "imports": [...]}]``,
            added as top-level calls.
        name, binary, arch: The ``[cfg]`` header.
        entry: The function shown first (default: ``main`` / ``entry0`` if
            exported, else the first function).
        only: Keep the blocks of these functions only (id, display name or
            address); the functions they call stay as external nodes.
        runtime: Keep the C runtime's start-up code (``_init``, ``_start``,
            ``register_tm_clones``, ...; ``RUNTIME_FUNCTIONS``, radare2's
            ``entry.init0`` / ``entry.fini0``, ``entry0`` when there is a
            ``main``) and PLT stubs (``jmp [reloc.<import>]``), left out by
            default. A function named in ``only`` is always kept.

    Raises:
        ValueError: ``only`` matches no exported function.

    Returns:
        A config dict for ``ControlFlowGraph`` (write it as JSON or TOML).
    """
    known: dict[int, str] = {}
    for fn in function_list or []:
        if isinstance(fn, dict) and isinstance(fn.get("offset"), int) and fn.get("name"):
            known.setdefault(fn["offset"], str(fn["name"]))
    raws, seen = [], set()
    for raw in _flatten(functions):
        key = _addr(raw) if isinstance(_addr(raw), int) else raw.get("name")
        if key in seen or str(raw.get("name") or "").startswith(_IMPORT_PREFIXES):
            continue
        seen.add(key)
        raws.append(raw)
    exported = [_function(raw, known) for raw in raws]
    wanted_names = {w.strip() for w in only or []}
    if not runtime:
        has_main = any(fn["id"] in ("main", "sym.main", "sym._main") for fn in exported)
        exported = [
            fn
            for fn in exported
            if not _is_runtime(fn, has_main) or wanted_names & {fn["id"], fn["name"], fn["address"]}
        ]
    if only:
        wanted = {w.strip() for w in only if w.strip()}
        exported = [fn for fn in exported if wanted & {fn["id"], fn["name"], fn["address"]}]
        if not exported:
            raise ValueError(f"no exported function matches: {', '.join(sorted(wanted))}")
    for fn in exported:
        with contextlib.suppress(ValueError):
            known.setdefault(int(fn["address"], 16), fn["id"])

    # Calls by address, or by an address alias (sym.func.<addr>), become calls by the known name
    by_address = {_hex(addr): fname for addr, fname in known.items()}

    def rename(callee: str) -> str:
        alias = _ADDRESS_NAME.match(callee)
        return by_address.get(_hex(int(alias.group(1), 16)) if alias else callee, callee)

    for fn in exported:
        for block in fn["blocks"]:
            if "calls" in block:
                block["calls"] = [rename(c) for c in block["calls"]]
            if block.get("tail_call"):
                block["tail_call"] = rename(block["tail_call"])

    ids = {fn["id"] for fn in exported}
    called = {c for fn in exported for b in fn["blocks"] for c in b.get("calls", [])}
    called |= {b["tail_call"] for fn in exported for b in fn["blocks"] if b.get("tail_call")}

    # The call graph, with aliases (rizin's sym.func.<addr>) renamed by address
    calls: list[dict[str, str]] = []
    pairs = set()
    for node in call_graph or []:
        if not isinstance(node, dict) or not node.get("name"):
            continue
        caller = known.get(node.get("offset"), rename(str(node["name"])))
        if only and caller not in ids:
            continue  # a function left out by 'only': its calls go too
        offsets = node.get("import_offsets") or []
        for i, callee in enumerate(node.get("imports", []) or []):
            offset = offsets[i] if i < len(offsets) else None
            callee = known.get(offset, rename(str(callee)))
            if (caller, callee) not in pairs:
                pairs.add((caller, callee))
                calls.append({"from": caller, "to": callee})
    called |= {c for pair in pairs for c in pair}

    # Callees not exported (imports, or functions without blocks) are external call-graph nodes
    extra = [{"id": c, "name": _display(c), "external": True} for c in sorted(called - ids)]

    first = next((fn["id"] for fn in exported if fn["id"] in _ENTRY_NAMES), exported[0]["id"] if exported else "")
    entry = entry or first
    header: dict[str, Any] = {"name": name or (_display(entry) if entry else "radare2 export")}
    if binary:
        header["binary"] = binary
    if arch:
        header["arch"] = arch
    if entry:
        header["entry"] = entry
    config: dict[str, Any] = {"cfg": header, "functions": exported + extra}
    if calls:
        config["calls"] = calls
    return config
