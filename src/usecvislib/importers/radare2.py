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

Reads the JSON of ``agfj @ <function>`` (a function's basic blocks; one or
several, as a list or concatenated lists) and, optionally, ``aflj`` (the
function list: addresses and sizes) and ``agCj`` (the call graph). The tools
are never run here: export with, for example::

    r2 -q -c 'aaa; agfj @ main' ./binary > main.json
    r2 -q -c 'aaa; aflj' ./binary > functions.json

Mapping: a block's ``jump`` with a ``fail`` is a conditional branch (jump =
true, fail = false); a ``jump`` alone is a jump after a jmp, else a
fall-through; ``switch_op`` cases become switch edges labelled by case; a
jump out of the function is a tail call; ``ujmp`` / ``rjmp`` marks an
indirect jump; ``call`` ops give the block's callees (by the symbol in the
disassembly, else the target address).
"""

import contextlib
from typing import Any, Optional

_CALL_TYPES = ("call", "ucall", "rcall", "icall", "ircall")
_INDIRECT_JUMPS = ("ujmp", "rjmp", "ijmp", "irjmp", "mjmp")
_IMPORT_PREFIXES = ("sym.imp.", "imp.")


def _hex(value: Any) -> str:
    return hex(int(value)) if isinstance(value, int) and not isinstance(value, bool) else str(value or "")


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


def _function(raw: dict[str, Any], known: dict[int, str]) -> dict[str, Any]:
    name = str(raw.get("name") or _hex(raw.get("offset")))
    blocks_raw = [b for b in raw.get("blocks", []) or [] if isinstance(b, dict) and "offset" in b]
    starts = {b["offset"] for b in blocks_raw}
    blocks, edges = [], []
    for block in blocks_raw:
        ops = [op for op in block.get("ops", []) or [] if isinstance(op, dict)]
        bid = _hex(block["offset"])
        entry: dict[str, Any] = {
            "id": bid,
            "address": bid,
            "size": block.get("size"),
            "instructions": [str(op.get("disasm") or op.get("opcode") or "") for op in ops],
        }
        calls = [t for t in (_call_target(op) for op in ops if op.get("type") in _CALL_TYPES) if t]
        if calls:
            entry["calls"] = calls
        last = ops[-1].get("type") if ops else ""
        if last in _INDIRECT_JUMPS:
            entry["indirect"] = True

        jump, fail = block.get("jump"), block.get("fail")
        switch = block.get("switch_op") if isinstance(block.get("switch_op"), dict) else None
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
            for case in switch.get("cases", []) or []:
                target = case.get("jump") if isinstance(case, dict) else None
                if isinstance(target, int) and target in starts:
                    value = case.get("value", case.get("case"))
                    edges.append({"from": bid, "to": _hex(target), "type": "switch", "label": f"case {value}"})
            default = switch.get("defval")
            if isinstance(default, int) and default in starts:
                edges.append({"from": bid, "to": _hex(default), "type": "switch", "label": "default"})
        blocks.append(entry)
    func: dict[str, Any] = {"id": name, "name": _display(name), "address": _hex(raw.get("offset"))}
    if raw.get("size") is not None:
        func["size"] = raw.get("size")
    func["blocks"] = blocks
    func["edges"] = edges
    return func


def from_radare2(
    functions: Any,
    function_list: Optional[list[dict[str, Any]]] = None,
    call_graph: Optional[list[dict[str, Any]]] = None,
    name: str = "",
    binary: str = "",
    arch: str = "",
    entry: str = "",
) -> dict[str, Any]:
    """A Control Flow Graph config from radare2 / rizin JSON exports.

    Args:
        functions: ``agfj`` output (one function, or a list / concatenated lists).
        function_list: Optional ``aflj`` output: names addresses for tail calls
            and calls by address, and adds functions with no blocks exported.
        call_graph: Optional ``agCj`` output: ``[{"name", "imports": [...]}]``,
            added as top-level calls.
        name, binary, arch: The ``[cfg]`` header.
        entry: The function shown first (default: the first exported).

    Returns:
        A config dict for ``ControlFlowGraph`` (write it as JSON or TOML).
    """
    known: dict[int, str] = {}
    for fn in function_list or []:
        if isinstance(fn, dict) and isinstance(fn.get("offset"), int) and fn.get("name"):
            known[fn["offset"]] = str(fn["name"])
    exported = [_function(raw, known) for raw in _flatten(functions)]
    for fn in exported:
        with contextlib.suppress(ValueError):
            known.setdefault(int(fn["address"], 16), fn["id"])

    # Calls by address become calls by name where the address is a known function
    by_address = {_hex(addr): fname for addr, fname in known.items()}
    for fn in exported:
        for block in fn["blocks"]:
            if "calls" in block:
                block["calls"] = [by_address.get(c, c) for c in block["calls"]]
            if block.get("tail_call") in by_address:
                block["tail_call"] = by_address[block["tail_call"]]

    ids = {fn["id"] for fn in exported}
    called = {c for fn in exported for b in fn["blocks"] for c in b.get("calls", [])}
    called |= {b["tail_call"] for fn in exported for b in fn["blocks"] if b.get("tail_call")}
    extra: list[dict[str, Any]] = []
    for callee in sorted(called - ids):
        is_import = callee.startswith(_IMPORT_PREFIXES)
        extra.append(
            {"id": callee, "name": _display(callee), "external": True}
            if is_import
            else {"id": callee, "name": _display(callee)}
        )
        ids.add(callee)
    # Internal functions referenced but not exported have no blocks: mark them external so they validate
    for fn in extra:
        fn.setdefault("external", True)

    calls: list[dict[str, str]] = []
    for node in call_graph or []:
        if not isinstance(node, dict) or not node.get("name"):
            continue
        for callee in node.get("imports", []) or []:
            calls.append({"from": str(node["name"]), "to": str(callee)})

    header: dict[str, Any] = {"name": name or (exported[0]["name"] if exported else "radare2 export")}
    if binary:
        header["binary"] = binary
    if arch:
        header["arch"] = arch
    if entry or exported:
        header["entry"] = entry or exported[0]["id"]
    config: dict[str, Any] = {"cfg": header, "functions": exported + extra}
    if calls:
        config["calls"] = calls
    return config
