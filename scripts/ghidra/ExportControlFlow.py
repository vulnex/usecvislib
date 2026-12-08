#
# VULNEX -Universal Security Visualization Library-
#
# File: scripts/ghidra/ExportControlFlow.py
# Author: Simon Roses Femerling
# Created: 2026-12-03
# Last Modified: 2026-12-03
# Version: 0.7.2
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#
# Export the control flow of a program (or of some functions) as a
# USecVisLib Control Flow Graph config (JSON), for `usecvis -m 14`.
# Tested with Ghidra 11.4 (Jython and PyGhidra); Python 2 / 3 compatible.
#
# Headless:
#   analyzeHeadless /tmp/proj demo -import ./binary -deleteProject \
#       -scriptPath scripts/ghidra -postScript ExportControlFlow.py out.json [function ...]
# In the Ghidra UI (Script Manager, category USecVisLib): asks for the output
# file, then whether to export the current function only.
#
# Mapping: blocks are Ghidra's BasicBlockModel blocks; a conditional branch's
# target is the true edge and its fall-through the false edge; jump-table
# destinations are switch edges labelled from Ghidra's caseD_<n> / default
# labels; a jump into another function is a tail call; a computed jump marks
# the block indirect; calls name the callee (thunks resolved to the function
# they forward to); external functions keep their library. A computed jump
# Ghidra's analysis left without destinations is recovered first through the
# decompiler's jump tables (references, disassembly, caseD_<n> labels), as
# Ghidra's own switch analysis does (this needs Ghidra's native decompiler;
# without it the jumps stay indirect, with no switch edges). Pieces Ghidra
# split off a function (gcc's .cold parts, a switch case or an epilogue made
# a function of its own: no calls to it, only jumps from one function, a name
# Ghidra made up or ending in .cold) are exported as blocks of that function.
# PLT / stub-section functions are left out; calls through them name the
# import they jump to. The C runtime's start-up code (_init, _start,
# register_tm_clones, ...) is left out unless named on the command line.
#
# ruff: noqa: UP004, UP031 (Jython 2.7: no f-strings)
#
# @category USecVisLib
# @menupath
# @keybinding

import json
import re

from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.app.decompiler import DecompInterface
from ghidra.program.model.block import BasicBlockModel
from ghidra.program.model.listing import FlowOverride
from ghidra.program.model.symbol import RefType, SourceType

_CASE = re.compile(r"^caseD_(-?[0-9a-fA-F]+)$")
_COLD = re.compile(r"\.cold(\.\d+)?$")
_STUB_SECTIONS = ("__stubs", "__stub_helper", ".idata")
# C runtime start-up and tear-down code (glibc / gcc): left out unless named
_RUNTIME = frozenset(
    [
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
    ]
)


def _hex(address):
    return "0x%x" % address.getOffset()


def _resolve(function):
    """A thunk's target (followed to the end), else the function itself."""
    seen = 0
    while function is not None and function.isThunk() and seen < 8:
        target = function.getThunkedFunction(True)
        if target is None:
            break
        function = target
        seen += 1
    return function


def _is_tail_jump(instruction):
    """A jump Ghidra turned into a call (CALL_RETURN override): a jump into another function."""
    if instruction is None or instruction.getFlowOverride() != FlowOverride.CALL_RETURN:
        return False
    # The instruction itself is a jump (a call to a no-return function can carry the override too)
    return instruction.getPrototype().getFlowType(instruction.getInstructionContext()).isJump()


def _unresolved_jumps(program, function):
    """Computed jumps in the function with no destination."""
    found = []
    for instruction in program.getListing().getInstructions(function.getBody(), True):
        flow = instruction.getFlowType()
        if flow.isJump() and flow.isComputed():
            refs = [r for r in instruction.getReferencesFrom() if r.getReferenceType().isFlow()]
            if not refs:
                found.append(instruction)
    return found


def recover_switches(program, functions, monitor):
    """Resolve jump tables the analysis missed, through the decompiler. Returns the tables fixed."""
    pending = [f for f in functions if _unresolved_jumps(program, f)]
    if not pending:
        return 0
    decompiler = DecompInterface()
    if not decompiler.openProgram(program):
        # No native decompiler (e.g. a build without os/<platform>/decompile): the jumps stay indirect
        print(
            "USecVisLib: decompiler unavailable (%s); %d function(s) keep unresolved computed jumps"
            % (decompiler.getLastMessage(), len(pending))
        )
        decompiler.dispose()
        return 0
    fixed = 0
    try:
        for function in pending:
            result = decompiler.decompileFunction(function, 60, monitor)
            high = result.getHighFunction() if result is not None else None
            if high is None:
                continue
            for table in high.getJumpTables():
                switch = table.getSwitchAddress()
                cases = table.getCases()
                values = table.getLabelValues()
                for i, target in enumerate(cases):
                    program.getReferenceManager().addMemoryReference(
                        switch, target, RefType.COMPUTED_JUMP, SourceType.ANALYSIS, 0
                    )
                    DisassembleCommand(target, None, True).applyTo(program, monitor)
                    if values is not None and i < len(values):
                        label = "caseD_%x" % (values[i] & 0xFFFFFFFF if values[i] < 0 else values[i])
                        program.getSymbolTable().createLabel(target, label, function, SourceType.ANALYSIS)
                fixed += 1
            CreateFunctionCmd.fixupFunctionBody(program, function, monitor)
    finally:
        decompiler.dispose()
    return fixed


class Exporter(object):
    def __init__(self, program, monitor):
        self.program = program
        self.monitor = monitor
        self.listing = program.getListing()
        self.functions = program.getFunctionManager()
        self.symbols = program.getSymbolTable()
        self.model = BasicBlockModel(program)
        self.ids = {}  # Function entry (offset) -> config id
        self.externals = {}  # id -> external function entry
        self.parts = {}  # Function entry (offset) -> the pieces exported with it

    def is_stub(self, function):
        """A PLT / import stub (often not marked as a thunk)."""
        block = self.program.getMemory().getBlock(function.getEntryPoint())
        name = block.getName() if block is not None else ""
        return name.startswith(".plt") or name in _STUB_SECTIONS

    def stub_target(self, function):
        """The external function a stub jumps to, if Ghidra resolved it."""
        for instruction in self.listing.getInstructions(function.getBody(), True):
            for ref in instruction.getReferencesFrom():
                to = ref.getToAddress()
                target = self.functions.getFunctionAt(to)
                if target is None:
                    data = self.listing.getDataAt(to)
                    pointed = data.getValue() if data is not None and data.isPointer() else None
                    target = self.functions.getFunctionAt(pointed) if pointed is not None else None
                if target is not None and target != function:
                    target = _resolve(target)
                    if target.isExternal():
                        return target
        return None

    def parent_of(self, function):
        """The function this one is a piece of: reached only by jumps from it, never called."""
        name = function.getName()
        source = function.getSymbol().getSource()
        if source not in (SourceType.DEFAULT, SourceType.ANALYSIS) and not _COLD.search(name):
            return None
        parents = set()
        for ref in self.program.getReferenceManager().getReferencesTo(function.getEntryPoint()):
            rtype = ref.getReferenceType()
            if rtype.isCall() and not _is_tail_jump(self.listing.getInstructionAt(ref.getFromAddress())):
                return None
            if not rtype.isFlow():
                if _CASE.match(name) or _COLD.search(name):
                    continue  # a jump table entry, or unwind data (.eh_frame) of a .cold part
                return None  # e.g. a function pointer: a real function
            caller = self.functions.getFunctionContaining(ref.getFromAddress())
            if caller is None:
                if _CASE.match(name) or _COLD.search(name):
                    continue  # unwind tables (.eh_frame_hdr) point at .cold parts too
                return None
            parents.add(caller.getEntryPoint().getOffset())
        parents.discard(function.getEntryPoint().getOffset())
        if len(parents) != 1:
            return None
        return self.functions.getFunctionAt(function.getEntryPoint().getNewAddress(parents.pop()))

    def function_id(self, function):
        function = _resolve(function)
        if not function.isExternal() and self.is_stub(function):
            target = self.stub_target(function)
            if target is not None:
                function = target
        key = function.getEntryPoint().getOffset() if not function.isExternal() else "ext:" + function.getName(True)
        if key in self.ids:
            return self.ids[key]
        name = function.getName()
        fid = name
        if fid in self.ids.values():
            fid = "%s@%s" % (name, _hex(function.getEntryPoint()))
        self.ids[key] = fid
        if function.isExternal():
            entry = {"id": fid, "name": name, "external": True}
            location = function.getExternalLocation()
            library = location.getLibraryName() if location is not None else ""
            if library and library != "<EXTERNAL>":
                entry["library"] = library
            self.externals[fid] = entry
        return fid

    def case_label(self, address):
        for symbol in self.symbols.getSymbols(address):
            name = symbol.getName()
            match = _CASE.match(name)
            if match:
                text = match.group(1)
                try:
                    return "case %d" % int(text, 16)
                except ValueError:
                    return "case " + text
            if name == "default" or name.startswith("caseD_default"):
                return "default"
        return ""

    def block(self, function, code_block, starts):
        start = code_block.getFirstStartAddress()
        bid = _hex(start)
        entry = {"id": bid, "address": bid, "size": int(code_block.getNumAddresses())}
        instructions, calls = [], []
        last = None
        tail = None
        for instruction in self.listing.getInstructions(code_block, True):
            instructions.append(str(instruction))
            last = instruction
            if _is_tail_jump(instruction):
                for target in instruction.getFlows():
                    callee = self.functions.getFunctionAt(target)
                    if callee is not None and target.getOffset() not in starts:
                        tail = self.function_id(callee)
                continue
            if instruction.getFlowType().isCall():
                for target in instruction.getFlows():
                    callee = self.functions.getFunctionAt(target)
                    if callee is not None:
                        calls.append(self.function_id(callee))
                    else:
                        calls.append(_hex(target))
                if not instruction.getFlows():
                    # A call through a pointer: the referenced function, if Ghidra knows it
                    for ref in instruction.getReferencesFrom():
                        if ref.getReferenceType().isCall():
                            callee = self.functions.getFunctionAt(ref.getToAddress())
                            if callee is not None:
                                calls.append(self.function_id(callee))
        entry["instructions"] = instructions
        if calls:
            entry["calls"] = calls
        if tail:
            entry["tail_call"] = tail
        flow = last.getFlowType() if last is not None else None
        if flow is not None and flow.isJump() and flow.isComputed():
            entry["indirect"] = True

        edges = []
        destinations = code_block.getDestinations(self.monitor)
        targets = []
        while destinations.hasNext():
            ref = destinations.next()
            ftype = ref.getFlowType()
            if ftype.isCall():
                # A jump into a piece exported with this function (Ghidra typed it a call)
                if _is_tail_jump(last) and ref.getDestinationAddress().getOffset() in starts:
                    targets.append((ref.getDestinationAddress(), RefType.UNCONDITIONAL_JUMP))
                continue
            targets.append((ref.getDestinationAddress(), ftype))
        conditional = flow is not None and flow.isConditional()
        computed = flow is not None and flow.isComputed() and flow.isJump()
        for address, ftype in targets:
            if address.getOffset() not in starts:
                callee = self.functions.getFunctionAt(address)
                if callee is not None and ftype.isJump():
                    entry["tail_call"] = self.function_id(callee)
                continue
            if computed:
                label = self.case_label(address)
                edge = {"from": bid, "to": _hex(address), "type": "switch"}
                if label:
                    edge["label"] = label
            elif ftype.isFallthrough():
                edge = {"from": bid, "to": _hex(address), "type": "false" if conditional else "fall"}
            elif conditional:
                edge = {"from": bid, "to": _hex(address), "type": "true"}
            else:
                edge = {"from": bid, "to": _hex(address), "type": "jump"}
            edges.append(edge)
        return entry, edges

    def function(self, function):
        fid = self.function_id(function)
        body = function.getBody()
        for part in self.parts.get(function.getEntryPoint().getOffset(), []):
            body = body.union(part.getBody())
        code_blocks = []
        iterator = self.model.getCodeBlocksContaining(body, self.monitor)
        while iterator.hasNext():
            code_blocks.append(iterator.next())
        code_blocks.sort(key=lambda b: b.getFirstStartAddress().getOffset())
        starts = {b.getFirstStartAddress().getOffset() for b in code_blocks}
        blocks, edges = [], []
        for code_block in code_blocks:
            self.monitor.checkCancelled()
            entry, block_edges = self.block(function, code_block, starts)
            blocks.append(entry)
            edges.extend(block_edges)
        out = {
            "id": fid,
            "name": function.getName(),
            "address": _hex(function.getEntryPoint()),
            "size": int(body.getNumAddresses()),
            "signature": function.getPrototypeString(False, False),
            "entry": _hex(function.getEntryPoint()),
            "blocks": blocks,
            "edges": edges,
        }
        return out

    def export(self, selected=None):
        candidates = []
        for function in self.functions.getFunctions(True):
            if function.isThunk() or function.isExternal() or self.is_stub(function):
                continue
            candidates.append(function)
        recover_switches(self.program, candidates, self.monitor)

        # Pieces go with the function they were split from (followed to the top)
        roots = []
        for function in candidates:
            top, seen = function, 0
            while seen < 8:
                parent = self.parent_of(top)
                if parent is None or parent.isThunk() or self.is_stub(parent):
                    break
                top, seen = parent, seen + 1
            if top == function:
                roots.append(function)
            else:
                self.parts.setdefault(top.getEntryPoint().getOffset(), []).append(function)
        named = set(selected or [])
        chosen = [
            f
            for f in roots
            if (not named or f.getName() in named or _hex(f.getEntryPoint()) in named)
            and (f.getName() not in _RUNTIME or f.getName() in named)
        ]
        exported = [self.function(f) for f in chosen]
        exported_ids = {f["id"] for f in exported}
        called = set()
        for f in exported:
            for b in f["blocks"]:
                called.update(b.get("calls", []))
                if b.get("tail_call"):
                    called.add(b["tail_call"])
        extra = []
        for callee in sorted(called - exported_ids):
            extra.append(self.externals.get(callee, {"id": callee, "name": callee, "external": True}))

        names = [f["id"] for f in exported]
        entry = ""
        for candidate in ("main", "_main", "entry"):
            if candidate in names:
                entry = candidate
                break
        if not entry and names:
            entry = names[0]
        language = self.program.getLanguage()
        header = {
            "name": self.program.getName(),
            "binary": self.program.getName(),
            "arch": "%s-%d" % (language.getProcessor(), language.getDefaultSpace().getSize()),
            "source": "Ghidra",
        }
        if entry:
            header["entry"] = entry
        return {"cfg": header, "functions": exported + extra}


def main():
    args = list(getScriptArgs())  # noqa: F821 (GhidraScript globals)
    selected = args[1:]
    if args:
        path = args[0]
    else:
        path = askFile("Control flow JSON", "Save").getAbsolutePath()  # noqa: F821
        # The function at the cursor (GhidraScript has currentAddress, not a current function)
        address = currentAddress  # noqa: F821
        here = getFunctionContaining(address) if address is not None else None  # noqa: F821
        if here is not None and askYesNo("Control flow", "Export only %s?" % here.getName()):  # noqa: F821
            selected = [here.getName()]
    config = Exporter(currentProgram, monitor).export(selected)  # noqa: F821
    with open(path, "w") as handle:
        handle.write(json.dumps(config, indent=1, separators=(",", ": ")))
    count = len([f for f in config["functions"] if not f.get("external")])
    print("USecVisLib: wrote %d function(s) to %s" % (count, path))


main()
