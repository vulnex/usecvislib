#
# VULNEX -Universal Security Visualization Library-
#
# File: tests/test_controlflow.py
# Author: Simon Roses Femerling
# Created: 2026-12-02
# Last Modified: 2026-12-02
# Version: 0.7.2
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Tests for the Control Flow Graph module (mode 14), its builder and the radare2 importer."""

import json
import shutil
import time
from pathlib import Path

import pytest

from usecvislib import ControlFlowBuilder, ControlFlowError, ControlFlowGraph, registry, usecvis
from usecvislib.controlflow import load_catalog, normalize_api_name
from usecvislib.importers.radare2 import from_radare2, import_exports, parse_exports
from usecvislib.mermaid import detect_visualization_type

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = sorted((ROOT / "templates" / "control-flow").glob("*.toml"))
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "controlflow"
needs_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="graphviz 'dot' not installed")
requires_dot = pytest.mark.skipif(shutil.which("dot") is None, reason="Graphviz 'dot' binary required")


def _load_template(name):
    from usecvislib.utils import parse_content

    return parse_content((ROOT / "templates/control-flow" / name).read_text(encoding="utf-8"), "toml")


def _cfg(tmp_path, data, name="cfg.json", **options):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    viz = ControlFlowGraph(str(path), str(tmp_path / "out"), **options)
    viz.load()
    return viz


def _function(fid, blocks, edges, **extra):
    """A function from block ids (or dicts) and (from, to, type) edges."""
    return {
        "id": fid,
        **extra,
        "blocks": [b if isinstance(b, dict) else {"id": b} for b in blocks],
        "edges": [{"from": a, "to": b, "type": t} for a, b, t in edges],
    }


def _one(tmp_path, blocks, edges, **options):
    return _cfg(tmp_path, {"cfg": {"name": "t"}, "functions": [_function("f", blocks, edges)]}, **options)


# ------------------------------------------------------------------ loading


class TestLoad:
    def test_templates_load_and_validate_clean(self):
        assert len(TEMPLATES) == 6
        for template in TEMPLATES:
            viz = ControlFlowGraph(str(template), "unused")
            viz.load()
            assert viz.validate() == [], template.name

    def test_ids_addresses_and_kinds(self, tmp_path):
        viz = _cfg(
            tmp_path,
            {
                "cfg": {"name": "t", "entry": "f"},
                "functions": [
                    {
                        "id": "f",
                        "address": 4198400,
                        "blocks": [{"address": "0x401000"}, {"address": 4198416, "calls": ["memcpy"]}],
                        "edges": [{"from": "0x401000", "to": 4198416, "type": "fall"}],
                    }
                ],
            },
        )
        func = viz.functions["f"]
        assert func.address == "0x401000"
        assert list(func.blocks) == ["0x401000", "0x401010"]  # the id defaults to the address
        assert func.entry == "0x401000"
        assert func.blocks["0x401000"].kind == "entry" and func.blocks["0x401010"].kind == "exit"
        assert func.blocks["0x401010"].gid == "f::0x401010"
        assert func.edges[0].source == "0x401000" and func.edges[0].target == "0x401010"  # edges by address
        assert viz.functions["memcpy"].external and viz.functions["memcpy"].implicit
        assert any("'memcpy' is called but not declared" in w for w in viz.warnings)

    def test_functions_as_a_table(self, tmp_path):
        viz = _cfg(tmp_path, {"cfg": {}, "functions": {"g": {"blocks": [{"id": "a"}]}}})
        assert viz.entry_function == "g" and "a" in viz.functions["g"].blocks

    def test_detected_as_control_flow(self):
        from usecvislib.utils import ReadConfigFile

        for template in TEMPLATES:
            assert detect_visualization_type(ReadConfigFile(str(template))) == "control_flow"


class TestValidation:
    def test_messages(self, tmp_path):
        viz = _cfg(
            tmp_path,
            {
                "cfg": {"entry": "nope"},
                "functions": [
                    _function("f", ["a", "a", "b"], [("a", "b", "call"), ("a", "zz", "jump"), ("a", "b", "sideways")]),
                    {"id": "f"},
                    {"name": ""},
                    {"id": "empty"},
                ],
                "calls": [{"from": "f"}],
            },
        )
        problems = viz.validate()
        text = "\n".join(problems)
        assert "Duplicate function id: f" in text
        assert "duplicate block id: a" in text
        assert "'call' is not a block edge" in text
        assert "unknown block 'zz'" in text
        assert "unknown type 'sideways', using jump" in text
        assert "cfg.entry 'nope' is not a function" in text
        assert "Function #3 has no id" in text
        assert "Function 'empty' has no blocks" in text
        assert "Call #1 needs 'from' and 'to'" in text

    def test_unreachable_is_reported(self, tmp_path):
        viz = _one(tmp_path, ["a", "b", "island"], [("a", "b", "jump")])
        assert any("1 block(s) unreachable from the entry: island" in p for p in viz.validate())

    def test_external_blocks_are_ignored(self, tmp_path):
        viz = _cfg(
            tmp_path, {"functions": [{"id": "x", "external": True, "blocks": [{"id": "a"}]}, _function("f", ["a"], [])]}
        )
        assert not viz.functions["x"].blocks and any("is external" in w for w in viz.warnings)

    def test_option_errors(self, tmp_path):
        path = tmp_path / "c.json"
        path.write_text("{}", encoding="utf-8")
        for kwargs in ({"view": "tree"}, {"code": "all"}, {"group_by": "zone"}, {"radius": -1}):
            with pytest.raises(ControlFlowError):
                ControlFlowGraph(str(path), "out", **kwargs)


# ----------------------------------------------------------------- analysis


class TestAnalysis:
    def test_diamond(self, tmp_path):
        viz = _one(
            tmp_path,
            ["a", "b", "c", "d"],
            [("a", "b", "true"), ("a", "c", "false"), ("b", "d", "fall"), ("c", "d", "jump")],
        )
        result = viz.analyze_function("f")
        assert result["complexity"] == 2 and result["loops"] == [] and result["exits"] == ["d"]

    def test_nested_loops(self, tmp_path):
        # a -> b (outer header) -> c (inner header) -> c, c -> d -> b, b -> e
        viz = _one(
            tmp_path,
            ["a", "b", "c", "d", "e"],
            [
                ("a", "b", "fall"),
                ("b", "c", "false"),
                ("b", "e", "true"),
                ("c", "c", "true"),
                ("c", "d", "false"),
                ("d", "b", "jump"),
            ],
        )
        result = viz.analyze_function("f")
        loops = {loop["header"]: loop for loop in result["loops"]}
        assert loops["b"]["blocks"] == ["b", "c", "d"] and loops["b"]["depth"] == 1
        assert loops["c"]["blocks"] == ["c"] and loops["c"]["depth"] == 2
        assert result["irreducible"] == []
        assert result["complexity"] == 6 - 5 + 2

    def test_irreducible(self, tmp_path):
        # Two entries into the b <-> c cycle: no block dominates the other
        viz = _one(
            tmp_path, ["a", "b", "c"], [("a", "b", "true"), ("a", "c", "false"), ("b", "c", "jump"), ("c", "b", "jump")]
        )
        result = viz.analyze_function("f")
        assert result["loops"] == [] and result["irreducible"] == [["b", "c"]]

    def test_several_exits_not_undercounted(self, tmp_path):
        # Three early returns: a ? r1 : b, b ? r2 : c, c ? r3 : d. Three decisions, so M = 4,
        # where E - N + 2 would say 1 (E = 6, N = 7)
        edges = [("a", "r1", "true"), ("a", "b", "false"), ("b", "r2", "true"), ("b", "c", "false")]
        edges += [("c", "r3", "true"), ("c", "d", "false")]
        viz = _one(tmp_path, ["a", "b", "c", "d", "r1", "r2", "r3"], edges)
        result = viz.analyze_function("f")
        assert result["complexity"] == 4 and len(result["exits"]) == 4

    def test_switch_counts_each_case(self, tmp_path):
        edges = [("s", c, "switch") for c in ("c0", "c1", "c2", "c3")] + [(c, "end", "jump") for c in ("c0", "c1")]
        viz = _one(tmp_path, ["s", "c0", "c1", "c2", "c3", "end"], edges)
        assert viz.analyze_function("f")["complexity"] == 4  # a 4-way switch: 3 decisions + 1

    def test_disconnected_parts_count_in_complexity(self, tmp_path):
        viz = _one(tmp_path, ["a", "b", "x", "y"], [("a", "b", "jump"), ("x", "y", "jump")])
        result = viz.analyze_function("f")
        assert result["complexity"] == 2 - 4 + 2 * 2
        assert result["unreachable"] == ["x", "y"]

    def test_indirect_and_tail_calls(self, tmp_path):
        viz = _one(tmp_path, [{"id": "a", "indirect": True}, {"id": "b", "tail_call": "g"}], [("a", "b", "fall")])
        result = viz.analyze_function("f")
        assert result["indirect_jumps"] == ["a"] and result["tail_calls"] == [{"block": "b", "to": "g"}]
        assert ("f", "g") in viz.calls


NORMALIZED = [
    ("sym.imp.memcpy", "memcpy", False),
    ("memcpy@plt", "memcpy", False),
    ("strcpy@@GLIBC_2.2.5", "strcpy", False),
    ("__imp_CreateProcessW", "CreateProcess", False),
    ("__imp__CreateProcessA@40", "CreateProcess", False),
    ("_CreateProcessA@40", "CreateProcess", False),
    ("j_strcpy", "strcpy", False),
    ("__memcpy_chk", "memcpy", True),
    ("sym.imp.__sprintf_chk", "sprintf", True),
    ("_memcpy", "memcpy", False),
    ("imp.recv", "recv", False),
    ("reloc.system", "system", False),
    ("LoadLibraryExA", "LoadLibraryEx", False),
    ("lstrcpyA", "lstrcpy", False),
    ("wsprintfW", "wsprintf", False),
    ("StrCpyW", "StrCpy", False),
    ("GetProcAddress", "GetProcAddress", False),
    ("RC4", "RC4", False),
    ("MD5", "MD5", False),
    ("fcn.00401000", "fcn.00401000", False),
    ("ReadFile", "ReadFile", False),
    ("CreateRemoteThreadEx", "CreateRemoteThreadEx", False),
]


class TestCatalog:
    @pytest.mark.parametrize("raw,base,fortified", NORMALIZED)
    def test_normalization(self, raw, base, fortified):
        assert normalize_api_name(raw) == (base, fortified)

    def test_catalog_shape(self):
        catalog = load_catalog()
        assert catalog["version"]
        for cid, cat in catalog["categories"].items():
            assert cat["kind"] in ("sink", "source"), cid
            assert cat["apis"] and cat["label"], cid
            assert all(c.startswith("CWE-") for c in cat["cwe"]), cid
            assert all(a.startswith("T") for a in cat["attack"]), cid

    def test_entry_function_arguments_are_a_source(self, tmp_path):
        def cfg(name, analysis=None):
            data = {"cfg": {"name": "a"}, "functions": [{"id": name, "blocks": [{"id": "b0"}, {"id": "b1"}]}]}
            data["functions"][0]["edges"] = [{"from": "b0", "to": "b1", "type": "fall"}]
            if analysis:
                data["analysis"] = analysis
            return _cfg(tmp_path, data).api_calls()["sources"]

        hit = cfg("sym._main")[0]
        assert (hit["api"], hit["block"], hit["category"]) == ("argv", "b0", "entry_points")
        assert [h["api"] for h in cfg("wWinMain")] == ["argv"]
        assert cfg("worker") == []
        assert cfg("main", {"ignore": ["argv"]}) == []

    def test_matching(self, tmp_path):
        viz = _cfg(
            tmp_path,
            {
                "functions": [
                    _function(
                        "f",
                        [
                            {"id": "a", "calls": ["sym.imp.strcpy", "__memcpy_chk", "_popen", "recv@plt"]},
                            {"id": "b", "calls": ["custom_copy", "memset", "system"]},
                        ],
                        [("a", "b", "fall")],
                    )
                ],
                "analysis": {"sinks": ["custom_copy"], "ignore": ["system"]},
            },
        )
        found = viz.api_calls()
        assert [(h["block"], h["api"], h["category"]) for h in found["sinks"]] == [
            ("a", "strcpy", "string"),
            ("a", "popen", "command_execution"),
            ("b", "custom_copy", "user_sink"),
        ]
        assert [h["api"] for h in found["fortified"]] == ["memcpy"]
        assert [h["api"] for h in found["sources"]] == ["recv"]
        assert found["sinks"][1]["cwe"] == ["CWE-78"] and found["sinks"][1]["attack"] == ["T1059"]

    def test_report_fortified(self, tmp_path):
        data = {"functions": [_function("f", [{"id": "a", "calls": ["__strcpy_chk"]}], [])]}
        assert _cfg(tmp_path, data).api_calls()["sinks"] == []
        data["analysis"] = {"report_fortified": True}
        hits = _cfg(tmp_path, data).api_calls()["sinks"]
        assert hits[0]["api"] == "strcpy" and hits[0]["fortified"] is True


class TestPaths:
    def test_paths_and_avoid(self):
        viz = ControlFlowGraph(str(ROOT / "templates/control-flow/parse_packet_overflow.toml"), "unused")
        viz.load()
        result = viz.find_paths("parse_packet", "b0", "0x401038")
        assert result["paths"] == [["b0", "b1", "b2", "b3"]] and result["kind"].startswith("control-flow")
        assert viz.find_paths("parse_packet", "b0", "b3", avoid=["parse_packet::b1"])["paths"] == []
        with pytest.raises(ControlFlowError, match="no block"):
            viz.find_paths("parse_packet", "b0", "b99")

    def test_bounded_on_exponentially_many_paths(self, tmp_path):
        # 40 diamonds in a row: 2**40 paths from the first block to the last
        blocks, edges = ["s0"], []
        for i in range(40):
            blocks += [f"l{i}", f"r{i}", f"s{i + 1}"]
            edges += [
                (f"s{i}", f"l{i}", "true"),
                (f"s{i}", f"r{i}", "false"),
                (f"l{i}", f"s{i + 1}", "jump"),
                (f"r{i}", f"s{i + 1}", "fall"),
            ]
        viz = _one(tmp_path, blocks, edges)
        started = time.monotonic()
        result = viz.find_paths("f", "s0", "s40", max_paths=5)
        assert len(result["paths"]) == 5 and time.monotonic() - started < 10
        short = viz.find_paths("f", "s0", "s40", max_length=20)
        assert short["paths"] == [] and short["truncated"] is True  # every path has 81 blocks

    def test_function_paths_and_exposure(self):
        viz = ControlFlowGraph(str(ROOT / "templates/control-flow/service_call_graph.toml"), "unused")
        viz.load()
        result = viz.find_function_paths("main", "system")
        assert result["paths"] == [["main", "listen_loop", "handle_request", "apply_setting", "run_hook", "system"]]
        exposure = viz.exposure()
        assert "handle_request" in exposure["reach_both"] and "run_hook" not in exposure["reach_source"]
        assert viz.call_graph_stats()["recursive"] == ["parse_json"]


class TestStats:
    @pytest.mark.parametrize("template", TEMPLATES, ids=lambda p: p.stem)
    def test_stats_shape(self, template):
        viz = ControlFlowGraph(str(template), "unused")
        viz.load()
        stats = viz.get_stats()
        for key in (
            "total_functions",
            "total_blocks",
            "functions",
            "loops",
            "sinks",
            "sources",
            "exposure",
            "paths",
            "call_graph",
        ):
            assert key in stats
        assert stats["paths"]["kind"] == "control-flow reachability (not data flow)"
        assert stats["catalog_version"]

    def test_unpacker_stub(self):
        viz = ControlFlowGraph(str(ROOT / "templates/control-flow/malware_unpacker_stub.toml"), "unused")
        viz.load()
        stats = viz.get_stats()
        start = stats["functions"]["start"]
        assert start["loops"] == 1 and start["indirect_jumps"] == ["oep"]
        assert {h["api"] for h in stats["sinks"]} == {"VirtualAlloc", "VirtualProtect"}
        assert all("T1055" in h["attack"] for h in stats["sinks"])


# ---------------------------------------------------------------- rendering


@requires_dot
class TestRender:
    @pytest.mark.parametrize("template", TEMPLATES, ids=lambda p: p.stem)
    @pytest.mark.parametrize("view", ["function", "callgraph"])
    def test_every_template_both_views(self, tmp_path, template, view):
        ControlFlowGraph(str(template), str(tmp_path / "out"), format="svg", view=view).build()
        assert (tmp_path / "out.svg").stat().st_size > 1000

    @pytest.mark.parametrize("style", ["cf_default", "cf_dark", "cf_print", "cf_minimal", "cf_ida"])
    @pytest.mark.parametrize("fmt", ["png", "pdf", "dot"])
    def test_styles_and_formats(self, tmp_path, style, fmt):
        template = ROOT / "templates/control-flow/switch_dispatch.toml"
        ControlFlowGraph(str(template), str(tmp_path / "out"), format=fmt, styleid=style).build()
        assert (tmp_path / f"out.{fmt}").stat().st_size > 500

    def test_instructions_are_escaped(self, tmp_path):
        viz = _one(tmp_path, [{"id": "a", "instructions": ['cmp byte [rax], "<&>"', "jmp <label>"]}], [], format="svg")
        viz.build()
        svg = (tmp_path / "out.svg").read_text(encoding="utf-8")
        assert "&lt;&amp;&gt;" in svg and "<label>" not in svg

    def test_code_levels(self, tmp_path):
        lines = [f"insn {i}" for i in range(12)]
        viz = _one(tmp_path, [{"id": "a", "instructions": lines}], [])
        block = viz.functions["f"].blocks["a"]
        assert viz.code_lines(block, "full", 8, 48) == [*lines[:7], "… +5 more"]
        assert viz.code_lines(block, "short", 8, 48) == ["insn 0", "…", "insn 11"]
        assert viz.code_lines(block, "none", 8, 48) == []
        assert viz.code_lines(block, "full", 20, 5) == [line[:4] + "…" for line in lines]
        func = viz.functions["f"]
        assert (
            viz.code_level(func, 40) == "full"
            and viz.code_level(func, 41) == "short"
            and viz.code_level(func, 151) == "none"
        )

    def test_focus(self, tmp_path):
        template = str(ROOT / "templates/control-flow/parse_packet_overflow.toml")
        sinks = ControlFlowGraph(template, str(tmp_path / "s"), format="svg", focus="sinks")
        sinks.load()
        func = sinks.functions["parse_packet"]
        assert sinks.shown_blocks(func) == ["b0", "b1", "b2", "b3"]
        sinks.build()
        assert "4 of 7 blocks" in (tmp_path / "s.svg").read_text(encoding="utf-8")
        near = ControlFlowGraph(template, str(tmp_path / "n"), focus="0x40102c", radius=1)
        near.load()
        assert near.shown_blocks(near.functions["parse_packet"]) == ["b1", "b2", "b3", "b5"]  # b2 and its neighbours

    def test_call_graph_groups(self, tmp_path):
        template = str(ROOT / "templates/control-flow/service_call_graph.toml")
        ControlFlowGraph(template, str(tmp_path / "g"), format="dot", view="callgraph", group_by="library").build()
        dot = (tmp_path / "g.dot").read_text(encoding="utf-8")
        assert "subgraph cluster_" in dot and 'label="libc.so.6"' in dot

    def test_external_function_cannot_be_drawn(self, tmp_path):
        template = str(ROOT / "templates/control-flow/parse_packet_overflow.toml")
        with pytest.raises(ControlFlowError, match="no blocks to draw"):
            ControlFlowGraph(template, str(tmp_path / "x"), function="memcpy").build()

    def test_builder(self, tmp_path):
        builder = ControlFlowBuilder("built", entry="f")
        builder.add_function("f", address=0x10)
        builder.add_block("f", "b0", address=0x10, instructions=["cmp rsi, 8", "jb 0x40"])
        builder.add_block("f", "b1", calls=["strcpy"], instructions=["call strcpy"])
        builder.add_edge("f", "b0", "b1", "false")
        builder.add_function("strcpy", external=True, library="libc.so.6")
        builder.add_call("main", "f")
        builder.set_analysis(sources=["get_input"])
        viz = builder.to_control_flow(str(tmp_path / "b"), format="svg")
        viz.build()
        assert viz.get_stats()["sinks"][0]["api"] == "strcpy" and (tmp_path / "b.svg").exists()
        with pytest.raises(ValueError, match="external"):
            builder.add_block("strcpy", "x")

    def test_cli(self, tmp_path, capsys):
        template = str(ROOT / "templates/control-flow/parse_packet_overflow.toml")
        assert (
            usecvis.main(["-i", template, "-o", str(tmp_path / "c"), "-m", "14", "-f", "svg", "--focus", "sinks"]) == 0
        )
        out = capsys.readouterr().out
        assert "Control flow graph generated" in out and "memcpy (Memory copy, CWE-120)" in out
        assert "not data flow" in out
        assert (
            usecvis.main(["-i", template, "-o", str(tmp_path / "g"), "-m", "14", "-v", "callgraph", "-f", "png"]) == 0
        )


def test_registry_row():
    info = registry.by_key("control_flow")
    assert info.mode == 14 and info.load() is ControlFlowGraph


# ----------------------------------------------------------------- importer


class TestRadare2:
    def _config(self):
        functions = [
            json.loads((FIXTURES / "demo_r2_handle.json").read_text()),
            json.loads((FIXTURES / "demo_r2_main.json").read_text()),
        ]
        listing = json.loads((FIXTURES / "demo_r2_functions.json").read_text())
        return from_radare2(functions, function_list=listing, binary="demo", arch="arm64")

    def test_recorded_export(self, tmp_path):
        config = self._config()
        handle = next(f for f in config["functions"] if f["id"] == "sym._handle")
        assert handle["name"] == "_handle" and len(handle["blocks"]) == 26
        types = {e["type"] for e in handle["edges"]}
        assert {"true", "false"} <= types
        calls = [c for b in handle["blocks"] for c in b.get("calls", [])]
        assert "sym.imp.recv" in calls and "sym.imp.__memcpy_chk" in calls
        imports = {f["id"] for f in config["functions"] if f.get("external")}
        assert {"sym.imp.recv", "sym.imp.__memcpy_chk"} <= imports

        viz = _cfg(tmp_path, config)
        assert viz.validate() == []
        found = viz.api_calls()
        assert [h["api"] for h in found["sources"]] == ["recv", "argv"]  # recv in _handle, then main's arguments
        assert [h["api"] for h in found["fortified"]] == ["memcpy"] and found["sinks"] == []
        assert viz.analyze_function("sym._handle")["loops"]  # the summing loop
        main_calls = [c for b in viz.functions["main"].blocks.values() for c in b.calls]
        assert "sym._handle" in main_calls

    def test_switch_tail_call_and_indirect(self):
        raw = {
            "name": "sym.dispatch",
            "offset": 0x1000,
            "blocks": [
                {
                    "offset": 0x1000,
                    "ops": [{"disasm": "jmp qword [rax*8]", "type": "ujmp"}],
                    "switch_op": {
                        "defval": 0x1040,
                        "cases": [{"value": 0, "jump": 0x1010}, {"value": 1, "jump": 0x1020}],
                    },
                },
                {"offset": 0x1010, "ops": [{"disasm": "call sym.imp.system", "type": "call"}], "jump": 0x1040},
                {"offset": 0x1020, "ops": [{"disasm": "jmp sym.other", "type": "jmp"}], "jump": 0x2000},
                {"offset": 0x1040, "ops": [{"disasm": "ret", "type": "ret"}]},
            ],
        }
        config = from_radare2(raw, function_list=[{"name": "sym.other", "offset": 0x2000}])
        func = config["functions"][0]
        edges = {(e["from"], e["to"], e["type"], e.get("label", "")) for e in func["edges"]}
        assert ("0x1000", "0x1010", "switch", "case 0") in edges and ("0x1000", "0x1040", "switch", "default") in edges
        assert ("0x1010", "0x1040", "fall", "") in edges
        blocks = {b["id"]: b for b in func["blocks"]}
        assert blocks["0x1000"]["indirect"] is True
        assert blocks["0x1020"]["tail_call"] == "sym.other"
        assert blocks["0x1010"]["calls"] == ["sym.imp.system"]

    @pytest.mark.parametrize("tool", ["r2", "rz"])
    def test_recipe_export_both_tools(self, tmp_path, tool):
        config = import_exports((FIXTURES / f"demo_{tool}_export.json").read_text(), binary="demo")
        main = "main" if tool == "r2" else "entry0"  # rizin names main entry0
        assert config["cfg"]["entry"] == main
        ids = [f["id"] for f in config["functions"]]
        assert ids == [main, "sym._handle", "sym.imp.__memcpy_chk", "sym.imp.__stack_chk_fail", "sym.imp.recv"]
        handle = next(f for f in config["functions"] if f["id"] == "sym._handle")
        assert len(handle["blocks"]) == 26 and len(handle["edges"]) == 31
        assert all(b["instructions"] for b in handle["blocks"])  # pdfj ops assigned to afbj blocks
        # the call graph's address alias (sym.func.100000410) is renamed to the function
        assert {"from": main, "to": "sym._handle"} in config["calls"]
        assert not any("sym.func." in c["from"] + c["to"] for c in config["calls"])

        viz = _cfg(tmp_path, config, format="svg", render_engine="svg")
        assert viz.validate() == []
        found = viz.api_calls()
        assert [h["api"] for h in found["sources"]] == (["argv", "recv"] if tool == "r2" else ["recv"]) and [
            h["api"] for h in found["fortified"]
        ] == ["memcpy"]
        viz.build()
        assert (tmp_path / "out.svg").exists()

    @pytest.mark.parametrize("name", ["switch_r2_agfj", "switch_r2_export", "switch_rz_export"])
    def test_switch_table(self, tmp_path, name):
        # radare2 agfj writes switchop / defval, afbj (both tools) switch_op / def_val
        config = import_exports((FIXTURES / f"{name}.json").read_text())
        dispatch = next(f for f in config["functions"] if f["id"] == "sym._dispatch")
        cases = sorted(e["label"] for e in dispatch["edges"] if e["type"] == "switch")
        assert cases == [f"case {i}" for i in range(6)]  # no default: the table's def_val 0 is not a block
        assert sum(1 for b in dispatch["blocks"] if b.get("indirect")) == 1
        puts = next(f for f in config["functions"] if f["id"] == "sym.imp.puts")
        assert puts == {"id": "sym.imp.puts", "name": "puts", "external": True}  # pdfj of an import: no blocks
        assert _cfg(tmp_path, config).validate() == []

    def test_refused_exports(self):
        with pytest.raises(ValueError, match="text graph"):
            parse_exports((FIXTURES / "switch_rz_agf.json").read_text())
        with pytest.raises(ValueError, match="not JSON"):
            parse_exports('[{"name": "main"}] garbage')
        with pytest.raises(ValueError, match="no function blocks"):
            parse_exports((FIXTURES / "demo_r2_functions.json").read_text())  # aflj alone

    def test_cli_import(self, tmp_path, capsys):
        export = str(FIXTURES / "demo_r2_export.json")
        assert usecvis.main(["-i", export, "-o", str(tmp_path / "demo"), "--import", "radare2"]) == 0
        assert "2 with blocks, 3 external; entry: main" in capsys.readouterr().out
        assert ControlFlowGraph(str(tmp_path / "demo.toml"), str(tmp_path / "out")).validate() == []
        out = tmp_path / "only.yml"
        argv = ["-i", export, "-o", str(out), "--import", "r2", "--function", "sym._handle"]
        assert usecvis.main(argv) == 0
        assert "sym._handle" in out.read_text() and "entry0" not in out.read_text()
        assert usecvis.main(["-i", export, "-o", str(tmp_path / "j"), "--import", "rizin", "--convert", "json"]) == 0
        assert json.loads((tmp_path / "j.json").read_text())["cfg"]["entry"] == "main"
        with pytest.raises(SystemExit):
            usecvis.main(["-i", export, "-o", str(tmp_path / "x"), "--import", "ghidra"])
        with pytest.raises(SystemExit):
            usecvis.main(["-i", str(FIXTURES / "switch_rz_agf.json"), "-o", str(tmp_path / "x"), "--import", "rizin"])

    def test_builder_extra_fields(self, tmp_path):
        data = (
            ControlFlowBuilder("b", entry="f")
            .add_function("f", size=12, signature="int f(void)", attrs={"owner": "net"})
            .add_block("f", "b0", address="0x10", size=12, attrs={"note": "x"}, instructions=["ret"])
            .set_analysis(report_fortified=True)
            .build()
        )
        func = data["functions"][0]
        assert func["size"] == 12 and func["signature"] == "int f(void)" and func["attrs"] == {"owner": "net"}
        assert func["blocks"][0]["size"] == 12 and data["analysis"] == {"report_fortified": True}
        assert _cfg(tmp_path, data).validate() == []

    def test_callgraph_changes_only_drift(self, tmp_path):
        from usecvislib.diffrender import render_diff

        old = json.loads(json.dumps(_load_template("service_call_graph.toml")))
        new = json.loads(json.dumps(old))
        hook = next(f for f in new["functions"] if f["id"] == "run_hook")
        hook["blocks"][0]["instructions"] = [*hook["blocks"][0].get("instructions", []), "nop"]
        (tmp_path / "a.json").write_text(json.dumps(old))
        (tmp_path / "b.json").write_text(json.dumps(new))
        counts = {}
        for shown in (True, False):
            out = tmp_path / f"o{shown}"
            render_diff(
                str(tmp_path / "a.json"),
                str(tmp_path / "b.json"),
                visualization_type="control_flow",
                output=str(out),
                format="svg",
                render_engine="svg",
                show_unchanged=shown,
                module_options={"view": "callgraph"},
            )
            counts[shown] = (tmp_path / f"o{shown}.svg").read_text().count('class="usv-node')
        assert counts[False] == 3 < counts[True]  # run_hook, its caller and its callee

    def test_c_runtime_left_out(self):
        def fn(name, offset):
            return {"name": name, "offset": offset, "blocks": [{"offset": offset, "ops": [{"disasm": "ret"}]}]}

        raw = [fn("sym._init", 0x1000), fn("entry0", 0x1010), fn("sym.frame_dummy", 0x1020), fn("main", 0x1030)]
        ids = [f["id"] for f in from_radare2(raw)["functions"]]
        assert ids == ["main"]  # with a main, entry0 is _start
        ids = [f["id"] for f in from_radare2(raw[:3])["functions"]]
        assert ids == ["entry0"]  # without one, entry0 is rizin's name for a Mach-O main
        assert len(from_radare2(raw, runtime=True)["functions"]) == 4
        assert [f["id"] for f in from_radare2(raw, only=["_init"])["functions"]] == ["sym._init"]

    def test_elf_runtime_and_plt_stubs(self, tmp_path, capsys):
        # radare2 5.9.6 on demo.c built by gcc (ELF x86_64): entry0 (_start), entry.init0 / entry.fini0,
        # sym._init / _fini, (de)register_tm_clones and a .plt.got stub (fcn.00001060) are runtime
        export = (FIXTURES / "demo_elf_r2_export.json").read_text()
        config = import_exports(export)
        assert [f["id"] for f in config["functions"] if not f.get("external")] == ["sym.handle", "main"]
        assert _cfg(tmp_path, config).validate() == []
        everything = import_exports(export, runtime=True)
        assert len([f for f in everything["functions"] if not f.get("external")]) == 10
        out = tmp_path / "rt.json"
        assert usecvis.main(["-i", str(FIXTURES / "demo_elf_r2_export.json"), "-o", str(out), "--import", "r2"]) == 0
        assert (
            usecvis.main(
                ["-i", str(FIXTURES / "demo_elf_r2_export.json"), "-o", str(out), "--import", "r2", "--keep-runtime"]
            )
            == 0
        )
        assert "10 with blocks" in capsys.readouterr().out.splitlines()[-2]

    def test_concatenated_documents_and_duplicates(self):
        handle = (FIXTURES / "demo_r2_handle.json").read_text()
        parsed = parse_exports(handle + "\n" + handle + (FIXTURES / "demo_r2_functions.json").read_text())
        assert len(parsed["functions"]) == 2 and parsed["function_list"]
        config = from_radare2(**parsed)
        assert [f["id"] for f in config["functions"] if not f.get("external")] == ["sym._handle"]


def test_ghidra_recorded_export(tmp_path):
    # scripts/ghidra/ExportControlFlow.py run headless (Ghidra 11.4.2) on the demo binary
    viz = ControlFlowGraph(str(FIXTURES / "demo_ghidra.json"), str(tmp_path / "out"), format="svg", render_engine="svg")
    assert viz.validate() == []
    viz.load()
    assert viz.entry_function == "entry"  # Ghidra's name for a Mach-O main
    handle = viz.analyze_function("_handle")
    assert handle["complexity"] == 8 and len(handle["loops"]) == 1  # as the radare2 export
    found = viz.api_calls()
    assert [h["api"] for h in found["sources"]] == ["recv"] and [h["api"] for h in found["fortified"]] == ["memcpy"]
    assert viz.functions["_recv"].library == "/usr/lib/libSystem.B.dylib"
    viz.build()
    assert (tmp_path / "out.svg").exists()


def test_ghidra_gcc_switch_export(tmp_path):
    # ExportControlFlow.py (Ghidra 11.4.2 with its native decompiler, Linux x86_64) on switch.c built
    # by gcc -O2: Ghidra splits dispatch into dispatch.cold, an epilogue and a case; the script
    # exports them as blocks of dispatch, leaves the PLT stubs out and names the imports
    viz = ControlFlowGraph(str(FIXTURES / "switch_elf_ghidra.json"), str(tmp_path / "out"))
    assert viz.validate() == []
    viz.load()
    ids = set(viz.functions)
    assert "dispatch" in ids and not ids & {"dispatch.cold", "caseD_0", "FUN_0010119f"}
    assert not any(i.startswith("FUN_") for i in ids)  # PLT stubs
    assert ids == {"main", "dispatch", "puts"}  # no C runtime start-up code (_init, _start, ...)
    assert viz.functions["puts"].external
    dispatch = viz.functions["dispatch"]
    cases = sorted(e.label for e in dispatch.edges if e.type == "switch")
    assert cases == [f"case {i}" for i in range(6)]
    assert any(b.indirect for b in dispatch.blocks.values())
    main = viz.functions["main"]
    assert [b.tail_call for b in main.blocks.values()] == ["dispatch"]  # gcc's jmp dispatch
    assert viz.analyze_function("dispatch")["unreachable"] == []


# --------------------------------------------------------------- SVG engine


class TestCallGraphCollapse:
    TEMPLATE = str(ROOT / "templates/control-flow/service_call_graph.toml")

    def _layout(self, **options):
        viz = ControlFlowGraph(self.TEMPLATE, "unused", view="callgraph", **options)
        viz.load()
        return viz.callgraph_layout()

    def test_layout(self):
        assert self._layout()["collapsed"] == []
        layout = self._layout(collapse="all")
        assert layout["collapsed"] == ["libc.so.6"] and len(layout["owner"]) == 8
        # parse_json calls malloc and memcpy: one drawn edge to the group, two calls behind it
        edge = layout["edges"][("parse_json", "__group_libc.so.6")]
        assert edge["count"] == 2 and len(edge["calls"]) == 2
        assert self._layout(collapse="libc.so.6")["collapsed"] == ["libc.so.6"]
        assert self._layout(collapse="auto", max_nodes=100)["collapsed"] == []  # under the target
        assert self._layout(collapse="auto", max_nodes=5)["collapsed"] == ["libc.so.6"]

    @pytest.mark.parametrize("engine", ["svg", pytest.param("graphviz", marks=needs_dot)])
    def test_both_engines(self, tmp_path, engine):
        viz = ControlFlowGraph(
            self.TEMPLATE, str(tmp_path / "o"), format="svg", view="callgraph", render_engine=engine, collapse="all"
        )
        viz.build()
        svg = (tmp_path / "o.svg").read_text(encoding="utf-8")
        assert "8 imports" in svg and "collapsed" in svg

    def test_model_lists_members(self):
        viz = ControlFlowGraph(
            self.TEMPLATE, "unused", format="svg", view="callgraph", render_engine="svg", collapse="all"
        )
        viz.load()
        node = viz.interactive_model()["nodes"]["__group_libc_so_6"]
        assert node["kind"] == "group" and "memcpy" in node["lists"][0]["items"]

    def test_bad_max_nodes(self):
        with pytest.raises(ControlFlowError):
            ControlFlowGraph(self.TEMPLATE, "unused", max_nodes=0)


class TestSvgEngine:
    @pytest.mark.parametrize("template", TEMPLATES, ids=lambda p: p.stem)
    @pytest.mark.parametrize("view", ["function", "callgraph"])
    def test_every_template_both_views(self, tmp_path, template, view):
        viz = ControlFlowGraph(str(template), str(tmp_path / "o"), format="svg", view=view, render_engine="svg")
        viz.build()
        svg = (tmp_path / "o.svg").read_text(encoding="utf-8")
        assert 'data-usv-module="controlflow"' in svg and "usv-node" in svg

    @pytest.mark.parametrize("style", ["sv_default", "sv_dark", "sv_print", "sv_corporate", "sv_minimal"])
    def test_presets(self, tmp_path, style):
        template = str(ROOT / "templates/control-flow/switch_dispatch.toml")
        ControlFlowGraph(template, str(tmp_path / "o"), format="svg", styleid=style, render_engine="svg").build()
        assert f'data-usv-theme="{style}"' in (tmp_path / "o.svg").read_text(encoding="utf-8")

    def test_code_rows_are_monospace_and_keep_spaces(self, tmp_path):
        viz = _one(
            tmp_path,
            [{"id": "a", "address": "0x10", "instructions": ["mov  eax,  1", "  ret"]}],
            [],
            format="svg",
            render_engine="svg",
        )
        viz.build()
        svg = (tmp_path / "out.svg").read_text(encoding="utf-8")
        assert 'xml:space="preserve"' in svg and "white-space: pre" in svg and "DejaVu Sans Mono" in svg
        assert ">mov  eax,  1</text>" in svg and ">  ret</text>" in svg

    def test_measure_mono_counts_spaces(self):
        from usecvislib.svgengine import metrics
        from usecvislib.svgengine.scene import TextRow

        assert metrics.measure_mono("  ab  ", 10) == 6 * 10 * metrics.MONO_ADVANCE
        width, height = metrics.measure_rows(
            [TextRow("x" * 20, 10, mono=True), TextRow("y", 12, bold=True)], "Helvetica"
        )
        assert width == 20 * 10 * metrics.MONO_ADVANCE and height == pytest.approx((10 + 12) * metrics.LINE_HEIGHT)

    def test_drift_legend_and_title(self, tmp_path):
        viz = ControlFlowGraph(
            str(ROOT / "templates/control-flow/parse_packet_overflow.toml"), str(tmp_path / "o"), render_engine="svg"
        )
        viz.load()
        from usecvislib.svgengine import render_svg_text

        svg = render_svg_text(viz)
        assert "parse_packet @ 0x401000" in svg and "taken (T)" in svg and "calls a sink" in svg


class TestInteractiveModel:
    def _model(self, template, **kwargs):
        viz = ControlFlowGraph(str(ROOT / "templates/control-flow" / template), "unused", render_engine="svg", **kwargs)
        viz.load()
        return viz.interactive_model(details=kwargs.pop("details", "full"))

    def test_function_view(self):
        model = self._model("parse_packet_overflow.toml")
        node = model["nodes"]["parse_packet__b3"]
        assert node["label"] == "0x401038" and node["facets"]["calls"] == "sink"
        fields = {f["label"]: f["value"] for f in node["fields"]}
        assert fields["Function"] == "parse_packet" and fields["Address"] == "0x401038"
        lists = {li["label"]: li["items"] for li in node["lists"]}
        assert lists["Sinks"] == ["memcpy (Memory copy, CWE-120)"] and "call memcpy" in lists["Instructions"]
        assert "CWE-120" in node["tags"]
        views = model["views"]
        assert views["sinks"] == {"memcpy": ["parse_packet__b3"]}
        assert views["paths"][0]["paths"] == [
            ["parse_packet__b0", "parse_packet__b1", "parse_packet__b2", "parse_packet__b3"]
        ]
        assert views["path_search"] is True and views["entries"] == ["parse_packet__b0"]

    def test_minimal_drops_code(self):
        viz = ControlFlowGraph(
            str(ROOT / "templates/control-flow/parse_packet_overflow.toml"), "unused", render_engine="svg"
        )
        viz.load()
        node = viz.interactive_model(details="minimal")["nodes"]["parse_packet__b3"]
        assert set(node) == {"label", "kind", "facets"}

    def test_loops_and_unreachable(self, tmp_path):
        viz = _one(
            tmp_path,
            ["a", "b", "c", "island"],
            [("a", "b", "fall"), ("b", "b", "true"), ("b", "c", "false")],
            render_engine="svg",
        )
        model = viz.interactive_model()
        assert list(model["views"]["loops"].values()) == [["f__b"]]
        assert model["views"]["unreachable"] == {"unreachable from the entry": ["f__island"]}
        assert model["nodes"]["f__b"]["facets"]["loop"] == "in a loop"

    def test_call_graph(self):
        model = self._model("service_call_graph.toml", view="callgraph")
        views = model["views"]
        assert {"id": "listen_loop", "score": 2.0} in views["complexity"]
        assert "handle_request" in views["exposure"]["reach an input and a sink"]
        assert views["paths"] and all(p["source"] == "main" for p in views["paths"])
        assert model["nodes"]["system"]["facets"]["role"] == "external"

    def test_report_findings(self):
        from usecvislib.svgengine import report

        sections = {s["title"]: s for s in report.findings(self._model("malware_unpacker_stub.toml"))}
        assert [r["cells"][1] for r in sections["Sink calls"]["rows"]] == [
            "VirtualAlloc (Memory / code injection, T1055)",
            "VirtualProtect (Memory / code injection, T1055)",
        ]
        assert "not data flow" in sections["Sink calls"]["note"]
        assert "Loops" in sections and "Indirect jumps" in sections
        cg = {s["title"] for s in report.findings(self._model("service_call_graph.toml", view="callgraph"))}
        assert cg == {"Functions by complexity", "Functions that reach an input and a sink"}

    def test_html_page(self, tmp_path):
        template = str(ROOT / "templates/control-flow/parse_packet_overflow.toml")
        ControlFlowGraph(template, str(tmp_path / "p"), format="html", render_engine="svg").build()
        page = (tmp_path / "p.html").read_text(encoding="utf-8")
        assert page.startswith("<!DOCTYPE html>") and '"module":"controlflow"' in page


class TestDrift:
    V1 = str(ROOT / "templates/control-flow/auth_check_v1.toml")
    V2 = str(ROOT / "templates/control-flow/auth_check_v2.toml")

    def test_marks(self):
        from usecvislib.diffrender import interactive_drift

        drift = interactive_drift(self.V1, self.V2, "control_flow")["model"]["views"]["drift"]
        assert drift["modified"] == ["check_login__length", "check_login__grant"]
        assert "check_login__compare" in drift["added"]
        assert drift["removed"] == ["check_login__length>check_login__grant#0"]

    @pytest.mark.parametrize("engine", ["graphviz", "svg"])
    @pytest.mark.parametrize("view", ["function", "callgraph"])
    def test_both_engines_and_views(self, tmp_path, engine, view):
        if engine == "graphviz" and shutil.which("dot") is None:
            pytest.skip("Graphviz 'dot' binary required")
        from usecvislib.diffrender import render_diff

        result = render_diff(
            self.V1,
            self.V2,
            "control_flow",
            str(tmp_path / "d"),
            format="svg",
            render_engine=engine,
            module_options={"view": view},
        )
        assert result.summary["total"] > 0 and (tmp_path / "d.svg").stat().st_size > 1000

    def test_changes_only(self, tmp_path):
        from usecvislib.diffrender import interactive_drift

        model = interactive_drift(self.V1, self.V2, "control_flow", show_unchanged=False)["model"]
        assert set(model["nodes"]) == {
            "check_login__lookup", "check_login__length", "check_login__compare", "check_login__grant", "check_login__deny"
        }  # fmt: skip

    def test_identical_builds(self, tmp_path):
        from usecvislib.diffrender import interactive_drift

        assert interactive_drift(self.V1, self.V1, "control_flow")["summary"]["total"] == 0

    @requires_dot
    def test_cli(self, tmp_path, capsys):
        args = ["-i", self.V2, "--diff", self.V1, "-o", str(tmp_path / "c"), "-m", "14", "-f", "png"]
        assert usecvis.main(args) == 0
        assert "Drift generated" in capsys.readouterr().out


def test_engagement_links_by_cwe(tmp_path):
    from usecvislib.engagement import Engagement

    shutil.copy(ROOT / "templates/control-flow/parse_packet_overflow.toml", tmp_path / "cfg.toml")
    (tmp_path / "vt.toml").write_text(
        '[vulntree]\nname = "deps"\n[dependencies."libpkt"]\nname = "libpkt"\nversion = "1.4"\n'
        '[[dependencies."libpkt".vulnerabilities]]\nid = "CVE-2026-0001"\nseverity = "high"\ncwe = "CWE-120"\n',
        encoding="utf-8",
    )
    manifest = {
        "engagement": {"name": "pkt"},
        "pictures": [
            {"id": "code", "module": "control_flow", "config": "cfg.toml"},
            {"id": "deps", "module": "vuln_tree", "config": "vt.toml"},
        ],
    }
    (tmp_path / "e.json").write_text(json.dumps(manifest), encoding="utf-8")
    links = Engagement(tmp_path / "e.json").build()["links"]
    assert any(link["kind"] == "cwe" and link["value"] == "CWE-120" for link in links)
