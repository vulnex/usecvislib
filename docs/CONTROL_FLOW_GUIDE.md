# Control Flow Graph Guide

Practical guide to drawing and analyzing control flow graphs (functions, basic blocks and the calls between them) with USecVisLib's Control Flow Graph module.

---

## Table of Contents

- [What is the Control Flow Graph module?](#what-is-the-control-flow-graph-module)
- [Quick Start](#quick-start)
- [Configuration Reference](#configuration-reference)
- [Views](#views)
- [Large Functions and Programs](#large-functions-and-programs)
- [Analysis](#analysis)
- [Sinks, Sources and the API Catalog](#sinks-sources-and-the-api-catalog)
- [Paths: Control-Flow Reachability, Not Taint](#paths-control-flow-reachability-not-taint)
- [Render Engines and Style Presets](#render-engines-and-style-presets)
- [Interactive Pages and Drift](#interactive-pages-and-drift)
- [Importers: radare2, rizin and Ghidra](#importers-radare2-rizin-and-ghidra)
- [Python API](#python-api)
- [API Endpoints](#api-endpoints)
- [Security Notes](#security-notes)
- [Troubleshooting](#troubleshooting)
- [Example Templates](#example-templates)

---

## What is the Control Flow Graph module?

Security work on binaries and code keeps meeting the same picture: the control flow of a function, and the calls between functions. USecVisLib already shows a binary's bytes (Binary Visualization), its sections and entropy (Section Map) and its dependencies (Vulnerability Tree); the Control Flow Graph module shows how its code runs.

It is **CLI mode 14** (registry key `control_flow`, class `ControlFlowGraph` in `usecvislib/controlflow.py`). It **draws and analyzes a control flow graph it is given**: it does not disassemble, lift or decompile anything. You write the graph yourself, or import it from a reverse-engineering tool's export (radare2, rizin, Ghidra).

Use it to answer questions such as:

| Question | What to use |
|---|---|
| How does this function decide? Where are the branches and loops? | Function view, loop marks and the **Loops** overlay |
| How complex is it to review, test or fuzz? | Cyclomatic complexity, block / edge / loop counts |
| Can the function reach `memcpy` from its entry without passing the length check? | Block paths with `avoid` |
| Which blocks call dangerous APIs (`strcpy`, `system`, `VirtualAlloc`)? | Sink marks with CWE / ATT&CK ids |
| Which functions read input and, somewhere below them, make a dangerous call? | Call graph, `exposure` |
| What changed between two builds (patch diffing)? | Drift picture (`--diff`) |

Who it is for: reverse engineers and malware analysts documenting a sample, vulnerability researchers and code reviewers walking a parser, and teams writing a report who need a clean, shareable picture of a function instead of a disassembler screenshot.

Out of scope: disassembly, lifting, and data-flow or taint analysis. Paths the module finds are **control-flow reachability**: they say the code can get from one block to another, not that data flows between them or that a bug is exploitable.

---

## Quick Start

### CLI

```bash
# A function's basic blocks (the default view), drawn by Graphviz
usecvis -m 14 -i templates/control-flow/parse_packet_overflow.toml -o parse_packet

# The disassembler-style preset
usecvis -m 14 -i templates/control-flow/switch_dispatch.toml -o dispatch -s cf_ida

# The call graph, imports grouped by library
usecvis -m 14 -i templates/control-flow/service_call_graph.toml -o calls -v callgraph --group-by library

# Another function of the file, first and last instruction per block
usecvis -m 14 -i program.toml -o handler -v function --function handle_request --code short

# An interactive offline page (SVG engine)
usecvis -m 14 -i templates/control-flow/parse_packet_overflow.toml -o parse_packet -f html --render-engine svg

# What changed between two builds
usecvis -m 14 -i templates/control-flow/auth_check_v2.toml --diff templates/control-flow/auth_check_v1.toml -o patch

# A radare2 / rizin export turned into a config, then drawn
r2 -q -c 'aaa; aflj; afbj @@F; pdfj @@F; agCj' ./binary > export.json
usecvis -i export.json -o binary_cfg --import radare2
usecvis -m 14 -i binary_cfg.toml -o main_cfg -f svg
```

The CLI prints the statistics after drawing: functions and blocks, the drawn function's complexity, loops and unreachable blocks, up to 10 sink calls with their CWE / ATT&CK ids, the functions that reach an input and a sink, and the validation warnings.

### Python API

```python
from usecvislib import ControlFlowGraph

cfg = ControlFlowGraph("parse_packet_overflow.toml", "parse_packet", format="svg")
cfg.build()

stats = cfg.get_stats()
stats["functions"]["parse_packet"]["complexity"]   # 3
stats["sinks"]                                     # memcpy (CWE-120), fprintf (CWE-134)

cfg.find_paths("parse_packet", "b0", "b3")                  # one path, through b1
cfg.find_paths("parse_packet", "b0", "b3", avoid=["b1"])   # none: b1 is on every path
```

### REST API

```bash
# Visualize (function view)
curl -X POST -H "X-API-Key: $KEY" \
  -F "file=@parse_packet_overflow.toml" \
  "http://localhost:8003/visualize/control-flow?format=png&style=cf_default&view=function" -o cfg.png

# Analyze (statistics JSON)
curl -X POST -H "X-API-Key: $KEY" -F "file=@parse_packet_overflow.toml" \
  http://localhost:8003/analyze/control-flow

# Paths between two blocks, avoiding one
curl -X POST -H "X-API-Key: $KEY" -F "file=@parse_packet_overflow.toml" \
  "http://localhost:8003/control-flow/paths?function=parse_packet&source=b0&target=b3&avoid=b1"

# Import a radare2 / rizin export (returns the config as text)
curl -X POST -H "X-API-Key: $KEY" -F "file=@export.json" \
  "http://localhost:8003/control-flow/import?tool=radare2&format=toml"
```

See [API Endpoints](#api-endpoints) for every route and parameter.

### Web UI

The **Control Flow** tab (🔀) loads a config, draws either view with either engine, lists the statistics, and runs a path search on the server. **Tools > File Compare** draws the drift between two builds. See [Control Flow Panel](UI_GUIDE.md#control-flow-panel) in the UI guide.

---

## Configuration Reference

TOML, JSON or YAML. The top-level table is `[cfg]`; functions are a list `[[functions]]` (or a table keyed by function id), each with its `[[functions.blocks]]` and `[[functions.edges]]`.

### Minimal example

```toml
[cfg]
name = "parse_packet (libnet 2.3)"
binary = "libnet.so.2.3"
arch = "x86_64"
entry = "parse_packet"            # function shown first

[[functions]]
id = "parse_packet"
address = "0x401000"
tags = { cwe = ["CWE-120"] }      # your own; sink calls add theirs

  [[functions.blocks]]
  id = "b0"                       # default: the address
  address = "0x401000"
  instructions = ["push rbp", "mov rbp, rsp", "cmp dword [rdi+4], 0x40", "ja 0x401040"]

  [[functions.blocks]]
  id = "b1"
  address = "0x401018"
  calls = ["memcpy"]              # call sites in the block, in order
  instructions = ["lea rsi, [rdi+8]", "mov edx, [rdi+4]", "call memcpy"]

  [[functions.blocks]]
  id = "b2"
  address = "0x401040"
  instructions = ["mov eax, -1", "ret"]

  [[functions.edges]]
  from = "b0"
  to = "b2"
  type = "true"
  [[functions.edges]]
  from = "b0"
  to = "b1"
  type = "false"

[[functions]]
id = "memcpy"
external = true                   # an import: a call-graph node, no blocks
library = "libc.so.6"

[[calls]]                         # optional: calls no block names
from = "main"
to = "parse_packet"

[analysis]
sinks = ["custom_copy"]           # added to the catalog's sinks
sources = ["recv_frame"]          # added to the catalog's sources
ignore = ["memset"]               # catalog entries not to report
report_fortified = false          # report __*_chk calls as sinks too (default false)
```

### `[cfg]` header

| Field | Description |
|---|---|
| `name` | Title of the picture (default "Control Flow Graph") |
| `binary`, `arch` | Shown in the statistics |
| `entry` | The function drawn by default and the start of the call-graph paths. Default: the first declared non-external function. An `entry` that is not a function is an error |

Template metadata (`description`, `author`, `version`, `date`, ...) also goes under `[cfg]`, the module's metadata root key.

### Function fields

| Field | Description |
|---|---|
| `id` | Required, unique. Function ids are global |
| `name` | Display name (default: the id) |
| `address`, `size`, `signature` | Shown in the details |
| `external` | `true` for an import: a call-graph node without blocks (blocks given anyway are ignored, with a warning) |
| `library` | An external function's library (the default call-graph grouping) |
| `section` | Shown only (e.g. `.text`, `.upx1`) |
| `tags` | `cwe` and `attack` lists, for engagement links and the details |
| `attrs` | Your own fields, shown in the interactive details |
| `blocks`, `edges` | The function's basic blocks and the edges between them |

### Block fields

| Field | Description |
|---|---|
| `id` | Unique within the function. Default: the address |
| `address` | Hex string (`"0x401000"`) or integer |
| `size` | Bytes |
| `instructions` | Display text, never parsed |
| `calls` | The functions the block calls, in order. A callee that is not declared becomes an implicit external function (with a warning) |
| `kind` | `entry`, `exit` or `normal`; inferred when left out: the entry is the block declared `entry`, else the block at the function's address, else the first block; blocks with no successors (and no tail call) are exits |
| `indirect` | `true`: the block ends in a computed jump whose targets are unknown (the CFG may be incomplete there) |
| `tail_call` | The function the block ends by jumping to |
| `section`, `attrs` | Shown only (`section` defaults to the function's) |

### Edge fields

| Field | Description |
|---|---|
| `from`, `to` | Blocks of the **same** function, by id or by address |
| `type` | `true` / `false` (a conditional branch: taken / not taken), `jump` (unconditional, the default), `fall` (fall-through), `switch` (a case of a jump table), `exception` (to a handler or landing pad). An unknown type is a warning and drawn as `jump` |
| `label` | E.g. `case 3` on a switch edge |

There are no `call` or `return` edges: such an edge is refused with a hint. Calls are a block's `calls` or `tail_call`, or a top-level `[[calls]]` entry (`from`, `to`) for calls no block names; an undeclared caller in `[[calls]]` is added as a function (warning).

### Ids and addresses

- **Global ids.** Block ids are unique within their function. Wherever a block needs a global id (the SVG, the interactive model, drift, paths) it is `<function>::<block>`, e.g. `parse_packet::b3`, sanitized like every drawn id.
- **Addresses** may be hex strings or integers in the file; the module keeps them as lower-case hex strings (`0x401000`) everywhere, including the interactive page (JavaScript numbers lose precision above 2^53).
- Path search, `focus` and edge ends accept a block by id, by global id or by address.

### Validation

`validate()` (and `/validate/control-flow`) reports: functions without an id, duplicate function or block ids, blocks without an id or address, edges to unknown blocks (edges join blocks of the same function), `call` / `return` edges, unknown edge types and block kinds, an unknown `cfg.entry`, `[[calls]]` without `from` / `to`, "No functions with blocks defined", functions without blocks, and as warnings implicit externals and blocks unreachable from the entry. Graphs above 10,000 nodes or 50,000 edges are refused, as for every module.

---

## Views

Choose with `-v` (CLI), `view=` (library and API) or the **View** select (web UI).

| View | Shows |
|---|---|
| `function` (default) | One function's blocks and edges, top to bottom. `function=` / `--function` picks it (default `cfg.entry`, else the first declared non-external function). Each block shows its address (and id), notes, then its instructions in a monospace font |
| `callgraph` | Functions as nodes (complexity, block and loop counts on internal ones; imports smaller), calls as edges, merged per caller / callee pair with a count (`x3`) |

### What the function view draws

- **Edges** by type: true green, false red, jump and fall-through neutral, switch edges with their case label, exception edges dotted. True / false edges also carry `T` / `F` labels, so color is never the only cue. **Loop back edges are dashed.**
- **Block notes** under the header: `loop header (depth N)`, `sink: memcpy`, `source: recv`, the other calls (`calls a, b, c +N more`, at most 3 names, import prefixes stripped), `indirect jump`, `tail call -> fn`, `unreachable`, and `-> N hidden` when a focus cut edges.
- **Borders and fills:** the entry and exit blocks have their own border; blocks that call a sink or a source are filled in the preset's sink / source colors; unreachable blocks are dashed and faded.

### What the call graph draws

Internal functions show `N blocks, M=<complexity>, N loops`. Functions that call a sink get the sink border, those that call a source the source border, the entry function the entry border; external functions matching the catalog are filled as sinks or sources. External functions are grouped by library by default; `group_by` picks another grouping (below).

---

## Large Functions and Programs

Real functions run to hundreds of blocks and programs to thousands of functions. These options keep the picture readable.

### Code detail (`code`, `--code`)

| Level | Shows per block |
|---|---|
| `auto` (default) | `full` up to 40 drawn blocks, `short` up to 150, `none` above |
| `full` | Up to `max_lines` instructions (preset default 8; `cf_ida` 12), then `… +N more` |
| `short` | The first and the last instruction |
| `none` | The header (address and id) and the notes only |

Lines longer than `max_chars` (default 48; `cf_ida` 56) are cut with `…`. Past about 40 blocks with full code a function no longer fits a raster image (PNG height is capped at 32,767 px and the picture is scaled down), which is why `auto` steps down: use SVG (zoomable) for large functions, PNG for focused views.

### Focus (`focus`, `--focus`, `radius`, `--radius`)

The function view can draw only part of the function:

| `focus` | Draws |
|---|---|
| `all` (default) | Every block |
| `sinks` | The blocks on the shortest path from the entry to each of the function's sink calls (every block when it has none) |
| a block id or address | The blocks within `radius` edges of it, in either direction (`radius` default 2; the API takes 0 to 20) |

The title says what is drawn (`135 of 780 blocks (paths to the sink calls)`), and a block whose edges lead to blocks left out notes `-> N hidden`. The web UI offers `all` and `sinks` (**Blocks** select).

### Call-graph grouping (`group_by`, `--group-by`)

| `group_by` | Clusters |
|---|---|
| (default) | External functions by their `library`; internal functions ungrouped |
| `library` | The same: external functions by library |
| `section` | Every function by its `section` |
| `prefix` | Every function by the name prefix up to the first `_` or `::` |

A group can be **collapsed** into one summary card (`collapse` / `--collapse`): `none` (default), `all`, `auto` (the largest groups first until at most `max_nodes` cards are drawn, default 300), or group names (`libc.so.6`, comma-separated). Calls into a collapsed group merge into one edge per caller (`x2` for two calls); the card says how many functions or imports it holds, turns red (or blue) when a member is a sink (or an input), and its details in the interactive page list the members. With a drift, the card shows the members' change when they agree. In the web UI: **Groups: Collapsed** in the call graph options.

```bash
usecvis -m 14 -i service.toml -o calls -v callgraph --collapse all
usecvis -m 14 -i big.toml -o calls -v callgraph --group-by section --collapse auto --max-nodes 80
```

---

## Analysis

`get_stats()`, `/analyze/control-flow` and the web UI's **Analyze** return, for the whole file:

| Key | Content |
|---|---|
| `name`, `binary`, `arch`, `entry` | From `[cfg]` (`entry` resolved) |
| `total_functions`, `internal_functions`, `external_functions` | Counts |
| `total_blocks`, `total_edges`, `total_instructions`, `max_complexity` | Totals over the functions with blocks |
| `functions` | Per function: `name`, `address`, `blocks`, `edges`, `instructions`, `complexity`, `loops`, `max_loop_depth`, `irreducible`, `unreachable`, `indirect_jumps`, `tail_calls`, `sinks`, `sources` |
| `loops` | Every natural loop: `function`, `header`, `blocks`, `depth`, `size` |
| `sinks`, `sources`, `fortified` | Catalog matches per block (see below) |
| `call_graph` | `calls`, `call_pairs`, `fan_in`, `fan_out`, `recursive` (functions on a call cycle, or calling themselves), `externals_by_library` |
| `exposure` | `reach_source`, `reach_sink`, `reach_both`: internal functions that reach an input call, a sink call, or both, themselves or through their callees |
| `paths` | `kind` (`"control-flow reachability (not data flow)"`), `sink_paths` (the number of precomputed paths to sink blocks) and `entry_to_sink` (call-graph paths from the entry function to functions that call a sink) |
| `catalog_version`, `warnings` | The API catalog's version (`2026.12`) and the load warnings |

How the numbers are computed:

- **Cyclomatic complexity** M = decisions + P: each block adds its successors minus one (a conditional branch 1, an n-way switch n − 1), plus one per connected component of the function's graph, so unreachable islands count. This is McCabe's measure with every exit block joined to one virtual exit: it equals E − N + 2P for a function with one exit, and E − N + X + P with X exit blocks, so functions with several returns are not undercounted (E − N + 2 alone would give three early returns M = 1 instead of 4). Other tools differ on multi-exit functions (radare2's `cc` gives 9 for the demo's `handle`, this module 8).
- **Natural loops** from back edges: an edge whose target dominates its source (dominators from the entry block). Back edges to the same header are one loop; each loop has its header, its blocks and its nesting depth.
- **Irreducible control flow:** cycles that no back edge explains (no dominating header), typical of obfuscated or hand-written code. Reported per function (`irreducible: true`).
- **Unreachable blocks** from the entry, **indirect jumps** (`indirect = true`) and **tail calls**: where the CFG may be incomplete.

---

## Sinks, Sources and the API Catalog

A **sink** is a call to a dangerous API (memory copy, unbounded string handling, command execution...); a **source** is a call that reads input. The module matches each block's `calls` against a versioned catalog shipped with the package, `usecvislib/models/controlflow_apis.json` (version `2026.12`).

| Category id | Label | Kind | CWE / ATT&CK | APIs |
|---|---|---|---|---|
| `memory_copy` | Memory copy | sink | CWE-120 | memcpy, memmove, bcopy, wmemcpy, wmemmove, CopyMemory, MoveMemory, RtlCopyMemory, RtlMoveMemory |
| `string` | Unbounded string | sink | CWE-120, CWE-676 | strcpy, strcat, stpcpy, wcscpy, wcscat, sprintf, vsprintf, swprintf, gets, lstrcpy, lstrcat, StrCpy, StrCat, _mbscpy, _mbscat |
| `format_string` | Format string | sink | CWE-134 | printf, fprintf, vprintf, vfprintf, snprintf, vsnprintf, syslog, wprintf, fwprintf (flagged by name: only a non-literal format argument is a weakness, which the module cannot see) |
| `command_execution` | Command execution | sink | CWE-78, T1059 | system, popen, _popen, execl, execlp, execle, execv, execvp, execve, posix_spawn, WinExec, CreateProcess, CreateProcessAsUser, ShellExecute, ShellExecuteEx |
| `code_injection` | Memory / code injection | sink | T1055 | VirtualAlloc, VirtualAllocEx, VirtualProtect, VirtualProtectEx, WriteProcessMemory, CreateRemoteThread, CreateRemoteThreadEx, NtCreateThreadEx, QueueUserAPC, SetThreadContext, NtWriteVirtualMemory, mprotect, ptrace |
| `dynamic_loading` | Dynamic loading | sink | T1129 | LoadLibrary, LoadLibraryEx, LdrLoadDll, GetProcAddress, dlopen, dlsym |
| `weak_crypto` | Weak cryptography | sink | CWE-327 | MD4, MD5, MD5_Init, MD5_Update, MD5_Final, DES_set_key, DES_ecb_encrypt, DES_cbc_encrypt, RC4, RC4_set_key |
| `input` | Input | source | | recv, recvfrom, recvmsg, read, pread, fread, fgets, getline, getdelim, getenv, scanf, fscanf, sscanf, ReadFile, ReadFileEx, InternetReadFile, WSARecv, WSARecvFrom, GetCommandLine, GetEnvironmentVariable, RegQueryValueEx |
| `entry_points` | Program arguments | source | | the entry block of `main`, `wmain`, `_tmain`, `WinMain`, `wWinMain`, `_tWinMain` (reported as `argv`: the program's arguments arrive there; `[analysis] ignore = ["argv"]` leaves it out) |

A match means the block calls the API, nothing more: it is not proof of a bug.

### Name normalization

Names from real binaries are decorated. Before matching (case-insensitively), `normalize_api_name()` strips, in order:

- import and thunk prefixes: radare2 `sym.imp.`, `imp.`, `reloc.`, `sym.`; PE `__imp_` / `__imp__`; IDA `j_`;
- everything from the first `@`: PLT / GOT suffixes (`memcpy@plt`), symbol versions (`printf@@GLIBC_2.2.5`), stdcall sizes (`@8`);
- the fortified form `__<name>_chk` (`__memcpy_chk` is the fortified `memcpy`);
- one leading `_` (Mach-O, cdecl: `_strcpy`);
- a Windows ANSI / wide `A` / `W` suffix after a lower-case letter or digit (`CreateProcessW`, `lstrcpyA`).

```python
from usecvislib.controlflow import normalize_api_name

normalize_api_name("sym.imp.memcpy")        # ("memcpy", False)
normalize_api_name("__imp_CreateProcessW")  # ("CreateProcess", False)
normalize_api_name("printf@@GLIBC_2.2.5")   # ("printf", False)
normalize_api_name("__memcpy_chk")          # ("memcpy", True): fortified
```

### Fortified calls

`_FORTIFY_SOURCE` turns `memcpy` into `__memcpy_chk`, which checks the destination size at run time. Fortified calls are listed under `fortified` and **not** reported as sinks, unless `[analysis] report_fortified = true`.

### Your own sinks and sources

`[analysis]` extends the catalog for one file: `sinks` and `sources` add names (category "Listed sink" / "Listed source", no CWE), `ignore` removes catalog entries (e.g. a `printf` you know takes literal formats). Names there are normalized the same way.

Each match (`sinks`, `sources`, `fortified` in the statistics) carries `api`, `called_as`, `category`, `label`, `kind`, `cwe`, `attack`, `fortified`, `function`, `block`, `gid` and `address`. Sink blocks also carry their CWE / ATT&CK ids as tags in the interactive model, which is how engagements link them to other pictures.

---

## Paths: Control-Flow Reachability, Not Taint

**Every path this module reports is control-flow reachability, not taint or data flow.** A path from an input call to a sink says the sink can run after the input on some execution, not that the input reaches the sink, and not that the code is exploitable. Results carry `"kind": "control-flow reachability (not data flow)"`, and the web UI says so next to the path search.

### Within a function

```python
cfg.find_paths(function, source, target, avoid=None, max_paths=10, max_length=200, timeout=2.0)
```

Simple block paths (no block repeated, so a loop is taken at most once), **shortest first**, from `source` to `target`, not passing any block in `avoid`. Blocks are given by id, global id or address. Returns `paths` (lists of block ids), `truncated` (a bound was hit), `kind`, `function`, `source`, `target` and `avoid`.

### Across functions

```python
cfg.find_function_paths(source, target, avoid=None, max_paths=10, max_length=200, timeout=2.0)
```

The same over the call graph (function ids; caller → callee).

A call-graph path runs caller → callee, so "input function → sink function" rarely exists even when the risk does: the usual shape is a function that calls `recv`, then calls a helper that calls `system`. That is what **exposure** reports instead: functions that reach a source call, a sink call or both, themselves or through their callees (`get_stats()["exposure"]`, the **Exposure** overlay). A function in `reach_both` reads input and makes a dangerous call somewhere below it; the order and the data flow are not known.

### Bounds

| | Library default | `/control-flow/paths` |
|---|---|---|
| `max_paths` | 10 | 1 to 50 (default 10) |
| `max_length` (nodes) | 200 | 1 to 1000 (default 200) |
| `timeout` | 2 s per search | 5 s |

Paths come from a shortest-first search (Yen's algorithm), which stops cleanly at the length bound; an exhaustive enumeration of simple paths could search a large function for minutes.

### Precomputed paths

For the picture and the statistics the module also precomputes, within a 5 s budget: up to 3 paths from the function's entry to each sink block (for up to 50 sink blocks), and up to 10 call-graph paths from the entry function to the functions that call a sink. The interactive page lists them in its **Paths** picker.

---

## Render Engines and Style Presets

Both engines draw both views from the same module data, so they show the same blocks, notes and code.

| Engine | Use | Formats |
|---|---|---|
| `graphviz` (default) | Static pictures, the `cf_*` presets | png, svg, pdf, dot |
| `svg` (`--render-engine svg`) | Interactive view, HTML export, reports, engagements; the `sv_*` presets | png, svg, pdf, html |

The Graphviz engine draws blocks as HTML-like labels with left-aligned monospace code. The SVG engine draws cards of left-aligned rows (header, notes, then code in the theme's monospace font, spaces kept) on the shared Graphviz layout, with a legend for the edge types drawn.

### Graphviz presets

| Style | Description |
|---|---|
| `cf_default` | Clean light board |
| `cf_dark` | Slate reversing board |
| `cf_print` | Black on white, for reports and paper |
| `cf_minimal` | Flat, hairline borders, short code |
| `cf_ida` | The familiar disassembler graph: green taken, red not taken, blue unconditional edges on white |

### SVG-engine presets

| Style | Description |
|---|---|
| `sv_default` | Clean light board |
| `sv_dark` | Slate reversing board |
| `sv_print` | Black on white, for reports and paper |
| `sv_corporate` | Flat, square, report blue |
| `sv_minimal` | Flat, hairline borders, short code |

A preset's tables (`block`, `code`, `badge`, `entry`, `exit`, `sink`, `source`, `unreachable`, `edge`, `edges`, `function`, `external`, `cluster` for Graphviz; `controlflow` for the SVG engine) override the module's defaults key by key. `code.max_lines` and `code.max_chars` set the code cut. See `usecvislib/models/config_controlflow.tml`.

---

## Interactive Pages and Drift

### Interactive view and HTML export

With the SVG engine the picture is interactive in the web UI and as one offline HTML page (`-f html --render-engine svg`, API `format=html`):

- **Details** of a block: function, address, block id, size, kind, loop depth, reachability, indirect jump, tail call, section, sinks and inputs (with CWE / ATT&CK), calls, instructions; of a function in the call graph: address, signature, library, blocks, complexity, loops, sinks and inputs.
- **Filters:** `loop` (in a loop / not), `calls` (sink, input, other calls, no calls), `sink category` (function view); `role` (calls a sink, calls an input, external, other) and `library` (call graph).
- **Overlays** (View menu): **Loops**, **Sinks**, **Inputs**, **Unreachable** (function view); **Complexity** and **Exposure** (call graph).
- **Paths:** the precomputed paths, and a path search in the browser between any two blocks or functions.
- **What-if:** **Remove block** (a check that never passes), **Remove function** (call graph) and **Block edge** (a branch never taken); the scenario bar shows paths and targets still reachable before → after.
- **Reports** (`--html-report`): sink calls with their paths from the entry, input calls, loops, unreachable blocks, indirect jumps; for the call graph, functions by complexity and the functions that reach an input and a sink.
- `details="minimal"` drops instructions and tags: code is often the sensitive part of a picture you share.

See the [Interactive Guide](INTERACTIVE_GUIDE.md) for the page itself.

### Engagements

In an engagement, sink blocks link to other pictures by their CWE / ATT&CK ids, and call-graph functions by name (e.g. a threat model's `parse_packet` process). Function-view blocks are labelled by address and do not link by name.

### Drift between two builds

```bash
usecvis -m 14 -i auth_check_v2.toml --diff auth_check_v1.toml -o patch            # function view
usecvis -m 14 -i auth_check_v2.toml --diff auth_check_v1.toml -o patch --changes-only
usecvis -m 14 -i build2.toml --diff build1.toml -o patch -v callgraph
```

Both builds are merged into one picture. Functions match by id; **blocks match by address** (else by id), so a block keeps its identity when its id changes; edges match by their ends and type. A block is **modified** when its instructions, calls, size, id, indirect jump, tail call or section changed; a function is modified when any of its blocks, edges or fields changed. Added, removed and modified elements get the usual drift marks in both engines, and `--changes-only` (`show_unchanged=False`) keeps only the changed elements and their neighbours: blocks in the function view; in the call graph, functions that changed (themselves, a block or a call) with their callers and callees.

The same from the library (`render_diff(old, new, "control_flow", module_options={"view": "callgraph"})`, `interactive_drift(...)`), the API (`/diff/render` and `/interactive/drift` take `view` and `function` for control flow) and the web UI (**Tools > File Compare**, with a **View** select). Example pair: `templates/control-flow/auth_check_v1.toml` / `auth_check_v2.toml`.

---

## Importers: radare2, rizin and Ghidra

The importers turn a tool's export into a config. They parse JSON only: **no tool is ever run by the library or the API**; you run the tool yourself.

### radare2 and rizin

One recipe works with both tools:

```bash
r2    -q -c 'aaa; aflj; afbj @@F; pdfj @@F; agCj'     ./binary > export.json
rizin -q -c 'aaa; aflj; afbj @@F; pdfj @@F; agC json' ./binary > export.json
```

- `aaa` analyzes the binary; `aflj` lists the functions (names the targets of calls and tail calls by address); `afbj @@F` and `pdfj @@F` give each function's blocks and its disassembly, which the importer joins by address.
- `agCj` (radare2) or `agC json` (rizin) adds the call graph. It is optional.
- radare2's `agfj @@F` (blocks with their ops) is read too. **rizin 0.9 has no `agfj`**, and its `agf json` is a text graph without branch types: the importer refuses it with a hint to export `afbj` + `pdfj` instead.
- The output is several JSON documents one after the other; the importer sorts them by shape, so their order does not matter.

Then:

```bash
usecvis -i export.json -o binary_cfg --import radare2              # writes binary_cfg.toml
usecvis -i export.json -o binary_cfg --import rizin --convert json # binary_cfg.json
usecvis -i export.json -o main_only.yaml --import radare2 --function main,sym._handle
```

The output format comes from `-o`'s extension (`.toml`, `.json`, `.yaml`, `.yml`), else `--convert`, else TOML. `--function a,b` keeps those functions' blocks only (by id, display name or address); the functions they call stay as external nodes. The CLI prints the counts and the entry, and the command to draw it.

Mapping: a block's `jump` with a `fail` is a conditional branch (jump = `true`, fail = `false`); a `jump` alone is a `jump` after a jmp, else a `fall`; switch tables (radare2 `agfj` writes `switchop` / `defval`, `afbj` and rizin `switch_op` / `def_val`; both are read) become `switch` edges labelled by case; a jump out of the function is a tail call; `ujmp` / `rjmp` marks an indirect jump; `call` ops give the block's callees (the symbol in the disassembly, else the target address). Imports (`sym.imp.*`) are external functions. Address aliases (`sym.func.<addr>`, `fcn.<addr>`) are renamed to the function at that address. Function ids keep the tool's flag (`main`, `sym._handle`); the display name drops `sym.` / `sym.imp.`. The entry is `main` / `sym.main` / `sym._main` / `entry0` when exported, else the first function.

Tested with radare2 5.9.6 and rizin 0.9.1 (recorded fixtures in `tests/fixtures/controlflow/`).

From Python:

```python
from usecvislib.importers.radare2 import import_exports, parse_exports, from_radare2

with open("export.json", encoding="utf-8") as f:
    config = import_exports(f.read(), name="demo", binary="demo", arch="arm64")

# Or in two steps, e.g. to keep some functions only
docs = parse_exports(text)          # {"functions": [...], "function_list": [...], "call_graph": [...]}
config = from_radare2(**docs, only=["main"])
```

`import_exports(text, **header)` takes `from_radare2`'s `name`, `binary`, `arch` and `entry` (and `only`, `runtime`). The C runtime's start-up code (`_init`, `_fini`, `_start`, `register_tm_clones`, `__do_global_dtors_aux`, `frame_dummy`, ...: `RUNTIME_FUNCTIONS`) is left out unless `runtime=True` or the function is named in `only`. Both raise `ValueError` for text that is not JSON, the rizin `agf json` text graph, an export without function blocks, or an `only` that matches no function. The result is a config dict: write it with `usecvislib.utils.serialize_content(config, "toml")`, or pass it to `ControlFlowGraph` through a file.

### The API import route

`POST /control-flow/import` takes the export (a `.json` upload) and returns the config as text, ready to save or to send to the other control-flow routes:

| Query | Description |
|---|---|
| `tool` | `radare2` (default) or `rizin`; both are read by the same importer |
| `format` | `json` (default), `toml` or `yaml`: the config format returned |
| `functions` | Comma-separated functions (id, name or address) whose blocks are kept |

Response: `content`, `format`, `filename` (`<upload>_cfg.<format>`), `entry`, `functions` (with blocks) and `external`.

The import route accepts exports up to **20 MB** (`MAX_IMPORT_FILE_SIZE`, an environment variable), because a whole binary's disassembly is large. The other routes keep the **1 MB** config limit: use `functions` to keep a large binary's config small enough to draw.

### Ghidra

`scripts/ghidra/ExportControlFlow.py` is a Ghidra script (Jython or PyGhidra, Python 2 / 3 compatible) that writes the config as JSON. Tested with Ghidra 11.4.2 under Jython and PyGhidra (identical output), on Mach-O (arm64, x86_64) and gcc ELF (x86_64) binaries.

Headless:

```bash
analyzeHeadless /tmp/proj demo -import ./binary -deleteProject \
    -scriptPath scripts/ghidra -postScript ExportControlFlow.py out.json [function ...]
```

The first argument is the output file; any further arguments are the functions to export (by name or entry address, e.g. `0x100003e50`); without them every function is exported.

In the Ghidra UI: add `scripts/ghidra` to the Script Manager's script directories and run **ExportControlFlow.py** (category USecVisLib). It asks for the output file, then whether to export only the current function.

Mapping: blocks are Ghidra's `BasicBlockModel` blocks; a conditional branch's target is the `true` edge and its fall-through the `false` edge; jump-table destinations are `switch` edges labelled from Ghidra's `caseD_<n>` / default labels; a jump into another function is a tail call; a computed jump marks the block indirect; calls name the callee, thunks resolved to the function they forward to; external functions keep their library. Thunks, external functions and PLT / import stubs are not exported as functions with blocks (calls through a stub name the import), nor is the C runtime's start-up code (`_init`, `_start`, `register_tm_clones`, ...) unless you name it after the output file. Pieces Ghidra splits off a function (gcc's `.cold` parts, an epilogue or a switch case made a function of its own: never called, only jumped to from one function, with a name Ghidra made up or ending in `.cold`) are exported as blocks of that function, and a jump Ghidra turned into a call (a jump into another function) is a `tail_call`. Function ids are the Ghidra names (`name@0x<addr>` when two functions share a name).

**Switch tables need Ghidra's native decompiler.** A computed jump that Ghidra's analysis left without destinations is recovered through the decompiler's jump tables, as Ghidra's own switch analysis does. A Ghidra build without the native `decompile` binary (some packaged builds) cannot do this: the script says so and those jumps stay indirect, with no switch edges.

Then draw it: `usecvis -m 14 -i out.json -o program_cfg`.

---

## Python API

```python
from usecvislib import ControlFlowGraph

cfg = ControlFlowGraph(
    "program.toml", "program_cfg",
    format="svg",               # png, svg, pdf, dot (Graphviz); html with render_engine="svg"
    styleid="cf_ida",           # cf_* (Graphviz) or sv_* (SVG engine)
    view="function",            # or "callgraph"
    function="handle_request",  # default: cfg.entry
    code="auto",                # auto, full, short, none
    focus="sinks",              # all, sinks, or a block id / address
    radius=2,                   # with focus=<block>
    group_by=None,              # callgraph: library, section, prefix
    collapse=None,              # callgraph: none, all, auto, or group names
    max_nodes=300,              # callgraph: target for collapse="auto"
    render_engine="graphviz",   # or "svg"
)
cfg.build()                     # or cfg.BuildControlFlowGraph()

cfg.validate()                                    # list of problems (empty: valid)
cfg.get_stats()                                   # see Analysis
cfg.analyze_function("handle_request")            # complexity, loops, back_edges, irreducible, unreachable, ...
cfg.api_calls()                                   # {"sinks": [...], "sources": [...], "fortified": [...]}
cfg.classify_api("__imp_CreateProcessW")          # the catalog entry, or None
cfg.exposure()                                    # reach_source / reach_sink / reach_both
cfg.find_paths("handle_request", "0x401000", "0x4010a4", avoid=["0x401050"])
cfg.find_function_paths("main", "run_command")
cfg.block_graph("handle_request")                 # networkx DiGraph of block ids
cfg.call_graph()                                  # networkx DiGraph of functions (edge attribute count)
cfg.interactive_model()                           # SVG engine: the JSON model of the picture
```

Invalid `view`, `code`, `group_by` or a negative `radius` raise `ControlFlowError`; so do an unknown function or block, and drawing an external function or one without blocks ("try view='callgraph'").

### Builder

```python
from usecvislib import ControlFlowBuilder

builder = (
    ControlFlowBuilder("parse_packet", binary="libpkt.so", arch="x86_64", entry="parse_packet")
    .add_function("parse_packet", address=0x401000, tags={"cwe": ["CWE-120"]})
    .add_block("parse_packet", "b0", address=0x401000, instructions=["cmp rsi, 8", "jb 0x401090"])
    .add_block("parse_packet", "b1", address=0x401010, calls=["memcpy"], instructions=["call memcpy"])
    .add_block("parse_packet", "b2", address=0x401090, instructions=["ret"])
    .add_edge("parse_packet", "b0", "b2", "true")
    .add_edge("parse_packet", "b0", "b1", "false")
    .add_edge("parse_packet", "b1", "b2", "fall")
    .add_function("memcpy", external=True, library="libc.so.6")
    .set_analysis(sinks=["custom_copy"], ignore=["memset"])
)
cfg = builder.to_control_flow("parse_packet", format="png", view="function")
cfg.build()
```

`add_block` adds the function on first use; `add_function(..., external=True)` takes no blocks; `add_call(caller, callee)` adds a top-level `[[calls]]` entry. `to_control_flow(outputfile, format, styleid, **options)` passes the class's options (`view`, `function`, `code`, `focus`...); `build()` returns the config dict.

---

## API Endpoints

All endpoints require the `X-API-Key` header when `USECVISLIB_AUTH_ENABLED=true` (the default). Config uploads are TOML, JSON or YAML, at most 1 MB.

| Method | Path | Purpose |
|---|---|---|
| POST | `/visualize/control-flow` | Render. Query: `format` (png, svg, pdf; html with the SVG engine), `style` (`cf_*` / `sv_*`), `render_engine`, `view` (function / callgraph), `function`, `code` (auto / full / short / none), `focus`, `radius` (0-20), `group_by` (library / section / prefix), `collapse` (none / all / auto / group names) and `max_nodes` (1-10000, for `collapse=auto`), `details` and the report options for `format=html` |
| POST | `/analyze/control-flow` | Statistics (see [Analysis](#analysis)) with the template metadata |
| POST | `/validate/control-flow` | `{"valid": ..., "errors": [...]}` |
| POST | `/interactive/control-flow` | SVG-engine picture and its interactive model (`style` `sv_*`, same view options, `details`) |
| POST | `/control-flow/paths` | Path search: `source`, `target` (required), `function` (search its blocks; omitted: the call graph), `avoid` (comma-separated), `max_paths` (1-50), `max_length` (1-1000); 5 s time limit. Control-flow reachability, not data flow |
| POST | `/control-flow/import` | radare2 / rizin export to a config: `tool`, `format`, `functions`, `runtime` (true keeps the C runtime's start-up code); `.json` upload up to 20 MB |

Also: `/diff/render` and `/interactive/drift` (drift of two builds; `view`, `function`), `/diff/compare` and `/diff/series` (data diff), `/batch/visualize`, `/export/data`, and `GET /styles` (key `control_flow`). The OpenAPI schema is at `http://localhost:8003/docs`.

---

## Security Notes

- **Untrusted text.** Instructions, names, labels and your own fields are display text, never parsed or executed. They are XML-escaped in SVG, escaped in Graphviz HTML-like labels, and set as text (never HTML) in the interactive page, as for every module.
- **Importers never run tools.** They parse the JSON you give them; the API never runs radare2, rizin or Ghidra. Uploads have size limits (1 MB per config, 20 MB per import), like every route.
- **Bounded search.** Path search is bounded by `max_paths`, `max_length` and a time limit (5 s per API call), and the precomputed paths by a 5 s budget; loop analysis uses dominators (near-linear). Graph size is capped at 10,000 nodes and 50,000 edges.
- **Sharing.** `details="minimal"` (HTML export, `/interactive/control-flow`) drops instructions and tags; the drawn picture still shows what the code level draws, so choose `code="none"` for a picture without code.
- **Reachability is not taint.** Do not present a control-flow path as proof that input reaches a sink; the module cannot know.

---

## Troubleshooting

### "Function 'x' has no blocks to draw (try view='callgraph')"

The function view was asked to draw an external function, or one declared without blocks. Pick another function with `--function`, or draw the call graph.

### "Function 'f': edge b0 -> b9: unknown block 'b9' (edges join blocks of the same function)"

An edge names a block that does not exist in that function. Edges never cross functions: a call is a block's `calls` (or `tail_call`), not an edge.

### "'call' is not a block edge; list callees in the block's 'calls' (or 'tail_call')"

Edges have no `call` / `return` type. Move the callee into the calling block's `calls`.

### "'foo' is called but not declared; treated as external"

A warning: the callee is drawn as an external function. Declare it (with `external = true` and its `library`, or with blocks) to silence it.

### The PNG is huge or scaled down

Functions past about 40 blocks with full code exceed the PNG height limit. Use `-f svg`, `--code short` / `none`, or `--focus sinks` / `--focus <block> --radius N`.

### "this is a text graph (rizin 'agf json'), without branch types"

rizin 0.9 has no `agfj`. Export `aaa; aflj; afbj @@F; pdfj @@F` instead.

### "no function blocks found"

The export has no block lists: include `afbj @@F; pdfj @@F` (or radare2 `agfj @@F`) in the command.

### A switch shows as an indirect jump (Ghidra)

Your Ghidra build has no native decompiler, which the script needs to recover jump tables (the Homebrew cask on Apple silicon, for one, lacks `os/mac_arm_64/decompile`). Use the official release, which has it, for example in a Linux container (see `scripts/ghidra/README.md`), or radare2 / rizin, which export switch tables directly.

### The import route answers 413 / the drawing route refuses the config

The import route takes 20 MB, the other routes 1 MB. Import with `functions=` to keep only the functions you want to draw.

---

## Example Templates

Six templates under `templates/control-flow/` (illustrative code, not real samples):

| File | Shows |
|---|---|
| `parse_packet_overflow.toml` | A packet parser whose length check bounds the header length, not the payload length `memcpy` uses. Try `find_paths` from `b0` to `b3`, then with `avoid=["b1"]`. Sinks `memcpy` and `fprintf`, a `recv` source |
| `malware_unpacker_stub.toml` | A packer's unpacking stub: `VirtualAlloc`, a decryption loop, `VirtualProtect`, and an indirect jump into the decrypted code |
| `auth_check_v1.toml` / `auth_check_v2.toml` | A login check, two builds: the patch diffing pair for the drift picture |
| `service_call_graph.toml` | A small network service, best as `-v callgraph`: imports grouped by library, a request handler that reaches both `recv` and a shell command (`exposure.reach_both`), and a recursive parser |
| `switch_dispatch.toml` | A message dispatcher: switch edges labelled by case, the default case, an exception edge to a landing pad, and a loop |

---

## See Also

- [`README.md`](../README.md): project overview and quick start
- [`docs/CLI_GUIDE.md`](CLI_GUIDE.md): full CLI reference (all modes)
- [`docs/PYTHON_API.md`](PYTHON_API.md): programmatic API for the entire library
- [`docs/TEMPLATE_GUIDE.md`](TEMPLATE_GUIDE.md): configuration formats of every module
- [`docs/UI_GUIDE.md`](UI_GUIDE.md): Vue frontend usage guide
- [`docs/INTERACTIVE_GUIDE.md`](INTERACTIVE_GUIDE.md): interactive pages, what-if, drift, engagements and reports
