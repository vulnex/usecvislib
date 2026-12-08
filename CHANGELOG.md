# Changelog

All notable changes to USecVisLib will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.3] - 2026-12-08

A new module: control flow graphs (CLI mode 14), with radare2 / rizin and Ghidra importers. See the [Control Flow Graph Guide](docs/CONTROL_FLOW_GUIDE.md).

### Added

- **Control Flow Graph module (mode 14).** `ControlFlowGraph` draws and analyzes a control flow graph it is given (it does not disassemble): functions of basic blocks joined by typed edges (`true`, `false`, `jump`, `fall`, `switch` with case labels, `exception`) and the calls between functions. Input `[cfg]` (name, binary, arch, entry), `[[functions]]` with `blocks` (address, instructions, calls, `indirect`, `tail_call`) and `edges`, optional `[[calls]]` and `[analysis]`; addresses as hex strings or integers, kept as hex strings; global block ids `<function>::<block>`; undeclared callees become implicit externals. Two views: `function` (one function's blocks, top to bottom, with left-aligned monospace code) and `callgraph` (functions and merged calls with counts, imports grouped by library, or `group_by` section / name prefix). For large functions: code detail `auto` (full up to 40 drawn blocks, first / last line up to 150, none above), `full`, `short`, `none`; `focus` on the paths to the sink calls or on a block's neighbourhood (`radius`), with `-> N hidden` notes. `validate()` reports duplicate ids, edges to unknown blocks, `call` / `return` edges, an unknown entry, implicit externals and unreachable blocks.
- **Control flow analysis.** Cyclomatic complexity (decisions + 1 per connected component, so functions with several exits are not undercounted), natural loops from dominators with nesting depth, irreducible cycles, unreachable blocks, indirect jumps and tail calls per function; fan-in / fan-out, recursion and externals by library for the call graph (`get_stats()`, `analyze_function()`).
- **Sinks and sources.** Calls matched against a versioned API catalog, `models/controlflow_apis.json` (memory copy, unbounded string, format string, command execution, memory / code injection, dynamic loading and weak crypto sinks with CWE / ATT&CK ids; input sources), after API-name normalization (`normalize_api_name()`: radare2 `sym.imp.` / `imp.` / `sym.`, PE `__imp_`, IDA `j_`, `@plt` and `@@GLIBC_*` suffixes, a leading `_`, Windows `A` / `W`). Fortified `__*_chk` calls are listed but not reported as sinks unless `[analysis] report_fortified = true`; `[analysis]` also adds `sinks` / `sources` and removes `ignore` entries. `exposure()` lists the functions that reach an input call, a sink call or both through their callees.
- **Control-flow paths.** `find_paths()` (blocks of one function, by id, global id or address) and `find_function_paths()` (call graph): simple paths, shortest first, with `avoid`, bounded by `max_paths`, `max_length` and a time limit, `truncated` when a bound was hit. Paths to each sink block and from the entry function to the sink callers are precomputed for the picture. Every result is labelled control-flow reachability, not data flow (the module does no taint analysis).
- **Control flow on the SVG engine and in interactive pages.** A painter for both views with `sv_default`, `sv_dark`, `sv_print`, `sv_corporate` and `sv_minimal`; Graphviz presets `cf_default`, `cf_dark`, `cf_print`, `cf_minimal` and `cf_ida` (the disassembler's green / red / blue edges). Interactive model: block and function details (sinks and inputs with CWE / ATT&CK, calls, instructions; `details="minimal"` drops code and tags), `loop`, `calls`, `sink category`, `role` and `library` filters, **Loops**, **Sinks**, **Inputs**, **Unreachable**, **Complexity** and **Exposure** overlays, the precomputed paths and a path search in the browser, and what-if **Remove block**, **Remove function** and **Block edge**. HTML report findings: sink calls with their paths, input calls, loops, unreachable blocks, indirect jumps, functions by complexity and exposure. Engagements link sink blocks by CWE / ATT&CK and call-graph functions by name.
- **Control flow drift.** `render_diff(old, new, "control_flow", module_options={...})` and `interactive_drift()` draw what changed between two builds in both engines: blocks matched by address (else id), modified when their instructions, calls or other fields changed; functions and calls marked too. CLI `--diff` for mode 14 (with `-v`, `--function`, `--code`); example pair `templates/control-flow/auth_check_v1.toml` / `auth_check_v2.toml`.
- **API: control flow routes.** `POST /visualize/control-flow` (`view`, `function`, `code`, `focus`, `radius`, `group_by`, both engines, `format=html` and reports), `/analyze/control-flow`, `/validate/control-flow`, `/interactive/control-flow`; `/control-flow/paths` (`source`, `target`, optional `function`, `avoid`, `max_paths` up to 50, `max_length` up to 1000, 5 s limit); `/control-flow/import` (a radare2 / rizin JSON export to a config as `json`, `toml` or `yaml`, `functions` to keep some functions' blocks; its own upload limit `MAX_IMPORT_FILE_SIZE`, 20 MB by default, while config routes keep 1 MB). `control_flow` in `VisualizationMode` (batch, `/diff/compare`, `/diff/series`, `/export/data`, `/export/sections`) and in `/styles`.
- **Web UI: Control Flow tab.** View, function picker, code detail, blocks (all or the paths to dangerous calls), call graph grouping, both engines; statistics with tables of dangerous calls and functions; a path search on the server with blocks to avoid. Template detection, Batch and Engagement panels; **File Compare** draws control flow drift with a **View** select.
- **CLI: mode 14 options.** `-v function|callgraph`, `--function`, `--code`, `--focus`, `--radius`, `--group-by library|section|prefix`, `--diff`.
- **Call-graph collapse.** `collapse` (`none`, `all`, `auto` with `max_nodes`, or group names) draws a call-graph group as one summary card, with calls into it merged (`x2`) and its members listed in the interactive page; both engines, CLI `--collapse` / `--max-nodes` with `-m 14 -v callgraph`, API `collapse` / `max_nodes` on `/visualize|interactive/control-flow`, and **Groups** in the web UI.
- **Program arguments as a source.** The entry block of `main`, `wmain`, `WinMain` and the like is reported as the input source `argv` (catalog `entry_points`; `[analysis] ignore = ["argv"]` leaves it out).
- **Importers.** `usecvislib.importers.radare2` (`parse_exports`, `import_exports`, `from_radare2(only=...)`) reads radare2 and rizin JSON exports from one recipe, `aaa; aflj; afbj @@F; pdfj @@F` plus `agCj` (radare2) or `agC json` (rizin), and radare2 `agfj`: conditional branches, switch tables (both `switchop` / `defval` and `switch_op` / `def_val`), tail calls, indirect jumps, callees, imports as externals, address aliases renamed, the C runtime's start-up code (`_init`, `_start`, radare2's `entry.init0` / `entry.fini0`, ...) and PLT stubs left out unless `runtime=True` (CLI `--keep-runtime`, API `runtime=true`). rizin's `agf json` (no branch types) is refused with a hint. Tested with radare2 5.9.6 and rizin 0.9.1. CLI `--import radare2|rizin` (output format from `-o` or `--convert`, `--function a,b` to keep some functions). The tools are never run.
- **Ghidra exporter script.** `scripts/ghidra/ExportControlFlow.py` (Jython or PyGhidra; headless `-postScript ExportControlFlow.py out.json [function ...]`, or from the Script Manager) writes the config: basic blocks, true / false / jump / switch edges (case labels), tail calls, indirect jumps, callees with thunks resolved, external functions with their library. Jump tables Ghidra's analysis missed are recovered through the decompiler when Ghidra's native decompiler is available. Pieces Ghidra splits off a function (gcc `.cold` parts, epilogues, switch cases) are exported with it; PLT stubs and the C runtime's start-up code are left out. Tested with Ghidra 11.4.2 (Jython and PyGhidra) on Mach-O and gcc ELF builds; `scripts/ghidra/Dockerfile` runs it with the official release.
- `ControlFlowBuilder` (`add_function`, `add_block`, `add_edge`, `add_call`, `set_analysis`, `to_control_flow`), and six templates in `templates/control-flow/`: a parser with a length check before the wrong copy, a malware unpacking stub, a login check in two builds, a service call graph, and a switch dispatcher with an exception handler.

### Changed

- **Interactive pages: paths for any module.** The page's **Paths** picker and the web UI's path search read a generic `views.paths` (with a `views.path_search` flag for in-browser search) besides the attack graph's `views.attack_paths`, and the picker and the what-if scenario bar say "Paths" instead of "Attack paths" for such pictures. Attack graphs are unchanged.
- **SVG engine: left-aligned text rows.** A scene node can carry `rows` (`TextRow`: size, color, bold, monospace) drawn left-aligned by `shapes.text_rows`, with monospace rows measured per character (`metrics.measure_mono`, `measure_rows`) so spaces are kept; themes gain a `font.mono` stack. Existing pictures are unchanged.
- **Drift routes and functions take module options.** `render_diff()` and `interactive_drift()` take `module_options` (the module's own drawing options); `/diff/render` and `/interactive/drift` take `view` and `function` for control flow graphs.
- `detect_visualization_type()` returns `control_flow` for a config with a `cfg` table and `functions`.

## [0.7.2] - 2026-12-02

The web UI catches up with the library: grouping controls, the drift view's inversions, comparing a series of versions, and the trend chart (with its API routes).

### Added

- **Web UI: grouping controls** in the Attack Graph and Privilege Gradient panels: group by, collapse (as in the file, none, all, auto up to a node target, or chosen groups) and, for privilege gradients, keeping the components of an inversion next to their collapsed group. Selecting a collapsed card offers **Expand this group**. Downloads use the same options.
- **Web UI: drift view** in File Compare: the grouping options for the drift picture, and for privilege gradients a table of new, changed and fixed inversions whose rows select the connection in the picture.
- **Trend chart in the API and web UI**: `POST /visualize/trend` (png, svg, pdf; `tr_*` styles), `/analyze/trend` and `/validate/trend`, the presets in `/styles` (`trend`), and a **Trend** tab: draw the chart, a table of each series' first, last, min, max and change, and validation. The library's `TrendChart` (Matplotlib) was library-only until now.
- **Web UI: series comparison** in File Compare (**Series**): 2 to 20 versions in order, a row per step with its counts and changes, the net change first → last, and **Open** to compare a step as two versions with its drift picture.
- `POST /diff/series`: compare an ordered series of versions (multipart `files`, oldest first, 2 to 20; `mode` auto-detected; `ignore_paths`), returning each step and the net change as `/diff/compare` does (library `compare_series()`).
- Group statistics (`get_stats()["groups"]`, `/analyze/attack-graph` and `/analyze/privilege-gradient` with `group_by`) report `collapsed_in_file`: the file's own `[groups."<id>"] collapsed`, which wins over any collapse option (`null` when the file does not set it).
- `VisualizationDiff.summary_report(result=...)` reports a given result.

### Fixed

- `/diff/compare` reports (`generate_report` / `include_report`) named the server's temporary copies of the uploads (`/tmp/usecvislib_api_.../upload_....tml`) as the old and new versions, and ignored `ignore_paths`. They now name the uploaded files and report the comparison the response describes.

## [0.7.1] - 2026-12-02

Interactive pages follow the viewer's light/dark setting, and the shine pack is deprecated in favour of the SVG engine.

### Deprecated

- **Shine pack** (`svgengine.apply_shine`, `apply_shine_file`, CLI `--shine`). The SVG engine (`render_engine="svg"`, CLI `--render-engine svg`) now paints every module shine supports, natively and interactively. Shine still works; the functions raise `DeprecationWarning` and the CLI prints a notice. It will be removed in a later release.

### Added

- **Light and dark interactive pages**. The offline HTML page (`format="html"`, reports and engagement pages) follows the viewer's light/dark setting: it also holds the picture in the other colour scheme (`sv_dark` for a light preset, `sv_default` for a dark one) and shows the matching one, with a **Dark** / **Light** toggle in the header that keeps the selection and the what-if scenario. The page around the picture (bar, findings, tabs) has a dark colour scheme too. Static SVG, PNG and PDF output is unchanged.
- **Web UI: dark preset for dark browsers**. SVG-engine panels start with `sv_dark` when the browser prefers a dark colour scheme.
- `svgengine.render_other_scheme(viz)` and `svgengine.themes.is_dark(style)`; `Engagement.build(schemes=True)` adds each picture in the other colour scheme (`scheme`, `other_svg`); its default output is unchanged.

## [0.7.0] - 2026-12-01

Interactive views on the SVG engine: details, search, filters, overlays, attack paths, what-if scenarios, reachability, drift pictures, engagements and reports, in the web UI and as one offline HTML page. See the [Interactive Guide](docs/INTERACTIVE_GUIDE.md).

### Changed

- **SVG engine: consistent element ids for interactivity**. Edges, shared rails and groups now name nodes and groups by the same sanitized id the node carries in `data-node-id`. Before, attack-tree edges and rails, kill chain incident connectors (dotted ids such as `AML.T0000`) and privilege-gradient edges to collapsed groups used the raw ids, so they matched no node. As a result, `data-from` / `data-to` values on those elements change, e.g. `Business Disruption` → `Business_Disruption`. `shapes.group()` now sanitizes `data-node-id`, `data-from`, `data-to` and `data-group-id` itself.

- **Threat models: STRIDE for data stores** follows STRIDE-per-element: besides Information Disclosure when not encrypted at rest, a data store gets Tampering when `hasAccessControl` is false, Repudiation when `isAuditLogged` is false and Denial of Service when `hasBackup` is false. STRIDE reports and the interactive STRIDE overlay gain these threats.

### Added

- **SVG engine: interactivity contract completed** for all ten SVG-engine modules. Every node carries `data-kind` (attack trees, kill chain `technique`, timeline `event`, vuln tree `package` had none). Clusters and kill chain / timeline phases carry `data-group-id` (and phases `data-label` / `data-kind="phase"`); `data-cluster-id` and `data-phase` are kept. Shared attack-tree rails list the edges they carry in `data-edges` (`src>dst …`). `scripts/audit_interactive_contract.py` renders every template and checks the contract, and `tests/test_interactive_contract.py` runs it in CI.

- **Interactive model** (`viz.interactive_model(svg=None, details="full")`): a JSON sidecar for SVG-engine pictures, for interactive views and exports. Nodes, edges and groups exactly as drawn (read from the picture, so every view, mode, grouping and drift render matches), each with its module's details: description, fields, lists (threats, mitigations, vulnerabilities, incidents…), group membership and facet values; filter facets; and overlay views per module (attack paths and critical nodes, STRIDE, coverage, inversions, cycles, impact, cross-layer chains, response metrics). `details="minimal"` keeps only labels, kinds, severities and structure. JSON Schema at `usecvislib/models/interactive_model.schema.json`; `svgengine.render_svg_text()` paints a picture in memory.

- **API: `POST /interactive/<module>`** for the ten SVG-engine modules (attack-tree, threat-model, attack-graph, privilege-gradient, component-diagram, dependency-graph, kill-chain, timeline, vuln-tree, maestro). Returns `{"svg": ..., "model": ...}` from one render, with the module's style (`sv_*`), its options (grouping, collapse, mode) and `details=full|minimal`. A Graphviz style preset gets a 400 explaining that interactive views use the SVG engine.
- **API: `/analyze/attack-paths` takes drawn ids**: `source` / `target` may be given as written in the file or as drawn (the sanitized `data-node-id`), and each path also lists `node_ids` as drawn.

- **Interactive HTML export** (`format="html"`, SVG engine only): one offline file with the picture, its interactive model and the interaction UI (details on click, search, filters, neighbours, overlays, attack paths, folding, `#node=` / `#path=` links). A Content-Security-Policy allows only the page's own script (by hash); the model is inert JSON with `<`, `>`, `&` escaped; nothing is fetched. `details="minimal"` (labels, kinds, severity, structure) for sharing. Library `viz.interactive_details`, CLI `-f html --render-engine svg [--details minimal]`, API `format=html&render_engine=svg&details=` on the ten SVG-engine visualize routes, batch, and "Export HTML" in the web UI. `format=html` without the SVG engine is an error (400 in the API).

- **Interactive view: quick wins.** The SVG engine is now the web UI's default for its ten modules (Graphviz one click away) and the preview opens fitted. One toolbar row (search, Filters, View, Paths, Export); overlays, folding, metrics and attack paths open on demand. The details panel follows cross-references (**Connects to** / **Connected from**, the group, a connection's ends, a group's members) and links CVE, CWE, MITRE ATT&CK and ATLAS ids to their reference pages. The same in the HTML export.
- **Interactive model: users' own fields.** Scalar config keys a module doesn't read (an owner, a ticket, a team) show as details instead of being dropped; presentation keys (colours, shapes, icons) and the library's internal keys are skipped.
- **Reachability.** In a picture's details, **Reaches →** shows everything a node leads to and **← Reached from** everything that leads to it, following the connections in their direction, with hop counts. Attack graphs also follow the links their path search uses without drawing them (a privilege on a host leads to that host; model `views.implied`), and the search matches `find_attack_paths` on every bundled attack graph and privilege gradient.
- **What-if scenarios**, computed in the browser (web UI and HTML export): **Mark patched** on attack-graph vulnerabilities and exploits (an exploit goes with the vulnerability it needs; `views.requires`), **Block** on connections, **Remove influence** on privilege-gradient influences, **Mitigate** on each threat of a threat model (`views.threats`). Removed elements are struck through; a scenario bar shows the effect before → after: attack paths, targets still reachable and those cut off, nodes and zones reachable from the entry points (`views.entries`), inversions left, open threats per STRIDE letter. Attack paths are searched in the browser with the library's limits, so the Paths picker follows the scenario. `#whatif=` links restore a scenario.
- **Drift pictures in the web UI.** Tools > File Compare draws what changed between two attack graphs or privilege gradients as an interactive picture (a `change` filter, only-changes view, HTML export). `POST /interactive/drift` returns the drift picture with its interactive model (`views.drift`: added / removed / modified, new / fixed / changed inversions); `/diff/render` accepts `format=html`.
- **Engagements.** An engagement manifest (TOML, JSON or YAML) lists the pictures of one assessment (`usecvislib.engagement.Engagement`: `validate()`, `build()`). Building it renders every picture with its interactive model and links what they share: CVE, CWE, MITRE ATT&CK and ATLAS ids and same-named elements (the manifest's `ignore_labels` skips names reused for different things, `link_labels = false` links by ids only; **Also in** marks a link by name alone "(same name)"). `POST /interactive/engagement` takes the manifest and its config files; Tools > Engagement in the web UI shows one tab per picture, and an element's details list where else it appears (**Also in**), one click away. The whole engagement exports as one offline page with the same tabs and links (`Engagement.build_html()`, CLI `--engagement`, API `format=html`, **Export HTML**). Template: `templates/engagements/log4shell_response`.
- **Reports.** The interactive HTML export as a report: the picture's findings (STRIDE threats; attack paths, critical nodes and vulnerabilities; coverage gaps; privilege inversions; vulnerabilities and remediation; dependency cycles; events and response metrics; MAESTRO threats and cross-layer chains; attack-tree steps by CVSS), each row selecting its element; a title, logo, classification banner and footer; redacted field labels left out of details, findings and the embedded model. Library `viz.report_options = ReportOptions(...)`; CLI `--html-report`, `--report-title`, `--report-logo`, `--classification`, `--report-footer`, `--redact`; API `report`, `report_title`, `classification`, `report_footer`, `redact`, `findings` and a `logo` upload on the ten visualize routes with `format=html`; **Report** in the web UI's export.
- **CVSS 3.x temporal metrics.** CVSS 3.0 and 3.1 vectors may carry Exploit Code Maturity, Remediation Level and Report Confidence (`.../A:H/E:P/RL:O/RC:C`); before, such a vector was invalid and its element got no score. A vector's score is now its temporal score (the base score without temporal metrics), with CVSS 3.1's Roundup so floating-point error never rounds up a step; `CVSSVector.base_score()` and `temporal_score()` give each. The web UI's CVSS calculator has Temporal Metrics selectors and imports such vectors. Library and calculator match an independent implementation of the FIRST calculator on every base and temporal vector of both versions.
- **Kill chain: legend wording.** An optional `[killchain.legend]` table (`full`, `partial`, `none`, `detected`, `mitigated`, `chip_detected`, `chip_mitigated`) renames the coverage legend, the chip key and letters, the Graphviz coverage line, the Detected / Mitigated details fields, the coverage filter values (model `views.facet_labels`) and the HTML report's gap section, e.g. "observed" when the techniques are those a sample used rather than a defender's coverage. Colors and layout are unchanged; `KillChainBuilder.set_legend()`.
- **Timelines of short runs.** `[incident] axis = "relative"` puts the time axis on offsets from the first event, with ticks from 1 ms up (`+0 ms`, `+200 ms`, `+5 s`, `+2:05`), for runs that last milliseconds to minutes. `axis = "ordinal"` gives each event its own slot in time order (ties side by side), for bursts milliseconds apart in a run of minutes; phase bands span their events' slots and offset labels carry just enough decimals to tell neighbours apart (SVG engine; Matplotlib draws a relative axis, with a warning). `time_format` sets the tick and vertical-mode labels: `clock` (default), `relative`, `none` or a strftime pattern. Both engines; also `IncidentTimeline(axis=, time_format=)`, `TimelineBuilder.set_time_display()`, `axis` / `time_format` query parameters on `/visualize/timeline` and `/interactive/timeline`, and **Time axis** / **Time labels** in the web UI. With relative time an event's details gain an **Offset** and the HTML report lists events by offset.
- **Matrix / scorecard chart (mode 13).** Rows by columns, each cell in one of a few named states with its color: a hardening scorecard (binaries by mitigations: present, partial, absent, unknown, n/a, the default states), control coverage or compliance grids. Input `[matrix]` (name, row heading, column order, labels and tooltips, `default_state` for cells a row leaves out, `worst_state`, `cell_text` label / letter / none), optional `[states]` (best to worst, color and label color) and `[[rows]]` with `cells` as a state or `{state, tooltip, attrs}`. Drawn by the SVG engine only (`render_engine="graphviz"` is accepted and drawn the same way): column headers turn -45 degrees when wider than a cell, long row labels are cut with the full text in the tooltip, label colors are picked for contrast, a legend lists the states used, and every cell and row has a tooltip and the input's own `data-*` attributes. Interactive model: cell details, `state` and `column` filters, a States overlay; the HTML report lists the cells in the worst state. `MatrixChart`, `MatrixBuilder`, CLI `-m 13`, batch, engagements and data diff (`compare_files`; no drift picture), five `sv_*` presets, `/visualize|/analyze|/validate|/interactive/matrix` in the API, a **Matrix** tab in the web UI (with Batch and Engagement), and three templates in `templates/matrices/` (hardening scorecard, control coverage, ATT&CK mitigations by asset, in compact letter cells).
- **Section map.** A binary's sections and load segments with their entropy, from data you supply (the library never reads the binary): name (segments bold), offset, size, flags and a 0-8 bits/byte bar colored by band under a verdict line (`ok` / `warn` / `bad`). A region measured on a small sample is drawn lighter with its value marked `*`; one with no value says "too small"; the footnote wording, bands, row limit and size format are configurable. Tooltips and your own `data-*` attributes on rows and the verdict. `SectionMap`, `SectionMapBuilder`, five `sv_*` presets, templates in `templates/section-maps/`, and `/visualize|/analyze|/validate|/interactive/section-map` in the API (`format=html` and reports included). SVG engine only; no CLI mode or web UI panel.
- **Your own attributes on drawn elements.** A timeline event's `attrs = { "data-record" = "…" }` puts the application's own `data-*` attributes on the drawn event, so a page embedding the SVG can link it to its records. Names are checked (`data-` + lower case, digits, dashes) and the picture's own names refused with a warning (`svgengine.shapes.clean_user_attrs()` / `apply_user_attrs()`, deny-list `USER_ATTR_DENY`, which a test keeps in step with the data-* names the interaction script reads).
- **Browser end-to-end tests** (Playwright) for exported pages and the web app, in CI; fixtures from `scripts/make_e2e_fixtures.py`.

### Fixed

- **Threat models: user-defined threats.** The analysis now reads the documented aliases `target` (for `element`) and `description` (for `threat`); before, such threats were named after their id with the text "User-defined threat". A threat's target is shown by its label, like the built-in threats. `category` accepts the six STRIDE names in any case, their letters (S, T, R, I, D, E) and short forms (DoS, EoP...). `validate()` now reports a threat with no category or an unknown one (the analysis files it under Tampering, as before) and a threat whose target is neither an element nor a data flow.
- **Bundled threat-model templates.** Seven of the ten families had custom threats with no category (all counted as Tampering), and five targeted elements that no longer exist in the model, so those threats attached to nothing. Every custom threat now has its STRIDE category and a target that exists; all 30 files validate.
- **Node ids that turn into the same id are now a validation error.** Diagrams name nodes by their sanitized id (characters outside `A-Z a-z 0-9 _ -` become `_`, a leading digit gets `n_`), so `web.01` and `web_01`, `Screenshot/Photo` and `Screenshot Photo`, or one id used in two sections (a host and a vulnerability both called `web`) silently became one node: the Graphviz engine merged them, dropping one element from the picture, and the SVG engine drew two nodes with the same id. `validate()` of all ten SVG-capable modules now reports each case and names the original ids (`utils.find_id_collisions`, fed by a new `VisualizationBase._node_ids()` hook). This also affects the API validate endpoints and batch runs with validation, which now fail on such input. No bundled template has a collision.
- **Attack graphs: path search results no longer vary between runs.** `find_attack_paths` (and the generator, shortest and weighted-shortest searches) walked neighbours in set order, which depends on Python's per-process string hash seed: with more paths than `max_paths`, two runs could return different paths, and the interactive model's precomputed attack paths (and so the HTML export) changed from run to run. Neighbours are now visited in sorted order.
- **CVSS 4.0 scores now follow the FIRST specification.** Scores from CVSS 4.0 vectors (attack trees, attack graphs, threat models, `calculate_cvss4_from_vector()` and the web UI's CVSS calculator) were approximations: the severity-distance interpolation was replaced by a rough adjustment, a physical attack vector (`AV:P`) was placed in the wrong equivalence class, one MacroVector (`112211`) had the wrong score, and a vector with no impact scored above zero. About one vector in five landed in a different severity band, by up to 3.7 points (`AV:P/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:H/SA:N` scored 5.5 instead of 1.8). The library and the web UI now compute the specification's score; both are tested against reference scores from an independent implementation of the FIRST calculator, and the library matches it on every one of the 104,976 base vectors. CVSS 3.x scores were already right and are unchanged.
- **Graphviz pictures failed when a name contained `<`, `>` or `&`.** Component diagrams (a component's name or technology, e.g. "Vue <3>"), dependency graphs (module names and versions, e.g. "List<T>"), MAESTRO (agent, asset and cross-layer chain names) and the privilege-gradient legend (influence type labels) put such text in Graphviz HTML-like labels with the escaping meant for quoted labels, so Graphviz rejected the label and nothing was drawn. They now use `utils.escape_html_label()`. Component diagrams' `validate()` also reports a component with no `id`, which neither engine draws.
- **Dependency graph groups and cloud providers came out in a different order on every run.** `get_stats()` built `groups` (dependency graphs) and `providers_used` (cloud diagrams) from a set, so the API's statistics and the CLI's "Groups" / "Providers" lines changed order from run to run. They now follow the order the configuration first names them.
- **Web UI: generated pictures stayed in memory until the page was reloaded.** Each panel kept the object URL of every picture it had generated. A `useObjectUrl()` ref now releases the previous URL when a new picture arrives, when results are cleared and when the panel goes away.
- **SVG engine: attack-graph labels that wrap kept only their first line in `data-label`** (and so in the interactive model, search and tooltips): "Exploit Public-Facing Application (T1190)" became "Exploit Public-Facing Application". Nodes now carry the whole label.

## [0.6.1] - 2026-10-29

### Fixed

- **pip installs ship the shape gallery.** `shapes/gallery/*.toml` was missing from the package data, so a usecvislib installed with pip (rather than run from the source tree) had no built-in shapes and custom diagrams failed with "unknown shape". A test now checks that the package data covers every data file in the library.

## [0.6.0] - 2026-10-29

### Added

- **Drift example templates** (`templates/drift/`): an attack graph over two weeks of an engagement and a privilege gradient over two quarters (one new, two fixed and one changed inversion), each with the command to render it in its header. The render gallery adds a **Drift** section (both engines, changes-only, grouped by zone) and a **Trend Chart** section (all `tr_*` presets), and now includes the Privilege Gradient SVG engine and the new grouped / ATLAS templates.

- **Keep chosen components visible in collapsed Privilege-Gradient groups**. `keep = "inversions"` (every inversion endpoint) and/or `keep_ids = [...]` keep members drawn by name next to their collapsed group's card, inside a dashed frame labelled with the group; their influences stay on them. The card counts the folded members only and says how many are shown separately. `"auto"` counts kept members; `true` / `"auto"` leave a group with at most one foldable member expanded. In the drift view, `keep = "inversions"` also keeps the endpoints of new, fixed and changed inversions. SVG `data-kept`, `data-kept-count`. Also render options, `set_grouping(keep=, keep_ids=)`, CLI `--keep` / `--keep-ids`, API query parameters on `POST /visualize/privilege-gradient` and `/diff/render`, and `render_diff(keep=, keep_ids=)`. The template `ad_tiers_grouped.tml` keeps WS-0103.

- **Privilege-Gradient grouping and collapse**. Opt-in with `gradient.group_by` (a component field such as `role`) or a component's own `group`; a group never spans zones (ids `<zone>/<value>`). Expanded groups are dashed clusters inside their zone; collapsed ones (`collapse = true`, a list of groups, or `"auto"` with `max_nodes`, default 300) become one summary component with the member count and the inversions its members take part in, with the worst severity. Influences inside a collapsed group are dropped (never inversions: a zone has one trust level), the rest point at the summary and merge as `×N`; inversions on merged edges are exact. A graph size limit (10,000 / 50,000) now applies to what is drawn (the module had none). Both engines; SVG `usv-node--group` with `data-collapsed`, `data-member-count`, `data-inversion-count`, `data-max-severity`, nested `usv-cluster` groups, `data-edge-count`. Also `PrivilegeGradient(group_by=, collapse=, max_nodes=)`, `[groups]` settings, `get_stats()["groups"]`, `PrivilegeGradientBuilder.set_grouping()` / `add_group()`, CLI `--group-by` / `--collapse` / `--max-nodes` with `-m 6`, the same query parameters on `POST /visualize/privilege-gradient` (and `group_by` on `/analyze/privilege-gradient`), and the template `privilege-gradient/ad_tiers_grouped.tml`. `render_diff(..., "privilege_gradient", group_by=, collapse=)` groups the merged gradient: a collapsed group shows its members' changes (`+N −N ~N`), and a merged inversion edge counts its new / fixed / changed members (`! INVERSION ! (2 new, 1 fixed) · ×12`, SVG `data-inversion="mixed"` and `data-inversion-new` / `-fixed` / `-changed`); `metadata["inversions"]` stays per influence. Shared with attack-graph grouping: `grouping.py` (collapse choice, merged-edge status, `×N`). A component's `group` (and the active `group_by` field) no longer reaches the Graphviz output.

- **Drift picture for the Privilege Gradient**. `render_diff(old, new, "privilege_gradient")` draws zones, components and influences added / removed / modified, as for attack graphs (zones get the change border and sign; a component moved to another zone is modified and drawn in its new zone). Influences are matched by `(from, to, type)`. Inversions (tiering violations) are detected in each version: new ones are labelled `NEW INVERSION`, fixed ones `FIXED INVERSION` in the removed color, and both are listed in `result.metadata["inversions"]`. Inversions present in both versions with another severity or trust gap are listed as `changed` with their old and new values, drawn in the modified color as `~ INVERSION (high → critical)`, and marked `data-inversion="changed"` with `data-old-severity` / `data-old-trust-gap`. Both engines; SVG adds `usv-diff--*` / `data-diff` on zones, components and influences and `data-inversion="new|fixed|changed|unchanged"`. Also the CLI (`-m 6 -i NEW --diff OLD`, which prints the new / fixed / changed inversions) and `POST /diff/render` (auto-detected; the inversions in an `X-Diff-Inversions` header). Engine additions: cluster drift marks, the modified edge color, per-edge label colors; `detect_inversions()` is now a module function.

- **SVG engine for the Privilege Gradient (mode 6)**, the last graph module without one. Trust zones are clusters ordered left to right by trust level, components are cards in their zone's color, influences are styled by type (data solid, feedback dashed, resource dotted, control thick), inversions are red with their severity (`!!! INVERSION !!!`), and a legend shows each influence's line style. Five `sv_*` presets (`sv_dark` moves the zone colors into the borders, like `pg_dark`). SVG output carries `data-zone` / `data-trust-level` on zones and components, and `data-type`, `data-inversion`, `data-severity`, `data-trust-gap` on influences. Available as `render_engine="svg"` in the library, `--render-engine svg` with `-m 6`, `render_engine` on `POST /visualize/privilege-gradient`, an engine selector in the web UI, and the gallery. Engine additions used for it: layout-only (invisible, weighted) nodes and edges, custom edge dash patterns, configurable layout spacing, and line swatches in the legend.

- **Trend chart: metrics over time**. `TrendChart` draws small multiples, one panel per metric on a shared time axis, from series of `{t, value}` points (or tidy `t, metric, value` rows): line, area, step or bar series, series sharing a `panel`, stacked panels (e.g. vulnerabilities by severity in the severity colors), the latest value labelled, and per-series statistics (first / last / min / max / change). Matplotlib, PNG / SVG / PDF, six `tr_*` presets, byte-reproducible output (fixed SVG ids, no creation date in SVG / PDF). `TrendBuilder` builds one in code. Library only (no CLI mode or API endpoint). Template `trends/engagement_metrics.toml`.

- **Drift picture: `render_diff()`**. Draws what changed between two attack-graph versions as one image and returns the `DiffResult`. Both versions are merged so removed elements still appear; each element is added (pink-red border, `+` chip), removed (faded 35%, dashed, `−`), modified (violet border, `~`, `data-changed` lists the fields) or unchanged, with fills keeping their CVSS colors and a legend. `diff_colors` overrides any color (validated hex); `show_unchanged=False` keeps only changes and their neighbours; grouping/collapse apply to the merged graph, and collapsed groups count changed members (`+2 ~1`). Edges and exploit conditions compare as sets, and the returned diff is computed on the same normalized data as the picture. Both engines; SVG adds `usv-diff--*` / `data-diff`. Also the CLI (`-i NEW --diff OLD`, `--changes-only`, `--diff-colors`) and `POST /diff/render` (image, with the summary in an `X-Diff-Summary` header exposed to browsers). Privilege gradients were added later (above).

- **Inferred (hypothesis) elements are drawn distinctly**, so a proposed step or mapping is never read as an observed fact. Mark with `inferred = true` or `confidence = "hypothesis"`: attack-graph exploits (node and pre/postcondition edges) and network edges, kill-chain techniques, and timeline technique tags (`technique_inferred` / `technique_confidence`). Attack graph: muted fill, dashed outline and an "(inferred)" line; inferred edges dashed in muted violet (hollow arrowhead in Graphviz); a collapse-merged edge is inferred only if all merged edges were. Kill chain: coverage color kept but faded and dashed, with an "(inferred)" line. Timeline: the tag reads `T1059 (inferred)`. Both engines; SVG adds `usv-node--inferred` / `usv-edge--inferred` and `data-inferred` / `data-confidence`. Stats: `inferred_techniques`, `inferred_tags`. The ATLAS template marks one technique as a hypothesis.

- **Attack-graph grouping and collapse**. Opt-in with `graph.group_by` (a host field such as `zone`, or `ip/N` / `ip6/N` to group by network) or a host's own `group`; vulnerabilities, services and privileges follow their host, and exploits whose endpoints all share a group join it. Expanded groups are drawn as clusters; collapsed ones (`collapse = true`, a list of groups, or `"auto"`, which collapses the largest groups until at most `max_nodes` nodes, default 300, are drawn) become one summary node with member counts and the worst CVSS. Edges inside a collapsed group are dropped, the rest point at the summary node, and duplicates merge with an `×N` label. The size limit now applies to what is drawn, so large scans collapsed by subnet render. Both engines; SVG output carries `usv-cluster` / `usv-node--group` with `data-collapsed`, counts and `data-edge-count`. Also `--group-by` / `--collapse` / `--max-nodes` (CLI), `group_by` / `collapse` / `max_nodes` (`POST /visualize/attack-graph`, and `group_by` on `/analyze/attack-graph`), `AttackGraphBuilder.set_grouping()` / `add_group()`, per-group `groups` statistics, and the template `attack-graphs/segmented_enterprise.toml`. Analysis always uses the full graph.

- **`compare_series()`: diff an ordered series of versions**. Takes the files in order (e.g. engagement snapshots, oldest first) and returns a `SeriesDiffResult`: one `DiffResult` per consecutive pair plus the net first -> last change, with `summary` and `to_dict()`. Each file is loaded once; `ignore_paths` applies to every comparison. Works for every module `compare_files()` supports.
- **MITRE ATLAS axis for the Kill Chain**. `framework = "atlas"` (or `mitre_atlas`) lays techniques out on the 16 ATLAS tactics in matrix order (ATLAS 5.6.0, including AI Model Access and AI Attack Staging). A technique's phase may be a tactic name, a tactic ID (`AML.TA0004`), or a pre-rename "ML ..." name; technique IDs such as `AML.T0051.001` are shown as given. New template `kill-chains/atlas_agent_prompt_injection.tml`; the UI's framework stat reads "ATLAS".
- **"Confirmed by N sources" marker on attack-graph nodes**. A host, vulnerability, privilege, service or exploit can list `sources = [...]` and/or `source_count = N`. With 2 or more, the SVG engine draws a "✓N" chip on the card's top-left corner and the Graphviz engine adds a "✓ N sources" label line; SVG nodes carry `data-source-count` / `data-sources`. The chip lives in the shared graph painter (`SceneNode.sources`), so other graph modules can adopt it; themes can hide it with `badges.sources = false`.

- **SVG engine support for the MAESTRO agent-centric graph (mode 12) — the fifth general-graph painter; completes SVG Engine Phase 3** — the SVG rendering engine (`--render-engine svg` / `render_engine="svg"`) now paints MAESTRO's agent-centric `graph` view natively. With this, every general-graph module (Attack Graphs, Dependency Graph, Component Diagram, DFD, MAESTRO) has an SVG painter.
  - New `svgengine/painters/maestro.py` maps MAESTRO agents into a styled scene: agents become nodes clustered into their primary MAESTRO layer (Security / L6 agents float outside clusters, mirroring the Graphviz path's cross-cutting treatment), colored from the per-layer palette with a red border for agents owning a critical unmitigated threat, and labelled with type/autonomy plus a compact severity-count row. Cross-layer threats with an attack chain become directed edges between the agents they traverse, colored per chain (a chain running through a single agent renders as a labelled dashed self-loop). A `maestro` theme block (7-layer palette + border/chain colors) was added to the engine defaults.
  - **Only the agent-centric `graph` view is SVG-native**: the `layered` architecture view is a fixed 7-band stack and `heatmap` is a Matplotlib chart, so both raise a clear `EngineNotSupportedError` pointing at `view='graph'`. The CLI/API/frontend steer SVG requests to the graph view automatically.
  - 5 `sv_*` presets (`sv_default/dark/security/corporate/minimal`) added to `config_maestro.tml`; emitted SVG carries the interactivity contract (`data-node-id`, `data-kind="agent"`, `data-layer`, `usv-node--agent`, `usv-sev--*`, `usv-edge--chain`, `usv-cluster` groups) with no active content; PNG/PDF via cairosvg.
  - Wired through the CLI (`-m 12 -v graph --render-engine svg`), the REST API (`render_engine` on `POST /visualize/maestro`; when SVG is selected the view defaults to `graph` and the default style maps to `sv_default`; `sv_*` values on `MaestroStyle`), and the frontend `MaestroPanel.vue` (a Render Engine toggle that forces the graph view + sv_* styles under SVG and inlines output via `InteractiveSvg`); `api.js` threads `render_engine` through the MAESTRO visualize paths.
  - 26 tests in `tests/test_svg_maestro.py` (contract, all templates, agent→node/cluster/chain semantics, severity classes, the layered/heatmap view guard, engine-mismatch guards, cairosvg raster, CLI end-to-end). Render tests are gated on the `dot` binary; verified in the container (180 pass across all six SVG general-graph suites, no regression) and via the live REST API.
  - **Packaging fix:** `pyproject.toml` `package-data` now includes `models/*.json`, not just `models/*.tml` — the MAESTRO threat catalog (`maestro_catalog.json`) was previously omitted from installs, so a `pip install`ed MAESTRO (any view) failed to load its catalog.
- **SVG engine support for the Threat Model DFD (mode 1) — the fourth general-graph painter** — the SVG rendering engine (`--render-engine svg` / `render_engine="svg"`) now paints Data Flow Diagrams natively, with trust boundaries as dashed cluster rectangles.
  - The general-graph cluster support gained **dashed borders** (`SceneGroup.dashed`), used for DFD trust boundaries per convention.
  - New `svgengine/painters/threatmodeling.py` maps a threat model's DFD sections into a styled scene: external entities / processes / data stores become distinct card shapes (card / pill / cylinder), directed data flows become labelled edges, and each trust boundary becomes a dashed cluster group (a node lands in its first boundary only, since clusters cannot overlap). It renders the DFD diagram only; STRIDE threat analysis and the report are unaffected, and the SVG path is independent of the pytm/usecvislib analysis engine.
  - 5 `sv_*` presets (`sv_default/dark/security/corporate/minimal`) added to `config_threatmodeling.tml`; a `dfd` theme block (per-element-type fills, data-flow color, trust-boundary styling) added to the engine defaults.
  - Emitted SVG carries the interactivity contract (`data-node-id`, `data-kind` = external/process/datastore, `usv-node--<type>`, `usv-edge--dataflow`, plus dashed `usv-cluster` groups with `data-cluster-id` / `data-label`) with no active content; PNG/PDF via cairosvg.
  - Wired through the CLI (`-m 1 --render-engine svg`), the REST API (`render_engine` on `POST /visualize/threat-model`, `sv_*` values on `ThreatModelStyle`; when the SVG engine is selected the pytm analysis engine is bypassed), and the frontend `ThreatModelPanel.vue` (a Render Engine toggle distinct from the Analysis Engine, forcing usecvislib + sv_* styles under SVG and inlining output via `InteractiveSvg`); `api.js` threads `render_engine` through the threat-model visualize paths.
  - 29 tests in `tests/test_svg_threatmodeling.py` (contract, all templates, element-type shapes, trust-boundary→dashed-cluster counts + labels, data-flow labels, engine-mismatch guards, cairosvg raster, CLI end-to-end). Render tests are gated on the `dot` binary; verified in the container (154 pass across all five SVG general-graph suites, no regression) and via the live REST API. Frontend builds clean. (Also updated `test_svgengine.py::test_unsupported_module_raises` to use `PrivilegeGradient`, since `ThreatModeling` is now supported.)
- **SVG engine support for the Component Diagram (mode 7) — the third general-graph painter, with cluster support** — the SVG rendering engine (`--render-engine svg` / `render_engine="svg"`) now paints layered architecture diagrams natively, and the general-graph path gained **cluster (grouping) support** to make it possible.
  - The shared general-graph path now renders **clusters**: `SceneGroup` carries geometry + colors, `GraphvizJsonLayout` emits each group with members as a Graphviz `cluster_*` subgraph and reads its bounding box back (flipped to top-left origin), and `graph.py::render_graph_svg` paints each group as a labelled background rectangle in the bottom layer (members always paint on top). A `cluster` fallback block was added to the engine theme defaults. This is reusable by any future grouped general-graph module.
  - New `svgengine/painters/componentdiagram.py` maps architecture layers into cluster groups (one per populated layer, colored from a cycled pastel palette) and components into uniformly-colored cards whose **shape varies by type** (frontend/service/cache/queue/cli → card, database/storage → chamfer, external_service → pill) — matching the Graphviz path, where layer background color (not node color) conveys grouping. Typed connections (sync / async / event / bidirectional) map to solid / dashed / dashed / solid edges.
  - 5 `sv_*` presets (`sv_default/dark/security/corporate/minimal`) added to `config_componentdiagram.tml`; a `componentdiagram` theme block (component/connection colors, layer palette, oracle spacing) added to the engine defaults.
  - Emitted SVG carries the interactivity contract (`data-node-id`, `data-kind`, `data-layer`, `usv-node--<type>`, `usv-edge--<style>`, plus `usv-cluster` groups with `data-cluster-id` / `data-label`) with no active content; PNG/PDF via cairosvg.
  - Wired through the CLI (`-m 7 --render-engine svg`), the REST API (`render_engine` on `POST /visualize/component-diagram`, `sv_*` values on `ComponentDiagramStyle`), and the frontend `ArchitecturePanel.vue` — which now carries an engine toggle for **both** the Component Diagram and Dependency Graph (mode 8) sub-views, with SVG-engine output inlined via `InteractiveSvg`; `api.js` threads `render_engine` through both architecture visualize paths.
  - 23 tests in `tests/test_svg_componentdiagram.py` (contract, all templates, layer→cluster counts + labels, node-type and connection-style semantics, engine-mismatch guards, cairosvg raster, CLI end-to-end). Render tests are gated on the `dot` binary; verified in the container (all pass, no regression in the m3/m8/engine SVG suites — 125 total across the four SVG general-graph suites) and via the live REST API. Frontend builds clean.
- **SVG engine support for the Dependency Graph (mode 8) — the second general-graph painter** — the SVG rendering engine (`--render-engine svg` / `render_engine="svg"`) now paints module dependency graphs natively, reusing the Phase 3 general-graph path opened by Attack Graphs (see `devnotes/SVG_ENGINE_PHASE3.md`).
  - New `svgengine/painters/dependencygraph.py` maps module data into a styled scene and delegates layout to the `GraphvizJsonLayout` oracle and painting to the shared `graph.py::render_graph_svg` — so it required **no new engine infrastructure**, only a data-to-scene mapping. Internal modules are colored by group (a group's color is its category), external dependencies get a muted card, node size scales with SLOC, dependency-edge width reflects the declared weight, framework/runtime edges are dashed, and circular-dependency edges are drawn bold + red with a `⚠ circular` label — mirroring the Graphviz path's semantics. External modules are recognized from both `type = "external"` and an explicit `external = true` boolean (the Graphviz path only honored the former, so the example template's external deps now render correctly under the SVG engine).
  - 5 `sv_*` presets (`sv_default/dark/security/corporate/minimal`) added to `config_dependencygraph.tml`; a `dependencygraph` theme block (per-group fills, external/circular styling, oracle spacing) added to the engine defaults. Group colors live in the engine defaults and are inherited by every preset.
  - Emitted SVG carries the interactivity contract (`data-node-id`, `data-kind`, `usv-node--module` / `usv-node--external`, `usv-edge--dependency` / `usv-edge--circular`, `data-group` / `data-sloc`) with no active content; PNG/PDF via cairosvg.
  - Wired through the CLI (`-m 8 --render-engine svg`) and the REST API (`render_engine` on `POST /visualize/dependency-graph`, `sv_*` values on `DependencyGraphStyle`). The frontend engine toggle is deferred to the Component Diagram (mode 7) SVG work, since both diagram types share `ArchitecturePanel.vue`.
  - 23 tests in `tests/test_svg_dependencygraph.py` (contract, all templates, group/external/circular/SLOC semantics, engine-mismatch guards, cairosvg raster, CLI end-to-end). Render tests are gated on the `dot` binary; verified in the container (all 23 pass, no regression in the existing SVG suites) and via the live REST API.
- **SVG engine support for Attack Graphs (mode 3) — the first general-graph painter** — the SVG rendering engine (`--render-engine svg` / `render_engine="svg"`) now paints attack graphs natively, opening SVG Engine Phase 3 (general graphs; see `devnotes/SVG_ENGINE_PHASE3.md`).
  - New `svgengine/layout.py::GraphvizJsonLayout` uses Graphviz purely as an invisible **layout oracle**: it builds a minimal DOT document from the scene (node IDs + our own text-metric sizes + the edge list), pipes it through `graphviz.pipe("dot", "json0", …)`, and reads back node centers and edge B-spline control points — Graphviz computes geometry, we paint the SVG. Sizes are fed in inches (`pixels / 72`, `fixedsize=true`) so one returned point maps 1:1 to one engine pixel; coordinates are converted from Graphviz's bottom-left origin to the engine's top-left convention. This path **requires the system `dot` binary** (unlike the native-layout painters); the networkx spring fallback is deferred.
  - New shared `svgengine/painters/graph.py::render_graph_svg` paints any fully-styled general-graph `Scene` (edges as Bézier paths through the oracle's control points, with a straight border-to-border fallback), so future general-graph modules (Dependency Graph, Component Diagram, DFD, MAESTRO agent graph) reuse it. Adds a `spline_path_d` primitive to `shapes.py` and a `width` field to `SceneEdge`.
  - New `svgengine/painters/attackgraphs.py` maps attack-graph data into a styled scene: typed nodes (host / vulnerability / privilege / service / exploit, each with a distinct card/pill/chamfer shape and theme color) and typed edges (network / exploit / structural host-to-vuln). Vulnerability nodes recolor by CVSS severity (reusing the module's own CVSS helpers) and carry a CVSS badge, mirroring the Graphviz path's semantics.
  - 5 `sv_*` presets (`sv_default/dark/security/corporate/minimal`) added to `config_attackgraphs.tml`; an `attackgraph` theme block (per-kind fills, edge-kind colors, oracle spacing) added to the engine defaults.
  - Emitted SVG carries the full interactivity contract (`data-node-id`, `data-kind`, `usv-node--<kind>`, `usv-edge--<kind>`, `usv-sev--*`, per-vuln CVSS badge) with no active content; PNG/PDF via cairosvg.
  - Wired through the CLI (`-m 3 --render-engine svg`), the REST API (`render_engine` on `POST /visualize/attack-graph`, `sv_*` values on `AttackGraphStyle`), and the frontend `AttackGraphPanel.vue` (engine toggle + inlined `InteractiveSvg` display path).
  - 31 tests in `tests/test_svg_attackgraphs.py` (contract, all templates, node/edge-kind and severity semantics, CVSS badges, engine-mismatch guards, cairosvg raster, CLI end-to-end). Render tests are gated on the `dot` binary; verified in the container (all 31 pass) and via the live REST API + CLI.
- **SVG engine support for the Incident Timeline (mode 10), all four render modes** — the SVG rendering engine (`--render-engine svg` / `render_engine="svg"`) now paints incident timelines natively, completing SVG Engine Phase 2 across every Tier-1 module (see `devnotes/SVG_ENGINE_DESIGN.md`, T2.3).
  - New `svgengine/painters/timeline.py` reimplements all four Matplotlib modes as native SVG: `swimlane` (lanes × time axis with duration bars), `gantt` (one bar per event), `vertical` (center-line with alternating annotations), and `compact` (single strip). Events are placed by scaling timestamps onto a pixel axis (pure `timedelta` math — no Matplotlib, no Graphviz), response `[[phases]]` shade the background, and labels are greedily staggered into tiers to avoid overlap. Severity marker colors come from the module (fixed), so SVG output stays color-consistent with the Matplotlib engine.
  - Adds `dot` / `band` / `anchored_text` primitives to the engine's `shapes` module and a `timeline` block to the engine theme defaults (lane/phase/axis colors).
  - 5 `sv_*` presets (`sv_default/dark/print/corporate/minimal`) in `config_timeline.tml`.
  - Emitted SVG carries the interactivity contract (`data-node-id`, `data-severity`, `data-timestamp`, `usv-sev--*` classes, `usv-phase` bands, severity legend) with no active content; PNG/PDF via cairosvg.
  - Wired through the CLI (`-m 10 --render-engine svg -v <mode>`), the REST API (`render_engine` on `POST /visualize/timeline`, `sv_*` values on `TimelineStyle`), and the frontend `TimelinePanel.vue` (engine toggle + inlined `InteractiveSvg` for the SVG engine; Matplotlib output stays an `<img>`).
  - 39 tests in `tests/test_svg_timeline.py` (contract, all templates × 4 modes, severity/phase semantics, empty-timeline fallback, engine-mismatch guards, cairosvg raster per mode, CLI end-to-end per mode).
- **SVG engine support for the Vulnerability Dependency Tree (mode 11)** — the SVG rendering engine (`--render-engine svg` / `render_engine="svg"`) now paints supply-chain trees natively, joining Attack Trees (mode 0) and Kill Chain (mode 9). Continues SVG Engine Phase 2 (see `devnotes/SVG_ENGINE_DESIGN.md`, T2.4).
  - New `svgengine/painters/vulntree.py` builds the scene on the engine's `TidyTreeLayout` (Reingold–Tilford), so the tree renders without the system Graphviz binary. Node fill is driven by each package's highest CVE severity, direct dependencies get a bolder border, and an edge into a known-exploited package is drawn bold and dark — mirroring the Graphviz path's semantics. All three render modes (`tree` / `vulnerable_only` / `critical_path`) are honoured through the module's own `_visible_nodes()`, and multi-root supply chains lay out under a hidden synthetic root.
  - 5 `sv_*` presets (`sv_default/dark/security/corporate/minimal`) added to `config_vulntree.tml`; a `vulntree` theme block (direct-border + exploited-edge styling) added to the engine defaults.
  - Emitted SVG carries the full interactivity contract (`data-node-id`, `usv-sev--*` / `usv-node--direct` / `usv-edge--exploited` classes, per-package CVSS badge) with no active content; PNG/PDF via cairosvg.
  - Wired through the CLI (`-m 11 --render-engine svg`), the REST API (`render_engine` on `POST /visualize/vuln-tree`, `sv_*` values on `VulnTreeStyle`), and the frontend `VulnTreePanel.vue` (engine toggle + inlined `InteractiveSvg` display path).
  - 30 tests in `tests/test_svg_vulntree.py` (contract, all templates × modes, exploited/direct semantics, engine-mismatch guards, cairosvg raster, CLI end-to-end).
- **Render gallery** at https://vulnex.github.io/usecvislib-gallery/ (repository [vulnex/usecvislib-gallery](https://github.com/vulnex/usecvislib-gallery)): every bundled template rendered with every engine, view and style preset, in PNG, SVG, PDF and DOT. The README and the CLI, template, custom-diagram, MAESTRO and Python API guides link to it.
- `scripts/build_gallery.py` regenerates the gallery inside the API Docker image. It fails if any render errors or if an output contains a home-directory path or an e-mail address.
- **Byte-pair digraph chart for binary analysis** (`-v digraph`, `visualize_digraph()`, `visualization_type=digraph`): a 256x256 plot of how often byte B follows byte A, on a log scale, with guides at the printable ASCII range. Code, text, UTF-16, compressed and encrypted data each leave a distinct pattern. All 12 `bv_*` presets apply (a preset without a `digraph` section uses its heatmap colors), and `all` now produces five charts. `byte_pair_counts()` returns the underlying counts. Requested by the BytesRevealer integration.
- `BinVis(display_name=...)` sets the name in chart titles; `""` gives titles without a name.

### Security

- **Rate limits apply per client behind the dashboard.** The API saw every dashboard request as coming from nginx, so all users shared one rate-limit bucket (and logs showed nginx's address). docker-compose now gives nginx a fixed address (10.231.10.10 on the `frontend` network, 10.231.10.0/24; `FRONTEND_PROXY_IP` / `FRONTEND_SUBNET` change them) and the API takes the client address from `X-Forwarded-For` only from there (`FORWARDED_ALLOW_IPS`), so a client that reaches the API directly cannot set its own. The API port is now published on 127.0.0.1 only by default (`API_BIND_ADDRESS=0.0.0.0` exposes it as before). Recreate the networks to apply: `docker compose down && docker compose up -d`.

- **Batch upload filenames no longer reach the file system** (`POST /batch/visualize`). Each item's output path was built from the upload's own filename, so a name holding `../` or an absolute path wrote the output outside the batch directory, and the request's cleanup then removed files there matching that name. Outputs are now named by position in the batch, and the filename is used only for display, without any directory part. Same-named files in one batch no longer overwrite each other. The suggested download names from `/convert`, `/report/*` and `/export/data` also drop any directory part.

- **Graph-complexity limit enforced on the SVG general-graph path** — the SVG engine bypasses `_render_impl`, so the Graphviz path's `utils.check_graph_complexity` DoS guard did not apply to it. The check now runs in the shared `render_graph_svg` before the Graphviz layout oracle is invoked, bounding every general-graph painter the same way as the Graphviz path and the attack-tree SVG painter.

### Changed

- **Gallery review decisions (2026-10-29):**
  - **MAESTRO layers in stack order.** The layered view and the heatmap now run L7 down to L1 (they used L7, L3, L1, L2, L4, L5, L6).
  - **Legends in the SVG engine.** Attack trees, attack graphs and threat-model DFDs end with a legend of what they draw: severity fills, node kinds, line styles, AND / OR gates, inferred nodes, the "*" on derived CVSS scores. `legend.show = false` in a theme turns them off. Legends wrap onto several rows when wider than the diagram.
  - **DFD data stores are cylinders** in the SVG engine (were octagons).
  - **Minor review findings:**
    - Binary charts: wind rose angles are byte values; distribution on a log axis when one value dominates (`y_scale`); zero entropy above the axis; offsets in KB / MB; one figure size for every preset; `bv_cyber` dark; distinct sunset and rainbow palettes.
    - Graphviz attack-graph presets show severity: critical in the preset's color, with a double border; lower severities faded.
    - MAESTRO: dark notes on dark presets in the preset's font; graph count colors follow the node fill; one self-loop per agent for single-agent chains; `sv_dark` agents themed.
    - Templates:
      - kubernetes: a users icon for external traffic, fewer edges;
      - zero-trust: spacing, and monitoring connected;
      - risk-matrix: risks clustered by category, spline edges.
    - Wording: "2 CVEs"; MAESTRO heatmap title and agent rows; trend count panels with whole-number ticks and a zero above the axis.
  - **Graphviz bitmaps at 192 dpi** (PNG and other raster formats; was 96). SVG and PDF are unchanged; a graph's own `dpi` wins.
- `docs/MCP_TOOLS.md` describes usecvislib-mcp 0.5.0: 65 tools, 19 resources, 10 prompts (kill chain, incident timeline, vulnerability tree, MAESTRO, the drift tool `render_drift`, grouping / collapse / keep, `render_engine` and `shine`).
- **One module table** (`usecvislib.registry`). It lists each visualization module's CLI mode, label, key and class. `BatchProcessor` (and through it `compare_files`, the API's batch / export / compare routes) and the CLI's mode list, mode check and SVG-engine check are built from it, and the SVG mode list comes from the registered painters instead of being copied by hand.
- **matplotlib pinned to 3.10.8** (was `>=3.7.0`) so text metrics — and therefore SVG-engine layout and golden-file bytes — are identical across the Python 3.10–3.13 CI matrix and dev machines; the attack-tree SVG golden was regenerated against the pinned version.
- Frontend main content now widens to fill the viewport (capped at 2200px) instead of a fixed narrow column, and the footer copyright reads 2025-2026 (release year through current year).

### Fixed

- **Render gallery review (2026-10-29).** Every gallery image was reviewed by eye. Fixes:
  - **Cluster titles struck by edges.** Graphviz routes edges through a cluster's title band. `render_graph` now moves a struck title to the left, center or right of its band, wherever fewer edges and edge labels cross it (`labeljust`; nodes and edges do not move). The SVG engine makes the same choice and paints titles above the edges with a halo in the cluster's fill. A title is now its own `usv-label--cluster` group with the cluster's `data-cluster-id`. Struck titles across the gallery: 192 → 110, and the SVG-engine titles still crossed are drawn over the edge.
  - **SVG timeline:** side-by-side labels keep a 12px gap (two labels read as one string), labels pushed away from their marker get a leader line where it crosses no other label, and swimlane markers keep half a lane of room on each side instead of sitting on the band's edge.
  - **Attack-graph exploit nodes** in the default style use the preset font (they fell back to a larger Times).
  - **Mermaid:** the theme chosen with `-t` or on `POST /visualize/mermaid` wins over a config file's theme (dark renders of the templates came out in the default theme).
  - **Readable labels.**
    - Light fills with white text (1.9–2.7:1) get dark text: `at_sunset`, `at_steel`, `ag_steel` services, the kill-chain technique base, the `tm_default` / `tm_stride` data stores and externals, and custom-diagram template node types.
    - The ransomware tree's coral root and goal turn `#e03131`.
    - The attack-tree SVG engine picks label color by contrast when a template sets only a fill.
    - Removed drift elements and inferred kill-chain techniques fade the fill only; the label stays opaque in a readable color (`utils.blend_color`).
  - **`sv_minimal` shows the diagram title,** like the Graphviz minimal presets.
  - **Symbols in SVG-engine PNG / PDF:** a line with an arrow, math or misc symbol (e.g. "⚠ circular") is set in DejaVu Sans, because cairosvg has no per-glyph font fallback and Carlito has no ⚠.
  - **Templates:**
    - AWS attack-tree edge severities match their CVSS.
    - The corporate network routes Internet traffic through its firewall.
    - `binvis_config.toml` differs from the defaults.
    - The npm vulnerability tree has clean and medium-only branches, so its three modes differ.
- **Privilege Gradient SVG engine: kept components without a group.** With `render_engine="svg"`, grouping, `collapse` and `keep="inversions"`, an inversion endpoint that belongs to no group crashed the render (`KeyError: None`). It is now drawn on its own, as the Graphviz engine already did. Found by the MCP server's tests.
- **Image uploads work in the Docker image.** The image had no `/app/images` directory, so the `image_uploads` volume mounted there was owned by root and `POST /images/upload` failed with 500 (`PermissionError`) for the non-root API user. The Dockerfile now creates it, owned by `appuser`. An existing volume keeps its old owner; fix it once with `docker compose exec -u root usecvislib-api chown appuser:appuser /app/images`.
- **Matplotlib charts are safe to draw from several threads.** pyplot keeps global state: binary charts saved and closed whichever figure was current, and the trend chart changes `rcParams` while saving. Concurrent draws (the batch thread pool, API worker threads) could therefore mix figures or settings. Binary charts, the incident timeline, the trend chart and the MAESTRO heatmap now hold one shared lock (`utils.MATPLOTLIB_LOCK`) while they build or save a figure. Graphviz and SVG-engine renders are not affected and still run in parallel.
- **Analysis requests no longer block the API.** The 44 routes under the analyze rate limit (`/analyze/*`, `/validate/*`, `/export/*`, `/diff/compare`, `/convert`, `/report/*`, MAESTRO catalog and export, custom-diagram stats / validate, cloud code generation) ran their library work on the event loop with no time limit, so one slow analysis held up every other request. They now run in the worker pool (`helpers.in_worker`) and return 504 after `REQUEST_TIMEOUT_ANALYZE` (default 60 s), as renders already did after `REQUEST_TIMEOUT_VISUALIZE`. The OpenAPI schema is unchanged.
- **Progress streams work with API auth on.** `EventSource` cannot send the `X-API-Key` header, so `GET /progress/{job_id}` always failed with 401 when auth was enabled. Starting a job (`POST /jobs/start-demo`) now returns a `progress_token`, and `progress_url` includes it as `?token=`. The token opens only that job's stream, expires after `JOB_TOKEN_TTL` seconds (default 600), is revoked when the job's progress is cleared, and is stored only as a hash. The API key never goes in a URL.
- **Attack-graph cycle analysis no longer hangs on dense graphs.** `find_cycles()` and `get_graph_metrics()` (`POST /analyze/graph-metrics`) listed every simple cycle, a number that grows exponentially with density: a 12-host fully connected network did not finish. `find_cycles()` now returns at most `MAX_CYCLES` (1000; `limit=` changes it, `None` lists all). Metrics count up to 1000 and set the new `cycles_truncated` when there are more; the dashboard shows "1000+".
- **Builder temp files are cleaned up for every module.**
  - The temp JSON a builder writes is now removed by `VisualizationBase` when the instance is garbage collected. Before, `KillChain`, `IncidentTimeline` and `VulnDependencyTree` had no cleanup, so every `to_kill_chain()` / `to_timeline()` / `to_vuln_tree()` left a file in the temp directory. A constructor that raises no longer leaves its file behind either.
  - `TrendChart` deleted its builder input after the first `load()`, so a second `load()` or `build()` failed; the input now lives as long as the chart.
  - `TimelineBuilder.to_timeline()` and `VulnTreeBuilder.to_vuln_tree()` take `render_engine`, as the other builders do (both modules have SVG painters).
  - Builder data is written with dates as ISO strings.
- **`render_diff()` accepts TOML files with dates.** Unquoted TOML dates (`discovered = 2026-10-01`) load as date objects, and writing the merged graph failed with `TypeError: Object of type date is not JSON serializable`. They are now written as ISO strings.
- **Batch processing (library) fixes.**
  - `aggregate_stats()` counted attack-graph hosts and network edges twice (once in `total_nodes` / `total_edges`, which already include them, and once more on their own). It now uses the totals; hosts and network edges count only when a module reports no totals.
  - `avg_cvss` is now weighted by each file's vulnerability count, so a file without vulnerabilities no longer pulls it toward 0.
  - Inputs with the same stem (`a/net.toml` and `b/net.toml` from `process_directory(recursive=True)`) wrote the same output file. They now get `net`, `net-2`, … in input order (`BatchProcessor.output_names()`), and directory scans are sorted.
  - `render_engine="svg"` failed every file in `binary` mode with a `TypeError`; it is now ignored there, since binary charts are Matplotlib in any format.
  - `process_batch()`, `AsyncBatchProcessor` and `process_files_async()` take `render_engine` (and `process_files_async()` takes `style`) and pass it on.
- **Slow renders and batches are no longer cut off by the dashboard.** The dashboard's nginx proxy and its default client timeout both stopped waiting after 60 s, before the API's own limits (120 s for renders, 300 s for batch), so a slow request failed with a proxy or network error instead of the API's result or 504. The proxy now waits 310 s and the client 130 s (batch already had 300 s).
- **Dashboard client fixes.** Image previews were plain `<img>` URLs that cannot carry the API key, so with auth on every preview failed with 401; they are now fetched with the key and shown as object URLs (released when the image is deleted). The critical-nodes analysis sent `top_n`, which the API ignores (it reads `limit`), so it always returned 10. Compare sent each ignore path as its own `ignore_paths` parameter, and only the last one was applied; they are now sent comma-separated, as the API expects.
- **The Export panel lists sections again.** The dashboard asked for them with `POST /export/sections` and a file, but the route was `GET` with a required `mode`, so the request failed and the section list was always empty. `POST /export/sections` now takes the file and detects its mode as `/export/data` does (`mode` can still be given). Both routes are now rate limited.
- **Uploaded images render when API auth is on.** `POST /images/upload` stores an image under the caller's API key, but the render endpoints looked up `image_id` references in the shared namespace, so with auth enabled every reference was dropped with a warning. The lookup now uses the request's verified key (`request.state.api_key`, set by `verify_api_key`).
- **SVG output with icons is self-contained.** Graphviz SVGs (every Graphviz module) and cloud-diagram SVGs linked node icons by absolute file path: temp thumbnails deleted at exit, or the icon's location in `site-packages`. Shared SVGs showed no icons and disclosed local paths, often including the user's home directory. Local images are now embedded as `data:` URIs (`utils.embed_svg_images`, applied by the new `utils.render_graph`). DOT output still references icon files, since Graphviz needs them to render.
- **Vulnerability tree output is reproducible.** Nodes and edges were emitted in set order, which follows Python's per-process string hash seed, so the same input gave different SVG bytes (and potentially a different Graphviz layout) on each run. `_visible_nodes()` now returns dependencies in declaration order.
- **Custom diagrams with force layouts are reproducible.** The `force`, `grid` and `sfdp` layouts (Graphviz `fdp`, `neato`, `sfdp`) started from a random placement, so a diagram such as the network topology template changed size and shape on every render. They now use a fixed seed (`start=1`).
- **Cloud diagrams with an empty cluster render.** A cluster without nodes generated an empty `with Cluster(...):` block, so the diagram failed with a Python `IndentationError`. It now renders as an empty cluster and logs a warning.
- **Batch processing covers every file-based module.** `BatchProcessor` / `process_batch()` accepted only `attack_tree`, `attack_graph`, `threat_model` and `binary`; `privilege_gradient`, `component_diagram`, `dependency_graph`, `kill_chain`, `incident_timeline`, `vuln_tree` and `maestro` raised "Unknown module type". They now build through the shared `build()` path.
- **Binary charts are much faster on large files.** Sliding-window entropy built a `Counter` per window, and the byte distribution and wind rose counted byte by byte in Python. They are now vectorised with NumPy: on a 50 MB file all five charts take about 13 s instead of about 85 s (entropy 64 s to 9 s, wind rose 11 s to 0.4 s), and results are unchanged.
- **The wind rose is described as what it draws**, a polar histogram of byte values (one direction per value), not "byte pair patterns"; its title is now "Byte Value Wind Rose". The new digraph chart is the byte-pair view.
- **`POST /visualize/binary` with `visualization_type=all` returns every chart.** It rendered all charts but returned only the entropy image. It now returns JSON, `{"charts": [{"type", "content_type", "filename", "data"}]}` with base64 data, so one upload and one rate-limit hit give all five charts.
- **Partial binary `config_json` no longer resets other fields.** The API merged whole Pydantic models, so sending one field wrote every other field's schema default over the library's defaults (e.g. any `wind_rose` setting moved the radial labels from 22.5 to 0 degrees). Only the fields a client sends are applied now, and the `rlabel_position` schema default matches the library.
- **Binary chart titles no longer show the server's temp file name** (`upload_<hex>.bin`). The new optional `title` form field sets the name; without it the titles carry none.
- **Binary charts render when the API runs on macOS.** `binvis.py` used Matplotlib's default backend, and on macOS that GUI backend refuses to create figures on the worker threads the API renders on, so every binary chart returned 500. It now selects the non-interactive `Agg` backend like the timeline and MAESTRO modules. Linux (and the container) already defaulted to `Agg`.
- **API endpoints return the right status for bad uploads and timeouts.** Most routers caught every exception in a generic `except Exception`, so an unsupported file extension (400), an oversized upload (413) and a render timeout (504) all came back as 500; malformed config also gave 500 on several analyze/validate endpoints and on cloud/mermaid analyze and export. The routers now share one request helper (`TempFiles` + `handle_errors` in `api/helpers.py`) that passes those through, maps library errors to 400 and everything else to a generic 500. It also removes the request's temp files on every path: the resolved-image copy and partial outputs leaked on some error paths, a timed-out render's late output was never removed, and a failed batch left its output directory behind. Batch items that fail with an unexpected error now report "Processing failed" instead of the raw exception text.
- **Oversized requests are rejected while they stream in.** There was no limit on a request body: Starlette spools a multipart upload to disk in full before the endpoint runs, so the per-endpoint size checks came after any amount of disk had been used, and `save_upload_file` then read the whole upload into memory. A new `RequestSizeLimitMiddleware` answers 413 for a `Content-Length` over `MAX_REQUEST_BODY_SIZE` (default 51 MB: the 50 MB binary limit plus framing; set it with the environment variable of that name) and stops reading a chunked body once it passes the limit. Uploads are copied to disk in 1 MB chunks and stop at the per-file limit, and image uploads read at most one byte past theirs.
- **Icon thumbnails no longer pile up in the temp directory.** A large icon (over 64 px) was resized into a new randomly named temp file on every render, deleted only when the process exited, so the long-running API server accumulated files (and an ever-growing list) until restart. Thumbnails now go into the shared icon cache (`usecvislib_icon_cache`, symlink-safe), named by the icon's path, size and modification time, written atomically and reused across renders; the cache grows with the number of distinct icons, not with renders. Renders with icons are now also deterministic.
- **API batch, export and compare cover every file-based module, and batch takes binaries.** `0.6.0` taught the library's `BatchProcessor` and `compare_files()` every module, but the API endpoints kept their own dispatch: `/batch/visualize` handled four modes, `/export/data` and `/diff/compare` three. All three now use the library's module registry, so privilege gradient, component diagram, dependency graph, kill chain, incident timeline, vulnerability tree and MAESTRO work too; `VisualizationMode` gains `kill_chain`, `incident_timeline`, `vuln_tree` and `maestro`. Export and compare auto-detect every module (the UI's Export and Compare panels send no mode), and `/export/sections` lists each module's sections. `/batch/visualize?mode=binary` (BytesRevealer B7) renders one chart per file, chosen with `visualization_type` (default `entropy`); the Batch panel offered Binary Analysis already but always got a 400. The panel now lists every module, with a chart picker for binaries, and `/styles` adds the component diagram, dependency graph and MAESTRO presets.
- **CORS** allows `DELETE` (for `DELETE /images/{id}`) and exposes `Content-Disposition` and `Retry-After` to browser clients.
- **429 responses carry `Retry-After`** with the seconds until the rate-limit window resets.
- **Reports list only files they wrote.** `ReportGenerator.generate_report()` listed a CSV per config section, but no visualization class provides `export_csv`, so none of those CSVs were written. Tabular sections (lists of objects, or objects keyed by ID) are now written directly, and only files that exist are returned.
- **`compare_files()` covers every file-based module.** It accepted only `attack_tree`, `attack_graph` and `threat_model`, although the diff itself works on any loaded config; it now accepts the same module types as batch processing (except `binary`).

## [0.5.0] - 2026-08-27

### Added

- **Kill Chain / MITRE ATT&CK visualization (CLI mode 9)** — first-class module for mapping attack progression through a standardized framework
  - Frameworks: Lockheed Martin Cyber Kill Chain (7 phases), MITRE ATT&CK Enterprise (14 tactics), and custom phase axes declared in the input file
  - Techniques carry `detected` / `mitigated` coverage flags that drive detection-gap heat coloring (green = both, amber = one, red = neither) and a per-card D/M coverage chip, plus `analyze_coverage_gaps()` for undetected/unmitigated/critical-gap lists
  - Incidents declare ordered technique paths, drawn as cross-column connectors
  - SVG-native swimlane render on the engine's `LinearLayout` (phase-column headers + stacked technique cards + phase-progression flow arrow), selectable with `--render-engine svg` and the `sv_*` presets; Graphviz path renders ranked phase clusters (`kc_default`, `kc_light`, `kc_coverage`)
  - `KillChain` core class, `KillChainBuilder` fluent API, `config_killchain.tml` styles, 3 templates in `templates/kill-chains/`, and API endpoints `POST /visualize|/analyze|/validate/kill-chain`
  - 33 tests in `tests/test_killchain.py` + `tests/test_api_killchain.py`
- **Incident Timeline visualization (CLI mode 10)** — first-class module rendering the chronology of a security incident for IR workflows
  - Matplotlib-based with four render modes selectable via `-v` (CLI) / `mode=` (API): `swimlane` (default, lanes by asset/actor with a label de-collision packer), `gantt` (one duration bar per event), `vertical` (top-down with alternating annotations), and `compact` (single strip)
  - Events carry `severity` (drives marker/bar coloring), an optional `duration`, an optional ATT&CK `technique` tag, and a `lane`; response `[[phases]]` (Detection → Containment → Eradication → Recovery) shade the background and drive MTTD/MTTC/MTTR response metrics
  - `analyze` reports severity distribution, per-lane counts, time span, tagged-event count and response metrics; `IncidentTimeline` core class, `TimelineBuilder` fluent API, `config_timeline.tml` (6 presets: `tl_default/light/dark/print/minimal/corporate`), 3 templates in `templates/timelines/`, and API endpoints `POST /visualize|/analyze|/validate/timeline`
  - `TimelinePanel.vue` frontend tab, and 54 tests in `tests/test_timeline.py` + `tests/test_api_timeline.py`
- **Vulnerability Dependency Tree visualization (CLI mode 11)** — first-class module for software supply-chain / SCA analysis
  - Graphviz-based top-down tree with three render modes selectable via `-v` (CLI) / `mode=` (API): `tree` (default, full dependency tree), `vulnerable_only` (prune to packages that are vulnerable or lead to one), and `critical_path` (prune to paths reaching a critical/high CVE)
  - Node fill is driven by each package's highest CVE severity (critical = purple, high = red, medium = orange, low = yellow, none = green); direct dependencies get a bolder border and known-exploited CVEs draw a bold edge into the affected package
  - `analyze` reports direct/transitive counts, vulnerable/exploited counts, severity distribution, max CVSS, impact propagation (which root packages are exposed by a transitive CVE) and remediation availability (CVEs with a known fixed version); cycle-safe traversal with root inference when `root_packages` is omitted
  - `VulnDependencyTree` core class, `VulnTreeBuilder` fluent API, `config_vulntree.tml` (5 presets: `vt_default/dark/security/corporate/minimal`), 3 templates in `templates/vuln-trees/`, and API endpoints `POST /visualize|/analyze|/validate/vuln-tree`
  - `VulnTreePanel.vue` frontend tab, and 42 tests in `tests/test_vulntree.py` + `tests/test_api_vulntree.py`

### Changed

- **SVG engine (Attack Trees) layout and routing polish**, driven by a Graphviz-vs-SVG comparison across templates:
  - Per-sink collector rails: parents sharing a sink now feed one collector rail with a single arrowhead instead of stacked private rails
  - Symmetric barycenter collision resolution (weighted pool-adjacent-violators) so convergence sinks sit centered under their parents instead of shoved to the margin
  - Single-child chains render straight (parents centered over children's final positions); rail end-caps meet the parent trunk instead of dangling
  - Edge `label=` values (e.g. AND/OR, likelihood) now render as halo text on the connectors
  - `gate="AND|OR"` node chips, adaptive inter-row spacing (7–22% shorter output), chamfered card variant for octagon-family goal nodes, and font-size-scaled card padding so bold titles keep their margins

## [0.4.1] - 2026-05-12

### Added

- **MAESTRO Agent-Centric Graph view (View 2)** — third render view for MAESTRO threat models, completing the three-view set originally specified in `devnotes/MAESTRO_DESIGN.md`
  - Native Graphviz render: agents become nodes clustered by their primary MAESTRO layer (`agent.layers[0]`); only layers actually in use get clusters (canvas stays compact, unlike View 1 which always shows all 7 bands)
  - Cross-layer attack chains render as directed edges. Multi-agent chains use a per-chain color hashed deterministically from the chain id so re-renders stay stable. Chains that run entirely through a single agent (because that agent spans the declared layers) fall back to a labeled self-loop with the layer count, rather than being silently dropped
  - L6 Security rendered as a floating mitigation-summary `note` rather than a peer cluster, matching View 1's treatment of the cross-cutting layer
  - Auto-clustering by `agent.type` when a primary-layer cluster exceeds `cluster_threshold` (default 8)
  - Selectable via `usecvis -m 12 -v graph` (CLI), `POST /visualize/maestro?view=graph` (API), the "Agent Graph" option in the MaestroPanel view dropdown (Vue), or `[render] view = "graph"` (config file)
  - Optional render config: `[render] graph_direction = "LR"` (default) | `"TB"`, `[render] chain_labels = "first"` (default) | `"all"` | `"off"`
  - Distinct from `to_attack_graph()`: that exports an AttackGraph config dict consumed by the AttackGraphs module; this paints MAESTRO's own picture in MAESTRO terminology
- 4 new graph-view unit tests in `tests/test_maestro.py` and 1 new API test in `tests/test_api_maestro.py`
- New `MaestroView.GRAPH = "graph"` enum value in `api/schemas.py`
- Graph view subsection + legend table in `docs/MAESTRO_GUIDE.md`

### Changed

- Moved `CHANGELOG.md` from `devnotes/` to the repository root for visibility
- Per-file version strings synced to 0.4.0 across source headers, Dockerfile LABEL, frontend version readouts, and documentation footers (the 0.4.0 release commit only bumped `pyproject.toml`; this aligns everything else)

## [0.4.0] - 2026-05-11

### Added

- **MAESTRO Agentic AI Threat Modeling (CLI mode 12)**
  - New `MaestroThreatModel` class implementing the Cloud Security Alliance MAESTRO framework (Multi-Agent Environment, Security, Threat, Risk, & Outcome) for agentic AI systems
  - 7 architectural layers: Foundation Models, Data Operations, Agent Frameworks, Infrastructure, Observability, Security (vertical), Agent Ecosystem
  - First-class entities: `Agent` (autonomy level, goals, capabilities, tools, layers_touched), `Asset`, `Threat`, `CrossLayerThreat`, `Mitigation`
  - Built-in threat catalog (`models/maestro_catalog.json`, version `2026.3`): 55 layer threats, 6 cross-layer chains, 93 mitigations, plus best-effort cross-framework tags (11 MITRE ATT&CK, 8 OWASP Agentic Security Initiative T1/T2/T3, 55 NIST AI RMF function tags). Threats added in 2026.3 (informed by the Snyk MAESTRO write-up): `T-L1-008` Sleeper Agents, `T-L5-007` Log Injection (Cover Tracks), `T-L5-008` False-Positive Flooding, `T-L6-008` Compliance Bypass via Policy Interpretation, `T-L7-014` Reputation Manipulation, `T-CL-006` Cascade Failure Propagation
  - Architecture patterns: single-agent, multi-agent, hierarchical, distributed, human-in-the-loop, self-learning, unconstrained-conversational, task-oriented
  - Auto-population of catalog threats from declared agent layers + architecture patterns; pattern × layer mismatches emit warnings rather than attaching phantom threats
  - Two render views: layered architecture (Graphviz with vertical gutter for L6 Security) and severity heatmap (Matplotlib, agents × layers)
  - Auto-clustering of agents within a layer when count exceeds `cluster_threshold` (default 8)
  - 5 style presets: `ma_default`, `ma_dark`, `ma_blueprint`, `ma_severity`, `ma_compact`
  - Cross-reference exports — each round-trips cleanly into the target module with zero validation errors:
    - `to_stride()` — STRIDE / `ThreatModeling` shape with per-entry `mapping` label (exact / partial / informational) and unmapped-percentage in `_meta`
    - `to_attack_graph()` — AttackGraph shape (hosts / vulnerabilities / edges from chain steps)
    - `to_privilege_gradient()` — PrivilegeGradient shape with trust zones derived from agent autonomy levels
  - API router with 8 endpoints: `POST /visualize|/analyze|/validate/maestro`, `POST /analyze/maestro/threats` (filterable detail), `POST /maestro/export/{stride|attack-graph|privilege-gradient}`, `GET /maestro/catalog`, `GET /maestro/catalog/{layer}`
  - Vue 3 panel (`MaestroPanel.vue`) with config editor, generate / analyze / validate / threat-list / catalog-browser actions, severity heatmap stat grid, per-layer threat-count bars, warnings surface, and filterable threat list
  - 5 templates: `single-agent-rag.toml`, `multi-agent-support.toml`, `autonomous-soc-agent.toml`, `agent-marketplace.toml`, `financial-trading-chain.toml` (the last demonstrates full L1->L7 vertical attack chain propagation across 5 agents and 3 cross-layer chains; uses 2026.3 threats including Sleeper Agents, Log Injection, Compliance Bypass, Cascade Failure)
  - 54 unit + API tests (`test_maestro.py`, `test_api_maestro.py`)
  - Design document: `devnotes/MAESTRO_DESIGN.md`
  - User guide: `docs/MAESTRO_GUIDE.md` — covers configuration, render views, style presets, authoring tips, cross-reference exports, and troubleshooting

- **MCP Server (`usecvislib-mcp` v0.4.0)**
  - Streamable-HTTP transport support via `USECVISLIB_MCP_TRANSPORT=streamable-http`
  - API key authentication for HTTP transports (`USECVISLIB_MCP_API_KEY`) using SHA-256 hashed constant-time comparison
  - `/health` endpoint (unauthenticated) for container health checks
  - Production `Dockerfile` based on usecvislib-api image with streamable-http defaults
  - `usecvislib-mcp` service in `docker-compose.yml` (port 8001, depends on usecvislib-api)
  - `README.md` with installation, transport options, authentication, Docker deployment, client setup examples
  - `docs/MCP_TOOLS.md` comprehensive tool reference (49 tools, 15 resources, 6 prompts)
  - 130 tests (all passing) — added `test_auth.py` (4 tests) and new config getter tests (7 tests)
  - `uvicorn` dependency for HTTP transport serving
  - MCP environment variables in `.env.example`

- **MCP Server (`usecvislib-mcp` v0.3.0)**
  - New `usecvislib-mcp` package (sibling repo) wrapping USecVisLib via the MCP SDK's `FastMCP` class
  - 49 MCP tools across 13 modules:
    - Attack Trees (4): `generate_attack_tree`, `validate_attack_tree`, `get_attack_tree_stats`, `build_attack_tree_from_spec`
    - Attack Graphs (5): `generate_attack_graph`, `validate_attack_graph`, `get_attack_graph_stats`, `find_attack_paths`, `analyze_critical_nodes`
    - Threat Models (4): `generate_threat_model`, `validate_threat_model`, `get_threat_model_stats`, `analyze_stride_threats`
    - Mermaid (1): `render_mermaid`
    - Binary Analysis (5): `analyze_binary_entropy`, `analyze_binary_distribution`, `analyze_binary_heatmap`, `analyze_binary_all`, `get_binary_stats`
    - Cloud Diagrams (6): `generate_cloud_diagram`, `validate_cloud_diagram`, `get_cloud_diagram_stats`, `search_cloud_icons`, `list_cloud_providers`, `list_cloud_icons`
    - Privilege Gradient (5): `generate_privilege_gradient`, `validate_privilege_gradient`, `get_privilege_gradient_stats`, `detect_privilege_inversions`, `analyze_zone_influence`
    - Custom Diagrams (3): `generate_custom_diagram`, `validate_custom_diagram`, `get_custom_diagram_stats`
    - Architecture (6): `generate_component_diagram`, `validate_component_diagram`, `get_component_diagram_stats`, `generate_dependency_graph`, `validate_dependency_graph`, `get_dependency_graph_stats`
    - Utilities (4): `convert_to_mermaid`, `calculate_cvss_score`, `detect_config_type`, `list_shapes`
    - Batch (1): `batch_process` — parallel processing of multiple configs via `process_batch()`
    - Export (2): `export_data` (JSON/CSV/YAML/Markdown), `generate_report` (multi-format report generation via `ReportGenerator`)
    - Analysis (3): `find_chokepoints`, `analyze_centrality` (betweenness centrality), `compare_visualizations` (structural diff via `compare_files()`)
  - 15 MCP resources:
    - Template browsing: `usecvislib://templates/list`, `usecvislib://templates/{category}/list`, `usecvislib://templates/{category}/{name}`
    - Style catalog: `usecvislib://styles/list`, `usecvislib://styles/{visualization_type}`
    - Config schemas: `usecvislib://schemas/attack-tree`, `usecvislib://schemas/attack-graph`, `usecvislib://schemas/threat-model`, `usecvislib://schemas/mermaid`, `usecvislib://schemas/binary-analysis`, `usecvislib://schemas/cloud-diagram`, `usecvislib://schemas/privilege-gradient`, `usecvislib://schemas/custom-diagram`, `usecvislib://schemas/component-diagram`, `usecvislib://schemas/dependency-graph`
  - 6 MCP prompt templates: `create_attack_tree`, `create_threat_model`, `create_attack_graph`, `analyze_binary`, `create_privilege_gradient`, `review_cloud_security`
  - Skill directory (`skill/SKILL.md`) with visualization selection guide, per-type configuration best practices, style recommendations by audience, 4 multi-step workflow orchestrations (Comprehensive Security Assessment, Binary Triage Pipeline, Cloud Security Review, Attack Surface Mapping), export/output guidance, and auto-detection guidance
  - 3 example JSON configs: `attack_tree_web_app.json`, `threat_model_microservice.json`, `cloud_aws_three_tier.json`
  - Core infrastructure: env-based config, file/base64 output modes, async executor wrapping, temp file lifecycle management, Pattern A and Pattern B helper functions
  - 119 tests (all passing in Docker with Graphviz + mermaid-cli + diagrams)
  - Entry point: `usecvislib-mcp = "usecvislib_mcp.server:main"`

## [0.3.4] - 2026-02-14

### Security

- **Critical & High Security Fixes** (commit `a5e113e`)
  - C1: DOT injection prevention — `sanitize_node_id()` applied across 5 visualization modules
  - C3: SVG XXE prevention — reject `<!DOCTYPE` and `<!ENTITY` in SVG inputs
  - H1: SVG XXE hardening in image validation
  - H2: Cache directory verification using `O_DIRECTORY|O_NOFOLLOW` flags
  - H3: Graph complexity limits — max 10,000 nodes, 50,000 edges via `check_graph_complexity()`
  - H4: Config parsing limits — 10MB max size, 50 nesting depth
  - H5: Temporary file cleanup registration on process exit
  - H6: HTML escape for image paths in Graphviz labels
  - H7: Hardened `_escape_python_string()` with `repr()` and f-string brace escaping

- **Medium Security Fixes** (commit `f15e354`)
  - M1: YAML pre-parse size check (10MB limit)
  - M2: JSON recursion limit guard
  - M5: Image validation — magic bytes check before MIME type
  - M7: Symlink pre-resolve check in `validate_input_path()`
  - M8: Per-field size limits for progress store entries

### Added

- **Architecture Diagrams (Component Diagram + Dependency Graph)**
  - New `ComponentDiagram` class for layered software architecture visualization
  - Components organized into layers (Client, Application, Data, etc.) with typed shapes
  - 8 component types: frontend, service, database, cache, storage, queue, external_service, cli
  - 4 connection styles: sync (solid), async (dashed), bidirectional (both arrows), event (dotted)
  - 4 built-in styles: cd_default, cd_blueprint, cd_minimal, cd_dark
  - New `DependencyGraph` class for module dependency visualization
  - SLOC-based node sizing with linear scale (0.5 to 2.0)
  - Force-directed layout (fdp engine) with group-based subgraph clustering
  - Circular dependency detection with red highlighted edges
  - 3 dependency types: import (solid), framework (dotted), runtime (dashed)
  - 3 edge weights: light (1px), medium (2px), heavy (3px)
  - Group coloring for internal modules (core, features, api, infrastructure, tests, utils)
  - 4 built-in styles: dg_default, dg_dark, dg_minimal, dg_coupling
  - `ComponentDiagramBuilder` and `DependencyGraphBuilder` fluent APIs
  - CLI modes 7 (Component Diagrams) and 8 (Dependency Graphs)

- **Architecture Diagram API Endpoints**
  - `POST /visualize/component-diagram` - generate component diagram visualization
  - `POST /visualize/dependency-graph` - generate dependency graph visualization
  - `POST /analyze/component-diagram` - return component diagram stats
  - `POST /analyze/dependency-graph` - return dependency graph stats
  - `POST /validate/component-diagram` - validate component diagram config
  - `POST /validate/dependency-graph` - validate dependency graph config

- **Architecture Frontend Panel**
  - Single "Architecture" tab with diagram type toggle (Component Diagram / Dependency Graph)
  - Dynamic style selector that switches between cd_* and dg_* styles based on diagram type
  - Generate Visualization, Analyze Structure, and Validate actions
  - Stats display with layer/component/connection breakdowns (component diagram) and module/dependency/circular/group breakdowns (dependency graph)
  - Template type detection for both component diagram and dependency graph configs
  - 5 example templates: webapp TOML, microservices JSON, dependency graph TOML, and 2 JSON examples

- **Privilege Gradient Graph Visualization**
  - New `PrivilegeGradient` class for trust zone visualization with automatic inversion detection
  - Components placed within trust zones rendered as vertical colored columns (low to high trust)
  - Four influence edge types: Data, Feedback, Resource, Control with distinct visual styles
  - Automatic detection of privilege gradient inversions where lower-trust components influence higher-trust components
  - Severity classification for inversions: critical (trust gap >= 3), high (>= 2), medium (1)
  - NetworkX-based analysis: degree centrality, influence path finding, zone influence matrix
  - Compact HTML-table legend rendered inline with the graph
  - 5 built-in styles: pg_default, pg_dark, pg_security, pg_neon, pg_corporate
  - CLI mode 6 for command-line generation
  - `PrivilegeGradientBuilder` fluent API for programmatic graph construction
  - Validation of config structure (zone refs, influence refs, duplicate IDs)

- **Privilege Gradient API Endpoints**
  - `POST /visualize/privilege-gradient` - generate visualization from config file
  - `POST /analyze/privilege-gradient` - return stats without rendering
  - `POST /analyze/inversions` - detect and return inversions with severity
  - `POST /validate/privilege-gradient` - validate config structure

- **Privilege Gradient Frontend Panel**
  - Full Vue 3 panel with file upload, drag-and-drop, and config editor
  - Generate Visualization, Analyze Structure, Detect Inversions, and Validate actions
  - Stats grid showing zones, components, influences, inversions, and max trust gap
  - Components per Zone bar chart with aligned count numbers
  - Inversions list with severity badges and color-coded borders
  - Template type detection for privilege gradient configs (TOML, JSON, YAML)

- **6 Example Templates**
  - `microservices_auth.tml` - Microservices authentication architecture (5 zones, 10 components)
  - `corporate_network.tml` - Enterprise network segmentation with DMZ misconfiguration
  - `iot_scada.tml` - ICS/SCADA based on IEC 62443 Purdue Model (5 levels)
  - `cloud_zero_trust.tml` - NIST 800-207 zero trust cloud-native architecture
  - `ci_cd_pipeline.tml` - Software supply chain security with CI/CD stages
  - `healthcare_ehr.tml` - HIPAA-compliant EHR system with PHI protection boundaries

- **5 New Color Schemes**
  - New attack tree styles: at_ocean, at_sunset, at_forest, at_midnight, at_blueprint
  - New attack graph styles: ag_ocean, ag_sunset, ag_forest, ag_midnight, ag_blueprint

### Changed

- **Migrate setup.py to pyproject.toml**
  - Modern Python packaging with `[build-system]` and `[project]` metadata
  - Fixed license from MIT to Apache-2.0 (matching LICENSE file and README)
  - Added `[project.optional-dependencies]` dev group (pytest, pytest-cov, pytest-asyncio, ruff)
  - Added ruff and pytest configuration sections
  - Removed legacy `setup.py`

- **Drop Python 3.8/3.9 support**
  - Minimum Python version is now 3.10+
  - Added Python 3.13 classifier

- **Split monolithic API into FastAPI routers**
  - Refactored 5,691-line `api/main.py` into focused modules
  - New `api/config.py` for constants, environment variables, and logging setup
  - New `api/middleware.py` for security headers and request logging middleware
  - New `api/helpers.py` for shared utility functions
  - 12 router modules under `api/routers/`: attack_trees, attack_graphs, threat_models, binary, custom_diagrams, mermaid, cloud, privilege_gradient, images, icons, settings, utilities
  - No changes to existing endpoint paths or behavior

- **Frontend tab layout**
  - Tighter tab spacing to accommodate 9 primary visualization tabs
  - Privilege Gradient tab positioned before Binary Analysis

### Fixed

- **Docker build compatibility**
  - Fixed setuptools build backend from `setuptools.backends._legacy` to `setuptools.build_meta`
  - Removed deprecated license classifier for PEP 639 compliance

### Added (CI/CD)

- **GitHub Actions CI/CD pipeline**
  - Ruff linting on Python 3.12
  - Test matrix across Python 3.10, 3.11, 3.12, 3.13
  - System dependency installation (graphviz)

## [0.3.3] - 2025-01-15

### Added

- **Mermaid Diagrams Module**
  - New `MermaidDiagrams` class for rendering Mermaid syntax to images via mermaid-cli
  - Support for all Mermaid diagram types: flowcharts, sequence, class, state, ER, Gantt, pie, mindmap, timeline, etc.
  - Template system with categories (flowcharts, sequence, class, state, etc.)
  - API endpoints for Mermaid visualization and template management
  - Frontend panel with editor, template browser, and zoom/pan support
  - Theme and background customization options
  - Docker support with Chromium and puppeteer configuration for sandbox environments

- **Cloud Diagrams Module**
  - New `CloudDiagrams` class for cloud architecture visualization using the `diagrams` library
  - Support for AWS, Azure, GCP, Kubernetes, and generic cloud provider icons
  - Cluster support for grouping related components
  - Edge labels and styling for connections between nodes
  - Template system with security, microservices, and infrastructure patterns
  - API endpoints for cloud diagram visualization and template management
  - Frontend panel with editor, template browser, and zoom/pan support

- **Zoom/Pan Support**
  - Added `ZoomableImage` component to Mermaid and Cloud diagram panels
  - Consistent zoom experience across all visualization modules

- **CVSS 4.0 Support**
  - Full CVSS 4.0 implementation with MacroVector scoring algorithm
  - All 11 base metrics: Attack Vector, Attack Complexity, Attack Requirements, Privileges Required, User Interaction, plus 6 impact metrics (Vulnerable/Subsequent system separation)
  - Optional Threat metric (Exploit Maturity) and Environmental metrics
  - Version-agnostic `cvss_unified` module with automatic version detection
  - CVSS 4.0 is now the default version in the calculator

- **CVSS Vector Import**
  - Reverse vector parsing: paste a CVSS vector string to auto-configure UI metrics
  - Auto-detects version (3.1 or 4.0) and switches calculator tab accordingly
  - Supports both base-only and full vectors with optional metrics

- **Python API Examples**
  - New `mermaid_diagram_basic.py` with examples for flowcharts, sequence, ER, state, mindmap, Gantt, class diagrams
  - New `cloud_diagram_basic.py` with examples for AWS, Kubernetes, multi-cloud architectures
  - Updated README with quick start examples for Mermaid and Cloud diagrams

### Documentation

- **PYTHON_API.md**
  - Rewrote CVSS Module section with unified interface (recommended), CVSS 4.0 module, and CVSS 3.1 module
  - Added CVSS 4.0 metric tables (11 base metrics + threat metric)
  - Updated enum documentation for both versions

- **UI_GUIDE.md**
  - Updated CVSS Calculator section with version toggle, vector import, and both 3.1/4.0 metrics
  - Updated tools dropdown description

### Fixed

- **Mermaid Diagrams**
  - Fixed constructor parameter handling - moved rendering options to `render()` method
  - Fixed TOML format detection for files starting with comments
  - Fixed theme/background options not being passed to visualization API

- **Cloud Diagrams**
  - Fixed format compatibility between frontend and backend TOML structures
  - Fixed template content not loading when selecting from template browser
  - Fixed icon naming issues in security templates (e.g., `NetworkFirewall` → `FirewallManager`)

- **Consistent Style Application Across All Modules**
  - Fixed Custom Diagrams API endpoint not applying the style parameter
  - Fixed Attack Trees leaf nodes ignoring selected style
  - Fixed Attack Graphs vulnerability nodes ignoring selected style

### Changed

- **CVSS Integration**
  - Attack Trees, Attack Graphs, and Threat Modeling now use unified CVSS module
  - Automatic version detection for CVSS vectors in visualization definitions

- **Custom Diagrams Style System Overhaul**
  - Custom Diagrams now loads style configuration from `config_customdiagrams.tml`
  - Added `_strip_style_attrs()` method for style attribute management
  - Style presets now fully apply to all diagram elements

## [0.3.2] - 2025-01-09

### Security

- Security hardening and vulnerability fixes
- Added per-request timeouts to prevent resource exhaustion
- Implemented CORS origin validation
- Added API key authentication with constant-time comparison

### Added

- Rate limiting for API endpoints
- Image MIME type and magic byte validation
- Automatic temporary file cleanup

## [0.3.1] - 2025-01-01

### Added

- Initial public release
- Attack Trees visualization with CVSS support
- Attack Graphs with NetworkX analysis
- Threat Modeling with STRIDE/DFD support
- Binary Visualization (entropy, distribution, heatmap)
- Custom Diagrams with schema-driven flexibility
- REST API with FastAPI
- Vue.js 3 web frontend
- CLI tool for command-line usage
- 100+ built-in shapes
- Multiple style presets per module
- Export to PNG, SVG, PDF, DOT formats
