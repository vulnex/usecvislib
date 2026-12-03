#
# VULNEX -Universal Security Visualization Library-
#
# File: usecvis.py
# Author: Simon Roses Femerling
# Created: 2025-01-01
# Last Modified: 2025-12-23
# Version: 0.3.1
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Universal Security Visualization Library CLI.

Command-line interface for generating security visualizations including
attack trees, threat models, and binary analysis diagrams.

Supports TOML, JSON, and YAML input formats for attack trees and threat models.
"""

import getopt
import os
import sys
from dataclasses import dataclass, field
from typing import Any, NoReturn, Optional

from . import registry

_MODE_RANGE = f"{registry.modes()[0]}-{registry.modes()[-1]}"


def Usage() -> None:
    """Display usage information."""
    print("USecVisLib - Universal Security Visualization Library")
    print("")
    print("Usage: usecvis [options]")
    print("")
    print("Options:")
    print("  -h, --help              Show this help message")
    print("  -i, --ifile <file>      Input file (required)")
    print("                          Supports: .toml, .tml, .json, .yaml, .yml, .mmd")
    print("  -o, --ofile <file>      Output file (required)")
    print("  -f, --format <format>   Output format: png, pdf, svg, dot (default: png);")
    print("                          html: interactive page (needs --render-engine svg)")
    print("  -m, --mode <mode>       Visualization mode:")
    for m in registry.MODULES:
        print(f"                            {m.mode} - {m.label}{' (default)' if m.mode == 0 else ''}")
    print("  -s, --styleid <id>      Style ID (per mode; sv_* presets need --render-engine svg):")
    for line in _style_usage_lines():
        print(line)
    print("  -v, --visualization     Visualization type for binary mode:")
    print("                            all, entropy, distribution, windrose, heatmap, digraph")
    print("                          MAESTRO view (mode 12):")
    print("                            layered (default), graph, heatmap")
    print("                          Incident Timeline mode (mode 10):")
    print("                            swimlane (default), gantt, vertical, compact")
    print("                          Vulnerability Tree mode (mode 11):")
    print("                            tree (default), vulnerable_only, critical_path")
    print("                          Control Flow Graph mode (mode 14):")
    print("                            function (default), callgraph")
    print("  -C, --config <file>     Configuration file for binary visualization parameters")
    print("                          (TOML format, controls entropy/distribution/windrose/heatmap/digraph settings)")
    print("  -r, --report            Generate STRIDE report (threat modeling only)")
    print("  -p, --paths <src,tgt>   Find attack paths between nodes (attack graphs)")
    print("  -c, --critical          Analyze critical nodes (attack graphs)")
    print("  -t, --theme <theme>     Mermaid theme: default, dark, forest, neutral, base")
    print("  -d, --direction <dir>   Cloud diagram direction: TB, BT, LR, RL")
    print("")
    print("  --shine                 Deprecated: post-process Graphviz SVG output (use --render-engine svg)")
    print("                          (fonts, drop shadows, hover emphasis)")
    print("                          Requires -f svg; Graphviz modes only: 0, 1, 3, 6, 7, 8, 12")
    print("")
    print("  --render-engine <eng>   Rendering engine: graphviz (default) or svg")
    print("                          svg: modern hand-painted output with the mode's sv_* styles (see -s)")
    svg_modes = ", ".join(str(m.mode) for m in registry.svg_modules())
    print(f"                          Supported for modes {svg_modes} (MAESTRO: -v graph view only)")
    print("  --details <level>       html output: full (default) or minimal (labels, kinds,")
    print("                          severity and structure only, for sharing)")
    print("  --engagement            -i is an engagement manifest: write one interactive page with")
    print("                          a tab per picture and links between them (-o <file>[.html], no -m)")
    print("  --html-report           html output as a report: findings tables (and the options below)")
    print("  --report-title <text>   Report title")
    print("  --report-logo <file>    Report logo (PNG, JPEG, GIF, SVG or WebP, 512 KB)")
    print("  --classification <text> Classification banner, top and bottom (e.g. CONFIDENTIAL)")
    print("  --report-footer <text>  Report footer")
    print("  --redact <labels>       Comma-separated field labels to leave out (e.g. IP,Owner)")
    print("")
    print("  --group-by <field>      Attack graphs (mode 3): cluster hosts by a host field (e.g. zone),")
    print("                          or by network with ip/N (IPv4) or ip6/N (IPv6), e.g. ip/24")
    print("                          Privilege gradients (mode 6): group components within their zone")
    print("                          by a component field (e.g. role); group ids are <zone>/<value>")
    print("                          Control flow (mode 14, -v callgraph): library, section or prefix")
    print("  --collapse <which>      Modes 3, 6 and 14 (call graph): draw groups as one summary node:")
    print("                          none, all, auto (largest first until --max-nodes), or group ids a,b")
    print("  --max-nodes <n>         Modes 3, 6 and 14: node target for --collapse auto (default 300)")
    print("  --keep inversions       Mode 6: components taking part in an inversion stay drawn")
    print("                          next to their collapsed group's card")
    print("  --keep-ids <a,b>        Mode 6: these components stay drawn the same way")
    print("  --diff <old file>       Modes 3, 6 and 14: draw the drift from <old file>")
    print("                          to -i (added, removed, modified elements and, mode 6, new / fixed")
    print("                          inversions highlighted)")
    print("  --changes-only          With --diff: draw only changed elements and their neighbours")
    print("  --diff-colors <spec>    With --diff: e.g. added=#e8590c,modified=#0ea5e9")
    print("")
    print("  --function <name>       Control flow (mode 14): the function to draw (default: the entry)")
    print("  --code <level>          Mode 14: instruction lines per block: auto (default, by block count),")
    print("                          full, short (first and last), none")
    print("  --focus <what>          Mode 14: all (default), sinks (the shortest path to each dangerous")
    print("                          call), or a block id / address with --radius <n> blocks around it")
    print("")
    print("  --convert <format>      Convert input file to format: toml, json, yaml, mermaid")
    print("                          Output will be saved to <output>.<format_ext>")
    print("                          Mermaid output auto-detects visualization type")
    print("  --import <tool>         radare2 or rizin: turn the tool's JSON export (-i) into a control")
    print("                          flow config (-o; .toml by default, or --convert json / yaml).")
    print("                          Export with: r2 -q -c 'aaa; aflj; afbj @@F; pdfj @@F' <binary>")
    print("                          --function a,b keeps those functions' blocks only;")
    print("                          --keep-runtime keeps the C runtime's start-up code (_init, _start, ...)")
    print("")
    print("Examples:")
    print("  usecvis -i attack.toml -o output -m 0")
    print("  usecvis -i attack.json -o output -m 0")
    print("  usecvis -i threat.yaml -o diagram -m 1 -s tm_stride")
    print("  usecvis -i binary.exe -o analysis -m 2 -v entropy")
    print("  usecvis -i binary.exe -o analysis -m 2 -C binvis_config.toml")
    print("  usecvis -i network.toml -o graph -m 3 -s ag_security")
    print("  usecvis -i network.toml -o graph -m 3 -p attacker,database -c")
    print("  usecvis -i diagram.mmd -o output -m 4 -t dark")
    print("  usecvis -i cloud.toml -o architecture -m 5 -d LR")
    print("")
    print("Format Conversion Examples:")
    print("  usecvis -i attack.toml -o attack --convert json")
    print("  usecvis -i threat.yaml -o threat --convert toml")
    print("  usecvis -i attack.toml -o diagram --convert mermaid")
    print("  usecvis -i export.json -o binary_cfg --import radare2")
    print("")


def validate_format(format: str) -> bool:
    """Validate output format.

    Args:
        format: The format string to validate.

    Returns:
        True if format is valid, False otherwise.
    """
    return format in ["png", "pdf", "svg", "dot", "html"]


_STYLE_CONFIGS = (
    ("Attack Trees (mode 0)", "attacktrees"),
    ("Threat Modeling (mode 1)", "threatmodeling"),
    ("Binary Visualization (mode 2)", "binvis"),
    ("Attack Graphs (mode 3)", "attackgraphs"),
    ("Privilege Gradient Graphs (mode 6)", "privilegegradient"),
    ("Component Diagrams (mode 7)", "componentdiagram"),
    ("Dependency Graphs (mode 8)", "dependencygraph"),
    ("Kill Chain (mode 9)", "killchain"),
    ("Incident Timeline (mode 10)", "timeline"),
    ("Vulnerability Tree (mode 11)", "vulntree"),
    ("MAESTRO Threat Model (mode 12)", "maestro"),
    ("Matrix / Scorecard (mode 13, SVG engine)", "matrix"),
)


def _style_usage_lines() -> list[str]:
    """Style ids per mode, read from the preset files so usage never drifts."""
    import re
    import textwrap
    from pathlib import Path

    models = Path(__file__).parent / "models"
    lines = []
    for title, name in _STYLE_CONFIGS:
        try:
            text = (models / f"config_{name}.tml").read_text(encoding="utf-8")
        except OSError:
            continue
        ids = re.findall(r"^\[([a-z]+_[a-z0-9_]+)\]", text, flags=re.MULTILINE)
        lines.append(f"                          {title}:")
        for chunk in textwrap.wrap(", ".join(ids), width=50):
            lines.append(f"                            {chunk}")
    return lines


# Top-level sections a mode's input must contain (any one); a file for another
# mode otherwise rendered an empty diagram with all-zero stats and exit 0.
_REQUIRED_SECTIONS = {
    1: ("processes", "externals", "datastores", "elements"),
    7: ("layers",),
    8: ("modules",),
    9: ("techniques",),
    10: ("events",),
    11: ("dependencies",),
    12: ("agents",),
    13: ("rows",),
}


def _require_sections(mode: int, inputfile: str) -> None:
    """Fail clearly when the input is not a configuration for this mode."""
    expected = _REQUIRED_SECTIONS.get(mode)
    formats = {".toml": "toml", ".tml": "toml", ".json": "json", ".yaml": "yaml", ".yml": "yaml"}
    fmt = formats.get(os.path.splitext(inputfile)[1].lower())
    if not expected or not fmt:
        return
    from .utils import parse_content

    try:
        with open(inputfile, encoding="utf-8") as f:
            data = parse_content(f.read(), fmt)
    except Exception as e:
        error_exit(f"Could not parse {inputfile}: {e}", show_usage=False)
    if not isinstance(data, dict) or not any(key in data for key in expected):
        error_exit(
            f"{inputfile} is not a mode {mode} configuration (expected a "
            f"{' / '.join(repr(k) for k in expected)} section)",
            show_usage=False,
        )


def _strip_format_extension(outputfile: str, format: str) -> str:
    """Drop a trailing ".<format>" so outputs are not written as name.png.png."""
    suffix = f".{format}"
    return (
        outputfile[: -len(suffix)]
        if outputfile.lower().endswith(suffix) and len(outputfile) > len(suffix)
        else outputfile
    )


def _pick_view(visualization: str, allowed: tuple, default: str) -> str:
    """-v value for modes with named views; "all" (the -v default) means the default view."""
    if visualization == "all":
        return default
    if visualization not in allowed:
        error_exit(f"Invalid -v value: {visualization}. Must be one of: {', '.join(allowed)}")
    return visualization


def validate_mode(mode: int) -> bool:
    """Validate visualization mode.

    Args:
        mode: The mode integer to validate.

    Returns:
        True if mode is valid, False otherwise.
    """
    return mode in registry.modes()


def error_exit(message: str, show_usage: bool = True) -> NoReturn:
    """Print error message and exit.

    Args:
        message: Error message to display.
        show_usage: Whether to show usage information.
    """
    print(f"Error: {message}", file=sys.stderr)
    if show_usage:
        print("")
        Usage()
    sys.exit(2)


def main(argv: Optional[list[str]] = None) -> int:
    """Main entry point for the CLI.

    Args:
        argv: Command line arguments. Uses sys.argv[1:] if None.

    Returns:
        Exit code (0 for success, non-zero for errors).
    """
    from .base import VisualizationBase

    # A run sets --details / --html-report as class defaults: put them back for
    # the next run in this process (tests, embedding), also on error_exit
    saved = VisualizationBase.interactive_details, VisualizationBase.report_options
    try:
        return _main(argv)
    finally:
        VisualizationBase.interactive_details, VisualizationBase.report_options = saved


@dataclass
class _Options:
    """The command line's options."""

    inputfile: str = ""
    outputfile: str = ""
    format: str = "png"
    mode: int = 0
    styleid: str = ""
    visualization: str = "all"
    configfile: str = ""  # Configuration file for binary visualization parameters
    generate_report: bool = False
    attack_paths: str = ""  # source,target for attack graph path analysis
    analyze_critical: bool = False
    theme: Optional[str] = None  # Mermaid theme (None: the input file's own, else default)
    direction: str = "TB"  # Cloud diagram direction
    shine: bool = False  # Post-process SVG output with shine styling
    render_engine: str = "graphviz"  # Rendering engine: graphviz or svg
    details: str = "full"  # Interactive model detail level for html output
    engagement: bool = False  # -i is an engagement manifest: one page for its pictures
    report: dict[str, Any] = field(
        default_factory=dict
    )  # html output as a report (--html-report, --report-*, --classification, --redact)
    group_by: Optional[str] = None  # Modes 3 / 6: host field (or ip/N) / component field to group by
    collapse: Any = None  # Modes 3 / 6: none | all | auto | comma-separated group ids
    max_nodes: Optional[int] = None  # Modes 3 / 6: node target for --collapse auto
    keep: Optional[str] = None  # Mode 6: "inversions" keeps inversion endpoints drawn in collapsed groups
    keep_ids: Optional[list[str]] = None  # Mode 6: component ids kept drawn in collapsed groups
    diff_old: Optional[str] = None  # Modes 3 and 6: earlier version to draw the drift from (-i is the later one)
    changes_only: bool = False  # Drift: draw only changed elements and their neighbours
    diff_colors: Optional[str] = None  # Drift: added=#..,removed=#..,modified=#..
    convert_format: str = ""  # Format to convert to: toml, json, yaml, mermaid
    import_tool: str = ""  # --import: radare2 / rizin JSON export to a control flow config
    keep_runtime: bool = False  # --import: keep the C runtime's start-up functions
    function: Optional[str] = None  # Mode 14: the function to draw (default: the config's entry)
    code: str = "auto"  # Mode 14: instruction detail: auto, full, short, none
    focus: str = "all"  # Mode 14: all, sinks, or a block id / address
    radius: int = 2  # Mode 14: blocks drawn around --focus <block>


def _parse_options(argv: list[str]) -> Optional[_Options]:
    """The options of a command line; None after printing the help (-h)."""
    o = _Options()
    try:
        opts, extra_args = getopt.getopt(
            argv,
            "hi:o:f:m:s:S:v:C:rp:ct:d:",
            [
                "help",
                "ifile=",
                "ofile=",
                "format=",
                "mode=",
                "styleid=",
                "stylefile=",
                "visualization=",
                "config=",
                "report",
                "paths=",
                "critical",
                "convert=",
                "import=",
                "keep-runtime",
                "theme=",
                "direction=",
                "shine",
                "render-engine=",
                "details=",
                "html-report",
                "engagement",
                "report-title=",
                "report-logo=",
                "classification=",
                "report-footer=",
                "redact=",
                "group-by=",
                "collapse=",
                "max-nodes=",
                "keep=",
                "keep-ids=",
                "diff=",
                "changes-only",
                "diff-colors=",
                "function=",
                "code=",
                "focus=",
                "radius=",
            ],
        )
    except getopt.GetoptError as e:
        error_exit(str(e))
    if extra_args:
        error_exit(f"Unexpected argument(s): {' '.join(extra_args)} (options must come before any other text)")

    for opt, arg in opts:
        if opt in ("-h", "--help"):
            Usage()
            return None
        elif opt in ("-i", "--ifile"):
            o.inputfile = arg
        elif opt in ("-o", "--ofile"):
            o.outputfile = arg
        elif opt in ("-f", "--format"):
            o.format = arg
        elif opt in ("-m", "--mode"):
            try:
                o.mode = int(arg)
            except ValueError:
                error_exit(f"Invalid mode: {arg}. Must be {_MODE_RANGE}.")
        elif opt in ("-s", "--styleid"):
            o.styleid = arg
        elif opt in ("-S", "--stylefile"):
            error_exit("--stylefile is not supported; choose a built-in preset with -s <styleid>")
        elif opt in ("-v", "--visualization"):
            o.visualization = arg
        elif opt in ("-C", "--config"):
            o.configfile = arg
        elif opt in ("-r", "--report"):
            o.generate_report = True
        elif opt in ("-p", "--paths"):
            o.attack_paths = arg
        elif opt in ("-c", "--critical"):
            o.analyze_critical = True
        elif opt in ("-t", "--theme"):
            o.theme = arg
        elif opt in ("-d", "--direction"):
            o.direction = arg.upper()
        elif opt == "--shine":
            o.shine = True
        elif opt == "--render-engine":
            o.render_engine = arg.lower()
        elif opt == "--details":
            o.details = arg.lower()
        elif opt == "--engagement":
            o.engagement = True
        elif opt == "--html-report":
            o.report.setdefault("findings", True)
        elif opt in ("--report-title", "--report-logo", "--classification", "--report-footer"):
            o.report[
                {"--report-title": "title", "--report-logo": "logo", "--report-footer": "footer"}.get(opt, opt[2:])
            ] = arg
        elif opt == "--redact":
            o.report["redact"] = [part.strip() for part in arg.split(",") if part.strip()]
        elif opt == "--group-by":
            o.group_by = arg
        elif opt == "--collapse":
            o.collapse = {"none": False, "all": True}.get(arg.strip().lower(), arg)
        elif opt == "--diff":
            o.diff_old = arg
        elif opt == "--changes-only":
            o.changes_only = True
        elif opt == "--diff-colors":
            o.diff_colors = arg
        elif opt == "--keep":
            o.keep = arg
        elif opt == "--keep-ids":
            o.keep_ids = [part.strip() for part in arg.split(",") if part.strip()]
        elif opt == "--max-nodes":
            try:
                o.max_nodes = int(arg)
            except ValueError:
                error_exit(f"--max-nodes must be a number, got '{arg}'")
        elif opt == "--convert":
            o.convert_format = arg.lower()
        elif opt == "--import":
            o.import_tool = arg.lower()
        elif opt == "--keep-runtime":
            o.keep_runtime = True
        elif opt == "--function":
            o.function = arg
        elif opt == "--code":
            o.code = arg.lower()
        elif opt == "--focus":
            o.focus = arg
        elif opt == "--radius":
            try:
                o.radius = int(arg)
            except ValueError:
                error_exit(f"--radius must be a number, got '{arg}'")
    return o


def _convert(o: _Options) -> int:
    """--convert: write the input file in another format (toml, json, yaml, mermaid)."""
    if not o.inputfile:
        error_exit("Input file is required for conversion. Use -i <file>")
    if not o.outputfile:
        error_exit("Output file is required for conversion. Use -o <file>")
    if not os.path.isfile(o.inputfile):
        error_exit(f"Input file not found: {o.inputfile}", show_usage=False)

    valid_convert_formats = ["toml", "json", "yaml", "mermaid"]
    if o.convert_format not in valid_convert_formats:
        error_exit(f"Invalid convert format: {o.convert_format}. Must be one of: {', '.join(valid_convert_formats)}")

    try:
        from .mermaid import detect_visualization_type, serialize_to_mermaid
        from .utils import convert_format as do_convert

        # Determine input format from file extension
        input_ext = os.path.splitext(o.inputfile)[1].lower()
        input_format_map = {".toml": "toml", ".tml": "toml", ".json": "json", ".yaml": "yaml", ".yml": "yaml"}

        if input_ext not in input_format_map:
            error_exit(f"Unsupported input file format: {input_ext}. Must be .toml, .tml, .json, .yaml, or .yml")

        input_format = input_format_map[input_ext]

        # Determine output extension
        output_ext_map = {"toml": ".toml", "json": ".json", "yaml": ".yaml", "mermaid": ".mmd"}
        output_ext = output_ext_map[o.convert_format]
        output_path = f"{_strip_format_extension(o.outputfile, output_ext.lstrip('.'))}{output_ext}"

        if o.convert_format == "mermaid":
            # Parse with the library's own loader (the legacy toml package
            # rejected valid TOML that every visualization accepts)
            from .utils import parse_content

            with open(o.inputfile, encoding="utf-8") as f:
                data = parse_content(f.read(), input_format)

            # Detect visualization type and convert to Mermaid
            vis_type = detect_visualization_type(data)
            mermaid_output = serialize_to_mermaid(data, diagram_type=vis_type)

            # Write output
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(mermaid_output)

            print(f"Converted {o.inputfile} to Mermaid format: {output_path}")
            print(f"Detected visualization type: {vis_type}")
        else:
            # Standard format conversion (toml, json, yaml)
            with open(o.inputfile, encoding="utf-8") as f:
                converted = do_convert(f.read(), input_format, o.convert_format)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(converted)
            print(f"Converted {o.inputfile} to {o.convert_format.upper()}: {output_path}")

        return 0

    except Exception as e:
        error_exit(f"Conversion failed: {e}", show_usage=False)


_IMPORT_TOOLS = ("radare2", "r2", "rizin")


def _import(o: _Options) -> int:
    """--import radare2|rizin: a tool's JSON export to a control flow config (mode 14)."""
    if o.import_tool not in _IMPORT_TOOLS:
        error_exit(f"Invalid import tool: {o.import_tool}. Must be one of: radare2, rizin")
    if not o.inputfile:
        error_exit("Input file is required for import. Use -i <export.json>")
    if not o.outputfile:
        error_exit("Output file is required for import. Use -o <file>")
    if not os.path.isfile(o.inputfile):
        error_exit(f"Input file not found: {o.inputfile}", show_usage=False)

    from .importers.radare2 import import_exports
    from .utils import serialize_content

    ext_formats = {".toml": "toml", ".json": "json", ".yaml": "yaml", ".yml": "yaml"}
    base, ext = os.path.splitext(o.outputfile)
    out_format = o.convert_format or ext_formats.get(ext.lower(), "toml")
    if out_format not in ("toml", "json", "yaml"):
        error_exit(f"Invalid output format for import: {out_format}. Must be one of: toml, json, yaml")
    if ext_formats.get(ext.lower()) == out_format:
        output_path = o.outputfile  # -o already names the format (.yml stays .yml)
    else:
        output_path = f"{base if ext.lower() in ext_formats else o.outputfile}.{out_format}"
    try:
        with open(o.inputfile, encoding="utf-8") as f:
            only = o.function.split(",") if o.function else None
            config = import_exports(f.read(), only=only, runtime=o.keep_runtime)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(serialize_content(config, out_format))
    except (OSError, ValueError) as e:
        error_exit(f"Import failed: {e}", show_usage=False)

    functions = [fn for fn in config["functions"] if not fn.get("external")]
    print(f"Imported {o.import_tool} export {o.inputfile} to {output_path}")
    print(
        f"  Functions: {len(functions)} with blocks, {len(config['functions']) - len(functions)} external;"
        f" entry: {config['cfg'].get('entry', '-')}"
    )
    print(f"  Draw it: usecvis -i {output_path} -o <output> -m 14")
    return 0


def _engagement(o: _Options) -> int:
    """--engagement: every picture an engagement manifest lists, in one offline page."""
    from .engagement import Engagement

    if o.details not in ("full", "minimal"):
        error_exit(f"Invalid --details: {o.details}. Must be full or minimal.")
    if not os.path.isfile(o.inputfile):
        error_exit(f"Input file not found: {o.inputfile}", show_usage=False)
    manifest = Engagement(o.inputfile)
    problems = manifest.validate()
    if problems:
        error_exit("Engagement manifest problems:\n  " + "\n  ".join(problems), show_usage=False)
    output_path = o.outputfile if o.outputfile.endswith(".html") else f"{o.outputfile}.html"
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(manifest.build_html(details=o.details))
    print(f"Engagement '{manifest.name}' ({len(manifest.pictures)} pictures): {output_path}")
    return 0


def _check_options(o: _Options) -> None:
    """Reject options that do not go together, before drawing anything."""
    # Validate input file exists (except for binary mode which handles it)
    if o.mode != 2 and not os.path.isfile(o.inputfile):
        error_exit(f"Input file not found: {o.inputfile}", show_usage=False)

    # Validate format (cloud diagrams also write jpg)
    if not (validate_format(o.format) or (o.mode == 5 and o.format == "jpg")):
        error_exit(f"Invalid format: {o.format}. Must be png, pdf, svg, dot, or html.")
    if o.format == "dot" and (o.mode in (2, 10) or (o.mode == 12 and o.visualization == "heatmap")):
        error_exit("Format 'dot' is Graphviz-only; this visualization is a chart. Use png, pdf or svg.")

    # -o is a base name: "-o out.png -f png" means out.png, not out.png.png
    o.outputfile = _strip_format_extension(o.outputfile, o.format)

    # Validate mode
    if not validate_mode(o.mode):
        error_exit(f"Invalid mode: {o.mode}. Must be {_MODE_RANGE}.")

    # Validate render engine (the matrix chart is drawn by the SVG engine only)
    if o.mode == 13 and o.render_engine == "graphviz":
        o.render_engine = "svg"
    if o.render_engine not in ("graphviz", "svg"):
        error_exit(f"Invalid render engine: {o.render_engine}. Must be graphviz or svg.")
    if o.render_engine == "svg":
        svg_modules = registry.svg_modules()
        if o.mode not in [m.mode for m in svg_modules]:
            supported = ", ".join(f"{m.mode} ({m.label})" for m in svg_modules)
            error_exit(
                f"Render engine 'svg' currently supports modes {supported} (MAESTRO: graph view only); got mode {o.mode}."
            )
        if o.format == "dot":
            error_exit("Format 'dot' is Graphviz-specific. Use png, pdf, svg, or html with --render-engine svg.")
    elif o.format == "html":
        error_exit("Format 'html' is the interactive page of an SVG-engine picture: add --render-engine svg.")
    if o.details not in ("full", "minimal"):
        error_exit(f"Invalid --details: {o.details}. Must be full or minimal.")
    if o.details != "full" and o.format != "html":
        error_exit("--details applies to -f html only.")
    # The CLI draws one picture per run: the class default carries --details to it
    from .base import VisualizationBase

    VisualizationBase.interactive_details = o.details
    if o.report:
        if o.format != "html":
            error_exit("--html-report and its options apply to -f html only.")
        from .svgengine.report import ReportOptions

        options = ReportOptions(**o.report)
        try:
            options.logo_uri()  # check the logo before drawing
        except (OSError, ValueError) as e:
            error_exit(f"Invalid --report-logo: {e}")
        VisualizationBase.report_options = options

    # Validate shine (Graphviz SVG post-processing only)
    if o.shine:
        if o.render_engine != "graphviz":
            error_exit("--shine post-processes Graphviz output. It cannot be combined with --render-engine svg.")
        if o.format != "svg":
            error_exit("--shine requires SVG output. Use -f svg.")
        if o.mode not in (0, 1, 3, 6, 7, 8, 12):
            error_exit(f"--shine is not supported for mode {o.mode}. Supported modes: 0, 1, 3, 6, 7, 8, 12.")

    _require_sections(o.mode, o.inputfile)
    if o.attack_paths and len([p for p in o.attack_paths.split(",") if p.strip()]) != 2:
        error_exit("Attack paths must be in format: source,target")


def _attack_tree(o: _Options) -> None:
    """Mode 0: attack tree."""
    from . import attacktrees

    at = attacktrees.AttackTrees(o.inputfile, o.outputfile, o.format, o.styleid, render_engine=o.render_engine)
    at.BuildAttackTree()
    print(f"Attack tree generated: {o.outputfile}.{o.format}")


def _threat_model(o: _Options) -> None:
    """Mode 1: threat model, and its STRIDE report with -r."""
    from . import threatmodeling

    tm = threatmodeling.ThreatModeling(o.inputfile, o.outputfile, o.format, o.styleid, render_engine=o.render_engine)
    tm.BuildThreatModel()
    print(f"Threat model generated: {o.outputfile}.{o.format}")

    if o.generate_report:
        report_file = f"{o.outputfile}_stride_report.md"
        tm.generate_stride_report(report_file)
        print(f"STRIDE report generated: {report_file}")


def _binary(o: _Options) -> None:
    """Mode 2: binary visualization and file statistics."""
    if not os.path.isfile(o.inputfile):
        error_exit(f"Input file not found: {o.inputfile}", show_usage=False)

    # Validate config file if provided
    if o.configfile and not os.path.isfile(o.configfile):
        error_exit(f"Config file not found: {o.configfile}", show_usage=False)

    from . import binvis

    bv = binvis.BinVis(o.inputfile, o.outputfile, o.format, o.styleid, o.configfile)

    # Validate visualization type
    valid_vis = ["all", "entropy", "distribution", "windrose", "heatmap", "digraph"]
    if o.visualization not in valid_vis:
        error_exit(f"Invalid visualization: {o.visualization}. Must be one of: {', '.join(valid_vis)}")

    bv.BuildBinVis(o.visualization)

    if o.visualization == "all":
        print(f"Binary visualizations generated: {o.outputfile}_*.{o.format}")
    else:
        print(f"Binary visualization generated: {o.outputfile}_{o.visualization}.{o.format}")

    # Print file stats
    stats = bv.get_file_stats()
    print("\nFile Statistics:")
    print(f"  Size: {stats['file_size']:,} bytes")
    print(f"  Entropy: {stats['entropy']:.4f} bits")
    print(f"  Unique bytes: {stats['unique_bytes']}/256")
    print(f"  Null bytes: {stats['null_percentage']:.2f}%")
    print(f"  Printable ASCII: {stats['printable_percentage']:.2f}%")


def _drift(o: _Options) -> None:
    """Modes 3, 6 and 14 with --diff: the drift from an earlier version."""
    from .diffrender import parse_diff_colors, render_diff

    try:
        colors = parse_diff_colors(o.diff_colors) if o.diff_colors else None
    except ValueError as e:
        error_exit(str(e))
    result = render_diff(
        o.diff_old,
        o.inputfile,
        visualization_type={3: "attack_graph", 6: "privilege_gradient", 14: "control_flow"}[o.mode],
        output=o.outputfile,
        format=o.format,
        render_engine=o.render_engine,
        style=o.styleid,
        diff_colors=colors,
        show_unchanged=not o.changes_only,
        group_by=o.group_by,
        collapse=o.collapse,
        max_nodes=o.max_nodes,
        keep=o.keep,
        keep_ids=o.keep_ids,
        module_options=(
            {
                "view": _pick_view(o.visualization, ("function", "callgraph"), "function"),
                "function": o.function,
                "code": o.code,
            }
            if o.mode == 14
            else None
        ),
    )
    summary = result.summary
    print(f"Drift generated: {o.outputfile}.{o.format}")
    print(f"  {o.diff_old} -> {o.inputfile}")
    print(f"  Added: {summary['added']}  Removed: {summary['removed']}  Modified: {summary['modified']}")
    for status, items in result.metadata.get("inversions", {}).items():
        for inv in items:
            if status == "changed":
                if inv["old_severity"] != inv["new_severity"]:
                    severity = f"{inv['old_severity']} -> {inv['new_severity']}"
                else:
                    severity = f"{inv['new_severity']}, gap {inv['old_trust_gap']} -> {inv['new_trust_gap']}"
            else:
                severity = inv["severity"]
            print(f"  {status.capitalize()} inversion: {inv['from']} -> {inv['to']} ({severity})")


def _attack_graph(o: _Options) -> None:
    """Mode 3: attack graph, statistics, attack paths (-p) and critical nodes (-c)."""
    from . import attackgraphs

    ag = attackgraphs.AttackGraphs(
        o.inputfile,
        o.outputfile,
        o.format,
        o.styleid,
        render_engine=o.render_engine,
        group_by=o.group_by,
        collapse=o.collapse,
        max_nodes=o.max_nodes,
    )
    ag.BuildAttackGraph()
    print(f"Attack graph generated: {o.outputfile}.{o.format}")

    # Print graph statistics
    stats = ag.get_graph_stats()
    print("\nGraph Statistics:")
    print(f"  Name: {stats['name']}")
    print(f"  Hosts: {stats['total_hosts']}")
    print(f"  Vulnerabilities: {stats['total_vulnerabilities']}")
    print(f"  Privileges: {stats['total_privileges']}")
    print(f"  Services: {stats['total_services']}")
    print(f"  Exploits: {stats['total_exploits']}")
    print(f"  Total nodes: {stats['total_nodes']}")
    print(f"  Total edges: {stats['total_edges']}")
    if stats["total_vulnerabilities"] > 0:
        print(f"  Average CVSS: {stats['average_cvss']:.1f}")
        print(f"  Critical vulns (CVSS >= 9.0): {stats['critical_vulnerabilities']}")

    # Analyze attack paths if requested
    if o.attack_paths:
        parts = o.attack_paths.split(",")
        if len(parts) != 2:
            error_exit("Attack paths must be in format: source,target")
        source, target = parts[0].strip(), parts[1].strip()
        paths = ag.find_attack_paths(source, target)
        if paths:
            print(f"\nAttack Paths from '{source}' to '{target}':")
            for i, path in enumerate(paths[:10], 1):  # Show top 10
                print(f"  {i}. {' -> '.join(path)} (length: {len(path)})")
            if len(paths) > 10:
                print(f"  ... and {len(paths) - 10} more paths")
            shortest = ag.shortest_path(source, target)
            if shortest:
                print(f"\n  Shortest path length: {len(shortest)}")
        else:
            print(f"\nNo paths found from '{source}' to '{target}'")

    # Analyze critical nodes if requested
    if o.analyze_critical:
        critical = ag.analyze_critical_nodes(top_n=10)
        if critical:
            print("\nTop Critical Nodes (by degree centrality):")
            for i, node in enumerate(critical, 1):
                print(f"  {i}. {node['label']} ({node['type']})")
                print(f"     In-degree: {node['in_degree']}, Out-degree: {node['out_degree']}")
                print(f"     Criticality score: {node['criticality_score']}")


def _mermaid(o: _Options) -> None:
    """Mode 4: Mermaid diagram."""
    from . import mermaiddiagrams

    # Validate theme
    valid_themes = ["default", "dark", "forest", "neutral", "base"]
    if o.theme is not None and o.theme not in valid_themes:
        error_exit(f"Invalid theme: {o.theme}. Must be one of: {', '.join(valid_themes)}")

    # Validate format for Mermaid
    valid_mermaid_formats = ["png", "svg", "pdf"]
    if o.format not in valid_mermaid_formats:
        error_exit(f"Invalid format for Mermaid: {o.format}. Must be one of: {', '.join(valid_mermaid_formats)}")

    md = mermaiddiagrams.MermaidDiagrams(validate_cli=True)
    md.load(o.inputfile)
    # An explicit -t wins over the theme a config wrapper sets
    result = md.render(o.outputfile, format=o.format, theme=o.theme)
    print(f"Mermaid diagram generated: {result.output_path}")

    # Print diagram statistics
    stats = md.get_stats()
    print("\nDiagram Statistics:")
    print(f"  Type: {stats['diagram_type']}")
    print(f"  Lines: {stats['line_count']}")
    print(f"  Characters: {stats['char_count']}")


def _cloud(o: _Options) -> None:
    """Mode 5: cloud diagram."""
    from . import clouddiagrams

    # Validate direction
    valid_directions = ["TB", "BT", "LR", "RL"]
    if o.direction not in valid_directions:
        error_exit(f"Invalid direction: {o.direction}. Must be one of: {', '.join(valid_directions)}")

    # Validate format for Cloud diagrams
    valid_cloud_formats = ["png", "jpg", "svg", "pdf", "dot"]
    if o.format not in valid_cloud_formats:
        error_exit(f"Invalid format for Cloud: {o.format}. Must be one of: {', '.join(valid_cloud_formats)}")

    cd = clouddiagrams.CloudDiagrams()
    cd.load(o.inputfile)
    cd.config.direction = o.direction
    result = cd.render(o.outputfile, format=o.format, show=False)
    print(f"Cloud diagram generated: {result.output_path}")

    # Print diagram statistics
    stats = cd.get_stats()
    print("\nDiagram Statistics:")
    print(f"  Title: {stats['title']}")
    print(f"  Nodes: {stats['total_nodes']}")
    print(f"  Edges: {stats['total_edges']}")
    print(f"  Clusters: {stats['total_clusters']}")
    if stats["providers_used"]:
        print(f"  Providers: {', '.join(stats['providers_used'])}")


def _privilege_gradient(o: _Options) -> None:
    """Mode 6: privilege gradient and its inversions."""
    from . import privilegegradient

    pg = privilegegradient.PrivilegeGradient(
        o.inputfile,
        o.outputfile,
        o.format,
        o.styleid,
        render_engine=o.render_engine,
        group_by=o.group_by,
        collapse=o.collapse,
        max_nodes=o.max_nodes,
        keep=o.keep,
        keep_ids=o.keep_ids,
    )
    pg.BuildPrivilegeGradient()
    print(f"Privilege gradient graph generated: {o.outputfile}.{o.format}")

    # Print stats
    stats = pg.get_stats()
    print("\nGradient Statistics:")
    print(f"  Name: {stats['name']}")
    print(f"  Zones: {stats['total_zones']}")
    print(f"  Components: {stats['total_components']}")
    print(f"  Influences: {stats['total_influences']}")
    print(f"  Inversions: {stats['total_inversions']}")
    if stats["max_trust_gap"] > 0:
        print(f"  Max trust gap: {stats['max_trust_gap']}")
    if stats.get("groups"):
        print(f"\nGroups ({len(stats['groups'])}):")
        for group_id, group in stats["groups"].items():
            inversions = f", {group['inversions']} inversions" if group["inversions"] else ""
            print(f"  {group_id}: {group['members']} components{inversions}")

    # Print inversions
    if stats["total_inversions"] > 0:
        print("\nDetected Inversions:")
        for inv in stats["inversions"]:
            print(
                f"  [{inv['severity'].upper()}] {inv['from']} ({inv['from_zone']}) "
                f"-> {inv['to']} ({inv['to_zone']}) "
                f"[gap={inv['trust_gap']}]"
            )


def _component_diagram(o: _Options) -> None:
    """Mode 7: component diagram."""
    from . import componentdiagram

    cd = componentdiagram.ComponentDiagram(
        o.inputfile, o.outputfile, o.format, o.styleid, render_engine=o.render_engine
    )
    cd.BuildComponentDiagram()
    print(f"Component diagram generated: {o.outputfile}.{o.format}")

    stats = cd.get_stats()
    print("\nDiagram Statistics:")
    print(f"  Title: {stats['title']}")
    print(f"  Layers: {stats['total_layers']}")
    print(f"  Components: {stats['total_components']}")
    print(f"  Connections: {stats['total_connections']}")


def _dependency_graph(o: _Options) -> None:
    """Mode 8: dependency graph."""
    from . import dependencygraph

    dg = dependencygraph.DependencyGraph(o.inputfile, o.outputfile, o.format, o.styleid, render_engine=o.render_engine)
    dg.BuildDependencyGraph()
    print(f"Dependency graph generated: {o.outputfile}.{o.format}")

    stats = dg.get_stats()
    print("\nGraph Statistics:")
    print(f"  Title: {stats['title']}")
    print(f"  Modules: {stats['total_modules']}")
    print(f"  Dependencies: {stats['total_dependencies']}")
    print(f"  Circular: {stats['total_circular']}")
    print(f"  Internal: {stats['internal_count']}")
    print(f"  External: {stats['external_count']}")
    if stats["groups"]:
        print(f"  Groups: {', '.join(stats['groups'])}")


def _kill_chain(o: _Options) -> None:
    """Mode 9: kill chain / MITRE ATT&CK."""
    from . import killchain

    kc = killchain.KillChain(o.inputfile, o.outputfile, o.format, o.styleid, render_engine=o.render_engine)
    kc.BuildKillChain()
    print(f"Kill chain generated: {o.outputfile}.{o.format}")

    stats = kc.get_stats()
    print("\nKill Chain Statistics:")
    print(f"  Name: {stats['name']}")
    print(f"  Framework: {stats['framework']}")
    print(f"  Techniques: {stats['total_techniques']}")
    print(f"  Incidents: {stats['total_incidents']}")
    print(
        f"  Detection coverage: {stats['detection_coverage']:.0%} "
        f"({stats['detected_techniques']}/{stats['total_techniques']})"
    )
    print(
        f"  Mitigation coverage: {stats['mitigation_coverage']:.0%} "
        f"({stats['mitigated_techniques']}/{stats['total_techniques']})"
    )
    if stats["active_phases"]:
        print(f"  Active phases: {', '.join(stats['active_phases'])}")
    if stats["warnings"]:
        print("\nWarnings:")
        for w in stats["warnings"]:
            print(f"  - {w}")


def _timeline(o: _Options) -> None:
    """Mode 10: incident timeline."""
    from . import timeline

    # The -v flag selects the render mode (reused as with binvis/MAESTRO).
    tl_mode = _pick_view(o.visualization, ("swimlane", "gantt", "vertical", "compact"), "swimlane")
    tl = timeline.IncidentTimeline(
        o.inputfile, o.outputfile, o.format, o.styleid, mode=tl_mode, render_engine=o.render_engine
    )
    tl.BuildTimeline()
    print(f"Incident timeline generated: {o.outputfile}.{o.format}")

    stats = tl.get_stats()
    print("\nTimeline Statistics:")
    print(f"  Name: {stats['name']}")
    print(f"  Events: {stats['total_events']}")
    print(f"  Phases: {stats['total_phases']}")
    print(f"  Lanes: {len(stats['lanes'])}")
    print(f"  Time span: {stats['time_span']}")
    if stats["severity_distribution"]:
        sev_summary = ", ".join(f"{k}={v}" for k, v in stats["severity_distribution"].items() if v)
        print(f"  Severity breakdown: {sev_summary}")
    rm = stats["response_metrics"]
    if any(rm.values()):
        parts = [f"{k.replace('time_to_', 'TT')}={v}" for k, v in rm.items() if v]
        print(f"  Response metrics: {', '.join(parts)}")
    if stats["warnings"]:
        print("\nWarnings:")
        for w in stats["warnings"]:
            print(f"  - {w}")


def _vuln_tree(o: _Options) -> None:
    """Mode 11: vulnerability dependency tree."""
    from . import vulntree

    # The -v flag selects the render mode.
    vt_mode = _pick_view(o.visualization, ("tree", "vulnerable_only", "critical_path"), "tree")
    vt = vulntree.VulnDependencyTree(
        o.inputfile, o.outputfile, o.format, o.styleid, mode=vt_mode, render_engine=o.render_engine
    )
    vt.BuildVulnTree()
    print(f"Vulnerability tree generated: {o.outputfile}.{o.format}")

    stats = vt.get_stats()
    print("\nVulnerability Tree Statistics:")
    print(f"  Name: {stats['name']}")
    print(
        f"  Dependencies: {stats['total_dependencies']} "
        f"({stats['direct_dependencies']} direct, {stats['transitive_dependencies']} transitive)"
    )
    print(
        f"  Vulnerable: {stats['vulnerable_dependencies']} "
        f"({stats['total_vulnerabilities']} CVEs, {stats['exploited_vulnerabilities']} exploited)"
    )
    print(f"  Max CVSS: {stats['max_cvss']:g}")
    if stats["severity_distribution"]:
        sev_summary = ", ".join(f"{k}={v}" for k, v in stats["severity_distribution"].items() if v)
        print(f"  Severity breakdown: {sev_summary}")
    if stats["impacted_roots"]:
        print(f"  Impacted roots: {', '.join(stats['impacted_roots'])}")
    print(f"  Remediation available: {stats['remediation_available']} CVEs have a fixed version")
    if stats["warnings"]:
        print("\nWarnings:")
        for w in stats["warnings"]:
            print(f"  - {w}")


def _maestro(o: _Options) -> None:
    """Mode 12: MAESTRO agentic threat model."""
    from . import maestro

    # The -v flag is used by binvis for visualization type; reuse here
    # for MAESTRO view selection. Valid: "layered" (default), "graph", "heatmap".
    maestro_view = _pick_view(o.visualization, ("layered", "graph", "heatmap"), "layered")
    mm = maestro.MaestroThreatModel(
        o.inputfile, o.outputfile, o.format, o.styleid, view=maestro_view, render_engine=o.render_engine
    )
    mm.build()
    print(f"MAESTRO threat model generated: {o.outputfile}.{o.format}")

    stats = mm.get_stats()
    print("\nMAESTRO Statistics:")
    print(f"  Name: {stats['name']}")
    print(f"  Agents: {stats['total_agents']}")
    print(f"  Assets: {stats['total_assets']}")
    print(f"  Threats: {stats['total_threats']} ({stats['unmitigated_threats']} unmitigated)")
    print(f"  Cross-layer threats: {stats['total_cross_layer_threats']}")
    print(f"  Mitigations: {stats['total_mitigations']}")
    if stats["patterns"]:
        print(f"  Patterns: {', '.join(stats['patterns'])}")
    if stats["threats_by_severity"]:
        sev_summary = ", ".join(f"{k}={v}" for k, v in sorted(stats["threats_by_severity"].items()))
        print(f"  Severity breakdown: {sev_summary}")
    if stats["warnings"]:
        print("\nWarnings:")
        for w in stats["warnings"]:
            print(f"  - {w}")


def _control_flow(o: _Options) -> None:
    """Mode 14: control flow graph (a function's blocks, or the call graph)."""
    from . import controlflow

    view = _pick_view(o.visualization, controlflow.SUPPORTED_VIEWS, "function")
    group_by = o.group_by if view == "callgraph" else None
    cf = controlflow.ControlFlowGraph(
        o.inputfile,
        o.outputfile,
        o.format,
        o.styleid,
        view=view,
        function=o.function,
        code=o.code,
        focus=o.focus,
        radius=o.radius,
        group_by=group_by,
        render_engine=o.render_engine,
        collapse=o.collapse if view == "callgraph" else None,
        **({"max_nodes": o.max_nodes} if o.max_nodes is not None else {}),
    )
    cf.BuildControlFlowGraph()
    print(f"Control flow graph generated: {o.outputfile}.{o.format}")

    stats = cf.get_stats()
    print("\nControl Flow Statistics:")
    print(f"  Name: {stats['name']}")
    print(
        f"  Functions: {stats['internal_functions']} (+{stats['external_functions']} external), "
        f"blocks: {stats['total_blocks']}, edges: {stats['total_edges']}"
    )
    shown = cf.function or stats["entry"]
    if shown in stats["functions"]:
        f = stats["functions"][shown]
        print(
            f"  {f['name']}: complexity {f['complexity']}, {f['loops']} loop(s)"
            + (", irreducible control flow" if f["irreducible"] else "")
            + (f", {len(f['unreachable'])} unreachable block(s)" if f["unreachable"] else "")
        )
    if stats["sinks"]:
        print("  Sink calls (a call is not a bug; paths are control-flow reachability, not data flow):")
        for hit in stats["sinks"][:10]:
            cwe = ", ".join(hit["cwe"] + hit["attack"])
            print(
                f"    {hit['function']} {hit['address'] or hit['block']}: {hit['api']} ({hit['label']}{', ' + cwe if cwe else ''})"
            )
    if stats["exposure"]["reach_both"]:
        print("  Reach an input and a sink: " + ", ".join(stats["exposure"]["reach_both"][:10]))
    for w in cf.validate():
        print(f"  - {w}")


def _matrix(o: _Options) -> None:
    """Mode 13: matrix / scorecard chart (always drawn by the SVG engine)."""
    from . import matrix

    mx = matrix.MatrixChart(o.inputfile, o.outputfile, o.format, o.styleid)
    mx.build()
    print(f"Matrix generated: {o.outputfile}.{o.format}")

    stats = mx.get_stats()
    print("\nMatrix Statistics:")
    print(f"  Name: {stats['name']}")
    print(f"  Rows: {stats['rows']}, columns: {stats['columns']}, cells: {stats['cells']}")
    print("  States: " + ", ".join(f"{k} {v}" for k, v in stats["state_counts"].items() if v))
    if stats["weakest_columns"]:
        weakest = ", ".join(f"{c['column']} ({c['count']})" for c in stats["weakest_columns"][:5])
        print(f"  Most '{stats['worst_state']}' cells: {weakest}")
    for w in mx.validate():
        print(f"  - {w}")


_MODE_RUNNERS = {
    0: _attack_tree,
    1: _threat_model,
    2: _binary,
    3: _attack_graph,
    4: _mermaid,
    5: _cloud,
    6: _privilege_gradient,
    7: _component_diagram,
    8: _dependency_graph,
    9: _kill_chain,
    10: _timeline,
    11: _vuln_tree,
    12: _maestro,
    13: _matrix,
    14: _control_flow,
}


def _main(argv: Optional[list[str]]) -> int:
    if argv is None:
        argv = sys.argv[1:]

    o = _parse_options(argv)
    if o is None:  # -h
        return 0

    if o.import_tool:
        return _import(o)

    # Handle format conversion mode
    if o.convert_format:
        return _convert(o)

    # Validate required arguments
    if not o.inputfile:
        error_exit("Input file is required. Use -i <file>")

    if not o.outputfile:
        error_exit("Output file is required. Use -o <file>")

    if o.engagement:
        return _engagement(o)

    _check_options(o)

    # Execute based on mode
    run = _drift if o.mode in (3, 6, 14) and o.diff_old else _MODE_RUNNERS[o.mode]
    try:
        run(o)

        if o.shine:
            import warnings

            from .svgengine import apply_shine_file
            from .svgengine.shinepack import DEPRECATION

            print(f"Warning: {DEPRECATION}", file=sys.stderr)
            with warnings.catch_warnings():  # said once, above
                warnings.simplefilter("ignore", DeprecationWarning)
                shined_path = apply_shine_file(f"{o.outputfile}.{o.format}")
            print(f"Shine applied: {shined_path}")

    except FileNotFoundError as e:
        error_exit(str(e), show_usage=False)
    except Exception as e:
        error_exit(f"Visualization failed: {e}", show_usage=False)

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
