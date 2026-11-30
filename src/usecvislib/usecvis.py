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
from typing import NoReturn, Optional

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
    print("  -C, --config <file>     Configuration file for binary visualization parameters")
    print("                          (TOML format, controls entropy/distribution/windrose/heatmap/digraph settings)")
    print("  -r, --report            Generate STRIDE report (threat modeling only)")
    print("  -p, --paths <src,tgt>   Find attack paths between nodes (attack graphs)")
    print("  -c, --critical          Analyze critical nodes (attack graphs)")
    print("  -t, --theme <theme>     Mermaid theme: default, dark, forest, neutral, base")
    print("  -d, --direction <dir>   Cloud diagram direction: TB, BT, LR, RL")
    print("")
    print("  --shine                 Post-process SVG output with modern styling")
    print("                          (fonts, drop shadows, hover emphasis)")
    print("                          Requires -f svg; Graphviz modes only: 0, 1, 3, 6, 7, 8, 12")
    print("")
    print("  --render-engine <eng>   Rendering engine: graphviz (default) or svg")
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
    print("                          svg: modern hand-painted output with the mode's sv_* styles (see -s)")
    svg_modes = ", ".join(str(m.mode) for m in registry.svg_modules())
    print(f"                          Supported for modes {svg_modes} (MAESTRO: -v graph view only)")
    print("")
    print("  --group-by <field>      Attack graphs (mode 3): cluster hosts by a host field (e.g. zone),")
    print("                          or by network with ip/N (IPv4) or ip6/N (IPv6), e.g. ip/24")
    print("                          Privilege gradients (mode 6): group components within their zone")
    print("                          by a component field (e.g. role); group ids are <zone>/<value>")
    print("  --collapse <which>      Modes 3 and 6: draw groups as one summary node:")
    print("                          none, all, auto (largest first until --max-nodes), or group ids a,b")
    print("  --max-nodes <n>         Modes 3 and 6: node target for --collapse auto (default 300)")
    print("  --keep inversions       Mode 6: components taking part in an inversion stay drawn")
    print("                          next to their collapsed group's card")
    print("  --keep-ids <a,b>        Mode 6: these components stay drawn the same way")
    print("  --diff <old file>       Attack graphs (3), privilege gradients (6): draw the drift from <old file>")
    print("                          to -i (added, removed, modified elements and, mode 6, new / fixed")
    print("                          inversions highlighted)")
    print("  --changes-only          With --diff: draw only changed elements and their neighbours")
    print("  --diff-colors <spec>    With --diff: e.g. added=#e8590c,modified=#0ea5e9")
    print("")
    print("  --convert <format>      Convert input file to format: toml, json, yaml, mermaid")
    print("                          Output will be saved to <output>.<format_ext>")
    print("                          Mermaid output auto-detects visualization type")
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


def _main(argv: Optional[list[str]]) -> int:
    if argv is None:
        argv = sys.argv[1:]

    inputfile = ""
    outputfile = ""
    format = "png"
    mode = 0
    styleid = ""
    visualization = "all"
    configfile = ""  # Configuration file for binary visualization parameters
    generate_report = False
    attack_paths = ""  # source,target for attack graph path analysis
    analyze_critical = False
    theme = None  # Mermaid theme (None: the input file's own, else default)
    direction = "TB"  # Cloud diagram direction
    shine = False  # Post-process SVG output with shine styling
    render_engine = "graphviz"  # Rendering engine: graphviz or svg
    details = "full"  # Interactive model detail level for html output
    engagement = False  # -i is an engagement manifest: one page for its pictures
    report = {}  # Report options for html output (--html-report, --report-*, --classification, --redact)
    group_by = None  # Modes 3 / 6: host field (or ip/N) / component field to group by
    collapse = None  # Modes 3 / 6: none | all | auto | comma-separated group ids
    max_nodes = None  # Modes 3 / 6: node target for --collapse auto
    keep = None  # Mode 6: "inversions" keeps inversion endpoints drawn in collapsed groups
    keep_ids = None  # Mode 6: component ids kept drawn in collapsed groups
    diff_old = None  # Modes 3 and 6: earlier version to draw the drift from (-i is the later one)
    changes_only = False  # Drift: draw only changed elements and their neighbours
    diff_colors = None  # Drift: added=#..,removed=#..,modified=#..

    convert_format = ""  # Format to convert to: toml, json, yaml, mermaid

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
            ],
        )
    except getopt.GetoptError as e:
        error_exit(str(e))
    if extra_args:
        error_exit(f"Unexpected argument(s): {' '.join(extra_args)} (options must come before any other text)")

    for opt, arg in opts:
        if opt in ("-h", "--help"):
            Usage()
            return 0
        elif opt in ("-i", "--ifile"):
            inputfile = arg
        elif opt in ("-o", "--ofile"):
            outputfile = arg
        elif opt in ("-f", "--format"):
            format = arg
        elif opt in ("-m", "--mode"):
            try:
                mode = int(arg)
            except ValueError:
                error_exit(f"Invalid mode: {arg}. Must be {_MODE_RANGE}.")
        elif opt in ("-s", "--styleid"):
            styleid = arg
        elif opt in ("-S", "--stylefile"):
            error_exit("--stylefile is not supported; choose a built-in preset with -s <styleid>")
        elif opt in ("-v", "--visualization"):
            visualization = arg
        elif opt in ("-C", "--config"):
            configfile = arg
        elif opt in ("-r", "--report"):
            generate_report = True
        elif opt in ("-p", "--paths"):
            attack_paths = arg
        elif opt in ("-c", "--critical"):
            analyze_critical = True
        elif opt in ("-t", "--theme"):
            theme = arg
        elif opt in ("-d", "--direction"):
            direction = arg.upper()
        elif opt == "--shine":
            shine = True
        elif opt == "--render-engine":
            render_engine = arg.lower()
        elif opt == "--details":
            details = arg.lower()
        elif opt == "--engagement":
            engagement = True
        elif opt == "--html-report":
            report.setdefault("findings", True)
        elif opt in ("--report-title", "--report-logo", "--classification", "--report-footer"):
            report[
                {"--report-title": "title", "--report-logo": "logo", "--report-footer": "footer"}.get(opt, opt[2:])
            ] = arg
        elif opt == "--redact":
            report["redact"] = [part.strip() for part in arg.split(",") if part.strip()]
        elif opt == "--group-by":
            group_by = arg
        elif opt == "--collapse":
            collapse = {"none": False, "all": True}.get(arg.strip().lower(), arg)
        elif opt == "--diff":
            diff_old = arg
        elif opt == "--changes-only":
            changes_only = True
        elif opt == "--diff-colors":
            diff_colors = arg
        elif opt == "--keep":
            keep = arg
        elif opt == "--keep-ids":
            keep_ids = [part.strip() for part in arg.split(",") if part.strip()]
        elif opt == "--max-nodes":
            try:
                max_nodes = int(arg)
            except ValueError:
                error_exit(f"--max-nodes must be a number, got '{arg}'")
        elif opt == "--convert":
            convert_format = arg.lower()

    # Handle format conversion mode
    if convert_format:
        if not inputfile:
            error_exit("Input file is required for conversion. Use -i <file>")
        if not outputfile:
            error_exit("Output file is required for conversion. Use -o <file>")
        if not os.path.isfile(inputfile):
            error_exit(f"Input file not found: {inputfile}", show_usage=False)

        valid_convert_formats = ["toml", "json", "yaml", "mermaid"]
        if convert_format not in valid_convert_formats:
            error_exit(f"Invalid convert format: {convert_format}. Must be one of: {', '.join(valid_convert_formats)}")

        try:
            from .mermaid import detect_visualization_type, serialize_to_mermaid
            from .utils import convert_format as do_convert

            # Determine input format from file extension
            input_ext = os.path.splitext(inputfile)[1].lower()
            input_format_map = {".toml": "toml", ".tml": "toml", ".json": "json", ".yaml": "yaml", ".yml": "yaml"}

            if input_ext not in input_format_map:
                error_exit(f"Unsupported input file format: {input_ext}. Must be .toml, .tml, .json, .yaml, or .yml")

            input_format = input_format_map[input_ext]

            # Determine output extension
            output_ext_map = {"toml": ".toml", "json": ".json", "yaml": ".yaml", "mermaid": ".mmd"}
            output_ext = output_ext_map[convert_format]
            output_path = f"{_strip_format_extension(outputfile, output_ext.lstrip('.'))}{output_ext}"

            if convert_format == "mermaid":
                # Parse with the library's own loader (the legacy toml package
                # rejected valid TOML that every visualization accepts)
                from .utils import parse_content

                with open(inputfile, encoding="utf-8") as f:
                    data = parse_content(f.read(), input_format)

                # Detect visualization type and convert to Mermaid
                vis_type = detect_visualization_type(data)
                mermaid_output = serialize_to_mermaid(data, diagram_type=vis_type)

                # Write output
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(mermaid_output)

                print(f"Converted {inputfile} to Mermaid format: {output_path}")
                print(f"Detected visualization type: {vis_type}")
            else:
                # Standard format conversion (toml, json, yaml)
                with open(inputfile, encoding="utf-8") as f:
                    converted = do_convert(f.read(), input_format, convert_format)
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(converted)
                print(f"Converted {inputfile} to {convert_format.upper()}: {output_path}")

            return 0

        except Exception as e:
            error_exit(f"Conversion failed: {e}", show_usage=False)

    # Validate required arguments
    if not inputfile:
        error_exit("Input file is required. Use -i <file>")

    if not outputfile:
        error_exit("Output file is required. Use -o <file>")

    if engagement:
        # An engagement manifest: every picture it lists, in one offline page
        from .engagement import Engagement

        if details not in ("full", "minimal"):
            error_exit(f"Invalid --details: {details}. Must be full or minimal.")
        if not os.path.isfile(inputfile):
            error_exit(f"Input file not found: {inputfile}", show_usage=False)
        manifest = Engagement(inputfile)
        problems = manifest.validate()
        if problems:
            error_exit("Engagement manifest problems:\n  " + "\n  ".join(problems), show_usage=False)
        output_path = outputfile if outputfile.endswith(".html") else f"{outputfile}.html"
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(manifest.build_html(details=details))
        print(f"Engagement '{manifest.name}' ({len(manifest.pictures)} pictures): {output_path}")
        return 0

    # Validate input file exists (except for binary mode which handles it)
    if mode != 2 and not os.path.isfile(inputfile):
        error_exit(f"Input file not found: {inputfile}", show_usage=False)

    # Validate format (cloud diagrams also write jpg)
    if not (validate_format(format) or (mode == 5 and format == "jpg")):
        error_exit(f"Invalid format: {format}. Must be png, pdf, svg, dot, or html.")
    if format == "dot" and (mode in (2, 10) or (mode == 12 and visualization == "heatmap")):
        error_exit("Format 'dot' is Graphviz-only; this visualization is a chart. Use png, pdf or svg.")

    # -o is a base name: "-o out.png -f png" means out.png, not out.png.png
    outputfile = _strip_format_extension(outputfile, format)

    # Validate mode
    if not validate_mode(mode):
        error_exit(f"Invalid mode: {mode}. Must be {_MODE_RANGE}.")

    # Validate render engine
    if render_engine not in ("graphviz", "svg"):
        error_exit(f"Invalid render engine: {render_engine}. Must be graphviz or svg.")
    if render_engine == "svg":
        svg_modules = registry.svg_modules()
        if mode not in [m.mode for m in svg_modules]:
            supported = ", ".join(f"{m.mode} ({m.label})" for m in svg_modules)
            error_exit(
                f"Render engine 'svg' currently supports modes {supported} (MAESTRO: graph view only); got mode {mode}."
            )
        if format == "dot":
            error_exit("Format 'dot' is Graphviz-specific. Use png, pdf, svg, or html with --render-engine svg.")
    elif format == "html":
        error_exit("Format 'html' is the interactive page of an SVG-engine picture: add --render-engine svg.")
    if details not in ("full", "minimal"):
        error_exit(f"Invalid --details: {details}. Must be full or minimal.")
    if details != "full" and format != "html":
        error_exit("--details applies to -f html only.")
    # The CLI draws one picture per run: the class default carries --details to it
    from .base import VisualizationBase

    VisualizationBase.interactive_details = details
    if report:
        if format != "html":
            error_exit("--html-report and its options apply to -f html only.")
        from .svgengine.report import ReportOptions

        options = ReportOptions(**report)
        try:
            options.logo_uri()  # check the logo before drawing
        except (OSError, ValueError) as e:
            error_exit(f"Invalid --report-logo: {e}")
        VisualizationBase.report_options = options

    # Validate shine (Graphviz SVG post-processing only)
    if shine:
        if render_engine != "graphviz":
            error_exit("--shine post-processes Graphviz output. It cannot be combined with --render-engine svg.")
        if format != "svg":
            error_exit("--shine requires SVG output. Use -f svg.")
        if mode not in (0, 1, 3, 6, 7, 8, 12):
            error_exit(f"--shine is not supported for mode {mode}. Supported modes: 0, 1, 3, 6, 7, 8, 12.")

    _require_sections(mode, inputfile)
    if attack_paths and len([p for p in attack_paths.split(",") if p.strip()]) != 2:
        error_exit("Attack paths must be in format: source,target")

    # Execute based on mode
    try:
        if mode == 0:
            # Attack Trees
            from . import attacktrees

            at = attacktrees.AttackTrees(inputfile, outputfile, format, styleid, render_engine=render_engine)
            at.BuildAttackTree()
            print(f"Attack tree generated: {outputfile}.{format}")

        elif mode == 1:
            # Threat Modeling
            from . import threatmodeling

            tm = threatmodeling.ThreatModeling(inputfile, outputfile, format, styleid, render_engine=render_engine)
            tm.BuildThreatModel()
            print(f"Threat model generated: {outputfile}.{format}")

            if generate_report:
                report_file = f"{outputfile}_stride_report.md"
                tm.generate_stride_report(report_file)
                print(f"STRIDE report generated: {report_file}")

        elif mode == 2:
            # Binary Visualization
            if not os.path.isfile(inputfile):
                error_exit(f"Input file not found: {inputfile}", show_usage=False)

            # Validate config file if provided
            if configfile and not os.path.isfile(configfile):
                error_exit(f"Config file not found: {configfile}", show_usage=False)

            from . import binvis

            bv = binvis.BinVis(inputfile, outputfile, format, styleid, configfile)

            # Validate visualization type
            valid_vis = ["all", "entropy", "distribution", "windrose", "heatmap", "digraph"]
            if visualization not in valid_vis:
                error_exit(f"Invalid visualization: {visualization}. Must be one of: {', '.join(valid_vis)}")

            bv.BuildBinVis(visualization)

            if visualization == "all":
                print(f"Binary visualizations generated: {outputfile}_*.{format}")
            else:
                print(f"Binary visualization generated: {outputfile}_{visualization}.{format}")

            # Print file stats
            stats = bv.get_file_stats()
            print("\nFile Statistics:")
            print(f"  Size: {stats['file_size']:,} bytes")
            print(f"  Entropy: {stats['entropy']:.4f} bits")
            print(f"  Unique bytes: {stats['unique_bytes']}/256")
            print(f"  Null bytes: {stats['null_percentage']:.2f}%")
            print(f"  Printable ASCII: {stats['printable_percentage']:.2f}%")

        elif mode in (3, 6) and diff_old:
            # Attack graph / privilege gradient drift: -i is the later version, --diff the earlier one
            from .diffrender import parse_diff_colors, render_diff

            try:
                colors = parse_diff_colors(diff_colors) if diff_colors else None
            except ValueError as e:
                error_exit(str(e))
            result = render_diff(
                diff_old,
                inputfile,
                visualization_type="attack_graph" if mode == 3 else "privilege_gradient",
                output=outputfile,
                format=format,
                render_engine=render_engine,
                style=styleid,
                diff_colors=colors,
                show_unchanged=not changes_only,
                group_by=group_by,
                collapse=collapse,
                max_nodes=max_nodes,
                keep=keep,
                keep_ids=keep_ids,
            )
            summary = result.summary
            print(f"Drift generated: {outputfile}.{format}")
            print(f"  {diff_old} -> {inputfile}")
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

        elif mode == 3:
            # Attack Graphs
            from . import attackgraphs

            ag = attackgraphs.AttackGraphs(
                inputfile,
                outputfile,
                format,
                styleid,
                render_engine=render_engine,
                group_by=group_by,
                collapse=collapse,
                max_nodes=max_nodes,
            )
            ag.BuildAttackGraph()
            print(f"Attack graph generated: {outputfile}.{format}")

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
            if attack_paths:
                parts = attack_paths.split(",")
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
            if analyze_critical:
                critical = ag.analyze_critical_nodes(top_n=10)
                if critical:
                    print("\nTop Critical Nodes (by degree centrality):")
                    for i, node in enumerate(critical, 1):
                        print(f"  {i}. {node['label']} ({node['type']})")
                        print(f"     In-degree: {node['in_degree']}, Out-degree: {node['out_degree']}")
                        print(f"     Criticality score: {node['criticality_score']}")

        elif mode == 4:
            # Mermaid Diagrams
            from . import mermaiddiagrams

            # Validate theme
            valid_themes = ["default", "dark", "forest", "neutral", "base"]
            if theme is not None and theme not in valid_themes:
                error_exit(f"Invalid theme: {theme}. Must be one of: {', '.join(valid_themes)}")

            # Validate format for Mermaid
            valid_mermaid_formats = ["png", "svg", "pdf"]
            if format not in valid_mermaid_formats:
                error_exit(f"Invalid format for Mermaid: {format}. Must be one of: {', '.join(valid_mermaid_formats)}")

            md = mermaiddiagrams.MermaidDiagrams(validate_cli=True)
            md.load(inputfile)
            # An explicit -t wins over the theme a config wrapper sets
            result = md.render(outputfile, format=format, theme=theme)
            print(f"Mermaid diagram generated: {result.output_path}")

            # Print diagram statistics
            stats = md.get_stats()
            print("\nDiagram Statistics:")
            print(f"  Type: {stats['diagram_type']}")
            print(f"  Lines: {stats['line_count']}")
            print(f"  Characters: {stats['char_count']}")

        elif mode == 5:
            # Cloud Diagrams
            from . import clouddiagrams

            # Validate direction
            valid_directions = ["TB", "BT", "LR", "RL"]
            if direction not in valid_directions:
                error_exit(f"Invalid direction: {direction}. Must be one of: {', '.join(valid_directions)}")

            # Validate format for Cloud diagrams
            valid_cloud_formats = ["png", "jpg", "svg", "pdf", "dot"]
            if format not in valid_cloud_formats:
                error_exit(f"Invalid format for Cloud: {format}. Must be one of: {', '.join(valid_cloud_formats)}")

            cd = clouddiagrams.CloudDiagrams()
            cd.load(inputfile)
            cd.config.direction = direction
            result = cd.render(outputfile, format=format, show=False)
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

        elif mode == 6:
            # Privilege Gradient Graphs
            from . import privilegegradient

            pg = privilegegradient.PrivilegeGradient(
                inputfile,
                outputfile,
                format,
                styleid,
                render_engine=render_engine,
                group_by=group_by,
                collapse=collapse,
                max_nodes=max_nodes,
                keep=keep,
                keep_ids=keep_ids,
            )
            pg.BuildPrivilegeGradient()
            print(f"Privilege gradient graph generated: {outputfile}.{format}")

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

        elif mode == 7:
            # Component Diagrams
            from . import componentdiagram

            cd = componentdiagram.ComponentDiagram(inputfile, outputfile, format, styleid, render_engine=render_engine)
            cd.BuildComponentDiagram()
            print(f"Component diagram generated: {outputfile}.{format}")

            stats = cd.get_stats()
            print("\nDiagram Statistics:")
            print(f"  Title: {stats['title']}")
            print(f"  Layers: {stats['total_layers']}")
            print(f"  Components: {stats['total_components']}")
            print(f"  Connections: {stats['total_connections']}")

        elif mode == 8:
            # Dependency Graphs
            from . import dependencygraph

            dg = dependencygraph.DependencyGraph(inputfile, outputfile, format, styleid, render_engine=render_engine)
            dg.BuildDependencyGraph()
            print(f"Dependency graph generated: {outputfile}.{format}")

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

        elif mode == 9:
            # Kill Chain / MITRE ATT&CK
            from . import killchain

            kc = killchain.KillChain(inputfile, outputfile, format, styleid, render_engine=render_engine)
            kc.BuildKillChain()
            print(f"Kill chain generated: {outputfile}.{format}")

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

        elif mode == 10:
            # Incident Timeline
            from . import timeline

            # The -v flag selects the render mode (reused as with binvis/MAESTRO).
            tl_mode = _pick_view(visualization, ("swimlane", "gantt", "vertical", "compact"), "swimlane")
            tl = timeline.IncidentTimeline(
                inputfile, outputfile, format, styleid, mode=tl_mode, render_engine=render_engine
            )
            tl.BuildTimeline()
            print(f"Incident timeline generated: {outputfile}.{format}")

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

        elif mode == 11:
            # Vulnerability Dependency Tree
            from . import vulntree

            # The -v flag selects the render mode.
            vt_mode = _pick_view(visualization, ("tree", "vulnerable_only", "critical_path"), "tree")
            vt = vulntree.VulnDependencyTree(
                inputfile, outputfile, format, styleid, mode=vt_mode, render_engine=render_engine
            )
            vt.BuildVulnTree()
            print(f"Vulnerability tree generated: {outputfile}.{format}")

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

        elif mode == 12:
            # MAESTRO Agentic Threat Model
            from . import maestro

            # The -v flag is used by binvis for visualization type; reuse here
            # for MAESTRO view selection. Valid: "layered" (default), "graph", "heatmap".
            maestro_view = _pick_view(visualization, ("layered", "graph", "heatmap"), "layered")
            mm = maestro.MaestroThreatModel(
                inputfile, outputfile, format, styleid, view=maestro_view, render_engine=render_engine
            )
            mm.build()
            print(f"MAESTRO threat model generated: {outputfile}.{format}")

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

        if shine:
            from .svgengine import apply_shine_file

            shined_path = apply_shine_file(f"{outputfile}.{format}")
            print(f"Shine applied: {shined_path}")

    except FileNotFoundError as e:
        error_exit(str(e), show_usage=False)
    except Exception as e:
        error_exit(f"Visualization failed: {e}", show_usage=False)

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
