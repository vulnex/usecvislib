#
# VULNEX -Universal Security Visualization Library-
#
# File: routers/controlflow.py
# Description: Control flow graph API endpoints (mode 14)
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

import logging
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Query, Request, UploadFile
from fastapi.responses import FileResponse

from usecvislib.controlflow import DEFAULT_RADIUS, ControlFlowError, ControlFlowGraph
from usecvislib.importers.radare2 import import_exports
from usecvislib.svgengine.report import ReportOptions
from usecvislib.utils import ConfigError, FileError, serialize_content

from ..config import (
    MAX_IMPORT_FILE_SIZE,
    RATE_LIMIT_ANALYZE,
    RATE_LIMIT_VISUALIZE,
    limiter,
)
from ..helpers import (
    TempFiles,
    collapse_option,
    handle_errors,
    in_worker,
    interactive_upload,
    report_params,
    save_upload_file,
    upload_stem,
    validate_config_file_extension,
    visualize_response,
)
from ..schemas import (
    ControlFlowCode,
    ControlFlowGroupBy,
    ControlFlowImport,
    ControlFlowImportFormat,
    ControlFlowImportTool,
    ControlFlowPaths,
    ControlFlowStats,
    ControlFlowStyle,
    ControlFlowView,
    DetailLevel,
    InteractiveResponse,
    OutputFormat,
    RenderEngine,
    TemplateMetadata,
)

logger = logging.getLogger("usecvislib.api")

router = APIRouter(tags=["Control Flow Graph"])

_CLIENT_ERRORS = (ControlFlowError, FileError, ConfigError)

_FILE_DESCRIPTION = "Control flow graph definition: [[functions]] with [[functions.blocks]] (TOML, JSON or YAML)"
_FUNCTION_DESCRIPTION = "Function view: the function drawn (id); default the entry function"
_FOCUS_DESCRIPTION = (
    "Function view: all blocks, 'sinks' (the blocks on paths from the entry to dangerous calls), "
    "or a block id / address (its neighbourhood within radius)"
)

# Path search bounds a client may ask for
MAX_PATHS_LIMIT = 50
MAX_LENGTH_LIMIT = 1000
PATH_TIMEOUT = 5.0


def _view_options(
    view: ControlFlowView,
    function: Optional[str],
    code: ControlFlowCode,
    group_by: Optional[ControlFlowGroupBy],
    focus: str,
    radius: int,
    collapse: Optional[str] = None,
    max_nodes: Optional[int] = None,
) -> dict:
    options = {
        "view": view.value,
        "function": function or None,
        "code": code.value,
        "group_by": group_by.value if group_by else None,
        "focus": focus,
        "radius": radius,
        "collapse": collapse_option(collapse),
    }
    if max_nodes is not None:
        options["max_nodes"] = max_nodes
    return options


@router.post(
    "/visualize/control-flow",
    summary="Generate control flow graph visualization",
    response_class=FileResponse,
    responses={
        200: {
            "content": {"image/png": {}, "image/svg+xml": {}, "application/pdf": {}},
            "description": "Generated visualization image",
        }
    },
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def visualize_control_flow(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description=_FILE_DESCRIPTION),
    format: OutputFormat = Query(default=OutputFormat.PNG, description="Output format"),
    style: ControlFlowStyle = Query(default=ControlFlowStyle.DEFAULT, description="Style preset"),
    view: ControlFlowView = Query(default=ControlFlowView.FUNCTION, description="function (blocks) or callgraph"),
    function: Optional[str] = Query(default=None, max_length=500, description=_FUNCTION_DESCRIPTION),
    code: ControlFlowCode = Query(default=ControlFlowCode.AUTO, description="Function view: instructions drawn"),
    group_by: Optional[ControlFlowGroupBy] = Query(default=None, description="Call graph: group the functions"),
    collapse: Optional[str] = Query(
        default=None,
        max_length=1000,
        description="Call graph: draw groups as one summary node: none, all, auto (largest first until "
        "max_nodes), or comma-separated group names",
    ),
    max_nodes: Optional[int] = Query(
        default=None, ge=1, le=10000, description="Call graph: node target for collapse=auto (default 300)"
    ),
    focus: str = Query(default="all", max_length=500, description=_FOCUS_DESCRIPTION),
    radius: int = Query(default=DEFAULT_RADIUS, ge=0, le=20, description="Focus on a block: edges kept around it"),
    render_engine: RenderEngine = Query(
        default=RenderEngine.GRAPHVIZ,
        description="Rendering engine: graphviz (default) or svg (modern cards, sv_* styles)",
    ),
    report: Optional[ReportOptions] = Depends(report_params),
    details: DetailLevel = Query(
        default=DetailLevel.FULL,
        description="format=html only: full, or minimal (labels, kinds and structure, for sharing)",
    ),
):
    """Draw one function's basic blocks (view=function) or the call graph (view=callgraph).

    Blocks calling a dangerous API (catalog sink) or an input API (source) are
    badged; loops, unreachable blocks and indirect jumps are marked.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await visualize_response(
            file,
            temps,
            background_tasks,
            ControlFlowGraph,
            format=format,
            style=style,
            render_engine=render_engine,
            details=details,
            report=report,
            operation="control flow graph visualization",
            filename="control_flow",
            **_view_options(view, function, code, group_by, focus, radius, collapse, max_nodes),
        )


@router.post("/analyze/control-flow", response_model=ControlFlowStats, summary="Analyze control flow graph")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def analyze_control_flow(
    request: Request,
    file: UploadFile = File(..., description=_FILE_DESCRIPTION),
):
    """Per-function complexity and loops, dangerous and input API calls, exposure and precomputed paths."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        cfg = ControlFlowGraph(input_path, "unused")
        stats = cfg.get_stats()

        metadata_obj = cfg.get_metadata()
        stats["metadata"] = TemplateMetadata(
            name=metadata_obj.name,
            description=metadata_obj.description,
            engineversion=metadata_obj.engineversion,
            version=metadata_obj.version,
            type=metadata_obj.type,
            date=metadata_obj.date,
            last_modified=metadata_obj.last_modified,
            author=metadata_obj.author,
            email=metadata_obj.email,
            url=metadata_obj.url,
        )
        return ControlFlowStats(**stats)


@router.post("/validate/control-flow", summary="Validate control flow graph structure")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def validate_control_flow(
    request: Request,
    file: UploadFile = File(..., description=_FILE_DESCRIPTION),
):
    """Validate a control flow graph configuration and return any errors/warnings."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        cfg = ControlFlowGraph(input_path, "unused")
        errors = cfg.validate()
        return {"valid": len(errors) == 0, "errors": errors}


@router.post(
    "/interactive/control-flow",
    response_model=InteractiveResponse,
    response_model_exclude_none=True,
    summary="Control flow graph picture and its interactive model",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def interactive_control_flow(
    request: Request,
    file: UploadFile = File(..., description=_FILE_DESCRIPTION),
    style: ControlFlowStyle = Query(
        default=ControlFlowStyle.DEFAULT, description="SVG engine style preset (sv_*); default sv_default"
    ),
    view: ControlFlowView = Query(default=ControlFlowView.FUNCTION, description="function (blocks) or callgraph"),
    function: Optional[str] = Query(default=None, max_length=500, description=_FUNCTION_DESCRIPTION),
    code: ControlFlowCode = Query(default=ControlFlowCode.AUTO, description="Function view: instructions drawn"),
    group_by: Optional[ControlFlowGroupBy] = Query(default=None, description="Call graph: group the functions"),
    collapse: Optional[str] = Query(
        default=None,
        max_length=1000,
        description="Call graph: draw groups as one summary node: none, all, auto (largest first until "
        "max_nodes), or comma-separated group names",
    ),
    max_nodes: Optional[int] = Query(
        default=None, ge=1, le=10000, description="Call graph: node target for collapse=auto (default 300)"
    ),
    focus: str = Query(default="all", max_length=500, description=_FOCUS_DESCRIPTION),
    radius: int = Query(default=DEFAULT_RADIUS, ge=0, le=20, description="Focus on a block: edges kept around it"),
    details: DetailLevel = Query(
        default=DetailLevel.FULL, description="full, or minimal: labels, kinds and structure only"
    ),
):
    """
    Render the control flow graph with the SVG engine and return the picture
    with its interactive model: every drawn block (or function) and edge by the
    ids the SVG carries, with details, filter facets, overlays (loops, sinks,
    inputs, unreachable, complexity, exposure) and precomputed paths. One
    render, so the model always matches the picture.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await interactive_upload(
            file,
            temps,
            ControlFlowGraph,
            style=style,
            details=details,
            operation="control flow graph interactive view",
            **_view_options(view, function, code, group_by, focus, radius, collapse, max_nodes),
        )


@router.post("/control-flow/paths", response_model=ControlFlowPaths, summary="Find control flow paths")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def control_flow_paths(
    request: Request,
    file: UploadFile = File(..., description=_FILE_DESCRIPTION),
    source: str = Query(..., min_length=1, max_length=500, description="Start block (or function for the call graph)"),
    target: str = Query(..., min_length=1, max_length=500, description="End block (or function for the call graph)"),
    function: Optional[str] = Query(
        default=None,
        max_length=500,
        description="Search the blocks of this function; omitted: search the call graph (function ids)",
    ),
    avoid: Optional[str] = Query(
        default=None, max_length=4000, description="Comma-separated blocks (or functions) a path must not pass"
    ),
    max_paths: int = Query(default=10, ge=1, le=MAX_PATHS_LIMIT, description="Paths returned, shortest first"),
    max_length: int = Query(default=200, ge=1, le=MAX_LENGTH_LIMIT, description="Longest path, in nodes"),
):
    """
    Simple paths from ``source`` to ``target``, shortest first: between blocks
    of one function (by id, global id ``function::block`` or address), or
    between functions in the call graph. This is control-flow reachability,
    not data flow: a path says the code can get there, not that input does.
    ``truncated`` says the search stopped at a bound.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        cfg = ControlFlowGraph(input_path, "unused").load()
        avoided = [a.strip() for a in avoid.split(",") if a.strip()] if avoid else None
        bounds = {"max_paths": max_paths, "max_length": max_length, "timeout": PATH_TIMEOUT}
        if function:
            result = cfg.find_paths(function, source, target, avoid=avoided, **bounds)
        else:
            result = cfg.find_function_paths(source, target, avoid=avoided, **bounds)
        return ControlFlowPaths(**result)


@router.post("/control-flow/import", response_model=ControlFlowImport, summary="Import a radare2 / rizin export")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def import_control_flow(
    request: Request,
    file: UploadFile = File(
        ...,
        description="The tool's JSON output, e.g. r2 / rizin -q -c 'aaa; aflj; afbj @@F; pdfj @@F' <binary> (.json)",
    ),
    tool: ControlFlowImportTool = Query(default=ControlFlowImportTool.RADARE2, description="radare2 or rizin"),
    format: ControlFlowImportFormat = Query(default=ControlFlowImportFormat.JSON, description="Config format written"),
    functions: Optional[str] = Query(
        default=None,
        max_length=4000,
        description="Comma-separated functions (id, name or address) whose blocks are kept; the rest of the "
        "exported functions are left out and their callees stay external",
    ),
    runtime: bool = Query(
        default=False,
        description="Keep the C runtime's start-up functions (_init, _start, register_tm_clones, ...)",
    ),
):
    """
    Turn a radare2 / rizin JSON export into a control flow config. The
    export is parsed, never run: several JSON documents one after the other
    (``aflj``, ``afbj`` + ``pdfj`` per function, radare2 ``agfj`` / ``agCj``,
    rizin ``agC json``). The config is returned as text, to save or to send
    to the other control flow routes (which take configs up to 1 MB: use
    ``functions`` to keep a large binary's config small).
    """
    temps = TempFiles()
    with handle_errors(temps, (*_CLIENT_ERRORS, ValueError, UnicodeDecodeError)):
        if not (file.filename or "").lower().endswith(".json"):
            raise ValueError("The export must be a .json file")
        input_path = temps.add(save_upload_file(file, ".json", max_size=MAX_IMPORT_FILE_SIZE))
        with open(input_path, encoding="utf-8") as f:
            only = [name.strip() for name in functions.split(",") if name.strip()] if functions else None
            config = import_exports(f.read(), only=only, runtime=runtime)
        with_blocks = sum(1 for fn in config["functions"] if not fn.get("external"))
        logger.info(f"Imported a {tool.value} export: {with_blocks} function(s)")
        return ControlFlowImport(
            content=serialize_content(config, format.value),
            format=format.value,
            filename=f"{upload_stem(file.filename)}_cfg.{format.value}",
            entry=config["cfg"].get("entry"),
            functions=with_blocks,
            external=len(config["functions"]) - with_blocks,
        )
