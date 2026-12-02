#
# VULNEX -Universal Security Visualization Library-
#
# File: routers/utilities.py
# Description: Utility API endpoints (health, styles, formats, engines, convert,
#              reports, threats, batch, export, diff, templates, progress, demo jobs)
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
#

import asyncio
import base64
import json
import logging
import os
import re
import shutil
import time
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse

from usecvislib import BinVis, CustomDiagrams, ThreatModeling
from usecvislib import __version__ as lib_version
from usecvislib.batch import BatchProcessor
from usecvislib.diff import VisualizationDiff, compare_series
from usecvislib.exporters import Exporter
from usecvislib.threatmodeling import PyTMWrapper
from usecvislib.utils import ConfigError, FileError, ReadConfigFile, USecVisLibError, detect_format
from usecvislib.utils import convert_format as utils_convert_format

from ..auth import issue_job_token, request_api_key
from ..config import (
    ENABLE_TRACEBACK_LOGGING,
    FORMAT_EXTENSIONS,
    MAX_BINARY_FILE_SIZE,
    RATE_LIMIT_ANALYZE,
    RATE_LIMIT_DEFAULT,
    RATE_LIMIT_VISUALIZE,
    REQUEST_TIMEOUT_BATCH,
    REQUEST_TIMEOUT_VISUALIZE,
    TEMP_DIR,
    TEMPLATE_EXTENSIONS,
    TEMPLATES_DIR,
    limiter,
)
from ..helpers import (
    TempFiles,
    cleanup_files,
    clear_progress,
    collapse_option,
    file_response,
    get_progress,
    get_template_format,
    handle_errors,
    in_worker,
    resolve_images_to_temp,
    run_sync_with_timeout,
    sanitize_filename_for_log,
    save_upload_file,
    update_progress,
    validate_config_file_extension,
    validate_path_component,
)
from ..schemas import (
    AttackGraphStyle,
    AttackTreeStyle,
    BatchItemResult,
    BatchResponse,
    BinVisStyle,
    BinVisType,
    ChangeItem,
    ChangeType,
    ComponentDiagramStyle,
    ConfigFormat,
    ControlFlowStyle,
    ConvertResponse,
    CustomDiagramStyle,
    DependencyGraphStyle,
    DetailLevel,
    DiffResponse,
    DiffSummary,
    ExportFormat,
    ExportResponse,
    HealthResponse,
    InteractiveDriftResponse,
    InteractiveEngagementResponse,
    KillChainStyle,
    MaestroStyle,
    MatrixStyle,
    OutputFormat,
    PrivilegeGradientStyle,
    RenderEngine,
    ReportFormat,
    ReportResponse,
    SeriesDiffResponse,
    ThreatLibraryItem,
    ThreatLibraryResponse,
    ThreatModelEngine,
    ThreatModelStyle,
    TimelineStyle,
    TrendStyle,
    VisualizationMode,
    VulnTreeStyle,
)
from .binary import chart_title

logger = logging.getLogger("usecvislib.api")

router = APIRouter()


def _upload_stem(filename: Optional[str]) -> str:
    """The stem of an uploaded file's name, without any directory part (for display names)."""
    base = os.path.basename((filename or "").replace("\\", "/"))
    return os.path.splitext(base)[0] or "file"


# Config-file modes that batch, export and compare handle through the
# library's module registry (the same one usecvislib.batch and .diff use).
# Mode values are the registry keys.
_CONFIG_MODES = tuple(
    mode
    for mode in VisualizationMode
    if mode.value in BatchProcessor._get_modules() and mode != VisualizationMode.BINARY
)

# detect_visualization_type() names that differ from the mode value
_DETECTED_NAMES = {"killchain": "kill_chain", "timeline": "incident_timeline"}


def _drift_module_options(mode: VisualizationMode, view: Optional[str], function: Optional[str]) -> Optional[dict]:
    """The drift routes' module options: the control flow view and function."""
    if mode != VisualizationMode.CONTROL_FLOW:
        return None
    options = {"view": view} if view else {}
    if function:
        options["function"] = function
    return options


def _module_class(mode: VisualizationMode) -> type:
    return BatchProcessor._get_modules()[mode.value]


def _detect_config_mode(data: dict) -> Optional[VisualizationMode]:
    """Mode of a config file from its structure, or None if it is not one of _CONFIG_MODES."""
    from usecvislib.mermaid import detect_visualization_type

    detected = detect_visualization_type(data)
    detected = _DETECTED_NAMES.get(detected, detected)
    return next((mode for mode in _CONFIG_MODES if mode.value == detected), None)


# =============================================================================
# Health Check
# =============================================================================


@router.get("/health", response_model=HealthResponse, tags=["System"], summary="Health check endpoint")
@limiter.limit(RATE_LIMIT_DEFAULT)
async def health_check(
    request: Request,
    details: bool = Query(False, description="Include version and module details (may expose sensitive info)"),
):
    """Check API health and module availability.

    Performs runtime checks on critical dependencies (graphviz, temp directory).
    SECURITY: By default, only returns status to prevent information disclosure.
    Pass ?details=true to include version and module information.
    """
    # Runtime dependency checks
    checks_passed = True
    check_details = {}

    # Check graphviz (dot executable)
    graphviz_ok = shutil.which("dot") is not None
    checks_passed = checks_passed and graphviz_ok
    check_details["graphviz"] = graphviz_ok

    # Check temp directory is writable
    try:
        temp_test = os.path.join(TEMP_DIR, ".health_check")
        with open(temp_test, "w") as f:
            f.write("ok")
        os.unlink(temp_test)
        check_details["temp_dir"] = True
    except Exception:
        checks_passed = False
        check_details["temp_dir"] = False

    status = "healthy" if checks_passed else "degraded"

    if details:
        return HealthResponse(
            status=status,
            version=lib_version,
            modules={
                "attack_trees": True,
                "attack_graphs": True,
                "threat_modeling": True,
                "binary_visualization": True,
                "custom_diagrams": True,
                **check_details,
            },
        )
    else:
        # SECURITY: Minimal response to prevent information disclosure
        return HealthResponse(status=status)


# =============================================================================
# Styles, Formats, Engines
# =============================================================================


@router.get("/styles", tags=["Configuration"], summary="Get available styles")
@limiter.limit(RATE_LIMIT_DEFAULT)
async def get_available_styles(request: Request):
    """Get all available style presets for each visualization type."""
    return {
        "attack_tree": [s.value for s in AttackTreeStyle],
        "attack_graph": [s.value for s in AttackGraphStyle],
        "threat_model": [s.value for s in ThreatModelStyle],
        "custom_diagram": [s.value for s in CustomDiagramStyle],
        "binary_visualization": [s.value for s in BinVisStyle],
        "privilege_gradient": [s.value for s in PrivilegeGradientStyle],
        "component_diagram": [s.value for s in ComponentDiagramStyle],
        "dependency_graph": [s.value for s in DependencyGraphStyle],
        "kill_chain": [s.value for s in KillChainStyle],
        "timeline": [s.value for s in TimelineStyle],
        "vuln_tree": [s.value for s in VulnTreeStyle],
        "maestro": [s.value for s in MaestroStyle],
        "matrix": [s.value for s in MatrixStyle],
        "trend": [s.value for s in TrendStyle],
        "control_flow": [s.value for s in ControlFlowStyle],
    }


@router.get("/formats", tags=["Configuration"], summary="Get supported output formats")
@limiter.limit(RATE_LIMIT_DEFAULT)
async def get_supported_formats(request: Request):
    """Get all supported output formats."""
    return {
        "formats": [f.value for f in OutputFormat],
        "default": OutputFormat.PNG.value,
    }


@router.get("/engines", tags=["Configuration"], summary="Get available threat modeling engines")
@limiter.limit(RATE_LIMIT_DEFAULT)
async def get_available_engines(request: Request):
    """Get all available threat modeling engines and their status."""
    pytm_available = ThreatModeling.is_pytm_available()
    return {
        "engines": [e.value for e in ThreatModelEngine],
        "default": ThreatModelEngine.USECVISLIB.value,
        "pytm_available": pytm_available,
        "descriptions": {
            "usecvislib": "Native USecVisLib engine with custom styling support",
            "pytm": "OWASP PyTM framework for comprehensive threat analysis"
            + (" (not installed)" if not pytm_available else ""),
        },
    }


# =============================================================================
# Format Conversion
# =============================================================================


@router.post(
    "/convert",
    response_model=ConvertResponse,
    tags=["Conversion"],
    summary="Convert configuration file between formats",
)
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def convert_config_format(
    request: Request,
    file: UploadFile = File(..., description="Configuration file to convert (TOML, JSON, or YAML)"),
    target_format: ConfigFormat = Query(..., description="Target format to convert to"),
):
    """
    Convert a configuration file from one format to another.

    Supports conversion between:
    - **TOML** (.toml, .tml)
    - **JSON** (.json)
    - **YAML** (.yaml, .yml)
    - **Mermaid** (.mmd) - output only, for diagram generation

    The source format is auto-detected from the file extension.

    Example use cases:
    - Convert YAML threat models to TOML for CLI usage
    - Convert TOML attack trees to JSON for programmatic processing
    - Standardize team configurations to a single format
    - **Export to Mermaid** for browser-based diagrams or documentation

    Note: Mermaid is an output-only format. The diagram type is auto-detected
    from the configuration structure (attack tree, threat model, etc.).
    """
    temps = TempFiles()
    with handle_errors(temps, (FileError, ConfigError), internal_detail="Conversion failed"):
        # Validate file extension
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))

        # Detect source format from extension
        source_format = detect_format(file.filename)

        # Read file content
        with open(input_path, encoding="utf-8") as f:
            content = f.read()

        # Convert format
        converted_content = utils_convert_format(content, source_format, target_format.value)

        # Generate suggested filename
        base_name = _upload_stem(file.filename)
        suggested_filename = f"{base_name}{FORMAT_EXTENSIONS[target_format.value]}"

        logger.info(
            f"Converted {sanitize_filename_for_log(file.filename)} from {source_format} to {target_format.value}"
        )

        return ConvertResponse(
            content=converted_content,
            source_format=source_format,
            target_format=target_format.value,
            filename=suggested_filename,
        )


# =============================================================================
# Report Generation
# =============================================================================


@router.post(
    "/report/threat-model", response_model=ReportResponse, tags=["Reports"], summary="Generate threat model report"
)
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def generate_threat_model_report(
    request: Request,
    file: UploadFile = File(..., description="Threat model configuration file (TOML, JSON, or YAML)"),
    format: ReportFormat = Query(ReportFormat.MARKDOWN, description="Report output format"),
):
    """
    Generate a comprehensive threat model report.

    Includes:
    - Executive summary with element counts
    - System components documentation
    - STRIDE threat analysis with mitigations
    - Security property audit

    Supports Markdown and HTML output formats.
    """
    temps = TempFiles()
    with handle_errors(temps, (FileError, ConfigError), internal_detail="Report generation failed"):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))

        # Read and parse the configuration
        inputdata = ReadConfigFile(input_path)

        # Create PyTM wrapper and generate report
        wrapper = PyTMWrapper(inputdata, os.path.join(TEMP_DIR, "pytm_output"), "png")

        if format == ReportFormat.MARKDOWN:
            content = wrapper.generate_markdown_report()
            ext = ".md"
        else:
            content = wrapper.generate_html_report()
            ext = ".html"

        base_name = _upload_stem(file.filename)
        suggested_filename = f"{base_name}_report{ext}"

        logger.info(f"Generated {format.value} report for {sanitize_filename_for_log(file.filename)}")

        return ReportResponse(content=content, format=format.value, filename=suggested_filename)


# =============================================================================
# Threat Library
# =============================================================================


@router.get(
    "/threats/library", response_model=ThreatLibraryResponse, tags=["Threats"], summary="Get PyTM threat library"
)
@limiter.limit(RATE_LIMIT_DEFAULT)
async def get_threat_library(
    request: Request,
    element_type: Optional[str] = Query(
        None, description="Filter by element type (Process, Server, Datastore, Dataflow, etc.)"
    ),
    limit: int = Query(100, ge=1, le=500, description="Maximum number of threats to return"),
    offset: int = Query(0, ge=0, description="Offset for pagination"),
):
    """
    Access PyTM's threat library database.

    The threat library contains hundreds of security threats with:
    - Threat descriptions and severity levels
    - Target element types
    - Prerequisites and conditions
    - Recommended mitigations
    - References

    Use `element_type` to filter threats applicable to specific element types.
    """
    try:
        # Create a minimal wrapper to access threat library
        wrapper = PyTMWrapper({}, os.path.join(TEMP_DIR, "pytm_output"), "png")

        if element_type:
            all_threats = wrapper.get_threats_by_element_type(element_type)
        else:
            all_threats = wrapper.get_threat_library()

        # Apply pagination
        total = len(all_threats)
        paginated = all_threats[offset : offset + limit]

        # Convert to schema objects
        threat_items = []
        for t in paginated:
            target = t.get("target", [])
            if isinstance(target, str):
                target = [target]
            refs = t.get("references", [])
            if isinstance(refs, str):
                refs = [refs] if refs else []

            threat_items.append(
                ThreatLibraryItem(
                    id=str(t.get("id", "")),
                    description=str(t.get("description", "")),
                    severity=str(t.get("severity", "Unknown")),
                    target=target,
                    condition=str(t.get("condition", "")),
                    prerequisites=str(t.get("prerequisites", "")),
                    mitigations=str(t.get("mitigations", "")),
                    references=refs,
                )
            )

        return ThreatLibraryResponse(total=total, threats=threat_items, pytm_available=wrapper._pytm_available)

    except Exception as e:
        logger.error(f"Threat library error: {e}")
        logger.error(f"Failed to access threat library: {e!s}", exc_info=ENABLE_TRACEBACK_LOGGING)
        raise HTTPException(status_code=500, detail="Failed to access threat library") from e


@router.get("/threats/element-types", tags=["Threats"], summary="Get available element types for threat filtering")
@limiter.limit(RATE_LIMIT_DEFAULT)
async def get_threat_element_types(request: Request):
    """
    Get list of element types that can be used to filter the threat library.
    """
    return {
        "element_types": ["Process", "Server", "Lambda", "Datastore", "Dataflow", "Actor", "ExternalEntity", "Boundary"]
    }


# =============================================================================
# Batch Processing
# =============================================================================


@router.post(
    "/batch/visualize",
    response_model=BatchResponse,
    tags=["Batch Processing"],
    summary="Process multiple files in batch",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def batch_visualize(
    request: Request,
    background_tasks: BackgroundTasks,
    files: list[UploadFile] = File(..., description="Multiple configuration files to process"),
    mode: VisualizationMode = Query(..., description="Visualization mode"),
    format: OutputFormat = Query(default=OutputFormat.PNG, description="Output format"),
    style: Optional[str] = Query(default=None, description="Style preset"),
    collect_stats: bool = Query(default=True, description="Collect statistics for each file"),
    visualization_type: BinVisType = Query(
        default=BinVisType.ENTROPY,
        description="Binary mode only: the chart to render for each file ('all' is not supported)",
    ),
):
    """
    Process multiple configuration files in batch.

    Upload multiple TOML/JSON/YAML files and process them all at once.
    Returns success/failure status for each file along with aggregate statistics.

    Supported modes: every config-file module (attack_tree, attack_graph,
    threat_model, privilege_gradient, component_diagram, dependency_graph,
    kill_chain, incident_timeline, vuln_tree, maestro, matrix), custom_diagram, and
    binary (any file type, one `visualization_type` chart per file).
    """
    if len(files) > 20:
        raise HTTPException(status_code=400, detail="Maximum 20 files allowed per batch")

    is_binary = mode == VisualizationMode.BINARY
    if mode not in (*_CONFIG_MODES, VisualizationMode.CUSTOM_DIAGRAM, VisualizationMode.BINARY):
        raise HTTPException(status_code=400, detail=f"Batch processing not supported for mode: {mode.value}")
    if is_binary and visualization_type == BinVisType.ALL:
        raise HTTPException(
            status_code=400, detail="Batch returns one chart per file: choose a single visualization_type"
        )

    input_paths = []
    results = []

    temps = TempFiles()
    with handle_errors(temps, internal_detail="Batch processing failed"):
        # Save all uploaded files
        for file in files:
            try:
                if is_binary:
                    path = temps.add(save_upload_file(file, ".bin", max_size=MAX_BINARY_FILE_SIZE))
                    if os.path.getsize(path) == 0:
                        raise HTTPException(status_code=400, detail="Uploaded file is empty")
                else:
                    validate_config_file_extension(file.filename)
                    path = temps.add(save_upload_file(file))
                input_paths.append((file.filename, path))
            except HTTPException as e:
                results.append(BatchItemResult(filename=file.filename, success=False, error=str(e.detail)))

        # Create output directory for batch
        batch_output_dir = os.path.join(TEMP_DIR, f"batch_{os.urandom(8).hex()}")
        os.makedirs(batch_output_dir, exist_ok=True)

        try:
            # sv_* presets belong to the SVG engine (there is no render_engine
            # parameter here, so they used to fail for every item)
            engine = "svg" if style and style.startswith("sv_") else "graphviz"

            # Process each file with per-item timeout
            # SECURITY: Prevents single slow file from blocking entire batch
            for index, (filename, input_path) in enumerate(input_paths):
                try:
                    # SECURITY: the upload's filename is client-controlled (it can
                    # hold "../" or an absolute path), so it never reaches the
                    # file system; the index also keeps same-named files apart
                    output_base = temps.add_prefix(os.path.join(batch_output_dir, f"item_{index:02d}"))
                    # A timed-out item's late output is its own to remove: the
                    # batch's other inputs are still in use by later items
                    item_temps = TempFiles()
                    item_temps.add_prefix(output_base)
                    output_path = f"{output_base}.{format.value}"

                    if is_binary:
                        chart = visualization_type.value
                        bv = BinVis(
                            input_path,
                            output_base,
                            format=format.value,
                            styleid=style or "bv_default",
                            display_name=chart_title(filename),
                        )
                        await run_sync_with_timeout(
                            lambda bv=bv, chart=chart: bv.BuildBinVis(chart),
                            REQUEST_TIMEOUT_VISUALIZE,
                            f"batch binary {chart} ({filename})",
                            on_abandon=item_temps.cleanup,
                        )
                        output_path = f"{output_base}_{chart}.{format.value}"
                        stats = None
                        if collect_stats:
                            stats = bv.get_file_stats()
                            stats.pop("most_common", None)
                    elif mode == VisualizationMode.CUSTOM_DIAGRAM:
                        cd = CustomDiagrams()
                        cd.load(input_path)
                        # Override style if specified
                        if style and cd.settings:
                            cd.settings.style = style
                        await run_sync_with_timeout(
                            lambda cd=cd, output_base=output_base: cd.BuildCustomDiagram(
                                output=output_base, output_format=format.value
                            ),
                            REQUEST_TIMEOUT_VISUALIZE,
                            f"batch custom diagram ({filename})",
                            on_abandon=item_temps.cleanup,
                        )
                        stats = cd.get_stats() if collect_stats else None
                    else:
                        # Without a style each module uses its own default preset
                        style_kwargs = {"styleid": style} if style else {}
                        viz = _module_class(mode)(
                            input_path, output_base, format=format.value, render_engine=engine, **style_kwargs
                        )
                        await run_sync_with_timeout(
                            viz.build,
                            REQUEST_TIMEOUT_VISUALIZE,
                            f"batch {mode.value.replace('_', ' ')} ({filename})",
                            on_abandon=item_temps.cleanup,
                        )
                        stats = viz.get_stats() if collect_stats else None

                    output_file = _upload_stem(filename) + output_path[len(output_base) :]

                    # Read the generated file and encode as base64 for download
                    image_data = None
                    if os.path.exists(output_path):
                        with open(output_path, "rb") as f:
                            image_data = base64.b64encode(f.read()).decode("utf-8")

                    results.append(
                        BatchItemResult(
                            filename=filename, success=True, output_file=output_file, stats=stats, image_data=image_data
                        )
                    )

                except HTTPException as e:
                    results.append(BatchItemResult(filename=filename, success=False, error=str(e.detail)))
                except USecVisLibError as e:
                    results.append(BatchItemResult(filename=filename, success=False, error=str(e)))
                except Exception as e:
                    # Unexpected errors can carry internal details: log them, report a generic message
                    logger.error(
                        f"Batch item {sanitize_filename_for_log(filename)} failed: {e!s}",
                        exc_info=ENABLE_TRACEBACK_LOGGING,
                    )
                    results.append(BatchItemResult(filename=filename, success=False, error="Processing failed"))

            # Calculate aggregate stats
            success_count = sum(1 for r in results if r.success)
            failure_count = len(results) - success_count
            success_rate = success_count / len(results) if results else 0.0

            # Aggregate stats from successful results
            aggregate_stats = None
            if collect_stats:
                stats_list = [r.stats for r in results if r.success and r.stats]
                if stats_list:
                    aggregate_stats = {"file_count": len(stats_list)}
                    # Sum up common numeric stats
                    for key in ["total_nodes", "total_edges", "total_hosts", "total_vulnerabilities"]:
                        values = [s.get(key, 0) for s in stats_list if key in s]
                        if values:
                            aggregate_stats[key] = sum(values)

        except BaseException:
            # TempFiles removes files only; the batch directory goes here
            shutil.rmtree(batch_output_dir, ignore_errors=True)
            raise

        # Schedule cleanup
        temps.defer(background_tasks)
        background_tasks.add_task(shutil.rmtree, batch_output_dir, True)

        return BatchResponse(
            total=len(results),
            success_count=success_count,
            failure_count=failure_count,
            success_rate=success_rate,
            results=results,
            aggregate_stats=aggregate_stats,
        )


# =============================================================================
# Export
# =============================================================================


@router.post(
    "/export/data",
    response_model=ExportResponse,
    tags=["Export"],
    summary="Export visualization data to various formats",
)
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def export_data(
    request: Request,
    file: UploadFile = File(..., description="Configuration file to export data from"),
    mode: Optional[VisualizationMode] = Query(
        default=None, description="Visualization mode (auto-detected if not specified)"
    ),
    format: ExportFormat = Query(default=ExportFormat.JSON, description="Export format"),
    section: Optional[str] = Query(
        default=None, description="Specific section to export (e.g., 'hosts', 'vulnerabilities')"
    ),
    include_stats: bool = Query(default=True, description="Include statistics in export"),
):
    """
    Export visualization data to JSON, CSV, YAML, Markdown, or Mermaid format.

    Mode is auto-detected from the file content if not specified.

    For attack graphs, available sections include:
    - hosts, vulnerabilities, privileges, services, exploits

    For threat models:
    - processes, datastores, externals, dataflows, boundaries

    For attack trees:
    - nodes, edges

    Every config-file module is supported; GET /export/sections lists the
    sections of each.
    """
    temps = TempFiles()
    with handle_errors(temps, (USecVisLibError,), internal_detail="Export failed"):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))

        # Auto-detect mode if not specified
        if mode is None:
            mode = _export_mode(ReadConfigFile(input_path))

        if mode not in _CONFIG_MODES:
            raise HTTPException(status_code=400, detail=f"Export not supported for mode: {mode.value}")

        viz = _module_class(mode)(input_path, "unused")
        viz.load()
        data = viz.inputdata
        stats = viz.get_stats() if include_stats else None

        # Extract section if specified
        if section:
            if section not in data:
                available = [k for k in data if isinstance(data[k], list | dict)]
                raise HTTPException(status_code=400, detail=f"Section '{section}' not found. Available: {available}")
            export_data_content = data[section]
        else:
            export_data_content = {"data": data}
            if stats:
                export_data_content["stats"] = stats

        # Generate filename
        base_name = _upload_stem(file.filename)
        section_suffix = f"_{section}" if section else ""

        # Export based on format
        rows = None
        if format == ExportFormat.JSON:
            content = Exporter.to_json(export_data_content, pretty=True)
            filename = f"{base_name}{section_suffix}.json"
        elif format == ExportFormat.CSV:
            # CSV only works for list data
            if isinstance(export_data_content, list):
                csv_data = export_data_content
            elif isinstance(export_data_content, dict) and section:
                csv_data = export_data_content if isinstance(export_data_content, list) else [export_data_content]
            else:
                raise HTTPException(
                    status_code=400, detail="CSV export requires a section with list data (e.g., 'hosts', 'nodes')"
                )
            # Write to temp file and read back
            temp_csv = temps.add(os.path.join(TEMP_DIR, f"export_{os.urandom(4).hex()}.csv"))
            rows = Exporter.to_csv(csv_data, temp_csv)
            with open(temp_csv) as f:
                content = f.read()
            cleanup_files(temp_csv)
            filename = f"{base_name}{section_suffix}.csv"
        elif format == ExportFormat.YAML:
            content = Exporter.to_yaml(export_data_content)
            filename = f"{base_name}{section_suffix}.yaml"
        elif format == ExportFormat.MARKDOWN:
            if isinstance(export_data_content, list):
                content = Exporter.to_markdown_table(export_data_content)
            else:
                # Convert dict to simple markdown
                lines = [f"# {base_name} Export\n"]
                if stats:
                    lines.append("## Statistics\n")
                    for k, v in stats.items():
                        lines.append(f"- **{k}**: {v}")
                    lines.append("\n## Data\n")
                lines.append(f"```yaml\n{Exporter.to_yaml(export_data_content)}```")
                content = "\n".join(lines)
            filename = f"{base_name}{section_suffix}.md"
        elif format == ExportFormat.MERMAID:
            # Mermaid export - convert data to Mermaid diagram syntax
            from usecvislib.mermaid import detect_visualization_type, serialize_to_mermaid

            vis_type = detect_visualization_type(data)
            content = serialize_to_mermaid(data, diagram_type=vis_type)
            filename = f"{base_name}{section_suffix}.mmd"
        else:
            raise HTTPException(status_code=400, detail=f"Unknown format: {format.value}")

        logger.info(f"Exported {sanitize_filename_for_log(file.filename)} to {format.value}")

        return ExportResponse(content=content, format=format.value, filename=filename, rows=rows)


# Sections /export/data accepts for each mode
_EXPORT_SECTIONS = {
    VisualizationMode.ATTACK_TREE: ["tree", "nodes", "edges"],
    VisualizationMode.ATTACK_GRAPH: [
        "graph",
        "hosts",
        "vulnerabilities",
        "privileges",
        "services",
        "exploits",
        "network_edges",
    ],
    VisualizationMode.THREAT_MODEL: ["model", "processes", "datastores", "externals", "dataflows", "boundaries"],
    VisualizationMode.PRIVILEGE_GRADIENT: ["gradient", "zones", "components", "influences", "influence_types"],
    VisualizationMode.COMPONENT_DIAGRAM: ["layers", "connections"],
    VisualizationMode.DEPENDENCY_GRAPH: ["modules", "dependencies", "circular"],
    VisualizationMode.KILL_CHAIN: ["killchain", "techniques", "incidents"],
    VisualizationMode.INCIDENT_TIMELINE: ["incident", "events", "phases"],
    VisualizationMode.VULN_TREE: ["vulntree", "dependencies"],
    VisualizationMode.MATRIX: ["matrix", "states", "rows"],
    VisualizationMode.CONTROL_FLOW: ["cfg", "functions", "calls", "analysis"],
    VisualizationMode.MAESTRO: [
        "meta",
        "architecture",
        "agents",
        "assets",
        "threats",
        "cross_layer_threats",
        "mitigations",
    ],
    VisualizationMode.BINARY: [],
}


def _export_mode(raw_data: dict) -> VisualizationMode:
    """The mode /export/data uses for a config when none is given."""
    mode = _detect_config_mode(raw_data)
    if mode is not None:
        return mode
    # Looser structural hints for configs the detector does not place
    if "graph" in raw_data or "hosts" in raw_data or "vulnerabilities" in raw_data:
        return VisualizationMode.ATTACK_GRAPH
    if "model" in raw_data or "dataflows" in raw_data or "processes" in raw_data:
        return VisualizationMode.THREAT_MODEL
    # Default to attack tree for generic node/edge structures
    return VisualizationMode.ATTACK_TREE


def _sections_response(mode: VisualizationMode) -> dict:
    return {
        "mode": mode.value,
        "sections": _EXPORT_SECTIONS.get(mode, []),
        "note": "Use section=null to export all data",
    }


@router.get("/export/sections", tags=["Export"], summary="Get available export sections for a visualization mode")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def get_export_sections(request: Request, mode: VisualizationMode = Query(..., description="Visualization mode")):
    """
    Get the available sections that can be exported for each visualization mode.
    """
    return _sections_response(mode)


@router.post("/export/sections", tags=["Export"], summary="Get available export sections for a configuration file")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def get_export_sections_for_file(
    request: Request,
    file: UploadFile = File(..., description="Configuration file"),
    mode: Optional[VisualizationMode] = Query(
        default=None, description="Visualization mode (auto-detected if not specified, as in /export/data)"
    ),
):
    """
    Get the sections /export/data can export from an uploaded configuration,
    with the mode detected the same way /export/data detects it.
    """
    temps = TempFiles()
    with handle_errors(temps, (USecVisLibError,), internal_detail="Section lookup failed"):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        if mode is None:
            mode = _export_mode(ReadConfigFile(input_path))
        return _sections_response(mode)


# =============================================================================
# Diff/Comparison
# =============================================================================


def _upload_name(filename: Optional[str]) -> str:
    """An uploaded file's own name for reports: the base name, without backticks."""
    name = re.split(r"[\\/]", filename or "")[-1].replace("`", "")
    return name or "unknown"


@router.post(
    "/diff/compare", response_model=DiffResponse, tags=["Comparison"], summary="Compare two configuration files"
)
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def compare_configs(
    request: Request,
    old_file: UploadFile = File(..., description="Old/baseline configuration file"),
    new_file: UploadFile = File(..., description="New/updated configuration file"),
    mode: Optional[VisualizationMode] = Query(
        default=None, description="Visualization mode (auto-detected if not provided)"
    ),
    include_report: bool = Query(default=False, description="Include markdown report in response"),
    generate_report: bool = Query(default=False, description="Alias for include_report (for frontend compatibility)"),
    ignore_paths: Optional[str] = Query(
        default=None, description="Comma-separated paths to ignore (e.g., 'metadata,timestamps')"
    ),
):
    """
    Compare two configuration files and identify changes.

    Returns a detailed diff showing:
    - Added elements (new in the updated file)
    - Removed elements (deleted from the old file)
    - Modified elements (changed between versions)

    The visualization mode is auto-detected from the file content if not provided.

    Useful for:
    - Tracking threat model evolution
    - Auditing security configuration changes
    - Version control for attack scenarios
    """
    # Support both parameter names for report generation
    should_include_report = include_report or generate_report

    temps = TempFiles()
    with handle_errors(temps, (USecVisLibError,), internal_detail="Comparison failed"):
        # Validate and save both files
        validate_config_file_extension(old_file.filename)
        validate_config_file_extension(new_file.filename)

        old_path = temps.add(save_upload_file(old_file))
        new_path = temps.add(save_upload_file(new_file))

        # Auto-detect mode if not provided
        if mode is None:
            from usecvislib.mermaid import detect_visualization_type

            old_data = ReadConfigFile(old_path)
            detected_type = detect_visualization_type(old_data)
            logger.info(f"Auto-detected visualization type: {detected_type}")

            mode = _detect_config_mode(old_data)
            if mode is None:
                raise HTTPException(
                    status_code=400,
                    detail=f"Could not auto-detect visualization type. Please specify 'mode' parameter. Detected: {detected_type}",
                )

        # Create visualization instances based on mode
        if mode not in _CONFIG_MODES:
            raise HTTPException(status_code=400, detail=f"Comparison not supported for mode: {mode.value}")
        module_class = _module_class(mode)
        old_viz = module_class(old_path, "old_output", validate_paths=False)
        new_viz = module_class(new_path, "new_output", validate_paths=False)

        # Parse ignore paths
        ignore_list = None
        if ignore_paths:
            ignore_list = [p.strip() for p in ignore_paths.split(",")]

        # Perform comparison
        diff = VisualizationDiff(old_viz, new_viz)
        result = diff.compare(ignore_paths=ignore_list)
        # The report names the uploaded files, not the server's temp copies
        result.old_source = _upload_name(old_file.filename)
        result.new_source = _upload_name(new_file.filename)

        report = None
        if should_include_report:
            report = diff.summary_report(include_details=True, result=result)

        logger.info(
            f"Compared {sanitize_filename_for_log(old_file.filename)} vs {sanitize_filename_for_log(new_file.filename)}: {result.summary['total']} changes"
        )

        return _diff_response(result, old_file.filename, new_file.filename, report)


def _diff_response(result, old_source: Optional[str], new_source: Optional[str], report: Optional[str] = None):
    """A library DiffResult as the API's DiffResponse."""
    return DiffResponse(
        has_changes=result.has_changes,
        summary=DiffSummary(
            added=result.summary["added"],
            removed=result.summary["removed"],
            modified=result.summary["modified"],
            total=result.summary["total"],
        ),
        old_source=old_source,
        new_source=new_source,
        changes=[
            ChangeItem(
                change_type=ChangeType(change.change_type.value),
                path=change.path,
                old_value=change.old_value,
                new_value=change.new_value,
                description=change.description,
            )
            for change in result.changes
        ],
        report=report,
    )


MAX_SERIES_FILES = 20


@router.post(
    "/diff/series",
    response_model=SeriesDiffResponse,
    tags=["Comparison"],
    summary="Compare an ordered series of versions (each step and the net change)",
)
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def compare_series_configs(
    request: Request,
    files: list[UploadFile] = File(..., description="The versions in order, oldest first (2 to 20 files)"),
    mode: Optional[VisualizationMode] = Query(
        default=None, description="Visualization mode (auto-detected from the first file if not provided)"
    ),
    ignore_paths: Optional[str] = Query(
        default=None, max_length=1000, description="Comma-separated paths to ignore in every comparison"
    ),
):
    """
    Compare versions in order: each consecutive pair (version 1 -> 2, 2 -> 3, ...)
    and the net change from the first to the last. Something added in one step
    and removed in a later one is in the steps but not in the net change.
    """
    if len(files) < 2:
        raise HTTPException(status_code=400, detail="A series needs at least two files")
    if len(files) > MAX_SERIES_FILES:
        raise HTTPException(status_code=400, detail=f"Maximum {MAX_SERIES_FILES} files in a series")

    temps = TempFiles()
    with handle_errors(temps, (USecVisLibError, ValueError), internal_detail="Series comparison failed"):
        for upload in files:
            validate_config_file_extension(upload.filename)
        paths = [temps.add(save_upload_file(upload)) for upload in files]

        if mode is None:
            mode = _detect_config_mode(ReadConfigFile(paths[0]))
            if mode is None:
                raise HTTPException(
                    status_code=400,
                    detail="Could not auto-detect the visualization type. Please specify the 'mode' parameter.",
                )
        if mode not in _CONFIG_MODES:
            raise HTTPException(status_code=400, detail=f"Comparison not supported for mode: {mode.value}")

        ignore_list = [p.strip() for p in ignore_paths.split(",") if p.strip()] if ignore_paths else None
        series = compare_series(paths, mode.value, ignore_paths=ignore_list)
        names = [upload.filename for upload in files]

        logger.info(f"Compared a series of {len(files)} versions ({mode.value})")
        return SeriesDiffResponse(
            mode=mode.value,
            sources=names,
            has_changes=series.has_changes,
            steps=[_diff_response(step, names[i], names[i + 1]) for i, step in enumerate(series.steps)],
            overall=_diff_response(series.overall, names[0], names[-1]),
        )


@router.post(
    "/diff/render",
    tags=["Comparison"],
    summary="Draw the drift between two versions (added / removed / modified highlighted)",
    response_class=FileResponse,
    responses={200: {"content": {"image/png": {}, "image/svg+xml": {}, "application/pdf": {}}}},
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def render_drift(
    request: Request,
    background_tasks: BackgroundTasks,
    old_file: UploadFile = File(..., description="Earlier version"),
    new_file: UploadFile = File(..., description="Later version"),
    mode: Optional[VisualizationMode] = Query(
        default=None, description="Visualization mode (auto-detected): attack_graph or privilege_gradient"
    ),
    format: OutputFormat = Query(default=OutputFormat.PNG, description="Output format"),
    render_engine: RenderEngine = Query(default=RenderEngine.GRAPHVIZ, description="graphviz (default) or svg"),
    style: Optional[str] = Query(default=None, max_length=64, description="Style preset of the module"),
    show_unchanged: bool = Query(default=True, description="False: only changed elements and their neighbours"),
    ignore_paths: Optional[str] = Query(default=None, max_length=1000, description="Comma-separated path prefixes"),
    group_by: Optional[str] = Query(default=None, max_length=64, description="Group hosts (as /visualize)"),
    collapse: Optional[str] = Query(default=None, max_length=1000, description="none, all, auto, or group ids"),
    max_nodes: Optional[int] = Query(default=None, ge=1, le=10000, description="Node target for collapse=auto"),
    keep: Optional[str] = Query(
        default=None,
        max_length=32,
        description="Privilege gradient: inversions keeps inversion endpoints (and new / fixed / changed ones) "
        "drawn in collapsed groups",
    ),
    keep_ids: Optional[str] = Query(
        default=None, max_length=4000, description="Privilege gradient: comma-separated component ids kept drawn"
    ),
    cf_view: Optional[str] = Query(
        default=None,
        alias="view",
        pattern="^(function|callgraph)$",
        description="Control flow: function (blocks, default) or callgraph",
    ),
    cf_function: Optional[str] = Query(
        default=None, alias="function", max_length=500, description="Control flow: the function drawn (id)"
    ),
    diff_colors: Optional[str] = Form(
        default=None,
        max_length=500,
        description='JSON object overriding any of added / removed / modified, e.g. {"added": "#e8590c"}',
    ),
):
    """
    Render the drift between two versions of a configuration as one image.

    Both versions are merged so removed elements can still be drawn; each
    element is marked added, removed, modified or unchanged and drawn with a
    colored border, fading and a +/-/~ chip (fills keep their CVSS colors).
    The change summary is returned in the `X-Diff-Summary` header (JSON).
    For a privilege gradient, the inversions (tiering violations) that
    appeared, were fixed or persist with another severity / trust gap are in
    `X-Diff-Inversions`: `{"new": [{"from", "to", "type", "severity", "trust_gap"}],
    "fixed": [...], "changed": [{"from", "to", "type", "old_severity",
    "new_severity", "old_trust_gap", "new_trust_gap"}]}`.
    """
    from usecvislib.diffrender import SUPPORTED_TYPES, render_diff, resolve_diff_colors

    temps = TempFiles()
    with handle_errors(temps, (USecVisLibError, ValueError), internal_detail="Drift rendering failed"):
        validate_config_file_extension(old_file.filename)
        validate_config_file_extension(new_file.filename)
        old_path = temps.add(save_upload_file(old_file))
        new_path = temps.add(save_upload_file(new_file))

        if mode is None:
            mode = _detect_config_mode(ReadConfigFile(old_path))
        if mode is None or mode.value not in SUPPORTED_TYPES:
            name = mode.value if mode else "unknown"
            raise HTTPException(
                status_code=400,
                detail=f"Drift rendering supports {', '.join(SUPPORTED_TYPES)}; got {name}",
            )

        colors = None
        if diff_colors:
            try:
                colors = resolve_diff_colors(json.loads(diff_colors))
            except json.JSONDecodeError as e:
                raise HTTPException(status_code=400, detail="diff_colors must be a JSON object") from e

        output_base = temps.add_prefix(os.path.join(TEMP_DIR, f"drift_{os.urandom(8).hex()}"))
        styleid = style or ""
        if render_engine == RenderEngine.SVG and styleid.startswith(("ag_", "pg_", "cf_")):
            styleid = ""  # Graphviz preset with the SVG engine: use the engine default
        result = await run_sync_with_timeout(
            lambda: render_diff(
                old_path,
                new_path,
                visualization_type=mode.value,
                output=output_base,
                format=format.value,
                render_engine=render_engine.value,
                style=styleid,
                diff_colors=colors,
                ignore_paths=[p.strip() for p in ignore_paths.split(",") if p.strip()] if ignore_paths else None,
                show_unchanged=show_unchanged,
                group_by=group_by,
                collapse=collapse_option(collapse),
                max_nodes=max_nodes,
                keep=keep,
                keep_ids=[p.strip() for p in keep_ids.split(",") if p.strip()] if keep_ids else None,
                module_options=_drift_module_options(mode, cf_view, cf_function),
            ),
            REQUEST_TIMEOUT_VISUALIZE,
            "drift rendering",
            on_abandon=temps.cleanup,
        )
        response = file_response(
            f"{output_base}.{format.value}", format, f"drift.{format.value}", temps, background_tasks
        )
        response.headers["X-Diff-Summary"] = json.dumps(result.summary)
        inversions = result.metadata.get("inversions")
        if inversions is not None:
            fields = {
                "changed": ("old_severity", "new_severity", "old_trust_gap", "new_trust_gap"),
            }
            response.headers["X-Diff-Inversions"] = json.dumps(
                {
                    status: [
                        {
                            "from": i["from"],
                            "to": i["to"],
                            "type": i["influence_type"],
                            **{k: i[k] for k in fields.get(status, ("severity", "trust_gap"))},
                        }
                        for i in items
                    ]
                    for status, items in inversions.items()
                }
            )
        return response


# =============================================================================
# Templates
# =============================================================================


def find_template_file(template_dir: str, template_id: str) -> Optional[str]:
    """Find a template file by ID, checking all supported extensions.

    SECURITY: Validates template_id to prevent path traversal attacks.
    """
    # SECURITY: Validate template_id has no path traversal attempts
    if not validate_path_component(template_id):
        logger.warning(f"Invalid template_id rejected: {template_id}")
        return None

    base_dir = Path(template_dir).resolve()

    for ext in TEMPLATE_EXTENSIONS:
        path = Path(template_dir) / f"{template_id}{ext}"

        # SECURITY: Verify the resolved path stays within template directory
        try:
            resolved = path.resolve()
            if not resolved.is_relative_to(base_dir):
                logger.warning(f"Path traversal attempt blocked: {template_id}")
                return None
            # SECURITY: Reject symlinks
            if resolved.is_symlink():
                logger.warning(f"Symlink rejected: {template_id}")
                return None
            if resolved.exists() and resolved.is_file():
                return str(resolved)
        except (ValueError, RuntimeError):
            continue

    return None


@router.get("/templates", tags=["Templates"], summary="List available templates")
@limiter.limit(RATE_LIMIT_DEFAULT)
async def list_templates(request: Request):
    """List all available templates for attack trees and threat models."""
    templates = {"attack_trees": [], "threat_models": []}

    # Scan attack tree templates
    at_dir = os.path.join(TEMPLATES_DIR, "attack-trees")
    if os.path.exists(at_dir):
        for f in os.listdir(at_dir):
            if f.endswith(TEMPLATE_EXTENSIONS):
                # Extract base name without extension
                base_name = os.path.splitext(f)[0]
                name = base_name.replace("_", " ").title()
                templates["attack_trees"].append(
                    {"id": base_name, "name": name, "filename": f, "format": get_template_format(f)}
                )

    # Scan threat model templates
    tm_dir = os.path.join(TEMPLATES_DIR, "threat-models")
    if os.path.exists(tm_dir):
        for f in os.listdir(tm_dir):
            if f.endswith(TEMPLATE_EXTENSIONS):
                base_name = os.path.splitext(f)[0]
                name = base_name.replace("_", " ").title()
                templates["threat_models"].append(
                    {"id": base_name, "name": name, "filename": f, "format": get_template_format(f)}
                )

    logger.info(
        f"Listed templates: {len(templates['attack_trees'])} attack trees, {len(templates['threat_models'])} threat models"
    )
    return templates


@router.get("/templates/attack-tree/{template_id}", tags=["Templates"], summary="Get attack tree template")
async def get_attack_tree_template(template_id: str):
    """Get a specific attack tree template by ID."""
    template_dir = os.path.join(TEMPLATES_DIR, "attack-trees")
    template_path = find_template_file(template_dir, template_id)

    if not template_path:
        logger.warning(f"Template not found: {template_id}")
        raise HTTPException(status_code=404, detail=f"Template '{template_id}' not found")

    with open(template_path) as f:
        content = f.read()

    filename = os.path.basename(template_path)
    logger.info(f"Served attack tree template: {template_id} ({filename})")
    return {"id": template_id, "type": "attack_tree", "format": get_template_format(filename), "content": content}


@router.get("/templates/threat-model/{template_id}", tags=["Templates"], summary="Get threat model template")
async def get_threat_model_template(template_id: str):
    """Get a specific threat model template by ID."""
    template_dir = os.path.join(TEMPLATES_DIR, "threat-models")
    template_path = find_template_file(template_dir, template_id)

    if not template_path:
        logger.warning(f"Template not found: {template_id}")
        raise HTTPException(status_code=404, detail=f"Template '{template_id}' not found")

    with open(template_path) as f:
        content = f.read()

    filename = os.path.basename(template_path)
    logger.info(f"Served threat model template: {template_id} ({filename})")
    return {"id": template_id, "type": "threat_model", "format": get_template_format(filename), "content": content}


# =============================================================================
# Progress Tracking (SSE)
# =============================================================================


async def progress_event_generator(job_id: str, timeout: int = 60):
    """Generate SSE events for job progress.

    SECURITY: Default timeout reduced from 300s to 60s to prevent connection exhaustion.
    """
    start_time = time.time()
    last_data = None

    while True:
        # Check timeout
        if time.time() - start_time > timeout:
            yield f"data: {json.dumps({'status': 'timeout', 'message': 'Progress tracking timed out'})}\n\n"
            break

        progress = get_progress(job_id)

        if progress:
            # Only send if data changed
            if progress != last_data:
                yield f"data: {json.dumps(progress)}\n\n"
                last_data = progress.copy()

            # If completed or failed, stop streaming
            if progress.get("status") in ("completed", "failed"):
                break

        await asyncio.sleep(0.5)


@router.get("/progress/{job_id}", tags=["System"], summary="Stream job progress via SSE")
@limiter.limit("10/minute")
async def stream_progress(request: Request, job_id: str):
    """
    Stream progress updates for a long-running job using Server-Sent Events (SSE).

    Connect to this endpoint with an EventSource to receive real-time progress updates.

    EventSource cannot send the X-API-Key header: when auth is on, pass the
    job's token (returned when the job starts) as ``?token=``. It is valid
    for this job's stream only, for JOB_TOKEN_TTL seconds (default 10 min).

    Example JavaScript:
    ```javascript
    const eventSource = new EventSource(`/progress/${job_id}?token=${progress_token}`);
    eventSource.onmessage = (event) => {
        const progress = JSON.parse(event.data);
        console.log(`${progress.step}: ${progress.percentage}%`);
    };
    ```
    """
    # An unknown job held the connection open for the full 60s timeout. Allow
    # a short grace for a job whose first update has not landed yet.
    for _ in range(4):
        if get_progress(job_id):
            break
        await asyncio.sleep(0.5)
    else:
        raise HTTPException(status_code=404, detail=f"Unknown job '{job_id}'")

    logger.info(f"SSE connection opened for job: {job_id}")
    return StreamingResponse(
        progress_event_generator(job_id),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no"},
    )


@router.post("/jobs/start-demo", tags=["System"], summary="Start a demo job for testing progress")
@limiter.limit(RATE_LIMIT_DEFAULT)
async def start_demo_job(request: Request, background_tasks: BackgroundTasks):
    """
    Start a demo job that simulates a long-running operation.
    Returns a job_id that can be used to track progress via /progress/{job_id}.

    SECURITY: Job IDs use full UUIDs to prevent enumeration attacks.
    """
    # SECURITY: Use full UUID to prevent job ID enumeration
    job_id = f"demo-{uuid.uuid4().hex}"

    async def demo_job():
        steps = ["Initializing", "Processing", "Analyzing", "Generating", "Finalizing"]
        for i, step in enumerate(steps):
            update_progress(job_id, step, (i + 1) * 20, 100, "running")
            await asyncio.sleep(1)
        update_progress(job_id, "Complete", 100, 100, "completed")
        await asyncio.sleep(5)  # Keep result for 5 seconds
        clear_progress(job_id)

    # Run in background (fire-and-forget demo job)
    asyncio.create_task(demo_job())  # noqa: RUF006

    logger.info(f"Started demo job: {job_id}")
    token = issue_job_token(job_id)
    return {"job_id": job_id, "progress_url": f"/progress/{job_id}?token={token}", "progress_token": token}


@router.post(
    "/interactive/drift",
    response_model=InteractiveDriftResponse,
    response_model_exclude_none=True,
    tags=["Comparison"],
    summary="Drift picture and its interactive model",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def interactive_drift_view(
    request: Request,
    old_file: UploadFile = File(..., description="Earlier version"),
    new_file: UploadFile = File(..., description="Later version"),
    mode: Optional[VisualizationMode] = Query(
        default=None, description="Visualization mode (auto-detected): attack_graph or privilege_gradient"
    ),
    style: Optional[str] = Query(default=None, max_length=64, description="SVG engine style preset (sv_*)"),
    show_unchanged: bool = Query(default=True, description="False: only changed elements and their neighbours"),
    ignore_paths: Optional[str] = Query(default=None, max_length=1000, description="Comma-separated path prefixes"),
    group_by: Optional[str] = Query(default=None, max_length=64, description="Group hosts (as /visualize)"),
    collapse: Optional[str] = Query(default=None, max_length=1000, description="none, all, auto, or group ids"),
    max_nodes: Optional[int] = Query(default=None, ge=1, le=10000, description="Node target for collapse=auto"),
    keep: Optional[str] = Query(default=None, max_length=32, description="Privilege gradient: inversions"),
    keep_ids: Optional[str] = Query(default=None, max_length=4000, description="Privilege gradient: component ids"),
    cf_view: Optional[str] = Query(
        default=None,
        alias="view",
        pattern="^(function|callgraph)$",
        description="Control flow: function (blocks, default) or callgraph",
    ),
    cf_function: Optional[str] = Query(
        default=None, alias="function", max_length=500, description="Control flow: the function drawn (id)"
    ),
    details: DetailLevel = Query(default=DetailLevel.FULL, description="full, or minimal"),
):
    """
    Draw what changed between two versions of an attack graph or privilege
    gradient with the SVG engine and return the picture with its interactive
    model: every element's change (facet ``change``), the changes in
    ``views.drift`` (and new / fixed / changed inversions), the change summary.
    """
    from usecvislib.diffrender import SUPPORTED_TYPES, interactive_drift

    temps = TempFiles()
    with handle_errors(temps, (USecVisLibError, ValueError), internal_detail="Drift rendering failed"):
        validate_config_file_extension(old_file.filename)
        validate_config_file_extension(new_file.filename)
        old_path = temps.add(save_upload_file(old_file))
        new_path = temps.add(save_upload_file(new_file))
        if mode is None:
            mode = _detect_config_mode(ReadConfigFile(old_path))
        if mode is None or mode.value not in SUPPORTED_TYPES:
            name = mode.value if mode else "unknown"
            raise HTTPException(
                status_code=400,
                detail=f"Drift rendering supports {', '.join(SUPPORTED_TYPES)}; got {name}",
            )
        styleid = style or ""
        if styleid.startswith(("ag_", "pg_", "cf_")):
            styleid = ""  # a Graphviz preset: the SVG engine's default
        return await run_sync_with_timeout(
            lambda: interactive_drift(
                old_path,
                new_path,
                visualization_type=mode.value,
                style=styleid,
                details=details.value,
                ignore_paths=[p.strip() for p in ignore_paths.split(",") if p.strip()] if ignore_paths else None,
                show_unchanged=show_unchanged,
                group_by=group_by,
                collapse=collapse_option(collapse),
                max_nodes=max_nodes,
                keep=keep,
                keep_ids=[k.strip() for k in keep_ids.split(",") if k.strip()] if keep_ids else None,
                module_options=_drift_module_options(mode, cf_view, cf_function),
            ),
            REQUEST_TIMEOUT_VISUALIZE,
            "drift interactive view",
            on_abandon=temps.cleanup,
        )


# A config file's name as an engagement manifest names it (no folders)
_ENGAGEMENT_FILE_NAME = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$")


@router.post(
    "/interactive/engagement",
    response_model=InteractiveEngagementResponse,
    response_model_exclude_none=True,
    tags=["Interactive"],
    summary="An engagement's pictures, their interactive models and what they share",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def interactive_engagement(
    request: Request,
    manifest: UploadFile = File(..., description="Engagement manifest (TOML, JSON or YAML)"),
    files: list[UploadFile] = File(..., description="The pictures' config files, named as the manifest names them"),
    details: DetailLevel = Query(default=DetailLevel.FULL, description="full, or minimal"),
    format: str = Query(
        default="json",
        pattern="^(json|html)$",
        description="json (pictures, models, links), or html: one offline interactive page with a tab per picture",
    ),
):
    """
    Build every picture an engagement manifest lists (SVG engine) with its
    interactive model, and the links between them: CVE, CWE, MITRE ATT&CK and
    ATLAS identifiers and labels that two or more pictures share.

    The manifest names each config by its file name (``config = "network.tml"``);
    upload those files in ``files``. See the engagement section of the
    interactive visualizations guide.
    """
    from usecvislib.engagement import MAX_PICTURES, Engagement

    temps = TempFiles()
    with handle_errors(temps, (USecVisLibError, ValueError), internal_detail="Engagement rendering failed"):
        if len(files) > MAX_PICTURES:
            raise HTTPException(status_code=400, detail=f"At most {MAX_PICTURES} config files")
        validate_config_file_extension(manifest.filename)
        data = ReadConfigFile(temps.add(save_upload_file(manifest)))
        # The configs, under their own names, in a folder of this request's
        folder = temps.add_dir(os.path.join(TEMP_DIR, f"engagement_{uuid.uuid4().hex}"))
        os.makedirs(folder)
        for upload in files:
            name = os.path.basename(upload.filename or "")
            if not _ENGAGEMENT_FILE_NAME.match(name):
                raise HTTPException(
                    status_code=400, detail=f"Invalid config file name '{sanitize_filename_for_log(name)}'"
                )
            validate_config_file_extension(name)
            target = os.path.join(folder, name)
            if os.path.exists(target):
                raise HTTPException(status_code=400, detail=f"Config file '{name}' uploaded twice")
            # Image ids resolved as for a single picture (POST /images/upload, this key's namespace)
            uploaded = temps.add(save_upload_file(upload))
            shutil.move(resolve_images_to_temp(uploaded, temps, request_api_key(request)), target)
        engagement = Engagement(data, base_dir=folder)
        if format == "html":
            page = await run_sync_with_timeout(
                lambda: engagement.build_html(details=details.value),
                REQUEST_TIMEOUT_BATCH,
                "engagement",
                on_abandon=temps.cleanup,
            )
            return HTMLResponse(page, headers={"Content-Disposition": 'attachment; filename="engagement.html"'})
        return await run_sync_with_timeout(
            lambda: engagement.build(details=details.value),
            REQUEST_TIMEOUT_BATCH,
            "engagement",
            on_abandon=temps.cleanup,
        )
