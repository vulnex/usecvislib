#
# VULNEX -Universal Security Visualization Library-
#
# File: routers/vulntree.py
# Description: Vulnerability Dependency Tree API endpoints (mode 11)
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

import logging
import os
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Query, Request, UploadFile
from fastapi.responses import FileResponse

from usecvislib.svgengine.report import ReportOptions
from usecvislib.utils import ConfigError, FileError
from usecvislib.vulntree import VulnDependencyTree, VulnTreeError

from ..config import (
    RATE_LIMIT_ANALYZE,
    RATE_LIMIT_VISUALIZE,
    REQUEST_TIMEOUT_VISUALIZE,
    TEMP_DIR,
    limiter,
)
from ..helpers import (
    TempFiles,
    apply_report,
    file_response,
    handle_errors,
    in_worker,
    interactive_response,
    report_params,
    run_sync_with_timeout,
    save_upload_file,
    validate_config_file_extension,
)
from ..schemas import (
    DetailLevel,
    InteractiveResponse,
    OutputFormat,
    RenderEngine,
    TemplateMetadata,
    VulnTreeMode,
    VulnTreeStats,
    VulnTreeStyle,
)

logger = logging.getLogger("usecvislib.api")

router = APIRouter(tags=["Vulnerability Tree"])

# Errors in the uploaded definition: reported to the client as 400
_CLIENT_ERRORS = (VulnTreeError, FileError, ConfigError)


@router.post(
    "/visualize/vuln-tree",
    summary="Generate vulnerability dependency tree visualization",
    response_class=FileResponse,
    responses={
        200: {
            "content": {"image/png": {}, "image/svg+xml": {}, "application/pdf": {}},
            "description": "Generated visualization image",
        }
    },
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def visualize_vuln_tree(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description="Config file with a [dependencies] table and optional [vulntree] section"),
    format: OutputFormat = Query(default=OutputFormat.PNG, description="Output format"),
    style: VulnTreeStyle = Query(default=VulnTreeStyle.DEFAULT, description="Style preset"),
    mode: VulnTreeMode = Query(default=VulnTreeMode.TREE, description="Render mode"),
    render_engine: RenderEngine = Query(
        default=RenderEngine.GRAPHVIZ,
        description="Rendering engine: graphviz (default) or svg (modern tree, sv_* styles)",
    ),
    report: Optional[ReportOptions] = Depends(report_params),
    details: DetailLevel = Query(
        default=DetailLevel.FULL,
        description="format=html only: full, or minimal (labels, kinds, severity and structure, for sharing)",
    ),
):
    """Generate a vulnerability dependency tree from an uploaded file.

    The file declares a ``[dependencies.*]`` table (name, version, child
    ``dependencies``, and ``[[...vulnerabilities]]``) plus an optional
    ``[vulntree]`` section (name, ``root_packages``). Node fill is driven by
    each package's highest CVE severity.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        output_base = temps.add_prefix(os.path.join(TEMP_DIR, f"output_{os.urandom(8).hex()}"))

        styleid = style.value
        if render_engine == RenderEngine.SVG and style == VulnTreeStyle.DEFAULT:
            styleid = ""  # let the engine pick sv_default

        vt = VulnDependencyTree(
            input_path,
            output_base,
            format=format.value,
            styleid=styleid,
            mode=mode.value,
            render_engine=render_engine.value,
        )
        vt.interactive_details = details.value  # format=html
        apply_report(vt, report, format)
        await run_sync_with_timeout(
            vt.build, REQUEST_TIMEOUT_VISUALIZE, "vulnerability tree visualization", on_abandon=temps.cleanup
        )

        return file_response(
            f"{output_base}.{format.value}", format, f"vuln_tree.{format.value}", temps, background_tasks
        )


@router.post("/analyze/vuln-tree", response_model=VulnTreeStats, summary="Analyze vulnerability dependency tree")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def analyze_vuln_tree(
    request: Request,
    file: UploadFile = File(..., description="Config file with a [dependencies] table and optional [vulntree] section"),
):
    """Return dependency counts, severity distribution and impact propagation."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        vt = VulnDependencyTree(input_path, "unused")
        stats = vt.get_stats()

        metadata_obj = vt.get_metadata()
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
        return VulnTreeStats(**stats)


@router.post("/validate/vuln-tree", summary="Validate vulnerability dependency tree structure")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def validate_vuln_tree(
    request: Request,
    file: UploadFile = File(..., description="Config file with a [dependencies] table and optional [vulntree] section"),
):
    """Validate a vulnerability tree configuration and return any errors/warnings."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        vt = VulnDependencyTree(input_path, "unused")
        errors = vt.validate()
        return {"valid": len(errors) == 0, "errors": errors}


@router.post(
    "/interactive/vuln-tree",
    response_model=InteractiveResponse,
    response_model_exclude_none=True,
    summary="Vulnerability dependency tree picture and its interactive model",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def interactive_vuln_tree(
    request: Request,
    file: UploadFile = File(..., description="Vulnerability dependency tree definition (TOML, JSON or YAML)"),
    style: VulnTreeStyle = Query(
        default=VulnTreeStyle.DEFAULT, description="SVG engine style preset (sv_*); default sv_default"
    ),
    mode: VulnTreeMode = Query(default=VulnTreeMode.TREE, description="Render mode"),
    details: DetailLevel = Query(
        default=DetailLevel.FULL, description="full, or minimal: labels, kinds, severity and structure only"
    ),
):
    """
    Render the vulnerability dependency tree with the SVG engine and return the picture
    with its interactive model: every drawn node, edge and group by the ids the
    SVG carries, with details, filter facets and overlay views. One render, so
    the model always matches the picture.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        styleid = "" if style == VulnTreeStyle.DEFAULT else style.value
        return await interactive_response(
            lambda: VulnDependencyTree(
                input_path, "unused", format="svg", styleid=styleid, render_engine="svg", mode=mode.value
            ),
            details.value,
            "vulnerability dependency tree interactive view",
            temps,
        )
