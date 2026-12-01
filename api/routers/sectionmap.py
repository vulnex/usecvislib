#
# VULNEX -Universal Security Visualization Library-
#
# File: routers/sectionmap.py
# Description: Section map API endpoints (a binary's sections with their entropy)
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

import logging
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Query, Request, UploadFile
from fastapi.responses import FileResponse

from usecvislib.sectionmap import SectionMap, SectionMapError
from usecvislib.svgengine.report import ReportOptions
from usecvislib.utils import ConfigError, FileError

from ..config import (
    RATE_LIMIT_ANALYZE,
    RATE_LIMIT_VISUALIZE,
    limiter,
)
from ..helpers import (
    TempFiles,
    handle_errors,
    in_worker,
    interactive_upload,
    report_params,
    save_upload_file,
    validate_config_file_extension,
    visualize_response,
)
from ..schemas import (
    DetailLevel,
    InteractiveResponse,
    OutputFormat,
    RenderEngine,
    SectionMapStats,
    SectionMapStyle,
    TemplateMetadata,
)

logger = logging.getLogger("usecvislib.api")

router = APIRouter(tags=["Section Map"])

# Errors in the uploaded definition: reported to the client as 400
_CLIENT_ERRORS = (SectionMapError, FileError, ConfigError)

_FILE_HELP = (
    "Config file with a [sections] table, [[regions]] (name, kind, offset, size, flags, entropy) and optional bands"
)


@router.post(
    "/visualize/section-map",
    summary="Generate a section map (sections and entropy)",
    response_class=FileResponse,
    responses={
        200: {
            "content": {"image/png": {}, "image/svg+xml": {}, "application/pdf": {}},
            "description": "Generated visualization image",
        }
    },
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def visualize_section_map(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description=_FILE_HELP),
    format: OutputFormat = Query(default=OutputFormat.PNG, description="Output format (dot is not available)"),
    style: SectionMapStyle = Query(default=SectionMapStyle.DEFAULT, description="Style preset (SVG engine)"),
    report: Optional[ReportOptions] = Depends(report_params),
    details: DetailLevel = Query(
        default=DetailLevel.FULL,
        description="format=html only: full, or minimal (labels, kinds and structure, for sharing)",
    ),
):
    """Draw a binary's sections and segments with their entropy from an uploaded file.

    The entropy comes from the file (measured by the caller); the binary itself
    is never uploaded or read. Always drawn by the SVG engine.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await visualize_response(
            file,
            temps,
            background_tasks,
            SectionMap,
            format=format,
            style=style,
            render_engine=RenderEngine.SVG,
            details=details,
            report=report,
            operation="section map visualization",
            filename="section_map",
        )


@router.post("/analyze/section-map", response_model=SectionMapStats, summary="Analyze a section map")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def analyze_section_map(
    request: Request,
    file: UploadFile = File(..., description=_FILE_HELP),
):
    """Return region counts per entropy band, small samples, the highest entropy and the top band."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        sm = SectionMap(input_path, "unused")
        stats = sm.get_stats()
        meta = sm.get_metadata()
        stats["metadata"] = TemplateMetadata(
            name=meta.name,
            description=meta.description,
            engineversion=meta.engineversion,
            version=meta.version,
            type=meta.type,
            date=meta.date,
            last_modified=meta.last_modified,
            author=meta.author,
            email=meta.email,
            url=meta.url,
        )
        return SectionMapStats(**stats)


@router.post("/validate/section-map", summary="Validate a section map definition")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def validate_section_map(
    request: Request,
    file: UploadFile = File(..., description=_FILE_HELP),
):
    """Validate a section map definition and return any errors/warnings."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        errors = SectionMap(input_path, "unused").validate()
        return {"valid": len(errors) == 0, "errors": errors}


@router.post(
    "/interactive/section-map",
    response_model=InteractiveResponse,
    response_model_exclude_none=True,
    summary="Section map picture and its interactive model",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def interactive_section_map(
    request: Request,
    file: UploadFile = File(..., description=_FILE_HELP),
    style: SectionMapStyle = Query(default=SectionMapStyle.DEFAULT, description="SVG engine style preset"),
    details: DetailLevel = Query(
        default=DetailLevel.FULL, description="full, or minimal: labels, kinds and structure only"
    ),
):
    """
    Render the section map and return the picture with its interactive model:
    every drawn region by the id the SVG carries, with its details, the
    entropy-band filter and overlay. One render, so the model matches the picture.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await interactive_upload(
            file,
            temps,
            SectionMap,
            style=style,
            details=details,
            operation="section map interactive view",
        )
