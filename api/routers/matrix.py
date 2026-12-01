#
# VULNEX -Universal Security Visualization Library-
#
# File: routers/matrix.py
# Description: Matrix / scorecard API endpoints (mode 13)
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

import logging
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Query, Request, UploadFile
from fastapi.responses import FileResponse

from usecvislib.matrix import MatrixChart, MatrixError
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
    MatrixStats,
    MatrixStyle,
    OutputFormat,
    RenderEngine,
    TemplateMetadata,
)

logger = logging.getLogger("usecvislib.api")

router = APIRouter(tags=["Matrix"])

# Errors in the uploaded definition: reported to the client as 400
_CLIENT_ERRORS = (MatrixError, FileError, ConfigError)

_FILE_HELP = (
    "Config file with a [matrix] table, optional [states] and [[rows]] with cells (a state or {state, tooltip, attrs})"
)


@router.post(
    "/visualize/matrix",
    summary="Generate a matrix / scorecard",
    response_class=FileResponse,
    responses={
        200: {
            "content": {"image/png": {}, "image/svg+xml": {}, "application/pdf": {}},
            "description": "Generated visualization image",
        }
    },
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def visualize_matrix(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description=_FILE_HELP),
    format: OutputFormat = Query(default=OutputFormat.PNG, description="Output format (dot is not available)"),
    style: MatrixStyle = Query(default=MatrixStyle.DEFAULT, description="Style preset (SVG engine)"),
    report: Optional[ReportOptions] = Depends(report_params),
    details: DetailLevel = Query(
        default=DetailLevel.FULL,
        description="format=html only: full, or minimal (labels, kinds and structure, for sharing)",
    ),
):
    """Draw a matrix (rows by columns, each cell in a named state) from an uploaded file.

    Always drawn by the SVG engine (sv_* styles); format=dot is not available.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await visualize_response(
            file,
            temps,
            background_tasks,
            MatrixChart,
            format=format,
            style=style,
            render_engine=RenderEngine.SVG,
            details=details,
            report=report,
            operation="matrix visualization",
            filename="matrix",
        )


@router.post("/analyze/matrix", response_model=MatrixStats, summary="Analyze a matrix")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def analyze_matrix(
    request: Request,
    file: UploadFile = File(..., description=_FILE_HELP),
):
    """Return cell counts per state, per column and per row, the worst state and the weakest columns."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        mx = MatrixChart(input_path, "unused")
        stats = mx.get_stats()
        meta = mx.get_metadata()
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
        return MatrixStats(**stats)


@router.post("/validate/matrix", summary="Validate a matrix definition")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def validate_matrix(
    request: Request,
    file: UploadFile = File(..., description=_FILE_HELP),
):
    """Validate a matrix definition and return any errors/warnings."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        errors = MatrixChart(input_path, "unused").validate()
        return {"valid": len(errors) == 0, "errors": errors}


@router.post(
    "/interactive/matrix",
    response_model=InteractiveResponse,
    response_model_exclude_none=True,
    summary="Section map picture and its interactive model",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def interactive_matrix(
    request: Request,
    file: UploadFile = File(..., description=_FILE_HELP),
    style: MatrixStyle = Query(default=MatrixStyle.DEFAULT, description="SVG engine style preset"),
    details: DetailLevel = Query(
        default=DetailLevel.FULL, description="full, or minimal: labels, kinds and structure only"
    ),
):
    """
    Render the matrix and return the picture with its interactive model:
    every drawn cell by the id the SVG carries (<row>__<column>), with its
    details, the state and column filters and the States overlay. One render,
    so the model matches the picture.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await interactive_upload(
            file,
            temps,
            MatrixChart,
            style=style,
            details=details,
            operation="matrix interactive view",
        )
