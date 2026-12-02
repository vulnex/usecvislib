#
# VULNEX -Universal Security Visualization Library-
#
# File: routers/trend.py
# Description: Trend chart API endpoints (metrics over time, Matplotlib)
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

import logging

from fastapi import APIRouter, BackgroundTasks, File, Query, Request, UploadFile
from fastapi.responses import FileResponse

from usecvislib.trend import TrendChart, TrendError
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
    save_upload_file,
    validate_config_file_extension,
    visualize_response,
)
from ..schemas import (
    DetailLevel,
    OutputFormat,
    RenderEngine,
    TemplateMetadata,
    TrendFormat,
    TrendStats,
    TrendStyle,
)

logger = logging.getLogger("usecvislib.api")

router = APIRouter(tags=["Trend Chart"])

# Errors in the uploaded definition: reported to the client as 400
_CLIENT_ERRORS = (TrendError, FileError, ConfigError)

_UPLOAD_DESCRIPTION = "Config file with a [trend] section and [[series]] (or [[rows]]) of timed values"


def _trend_chart(inputfile, outputfile, format, styleid, render_engine=None, **options):
    """TrendChart for visualize_response: Matplotlib only, so no render engine."""
    return TrendChart(inputfile, outputfile, format=format, styleid=styleid or None, **options)


@router.post(
    "/visualize/trend",
    summary="Generate a trend chart (metrics over time)",
    response_class=FileResponse,
    responses={
        200: {
            "content": {"image/png": {}, "image/svg+xml": {}, "application/pdf": {}},
            "description": "Generated chart",
        }
    },
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def visualize_trend(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(..., description=_UPLOAD_DESCRIPTION),
    format: TrendFormat = Query(default=TrendFormat.PNG, description="Output format: png, svg or pdf"),
    style: TrendStyle = Query(default=TrendStyle.DEFAULT, description="Style preset (tr_*)"),
):
    """Draw how metrics evolve across snapshots: one panel per metric (or per
    ``panel`` name), all sharing the time axis; a panel can stack its series.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await visualize_response(
            file,
            temps,
            background_tasks,
            _trend_chart,
            format=OutputFormat(format.value),
            style=style,
            render_engine=RenderEngine.GRAPHVIZ,
            details=DetailLevel.FULL,
            report=None,
            operation="trend chart",
            filename="trend",
        )


@router.post("/analyze/trend", response_model=TrendStats, summary="Analyze a trend chart")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def analyze_trend(
    request: Request,
    file: UploadFile = File(..., description=_UPLOAD_DESCRIPTION),
):
    """Return the series with their first, last, min, max and change, and the time span."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        chart = TrendChart(input_path, "unused", validate_paths=False)
        stats = chart.get_stats()

        metadata_obj = chart.get_metadata()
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
        return TrendStats(**stats)


@router.post("/validate/trend", summary="Validate a trend chart definition")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def validate_trend(
    request: Request,
    file: UploadFile = File(..., description=_UPLOAD_DESCRIPTION),
):
    """Validate a trend chart configuration and return any errors/warnings."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        chart = TrendChart(input_path, "unused", validate_paths=False)
        errors = chart.validate()
        return {"valid": len(errors) == 0, "errors": errors}
