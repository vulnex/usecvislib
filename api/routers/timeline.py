#
# VULNEX -Universal Security Visualization Library-
#
# File: routers/timeline.py
# Description: Incident Timeline API endpoints (mode 10)
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

import logging
from typing import Optional

from fastapi import APIRouter, BackgroundTasks, Depends, File, Query, Request, UploadFile
from fastapi.responses import FileResponse

from usecvislib.svgengine.report import ReportOptions
from usecvislib.timeline import IncidentTimeline, TimelineError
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
    TemplateMetadata,
    TimelineAxis,
    TimelineMode,
    TimelineStats,
    TimelineStyle,
    TimelineTimeFormat,
)

logger = logging.getLogger("usecvislib.api")

router = APIRouter(tags=["Incident Timeline"])

# Errors in the uploaded definition: reported to the client as 400
_CLIENT_ERRORS = (TimelineError, FileError, ConfigError)


@router.post(
    "/visualize/timeline",
    summary="Generate incident timeline visualization",
    response_class=FileResponse,
    responses={
        200: {
            "content": {"image/png": {}, "image/svg+xml": {}, "application/pdf": {}},
            "description": "Generated visualization image",
        }
    },
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def visualize_timeline(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(
        ..., description="Config file with an [incident] section, [[events]] and optional [[phases]]"
    ),
    format: OutputFormat = Query(default=OutputFormat.PNG, description="Output format"),
    style: TimelineStyle = Query(default=TimelineStyle.DEFAULT, description="Style preset"),
    mode: TimelineMode = Query(default=TimelineMode.SWIMLANE, description="Render mode"),
    axis: Optional[TimelineAxis] = Query(
        default=None,
        description="Time axis: time (clock), relative (offsets from the first event, for runs of "
        "milliseconds to minutes) or ordinal (one slot per event in order; SVG engine, Matplotlib draws "
        "relative). Overrides [incident] axis in the file",
    ),
    time_format: Optional[TimelineTimeFormat] = Query(
        default=None,
        description="Time labels: clock, relative (+0.42 s) or none. Overrides [incident] time_format in the file",
    ),
    render_engine: RenderEngine = Query(
        default=RenderEngine.GRAPHVIZ,
        description="Rendering engine: graphviz (Matplotlib, default) or svg (modern, sv_* styles)",
    ),
    report: Optional[ReportOptions] = Depends(report_params),
    details: DetailLevel = Query(
        default=DetailLevel.FULL,
        description="format=html only: full, or minimal (labels, kinds, severity and structure, for sharing)",
    ),
):
    """Generate an incident timeline visualization from an uploaded file.

    The file declares an ``[incident]`` section (name/id/analyst), a list of
    ``[[events]]`` (timestamp, title, severity, lane, optional duration and
    ATT&CK technique) and optional ``[[phases]]`` response bands.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await visualize_response(
            file,
            temps,
            background_tasks,
            IncidentTimeline,
            format=format,
            style=style,
            render_engine=render_engine,
            details=details,
            report=report,
            operation="timeline visualization",
            filename="timeline",
            mode=mode.value,
            axis=axis.value if axis else None,
            time_format=time_format.value if time_format else None,
        )


@router.post("/analyze/timeline", response_model=TimelineStats, summary="Analyze incident timeline")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def analyze_timeline(
    request: Request,
    file: UploadFile = File(
        ..., description="Config file with an [incident] section, [[events]] and optional [[phases]]"
    ),
):
    """Return timeline statistics, severity distribution and response metrics."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        tl = IncidentTimeline(input_path, "unused")
        stats = tl.get_stats()

        metadata_obj = tl.get_metadata()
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
        return TimelineStats(**stats)


@router.post("/validate/timeline", summary="Validate incident timeline structure")
@limiter.limit(RATE_LIMIT_ANALYZE)
@in_worker
def validate_timeline(
    request: Request,
    file: UploadFile = File(
        ..., description="Config file with an [incident] section, [[events]] and optional [[phases]]"
    ),
):
    """Validate an incident timeline configuration and return any errors/warnings."""
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        validate_config_file_extension(file.filename)
        input_path = temps.add(save_upload_file(file))
        tl = IncidentTimeline(input_path, "unused")
        errors = tl.validate()
        return {"valid": len(errors) == 0, "errors": errors}


@router.post(
    "/interactive/timeline",
    response_model=InteractiveResponse,
    response_model_exclude_none=True,
    summary="Incident timeline picture and its interactive model",
)
@limiter.limit(RATE_LIMIT_VISUALIZE)
async def interactive_timeline(
    request: Request,
    file: UploadFile = File(..., description="Incident timeline definition (TOML, JSON or YAML)"),
    style: TimelineStyle = Query(
        default=TimelineStyle.DEFAULT, description="SVG engine style preset (sv_*); default sv_default"
    ),
    mode: TimelineMode = Query(default=TimelineMode.SWIMLANE, description="Render mode"),
    axis: Optional[TimelineAxis] = Query(
        default=None,
        description="Time axis: time (clock), relative (offsets from the first event, for runs of "
        "milliseconds to minutes) or ordinal (one slot per event in order; SVG engine, Matplotlib draws "
        "relative). Overrides [incident] axis in the file",
    ),
    time_format: Optional[TimelineTimeFormat] = Query(
        default=None,
        description="Time labels: clock, relative (+0.42 s) or none. Overrides [incident] time_format in the file",
    ),
    details: DetailLevel = Query(
        default=DetailLevel.FULL, description="full, or minimal: labels, kinds, severity and structure only"
    ),
):
    """
    Render the incident timeline with the SVG engine and return the picture
    with its interactive model: every drawn node, edge and group by the ids the
    SVG carries, with details, filter facets and overlay views. One render, so
    the model always matches the picture.
    """
    temps = TempFiles()
    with handle_errors(temps, _CLIENT_ERRORS):
        return await interactive_upload(
            file,
            temps,
            IncidentTimeline,
            style=style,
            details=details,
            operation="incident timeline interactive view",
            mode=mode.value,
            axis=axis.value if axis else None,
            time_format=time_format.value if time_format else None,
        )
