#
# VULNEX -Universal Security Visualization Library-
#
# File: timeline.py
# Author: Simon Roses Femerling
# Created: 2026-08-27
# Last Modified: 2026-08-27
# Version: 0.4.1
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Incident Timeline visualization module (CLI mode 10).

Renders the chronology of a security incident as a time-ordered set of
events, optionally grouped into swimlanes (asset/actor) and overlaid with
response phases (detection -> containment -> eradication -> recovery).
Matplotlib-based; four render modes:

- **swimlane** (default): horizontal lanes, events as markers/duration bars.
- **gantt**: one bar per event spanning its duration, emphasising overlap.
- **vertical**: top-down timeline with alternating side annotations.
- **compact**: single-row strip, minimal height.

Events carry a severity that drives marker/bar coloring, an optional ATT&CK
technique tag, and an optional duration, so the diagram doubles as an IR
narrative and a response-time map (MTTD / MTTR summary statistics).

Input schema (TOML/JSON/YAML)::

    [incident]
    name = "Ransomware Incident"
    id = "INC-2026-0042"
    analyst = "SOC Team"

    axis = "time"                  # optional: "time" (clock axis), "relative"
                                   # (offsets from the first event, ms/s/min ticks) or
                                   # "ordinal" (one slot per event in order; SVG engine)
    time_format = "clock"          # optional: "clock", "relative" ("+0.42 s"),
                                   # "none", or a strftime pattern ("%H:%M:%S")

    [[phases]]
    name = "Detection"
    start = "2026-01-15T08:00:00Z"
    end   = "2026-01-15T10:00:00Z"
    color = "#e74c3c"

    [[events]]
    id = "EVT-001"
    timestamp = "2026-01-15T08:32:00Z"
    title = "Phishing email opened"
    severity = "high"
    lane = "User Workstation"
    technique = "T1566.001"
    technique_inferred = false     # true (or technique_confidence = "hypothesis"):
                                   # the tag is inferred, shown "T1566.001 (inferred)"
    duration = "2m"
    attrs = { "data-record" = "evt-001" }   # optional: your own data-* on the drawn event
"""

import contextlib
import re
import warnings
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Any, Optional

from . import utils
from .base import VisualizationBase
from .svgengine.shapes import clean_user_attrs


@contextlib.contextmanager
def _quiet_numpy_timedelta():
    """Hide matplotlib's internal NumPy >= 2.5 "generic timedelta unit" warning.

    matplotlib.dates raises it on every date conversion (plotting, and tick
    drawing at save time); it is not ours to fix, so only that one message
    is kept out of user logs.
    """
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message=".*'generic' unit for NumPy timedelta", category=DeprecationWarning)
        yield


class TimelineError(utils.RenderError):
    """Raised when timeline rendering or validation fails."""


# Severity ordering (high -> low) and the canonical color ramp.
_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
_VALID_SEVERITIES = set(_SEVERITY_ORDER)
# Marks an inferred technique tag (a hypothesis, e.g. an AI-inferred ATT&CK mapping)
INFERRED_MARKER = "(inferred)"

SEVERITY_COLORS = {
    "critical": "#c0392b",
    "high": "#e74c3c",
    "medium": "#e0a53f",
    "low": "#27ae60",
    "info": "#3498db",
}

# Response phases recognised for MTTD/MTTR analysis (matched case-insensitively
# against phase names by substring).
_DETECTION_KEYS = ("detect",)
_CONTAINMENT_KEYS = ("contain",)
_RESOLUTION_KEYS = ("recover", "resolut", "eradicat")

SUPPORTED_MODES = ("swimlane", "gantt", "vertical", "compact")
# Time axis: clock time, offsets from the first event (runs of ms to minutes), or
# one slot per event in order (bursts ms apart in a run of minutes; SVG engine)
SUPPORTED_AXES = ("time", "relative", "ordinal")
# Time labels (ticks, vertical-mode stamps); a value containing "%" is a strftime pattern
SUPPORTED_TIME_FORMATS = ("clock", "relative", "none")

# data-* names the SVG painter sets on an event (users' attrs may not reuse them)
EVENT_DATA_KEYS = (
    "lane",
    "timestamp",
    "technique",
    "technique-inferred",
    "technique-confidence",
)

_DURATION_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
_DURATION_RE = re.compile(r"(\d+(?:\.\d+)?)\s*([smhd])", re.IGNORECASE)


def parse_timestamp(value: Any) -> datetime:
    """Parse an ISO-8601 timestamp (accepts a trailing ``Z``)."""
    if isinstance(value, datetime):
        return value
    text = str(value).strip()
    if not text:
        raise TimelineError("Empty timestamp")
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except ValueError as e:
        raise TimelineError(f"Invalid timestamp '{value}': expected ISO-8601 (YYYY-MM-DDTHH:MM:SS)") from e


def parse_duration(value: Any) -> Optional[timedelta]:
    """Parse a compact duration string like ``2m``, ``1h30m``, ``45s``, ``2d``."""
    if value is None or value == "":
        return None
    if isinstance(value, int | float):
        return timedelta(minutes=float(value))
    text = str(value).strip()
    matches = _DURATION_RE.findall(text)
    if not matches:
        return None
    total = timedelta()
    for amount, unit in matches:
        total += timedelta(**{_DURATION_UNITS[unit.lower()]: float(amount)})
    return total or None


def _humanize(delta: timedelta) -> str:
    """Render a timedelta as a compact human string (e.g. ``1h 5m``)."""
    seconds = int(delta.total_seconds())
    if seconds < 0:
        return "0s"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs and not days and not hours:
        parts.append(f"{secs}s")
    return " ".join(parts) if parts else "0s"


def offset_unit(span_seconds: float) -> str:
    """Unit for offset labels from the span they cover: ms, s, m (m:ss) or h (h:mm:ss)."""
    if span_seconds < 1.0:
        return "ms"
    if span_seconds < 120.0:
        return "s"
    return "m" if span_seconds < 7200.0 else "h"


def format_offset(seconds: float, unit: str, decimals: int = 0) -> str:
    """An offset from the first event as shown: ``+420 ms``, ``+0.42 s``, ``+2:05``, ``+1:02:05``
    (``+2:05.010`` with ``decimals``)."""
    sign = "-" if seconds < 0 else "+"
    value = abs(seconds)
    if unit == "ms":
        return f"{sign}{value * 1000:.{decimals}f} ms"
    if unit == "s":
        return f"{sign}{value:.{decimals}f} s"
    value = round(value, decimals)
    hours, rem = divmod(int(value), 3600)
    minutes = rem // 60
    secs = value - hours * 3600 - minutes * 60
    sec_text = f"{secs:0{3 + decimals if decimals else 2}.{decimals}f}"
    if unit == "m":
        return f"{sign}{hours * 60 + minutes}:{sec_text}"
    return f"{sign}{hours}:{minutes:02d}:{sec_text}"


# Decimals for an event's offset label, per unit
_OFFSET_DECIMALS = {"ms": 0, "s": 2, "m": 0, "h": 0}


@dataclass
class TimelineEvent:
    """A single event on the incident timeline."""

    id: str
    timestamp: datetime
    title: str
    description: str = ""
    severity: str = "info"
    lane: str = "Events"
    duration: Optional[timedelta] = None
    technique: Optional[str] = None
    source: Optional[str] = None
    indicators: list[str] = field(default_factory=list)
    technique_inferred: bool = False  # the technique tag is a hypothesis (e.g. AI-inferred mapping)
    technique_confidence: Optional[str] = None
    attrs: dict[str, str] = field(default_factory=dict)  # a host application's own data-* on the drawn event

    @property
    def technique_label(self) -> Optional[str]:
        """The technique tag as shown: marked when it is inferred rather than observed."""
        if not self.technique:
            return None
        return f"{self.technique} {INFERRED_MARKER}" if self.technique_inferred else self.technique

    @property
    def end_time(self) -> datetime:
        """Event end (``timestamp`` when no duration is set)."""
        return self.timestamp + self.duration if self.duration else self.timestamp

    @property
    def color(self) -> str:
        return SEVERITY_COLORS.get(self.severity, SEVERITY_COLORS["info"])


@dataclass
class TimelinePhase:
    """A response phase / milestone band spanning a time range."""

    name: str
    start: datetime
    end: datetime
    color: str = "#3498db"
    description: str = ""


class IncidentTimeline(VisualizationBase):
    """Incident timeline visualization (Matplotlib, four render modes)."""

    STYLE_FILE = "config_timeline.tml"
    DEFAULT_STYLE_ID = "tl_default"
    SVG_DEFAULT_STYLE_ID = "sv_default"
    ALLOWED_FORMATS = ("png", "pdf", "svg")

    def __init__(
        self,
        inputfile: str,
        outputfile: str,
        format: str = "png",
        styleid: Optional[str] = None,
        validate_paths: bool = True,
        mode: str = "swimlane",
        render_engine: str = "graphviz",
        axis: Optional[str] = None,
        time_format: Optional[str] = None,
    ) -> None:
        # Default path is Matplotlib; render_engine="svg" routes to the native
        # SVG painter (all four modes) via the engine's paint dispatch.
        super().__init__(
            inputfile,
            outputfile,
            format=format or "png",
            styleid=styleid,
            validate_paths=validate_paths,
            render_engine=render_engine,
        )
        if (self.format or "png") == "dot":
            raise TimelineError("Format 'dot' is not supported by the timeline renderer. Use png, pdf, or svg.")
        self.mode = mode if mode in SUPPORTED_MODES else "swimlane"
        self._fig: Optional[Any] = None
        self.events: list[TimelineEvent] = []
        self.phases: list[TimelinePhase] = []
        self.lanes: list[str] = []
        self.warnings: list[str] = []
        # axis / time_format: constructor values win over the file's [incident] keys
        self._axis_arg, self._time_format_arg = axis, time_format
        self.axis = "time"
        self.time_format = "clock"

    # --------------------------------------------------------- VisualizationBase

    def _default_style(self) -> dict[str, Any]:
        """Fallback style if the config file is unavailable (clean, light)."""
        return {
            "figure": {"width": 16.0, "height": 9.0, "dpi": 150, "facecolor": "#ffffff"},
            "title": {"fontsize": 16, "fontweight": "bold", "color": "#1e293b"},
            "axis": {"fontsize": 10, "color": "#334155", "gridcolor": "#e2e8f0"},
            "lane": {"fontsize": 10, "color": "#1e3a5f", "band_alpha": 0.06},
            "event": {"marker_size": 130, "fontsize": 8, "text_color": "#334155", "edgecolor": "#334155"},
            "phase": {"alpha": 0.12, "fontsize": 9, "color": "#64748b"},
        }

    def _load_impl(self) -> dict[str, Any]:
        """Load and parse the timeline configuration."""
        data = utils.ReadConfigFile(self.inputfile)
        if not isinstance(data, dict):
            raise TimelineError("Timeline input must be a mapping")

        self.events.clear()
        self.phases.clear()
        self.warnings.clear()

        raw_events = data.get("events", [])
        if not isinstance(raw_events, list):
            raise TimelineError("'events' must be a list of event definitions")

        lanes_seen: list[str] = []
        for idx, ev in enumerate(raw_events):
            if not isinstance(ev, dict):
                continue
            ts_raw = ev.get("timestamp")
            if ts_raw is None:
                self.warnings.append(f"Event #{idx + 1} has no timestamp; skipped")
                continue
            timestamp = parse_timestamp(ts_raw)
            severity = str(ev.get("severity", "info")).lower()
            if severity not in _VALID_SEVERITIES:
                self.warnings.append(f"Event '{ev.get('id', idx + 1)}': unknown severity '{severity}', using info")
                severity = "info"
            lane = str(ev.get("lane", "Events"))
            if lane not in lanes_seen:
                lanes_seen.append(lane)
            indicators = ev.get("indicators", [])
            attrs, attr_warnings = clean_user_attrs(ev.get("attrs"), EVENT_DATA_KEYS)
            self.warnings.extend(f"Event '{ev.get('id', idx + 1)}': {w}" for w in attr_warnings)
            self.events.append(
                TimelineEvent(
                    id=str(ev.get("id", f"EVT-{idx + 1}")),
                    timestamp=timestamp,
                    title=str(ev.get("title", ev.get("id", "event"))),
                    description=str(ev.get("description", "")),
                    severity=severity,
                    lane=lane,
                    duration=parse_duration(ev.get("duration")),
                    technique=ev.get("technique"),
                    technique_inferred=utils.inferred_state(ev, "technique_")[0] and bool(ev.get("technique")),
                    technique_confidence=utils.inferred_state(ev, "technique_")[1],
                    source=ev.get("source"),
                    indicators=[str(i) for i in indicators] if isinstance(indicators, list) else [],
                    attrs=attrs,
                )
            )

        # Keep events chronological; the whole module assumes sorted order.
        self.events.sort(key=lambda e: e.timestamp)
        self.lanes = lanes_seen

        raw_phases = data.get("phases", [])
        if isinstance(raw_phases, list):
            for ph in raw_phases:
                if not isinstance(ph, dict):
                    continue
                start_raw, end_raw = ph.get("start"), ph.get("end")
                if start_raw is None or end_raw is None:
                    self.warnings.append(f"Phase '{ph.get('name', '?')}' missing start/end; skipped")
                    continue
                self.phases.append(
                    TimelinePhase(
                        name=str(ph.get("name", "Phase")),
                        start=parse_timestamp(start_raw),
                        end=parse_timestamp(end_raw),
                        color=str(ph.get("color", "#3498db")),
                        description=str(ph.get("description", "")),
                    )
                )

        self._resolve_display(data)
        utils.check_graph_complexity(len(self.events), len(self.phases))
        return data

    def _resolve_display(self, data: dict[str, Any]) -> None:
        """Set ``axis`` and ``time_format`` from the arguments or [incident]."""
        incident = data.get("incident", {}) if isinstance(data.get("incident"), dict) else {}
        axis = self._axis_arg if self._axis_arg is not None else incident.get("axis", "time")
        axis = str(axis).lower()
        if axis not in SUPPORTED_AXES:
            self.warnings.append(f"Unknown axis '{axis}' (use {', '.join(SUPPORTED_AXES)}); using time")
            axis = "time"
        if axis == "ordinal" and self.render_engine != "svg":
            self.warnings.append("axis 'ordinal' needs render_engine='svg'; Matplotlib draws a relative axis")
            axis = "relative"
        self.axis = axis
        default_format = "clock" if axis == "time" else "relative"
        fmt = (
            self._time_format_arg if self._time_format_arg is not None else incident.get("time_format", default_format)
        )
        fmt = str(fmt)
        if "%" not in fmt:
            fmt = fmt.lower()
            if fmt not in SUPPORTED_TIME_FORMATS:
                self.warnings.append(
                    f"Unknown time_format '{fmt}' (use {', '.join(SUPPORTED_TIME_FORMATS)} or a strftime pattern); "
                    f"using {default_format}"
                )
                fmt = default_format
        self.time_format = fmt
        if axis == "relative" and fmt not in ("relative", "none"):
            self.warnings.append(
                f"time_format '{fmt}' on a relative axis labels offset ticks with clock times; "
                'use time_format = "relative" or "none"'
            )

    # ------------------------------------------------------------------ helpers

    def _incident_name(self) -> str:
        incident = self.inputdata.get("incident", {})
        if isinstance(incident, dict):
            return str(incident.get("name", "Incident Timeline"))
        return "Incident Timeline"

    def events_by_lane(self) -> dict[str, list[TimelineEvent]]:
        """Events grouped under each lane, in chronological order."""
        grouped: dict[str, list[TimelineEvent]] = {lane: [] for lane in self.lanes}
        for ev in self.events:
            grouped.setdefault(ev.lane, []).append(ev)
        return grouped

    def severity_distribution(self) -> dict[str, int]:
        dist = dict.fromkeys(_SEVERITY_ORDER, 0)
        for ev in self.events:
            dist[ev.severity] = dist.get(ev.severity, 0) + 1
        return dist

    def time_span(self) -> Optional[timedelta]:
        if not self.events:
            return None
        return self.events[-1].end_time - self.events[0].timestamp

    @property
    def shows_offsets(self) -> bool:
        """True when the picture reads time as offsets from the first event."""
        return self.axis == "relative" or self.time_format == "relative"

    def offset_seconds(self, t: datetime) -> float:
        """Seconds from the first event to ``t``."""
        return (t - self.events[0].timestamp).total_seconds() if self.events else 0.0

    def offset_unit(self) -> str:
        """Offset label unit for this timeline (from the span of its events)."""
        span = self.time_span()
        return offset_unit(span.total_seconds() if span else 0.0)

    def offset_decimals(self) -> int:
        """Decimals for offset labels: the unit's; on an ordinal axis, where events close
        together sit side by side, just enough for neighbouring labels to differ."""
        unit = self.offset_unit()
        base = _OFFSET_DECIMALS[unit]
        times = sorted({ev.timestamp for ev in self.events})
        if self.axis != "ordinal" or len(times) < 2:
            return base
        gap = min((b - a).total_seconds() for a, b in pairwise(times))
        if unit == "ms":
            gap *= 1000
        return next((d for d, limit in enumerate((1.0, 0.1, 0.01)) if gap >= limit), 3)

    def clock_format(self, default: str) -> str:
        """strftime pattern for clock labels: the file's own pattern, else ``default``."""
        return self.time_format if "%" in self.time_format else default

    def time_label(self, t: datetime, default: str, decimals: Optional[int] = None) -> str:
        """``t`` as shown under the chosen ``time_format`` (``default`` = the clock pattern)."""
        if self.time_format == "none":
            return ""
        if self.time_format == "relative":
            unit = self.offset_unit()
            return format_offset(self.offset_seconds(t), unit, self.offset_decimals() if decimals is None else decimals)
        return t.strftime(self.clock_format(default))

    def _phase_time(self, keys: tuple[str, ...]) -> Optional[datetime]:
        """End time of the first phase whose name matches any of ``keys``."""
        for ph in self.phases:
            if any(k in ph.name.lower() for k in keys):
                return ph.end
        return None

    def response_metrics(self) -> dict[str, Optional[str]]:
        """MTTD / MTTR style deltas derived from phase boundaries.

        Uses the incident start (first event) as the baseline and measures to
        the end of the detection / containment / recovery phases when present.
        """
        if not self.events:
            return {"time_to_detect": None, "time_to_contain": None, "time_to_resolve": None}
        start = self.events[0].timestamp
        detect = self._phase_time(_DETECTION_KEYS)
        contain = self._phase_time(_CONTAINMENT_KEYS)
        resolve = self._phase_time(_RESOLUTION_KEYS)
        return {
            "time_to_detect": _humanize(detect - start) if detect else None,
            "time_to_contain": _humanize(contain - start) if contain else None,
            "time_to_resolve": _humanize(resolve - start) if resolve else None,
        }

    # ------------------------------------------------------------------ render

    @utils.matplotlib_locked
    def _render_impl(self) -> None:
        """Build the Matplotlib figure for the selected mode."""
        # Local import keeps matplotlib off the import path for callers that
        # only touch load()/validate()/get_stats() (mirrors maestro.py).
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        style = self.style if isinstance(self.style, dict) else self._default_style()
        fig_cfg = {**self._default_style()["figure"], **style.get("figure", {})}

        if not self.events:
            fig, ax = plt.subplots(figsize=(8, 2))
            ax.text(0.5, 0.5, "No events to display", ha="center", va="center", fontsize=12, color="#94a3b8")
            ax.axis("off")
            fig.tight_layout()
            self._fig = fig
            return

        renderer = {
            "swimlane": self._render_swimlane,
            "gantt": self._render_gantt,
            "vertical": self._render_vertical,
            "compact": self._render_compact,
        }[self.mode]
        with _quiet_numpy_timedelta():
            self._fig = renderer(plt, style, fig_cfg)

    def _time_format(self) -> str:
        """Tick format: time of day, plus the date once the incident spans days."""
        span = self.time_span() or timedelta(minutes=1)
        return "%H:%M" if span <= timedelta(days=1) else "%m-%d %H:%M"

    def _apply_time_axis(self, ax, style: dict[str, Any]) -> None:
        """Format an x-axis carrying matplotlib date numbers."""
        import matplotlib.dates as mdates

        if self.time_format in ("relative", "none"):
            from matplotlib.ticker import FuncFormatter

            tz = self.events[0].timestamp.tzinfo if self.events else None

            def offset_tick(value: float, _pos: Any) -> str:
                # num2date gives UTC-aware datetimes; naive input was plotted as UTC
                t = mdates.num2date(value)
                return self.time_label(t.astimezone(tz) if tz else t.replace(tzinfo=None), "")

            ax.xaxis.set_major_formatter(FuncFormatter(offset_tick))
        else:
            ax.xaxis.set_major_formatter(mdates.DateFormatter(self.clock_format(self._time_format())))
        ax.xaxis_date()
        for label in ax.get_xticklabels():
            label.set_rotation(30)
            label.set_horizontalalignment("right")
            label.set_fontsize(style.get("axis", {}).get("fontsize", 9))

    def _draw_phase_bands(self, ax, style: dict[str, Any], vertical: bool = False) -> None:
        """Shade response-phase bands behind the events."""
        import matplotlib.dates as mdates

        phase_cfg = {**self._default_style()["phase"], **style.get("phase", {})}
        for ph in self.phases:
            lo, hi = mdates.date2num(ph.start), mdates.date2num(ph.end)
            if vertical:
                ax.axhspan(lo, hi, color=ph.color, alpha=phase_cfg["alpha"], zorder=0)
            else:
                ax.axvspan(lo, hi, color=ph.color, alpha=phase_cfg["alpha"], zorder=0)
                mid = lo + (hi - lo) / 2
                ax.text(
                    mid,
                    0.995,
                    ph.name,
                    transform=ax.get_xaxis_transform(),
                    ha="center",
                    va="top",
                    fontsize=phase_cfg["fontsize"],
                    color=ph.color,
                    fontweight="bold",
                    clip_on=True,
                )

    def _severity_legend(self, ax) -> None:
        from matplotlib.lines import Line2D

        present = [s for s in _SEVERITY_ORDER if any(e.severity == s for e in self.events)]
        handles = [
            Line2D([0], [0], marker="o", color="w", markerfacecolor=SEVERITY_COLORS[s], markersize=9, label=s.title())
            for s in present
        ]
        if handles:
            ax.legend(handles=handles, loc="upper right", fontsize=8, framealpha=0.9, title="Severity")

    def _theme_axes(self, ax, style: dict[str, Any]) -> None:
        """Carry the preset's colors onto the axes, not just the figure.

        Matplotlib leaves the plot area, ticks, spines and legend frame at its
        own light defaults, so a dark preset (tl_dark) produced light labels
        on a white plot area.
        """
        fig_cfg = {**self._default_style()["figure"], **style.get("figure", {})}
        axis_cfg = {**self._default_style()["axis"], **style.get("axis", {})}
        ev_cfg = {**self._default_style()["event"], **style.get("event", {})}
        face, color = fig_cfg["facecolor"], axis_cfg["color"]

        ax.set_facecolor(face)
        ax.tick_params(colors=color)
        for label in ax.get_xticklabels():
            label.set_color(color)
        ax.xaxis.label.set_color(color)
        ax.yaxis.label.set_color(color)
        for spine in ax.spines.values():
            spine.set_edgecolor(color)

        legend = ax.get_legend()
        if legend is not None:
            legend.get_frame().set_facecolor(face)
            legend.get_frame().set_edgecolor(color)
            legend.get_title().set_color(ev_cfg["text_color"])
            for text in legend.get_texts():
                text.set_color(ev_cfg["text_color"])

    def _finish(self, fig, ax, style: dict[str, Any]) -> Any:
        self._theme_axes(ax, style)
        title_cfg = {**self._default_style()["title"], **style.get("title", {})}
        fig.suptitle(self._incident_name(), **title_cfg)
        fig.tight_layout(rect=(0, 0, 1, 0.97))
        return fig

    # Text metrics family for label placement (Matplotlib's bundled default).
    _LABEL_FAMILY = "DejaVu Sans"

    def _place_row_labels(
        self, events: list[TimelineEvent], labels: list[str], x_pts, fontsize: float, marker_pts: float
    ) -> tuple[list[tuple[float, str]], float, float]:
        """Place a row's labels so none overlap, in points around the marker row.

        Uses the SVG engine's collision-aware placer with measured text: the
        former time-threshold staggering ignored label width, so long labels
        of nearby events overprinted each other.

        Returns:
            ([(dy offset points, va), ...], extent above, extent below).
        """
        from .svgengine import metrics
        from .svgengine.painters.timeline import _LabelPlacer

        placer = _LabelPlacer()
        for ev in events:
            x = x_pts(ev.timestamp)
            placer.block(x - marker_pts, -marker_pts, x + marker_pts, marker_pts)
        slots = []
        for ev, label in zip(events, labels, strict=True):
            lines = label.split("\n")
            w = max(metrics.measure_text(line, self._LABEL_FAMILY, fontsize) for line in lines)
            h = len(lines) * fontsize * 1.25
            top = placer.place(x_pts(ev.timestamp), w, h)
            # placer y grows downward; Matplotlib offset points grow upward
            slots.append((-(top + h), "bottom") if top < 0 else (-top, "top"))
        return slots, placer.up, placer.down

    def _x_points(self, axes_width_in: float):
        """Map a timestamp to an approximate x position in points on the axes."""
        start = min(e.timestamp for e in self.events)
        ends = [e.end_time for e in self.events] + [p.end for p in self.phases]
        span = max((max(ends) - start).total_seconds(), 1.0)
        width_pts = axes_width_in * 72.0
        margin = 0.05 * span  # Matplotlib's default x margin

        def x_pts(t) -> float:
            return ((t - start).total_seconds() + margin) / (span + 2 * margin) * width_pts

        return x_pts

    def _render_swimlane(self, plt, style: dict[str, Any], fig_cfg: dict[str, Any]) -> Any:
        import matplotlib.dates as mdates

        lanes = self.lanes or ["Events"]
        grouped = self.events_by_lane()
        ev_cfg = {**self._default_style()["event"], **style.get("event", {})}
        lane_cfg = {**self._default_style()["lane"], **style.get("lane", {})}

        x_pts = self._x_points(fig_cfg["width"] * 0.8)
        marker_pts = (ev_cfg["marker_size"] ** 0.5) / 2
        placements = {}
        pitch_pts = 0.0
        for lane in lanes:
            lane_events = grouped.get(lane, [])
            labels = [ev.title if not ev.technique else f"{ev.title}\n{ev.technique_label}" for ev in lane_events]
            slots, up, down = self._place_row_labels(lane_events, labels, x_pts, ev_cfg["fontsize"], marker_pts)
            placements[lane] = (labels, slots)
            pitch_pts = max(pitch_pts, up + down + 12)
        # Each lane is one y unit: make it tall enough for its label stack.
        lane_in = max(0.9, pitch_pts / 72.0)
        height = max(3.0, lane_in * len(lanes) + 2.0)
        fig, ax = plt.subplots(figsize=(fig_cfg["width"], height), dpi=fig_cfg["dpi"], facecolor=fig_cfg["facecolor"])
        y_of = {lane: i for i, lane in enumerate(reversed(lanes))}

        self._draw_phase_bands(ax, style)

        # Alternating lane background bands for readability.
        for y in y_of.values():
            ax.axhspan(
                y - 0.5, y + 0.5, color=lane_cfg["color"], alpha=lane_cfg["band_alpha"] if y % 2 else 0.0, zorder=0
            )

        for lane in lanes:
            y = y_of[lane]
            lane_events = grouped.get(lane, [])
            labels, slots = placements[lane]
            for ev, label, (dy, va) in zip(lane_events, labels, slots, strict=True):
                x = mdates.date2num(ev.timestamp)
                if ev.duration:
                    x_end = mdates.date2num(ev.end_time)
                    ax.plot(
                        [x, x_end], [y, y], color=ev.color, linewidth=6, alpha=0.55, solid_capstyle="round", zorder=2
                    )
                ax.scatter(
                    x, y, s=ev_cfg["marker_size"], c=ev.color, edgecolors=ev_cfg["edgecolor"], linewidths=0.8, zorder=3
                )
                ax.annotate(
                    label,
                    (x, y),
                    xytext=(0, dy),
                    textcoords="offset points",
                    ha="center",
                    va=va,
                    fontsize=ev_cfg["fontsize"],
                    color=ev_cfg["text_color"],
                    zorder=4,
                )

        ax.set_yticks(list(y_of.values()))
        ax.set_yticklabels(list(y_of.keys()), fontsize=lane_cfg["fontsize"], color=lane_cfg["color"])
        ax.set_ylim(-0.7, len(lanes) - 0.3)
        ax.set_xlabel("Time", fontsize=style.get("axis", {}).get("fontsize", 10))
        ax.grid(True, axis="x", linestyle="--", alpha=0.5, color=style.get("axis", {}).get("gridcolor", "#e2e8f0"))
        ax.set_axisbelow(True)
        self._apply_time_axis(ax, style)
        self._severity_legend(ax)
        return self._finish(fig, ax, style)

    def _render_gantt(self, plt, style: dict[str, Any], fig_cfg: dict[str, Any]) -> Any:
        import matplotlib.dates as mdates

        ev_cfg = {**self._default_style()["event"], **style.get("event", {})}
        n = len(self.events)
        height = max(3.0, 0.5 * n + 2.0)
        fig, ax = plt.subplots(figsize=(fig_cfg["width"], height), dpi=fig_cfg["dpi"], facecolor=fig_cfg["facecolor"])

        self._draw_phase_bands(ax, style)

        min_bar = (self.time_span() or timedelta(minutes=10)) / max(n, 1) * 0.15
        for row, ev in enumerate(reversed(self.events)):
            x = mdates.date2num(ev.timestamp)
            width = mdates.date2num(ev.end_time + (min_bar if not ev.duration else timedelta())) - x
            ax.barh(
                row, width, left=x, height=0.6, color=ev.color, edgecolor=ev_cfg["edgecolor"], linewidth=0.6, zorder=3
            )
            tag = f"  {ev.title}" + (f" [{ev.technique_label}]" if ev.technique else "")
            # After the bar: inside it, dark text sat on dark severity fills.
            ax.text(
                x + width,
                row,
                tag,
                va="center",
                ha="left",
                fontsize=ev_cfg["fontsize"],
                color=ev_cfg["text_color"],
                zorder=4,
            )

        ax.set_yticks(range(n))
        ax.set_yticklabels([ev.id for ev in reversed(self.events)], fontsize=8)
        ax.set_ylim(-0.7, n - 0.3)
        ax.set_xlabel("Time", fontsize=style.get("axis", {}).get("fontsize", 10))
        ax.grid(True, axis="x", linestyle="--", alpha=0.5, color=style.get("axis", {}).get("gridcolor", "#e2e8f0"))
        ax.set_axisbelow(True)
        self._apply_time_axis(ax, style)
        self._severity_legend(ax)
        return self._finish(fig, ax, style)

    def _render_vertical(self, plt, style: dict[str, Any], fig_cfg: dict[str, Any]) -> Any:
        ev_cfg = {**self._default_style()["event"], **style.get("event", {})}
        phase_cfg = {**self._default_style()["phase"], **style.get("phase", {})}
        n = len(self.events)
        height = max(4.0, 0.6 * n + 2.0)
        fig, ax = plt.subplots(
            figsize=(max(8.0, fig_cfg["width"] * 0.6), height), dpi=fig_cfg["dpi"], facecolor=fig_cfg["facecolor"]
        )

        # Rows instead of raw time: events minutes apart had overlapping
        # markers. Time maps to n rows with a minimum gap between events;
        # phase bounds map piecewise-linearly between the adjusted rows (as
        # in the SVG engine), and each event's time labels the axis.
        stamps = [ev.timestamp for ev in self.events] + [p.start for p in self.phases] + [p.end for p in self.phases]
        t_min = min(stamps)
        total = max((max(stamps) - t_min).total_seconds(), 1.0)

        def y_raw(t) -> float:
            return (t - t_min).total_seconds() / total * max(n, 1)

        ys: list[float] = []
        for ev in self.events:
            raw = y_raw(ev.timestamp)
            ys.append(max(raw, ys[-1] + 0.8) if ys else raw)
        knots = sorted(zip((y_raw(ev.timestamp) for ev in self.events), ys, strict=False))

        def y_of(t) -> float:
            raw = y_raw(t)
            if not knots or raw <= knots[0][0]:
                return raw + (knots[0][1] - knots[0][0] if knots else 0.0)
            for (r0, a0), (r1, a1) in pairwise(knots):
                if raw <= r1:
                    return a0 + (a1 - a0) * ((raw - r0) / (r1 - r0) if r1 > r0 else 1.0)
            return raw + knots[-1][1] - knots[-1][0]

        for ph in self.phases:
            lo, hi = y_of(ph.start), y_of(ph.end)
            ax.axhspan(lo, hi, color=ph.color, alpha=phase_cfg["alpha"], zorder=0)
            # Phase name in the left gutter at the top of its band (it was
            # missing in vertical mode)
            ax.text(
                0.005,
                lo,
                f" {ph.name}",
                transform=ax.get_yaxis_transform(),
                ha="left",
                va="top",
                fontsize=phase_cfg["fontsize"],
                color=ph.color,
                fontweight="bold",
                clip_on=True,
                zorder=2,
            )

        ax.plot([0.5] * n, ys, color="#cbd5e1", linewidth=2, zorder=1)
        for i, ev in enumerate(self.events):
            y = ys[i]
            ax.scatter(
                0.5, y, s=ev_cfg["marker_size"], c=ev.color, edgecolors=ev_cfg["edgecolor"], linewidths=0.8, zorder=3
            )
            side = 1 if i % 2 == 0 else -1
            label = ev.title if not ev.technique else f"{ev.title} [{ev.technique_label}]"
            ax.annotate(
                label,
                (0.5, y),
                xytext=(side * 40, 0),
                textcoords="offset points",
                ha="left" if side > 0 else "right",
                va="center",
                fontsize=ev_cfg["fontsize"],
                color=ev_cfg["text_color"],
                zorder=4,
            )

        lo_all = min([*ys, *(y_of(p.start) for p in self.phases)], default=0.0)
        hi_all = max([*ys, *(y_of(p.end) for p in self.phases)], default=1.0)
        ax.set_ylim(hi_all + 0.4, lo_all - 0.4)  # inverted: earliest on top
        ax.set_xlim(-0.2, 1.2)
        ax.set_xticks([])
        ax.set_yticks(ys)
        ax.set_yticklabels([self.time_label(ev.timestamp, self._time_format()) for ev in self.events])
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.spines["bottom"].set_visible(False)
        self._severity_legend(ax)
        return self._finish(fig, ax, style)

    def _render_compact(self, plt, style: dict[str, Any], fig_cfg: dict[str, Any]) -> Any:
        import matplotlib.dates as mdates

        ev_cfg = {**self._default_style()["event"], **style.get("event", {})}
        x_pts = self._x_points(fig_cfg["width"] * 0.9)
        marker_pts = (ev_cfg["marker_size"] ** 0.5) / 2
        labels = [ev.title for ev in self.events]
        slots, up, down = self._place_row_labels(self.events, labels, x_pts, ev_cfg["fontsize"], marker_pts)
        # The marker row is centered (ylim -1..1): each half holds one stack,
        # plus the phase-name band along the top edge.
        phase_band = 18.0 if self.phases else 0.0
        height = max(2.6, 2 * (max(up, down) + 14 + phase_band) / 72.0 + 1.2)
        fig, ax = plt.subplots(figsize=(fig_cfg["width"], height), dpi=fig_cfg["dpi"], facecolor=fig_cfg["facecolor"])

        self._draw_phase_bands(ax, style)
        xs = [mdates.date2num(ev.timestamp) for ev in self.events]
        ax.plot([min(xs), max(xs)], [0, 0], color="#cbd5e1", linewidth=2, zorder=1)
        for i, ev in enumerate(self.events):
            ax.scatter(
                xs[i], 0, s=ev_cfg["marker_size"], c=ev.color, edgecolors=ev_cfg["edgecolor"], linewidths=0.8, zorder=3
            )
            dy, va = slots[i]
            ax.annotate(
                labels[i],
                (xs[i], 0),
                xytext=(0, dy),
                textcoords="offset points",
                ha="center",
                va=va,
                fontsize=ev_cfg["fontsize"],
                color=ev_cfg["text_color"],
                rotation=0,
                zorder=4,
            )

        ax.set_ylim(-1, 1)
        ax.set_yticks([])
        ax.set_xlabel("Time", fontsize=style.get("axis", {}).get("fontsize", 10))
        ax.spines["top"].set_visible(False)
        ax.spines["left"].set_visible(False)
        ax.spines["right"].set_visible(False)
        self._apply_time_axis(ax, style)
        return self._finish(fig, ax, style)

    @utils.matplotlib_locked
    def _draw_impl(self, outputfile: str) -> None:
        if self._fig is None:
            raise TimelineError("Timeline not rendered; call render() first")
        output_path = f"{outputfile}.{self.format}"
        try:
            with _quiet_numpy_timedelta():
                self._fig.savefig(
                    output_path,
                    format=self.format,
                    dpi=self.style.get("figure", {}).get("dpi", 150),
                    bbox_inches="tight",
                )
        except Exception as e:  # pragma: no cover - matplotlib IO failure
            raise TimelineError(f"Failed to write timeline: {e}") from e
        finally:
            import matplotlib.pyplot as plt

            plt.close(self._fig)

    def _model_extras(self) -> list[tuple[Any, dict, frozenset]]:
        known = frozenset(
            {"timestamp", "severity", "lane", "technique", "duration", "source", "technique_inferred",
             "technique_confidence", "confidence", "attrs"}
        )  # fmt: skip
        return [(i, e, known) for i, e in utils.section_items(self.inputdata.get("events", []))]

    def _node_ids(self) -> list[tuple[Any, str]]:
        return [(ev.id, "event") for ev in self.events]

    def _enrich_model(self, model: Any) -> None:
        for ev in self.events:
            node = model.node(ev.id)
            if node is None:
                continue
            node.set_description(ev.description)
            node.add_field("Time", ev.timestamp.isoformat())
            if self.shows_offsets:
                unit = self.offset_unit()
                node.add_field("Offset", format_offset(self.offset_seconds(ev.timestamp), unit, self.offset_decimals()))
            node.add_field("Lane", ev.lane)
            model.set_facet(node, "lane", ev.lane)
            node.add_field("Duration", _humanize(ev.duration) if ev.duration else None)
            node.add_field("Technique", ev.technique_label)
            node.add_field("Source", ev.source)
            node.add_list("Indicators", ev.indicators)
            # The response phase band the event falls in, when one is drawn
            phase = next((ph for ph in self.phases if ph.start <= ev.timestamp <= ph.end), None)
            if phase is not None:
                model.assign(node, phase.name)
        for ph in self.phases:
            group = model.group(ph.name)
            if group is not None:
                group.set_description(ph.description)
                group.add_field("Start", ph.start.isoformat())
                group.add_field("End", ph.end.isoformat())
        # Response metrics (as in response_metrics()) in minutes from the first event
        if self.events:
            start = self.events[0].timestamp
            metrics = {
                name: round((end - start).total_seconds() / 60, 1)
                for name, keys in (
                    ("time_to_detect_min", _DETECTION_KEYS),
                    ("time_to_contain_min", _CONTAINMENT_KEYS),
                    ("time_to_resolve_min", _RESOLUTION_KEYS),
                )
                if (end := self._phase_time(keys)) is not None
            }
            if metrics:
                model.views["metrics"] = metrics

    def _validate_impl(self) -> list[str]:
        errors = list(self.warnings)
        if not self.events:
            errors.append("No events defined in timeline")
        for ph in self.phases:
            if ph.end < ph.start:
                errors.append(f"Phase '{ph.name}': end is before start")
        return errors

    def _get_stats_impl(self) -> dict[str, Any]:
        grouped = self.events_by_lane()
        span = self.time_span()
        return {
            "name": self._incident_name(),
            "total_events": len(self.events),
            "total_phases": len(self.phases),
            "lanes": list(self.lanes),
            "severity_distribution": self.severity_distribution(),
            "events_per_lane": {lane: len(grouped.get(lane, [])) for lane in self.lanes},
            "start_time": self.events[0].timestamp.isoformat() if self.events else "",
            "end_time": self.events[-1].end_time.isoformat() if self.events else "",
            "time_span": _humanize(span) if span else "",
            "tagged_events": sum(1 for e in self.events if e.technique),
            "inferred_tags": sum(1 for e in self.events if e.technique_inferred),
            "response_metrics": self.response_metrics(),
            "warnings": list(self.warnings),
        }

    def _get_metadata_root_key(self) -> str:
        return "incident"

    # Convenience wrapper mirroring the other modules' Build* entry points.
    def BuildTimeline(self) -> "IncidentTimeline":
        """Load, render, and draw in one call."""
        self.build()
        return self
