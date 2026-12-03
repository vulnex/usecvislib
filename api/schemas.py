#
# VULNEX -Universal Security Visualization Library-
#
# File: schemas.py
# Author: Simon Roses Femerling
# Created: 2025-01-01
# Last Modified: 2025-12-27
# Version: 0.3.1
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Pydantic schemas for API request/response models."""

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

# =============================================================================
# Security Constants for Dict Size Limits
# =============================================================================

# Maximum entries in Dict fields to prevent DoS attacks
MAX_SCHEMA_ENTRIES = 100  # Max node/edge types in schema
MAX_STYLE_ENTRIES = 50  # Max style properties
MAX_STATS_ENTRIES = 200  # Max entries in stats dicts


class OutputFormat(str, Enum):
    """Supported output formats."""

    PNG = "png"
    PDF = "pdf"
    SVG = "svg"
    HTML = "html"  # interactive page of an SVG-engine picture (render_engine=svg only)


class DetailLevel(str, Enum):
    """How much of the data behind a picture the interactive model carries."""

    FULL = "full"
    MINIMAL = "minimal"  # labels, kinds, severity and structure only


class InteractiveModelPayload(BaseModel):
    """The interactive model of a picture (schema: usecvislib/models/interactive_model.schema.json)."""

    model_config = ConfigDict(extra="allow")

    version: int = Field(..., description="Model format version")
    module: str = Field(..., description="SVG engine module slug (the SVG's data-usv-module)")
    title: str
    metadata: Optional[dict[str, str]] = Field(None, description="Template header (details=full only)")
    nodes: dict[str, dict[str, Any]] = Field(..., description="Drawn nodes keyed by their data-node-id")
    edges: list[dict[str, Any]] = Field(..., description="Drawn edges with id, from, to, kind")
    groups: dict[str, dict[str, Any]] = Field(..., description="Drawn groups keyed by their data-group-id")
    facets: dict[str, list[str]] = Field(..., description="Filter dimensions and their values")
    views: dict[str, Any] = Field(..., description="Module overlay data (ids, numbers, short enums)")


class InteractiveResponse(BaseModel):
    """An SVG-engine picture and its interactive model, from one render."""

    svg: str = Field(..., description="The picture (SVG text, same as /visualize with format=svg, render_engine=svg)")
    model: InteractiveModelPayload


class InteractiveDriftResponse(BaseModel):
    """A drift picture (SVG engine) with its interactive model and the change summary."""

    svg: str
    model: InteractiveModelPayload
    summary: dict[str, int] = Field(..., description="added / removed / modified / total")
    inversions: Optional[dict[str, Any]] = Field(None, description="Privilege gradients: new / fixed / changed")


class EngagementPicture(BaseModel):
    """One picture of an engagement: its SVG and interactive model."""

    id: str
    module: str
    title: str
    svg: str
    model: InteractiveModelPayload


class InteractiveEngagementResponse(BaseModel):
    """An engagement's pictures and what they share [IV7.10]."""

    name: str
    description: str = ""
    pictures: list[EngagementPicture]
    links: list[dict[str, Any]] = Field(
        default_factory=list,
        description="Shared identifiers and labels: [{key, kind (cve, cwe, attack, atlas, label), value, refs: [{picture, type, id}]}]",
    )


class RenderEngine(str, Enum):
    """Available rendering engines.

    Named render_engine (not "engine") to avoid colliding with
    ThreatModelRequest.engine, which selects usecvislib vs pytm.
    """

    GRAPHVIZ = "graphviz"
    SVG = "svg"


class AttackTreeStyle(str, Enum):
    """Available attack tree styles."""

    DEFAULT = "at_default"
    WHITE_BLACK = "at_white_black"
    BLACK_WHITE = "at_black_white"
    CORPORATE = "at_corporate"
    NEON = "at_neon"
    PASTEL = "at_pastel"
    FOREST = "at_forest"
    FIRE = "at_fire"
    BLUEPRINT = "at_blueprint"
    SUNSET = "at_sunset"
    HACKER = "at_hacker"
    MINIMAL = "at_minimal"
    PLAIN = "at_plain"
    NORDIC = "at_nordic"
    AMETHYST = "at_amethyst"
    STEEL = "at_steel"
    GLACIER = "at_glacier"
    TERRA = "at_terra"
    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_NEON = "sv_neon"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class ThreatModelStyle(str, Enum):
    """Available threat modeling styles."""

    DEFAULT = "tm_default"
    STRIDE = "tm_stride"
    DARK = "tm_dark"
    CORPORATE = "tm_corporate"
    NEON = "tm_neon"
    MINIMAL = "tm_minimal"
    OCEAN = "tm_ocean"
    SUNSET = "tm_sunset"
    FOREST = "tm_forest"
    BLUEPRINT = "tm_blueprint"
    HACKER = "tm_hacker"
    PLAIN = "tm_plain"
    DOC_LIGHT = "tm_doc_light"
    DOC_CLEAN = "tm_doc_clean"

    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_SECURITY = "sv_security"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class ThreatModelEngine(str, Enum):
    """Available threat modeling engines."""

    USECVISLIB = "usecvislib"
    PYTM = "pytm"


class BinVisStyle(str, Enum):
    """Available binary visualization styles."""

    DEFAULT = "bv_default"
    DARK = "bv_dark"
    SECURITY = "bv_security"
    OCEAN = "bv_ocean"
    FOREST = "bv_forest"
    SUNSET = "bv_sunset"
    CYBER = "bv_cyber"
    MINIMAL = "bv_minimal"
    CORPORATE = "bv_corporate"
    FIRE = "bv_fire"
    PURPLE = "bv_purple"
    RAINBOW = "bv_rainbow"


class BinVisType(str, Enum):
    """Binary visualization types."""

    ALL = "all"
    ENTROPY = "entropy"
    DISTRIBUTION = "distribution"
    WINDROSE = "windrose"
    HEATMAP = "heatmap"
    DIGRAPH = "digraph"


# =============================================================================
# Binary Visualization Configuration Schemas
# =============================================================================


class EntropyThreshold(BaseModel):
    """Entropy threshold line configuration."""

    value: float = Field(default=7.5, description="Threshold value (0-8)", ge=0, le=8)
    color: str = Field(default="r", description="Line color (matplotlib color)")
    style: str = Field(default="--", description="Line style (--, -, :, -.)")
    alpha: float = Field(default=0.5, description="Line transparency (0-1)", ge=0, le=1)
    label: str = Field(default="", description="Legend label for threshold")


class EntropyConfig(BaseModel):
    """Configuration for entropy analysis visualization."""

    window_size: int = Field(default=256, description="Sliding window size in bytes", gt=0)
    step: int = Field(default=64, description="Step size for sliding window", gt=0)
    dpi: int = Field(default=150, description="Output image DPI", gt=0)
    show_thresholds: bool = Field(default=True, description="Show threshold lines")
    thresholds: list[EntropyThreshold] = Field(
        default=[
            EntropyThreshold(value=7.5, color="r", style="--", alpha=0.5, label="High entropy (compressed/encrypted)"),
            EntropyThreshold(value=4.0, color="g", style="--", alpha=0.5, label="Medium entropy (code)"),
            EntropyThreshold(value=1.0, color="b", style="--", alpha=0.5, label="Low entropy (sparse data)"),
        ],
        description="Threshold lines to display",
        max_length=20,  # SECURITY: Limit to prevent DoS
    )
    fill_alpha: float = Field(default=0.3, description="Fill area transparency (0-1)", ge=0, le=1)
    show_grid: bool = Field(default=True, description="Show grid lines")
    grid_alpha: float = Field(default=0.3, description="Grid transparency (0-1)", ge=0, le=1)

    model_config = ConfigDict(
        json_schema_extra={"example": {"window_size": 256, "step": 64, "show_thresholds": True, "fill_alpha": 0.3}}
    )


class DistributionRegion(BaseModel):
    """Byte distribution region highlight configuration."""

    start: int = Field(default=0, description="Start byte value (0-255)", ge=0, le=255)
    end: int = Field(default=31, description="End byte value (0-255)", ge=0, le=255)
    color: str = Field(default="red", description="Region highlight color")
    alpha: float = Field(default=0.1, description="Region transparency (0-1)", ge=0, le=1)
    label: str = Field(default="", description="Legend label for region")


class ByteDistributionConfig(BaseModel):
    """Configuration for byte distribution visualization."""

    bar_width: float = Field(default=1.0, description="Width of histogram bars", gt=0)
    bar_alpha: float = Field(default=0.7, description="Bar transparency (0-1)", ge=0, le=1)
    dpi: int = Field(default=150, description="Output image DPI", gt=0)
    show_regions: bool = Field(default=True, description="Show region highlights")
    regions: list[DistributionRegion] = Field(
        default=[
            DistributionRegion(start=0, end=31, color="red", alpha=0.1, label="Control chars"),
            DistributionRegion(start=32, end=126, color="green", alpha=0.1, label="Printable ASCII"),
            DistributionRegion(start=127, end=255, color="blue", alpha=0.1, label="Extended"),
        ],
        description="Regions to highlight",
        max_length=50,  # SECURITY: Limit to prevent DoS
    )

    model_config = ConfigDict(json_schema_extra={"example": {"bar_width": 1.0, "bar_alpha": 0.7, "show_regions": True}})


class WindRoseConfig(BaseModel):
    """Configuration for wind rose visualization."""

    bar_alpha: float = Field(default=0.7, description="Bar transparency (0-1)", ge=0, le=1)
    dpi: int = Field(default=150, description="Output image DPI", gt=0)
    rticks: list[float] = Field(
        default=[0.25, 0.5, 0.75, 1.0],
        description="Radial tick positions",
        max_length=20,  # SECURITY: Limit to prevent DoS
    )
    rlabel_position: float = Field(default=22.5, description="Radial label position in degrees")

    model_config = ConfigDict(json_schema_extra={"example": {"bar_alpha": 0.7, "rticks": [0.25, 0.5, 0.75, 1.0]}})


class HeatmapConfig(BaseModel):
    """Configuration for heatmap visualization."""

    block_size: int = Field(default=256, description="Width of heatmap in bytes", gt=0)
    dpi: int = Field(default=150, description="Output image DPI", gt=0)
    interpolation: str = Field(default="nearest", description="Interpolation method (nearest, bilinear, bicubic)")
    aspect: str = Field(default="auto", description="Aspect ratio (auto, equal)")
    show_colorbar: bool = Field(default=True, description="Show colorbar")
    colorbar_label: str = Field(default="Byte Value", description="Colorbar label text")

    model_config = ConfigDict(
        json_schema_extra={"example": {"block_size": 256, "interpolation": "nearest", "show_colorbar": True}}
    )


class DigraphConfig(BaseModel):
    """Configuration for the byte-pair (digraph) visualization."""

    dpi: int = Field(default=150, description="Output image DPI", gt=0)
    show_ascii_guides: bool = Field(default=True, description="Mark the printable ASCII range (0x20-0x7E)")
    show_colorbar: bool = Field(default=True, description="Show colorbar")

    model_config = ConfigDict(json_schema_extra={"example": {"show_ascii_guides": True}})


class BinVisConfig(BaseModel):
    """Complete binary visualization configuration.

    Only the fields a client sends are applied; the others keep the library's
    defaults.
    """

    entropy_analysis: Optional[EntropyConfig] = Field(default=None, description="Entropy analysis settings")
    byte_distribution: Optional[ByteDistributionConfig] = Field(default=None, description="Byte distribution settings")
    wind_rose: Optional[WindRoseConfig] = Field(default=None, description="Wind rose settings")
    heatmap: Optional[HeatmapConfig] = Field(default=None, description="Heatmap settings")
    digraph: Optional[DigraphConfig] = Field(default=None, description="Byte-pair digraph settings")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "entropy_analysis": {"window_size": 512, "step": 128, "show_thresholds": True},
                "heatmap": {"block_size": 512, "show_colorbar": True},
            }
        }
    )


class AttackGraphStyle(str, Enum):
    """Available attack graph styles."""

    DEFAULT = "ag_default"
    DARK = "ag_dark"
    SECURITY = "ag_security"
    NETWORK = "ag_network"
    MINIMAL = "ag_minimal"
    NEON = "ag_neon"
    CORPORATE = "ag_corporate"
    HACKER = "ag_hacker"
    BLUEPRINT = "ag_blueprint"
    PLAIN = "ag_plain"
    NORDIC = "ag_nordic"
    AMETHYST = "ag_amethyst"
    STEEL = "ag_steel"
    GLACIER = "ag_glacier"
    TERRA = "ag_terra"
    DOC_LIGHT = "ag_doc_light"

    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_SECURITY = "sv_security"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class PrivilegeGradientStyle(str, Enum):
    """Available privilege gradient graph styles."""

    DEFAULT = "pg_default"
    DARK = "pg_dark"
    SECURITY = "pg_security"
    NEON = "pg_neon"
    CORPORATE = "pg_corporate"

    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_SECURITY = "sv_security"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class ComponentDiagramStyle(str, Enum):
    """Available component diagram styles."""

    DEFAULT = "cd_default"
    BLUEPRINT = "cd_blueprint"
    MINIMAL = "cd_minimal"
    DARK = "cd_dark"

    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_SECURITY = "sv_security"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class DependencyGraphStyle(str, Enum):
    """Available dependency graph styles."""

    DEFAULT = "dg_default"
    DARK = "dg_dark"
    MINIMAL = "dg_minimal"
    COUPLING = "dg_coupling"

    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_SECURITY = "sv_security"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class KillChainStyle(str, Enum):
    """Available kill chain styles (Graphviz kc_* and SVG-engine sv_*)."""

    DEFAULT = "kc_default"
    LIGHT = "kc_light"
    COVERAGE = "kc_coverage"
    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_NEON = "sv_neon"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class VisualizationMode(str, Enum):
    """Visualization modes."""

    ATTACK_TREE = "attack_tree"
    ATTACK_GRAPH = "attack_graph"
    THREAT_MODEL = "threat_model"
    CUSTOM_DIAGRAM = "custom_diagram"
    BINARY = "binary"
    MERMAID = "mermaid"
    CLOUD = "cloud"
    PRIVILEGE_GRADIENT = "privilege_gradient"
    COMPONENT_DIAGRAM = "component_diagram"
    DEPENDENCY_GRAPH = "dependency_graph"
    KILL_CHAIN = "kill_chain"
    INCIDENT_TIMELINE = "incident_timeline"
    VULN_TREE = "vuln_tree"
    MAESTRO = "maestro"
    MATRIX = "matrix"
    CONTROL_FLOW = "control_flow"


class ConfigFormat(str, Enum):
    """Supported configuration file formats for conversion."""

    TOML = "toml"
    JSON = "json"
    YAML = "yaml"
    MERMAID = "mermaid"


class AttackTreeRequest(BaseModel):
    """Request model for attack tree visualization."""

    format: OutputFormat = Field(default=OutputFormat.PNG, description="Output image format")
    style: AttackTreeStyle = Field(default=AttackTreeStyle.DEFAULT, description="Style preset")

    model_config = ConfigDict(json_schema_extra={"example": {"format": "png", "style": "at_default"}})


class ThreatModelRequest(BaseModel):
    """Request model for threat model visualization."""

    format: OutputFormat = Field(default=OutputFormat.PNG, description="Output image format")
    style: ThreatModelStyle = Field(default=ThreatModelStyle.DEFAULT, description="Style preset")
    engine: ThreatModelEngine = Field(default=ThreatModelEngine.USECVISLIB, description="Threat modeling engine")
    generate_report: bool = Field(default=False, description="Generate STRIDE report")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"format": "png", "style": "tm_default", "engine": "usecvislib", "generate_report": False}
        }
    )


class BinaryVisRequest(BaseModel):
    """Request model for binary visualization."""

    format: OutputFormat = Field(default=OutputFormat.PNG, description="Output image format")
    style: BinVisStyle = Field(default=BinVisStyle.DEFAULT, description="Style preset")
    visualization_type: BinVisType = Field(default=BinVisType.ENTROPY, description="Type of visualization")
    config: Optional[BinVisConfig] = Field(default=None, description="Optional visualization configuration parameters")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "format": "png",
                "style": "bv_default",
                "visualization_type": "entropy",
                "config": {"entropy_analysis": {"window_size": 512, "step": 128}},
            }
        }
    )


class CVSSSeverity(str, Enum):
    """CVSS severity levels based on score ranges."""

    CRITICAL = "Critical"  # 9.0 - 10.0
    HIGH = "High"  # 7.0 - 8.9
    MEDIUM = "Medium"  # 4.0 - 6.9
    LOW = "Low"  # 0.1 - 3.9
    NONE = "None"  # 0.0


class VulnerabilityInput(BaseModel):
    """Vulnerability input model with CVSS validation."""

    id: str = Field(description="Unique vulnerability identifier", max_length=256)
    label: str = Field(description="Display label for the vulnerability", max_length=512)
    description: Optional[str] = Field(default=None, description="Detailed description", max_length=4096)
    cvss: Optional[float] = Field(default=None, description="CVSS score (0.0-10.0)", ge=0.0, le=10.0)
    affected_host: Optional[str] = Field(default=None, description="Host ID this vulnerability affects", max_length=256)
    cwe: Optional[str] = Field(default=None, description="CWE identifier (e.g., CWE-79)", max_length=32)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "vuln_sql_injection",
                "label": "SQL Injection",
                "description": "SQL injection vulnerability in login form",
                "cvss": 8.5,
                "affected_host": "webserver",
                "cwe": "CWE-89",
            }
        }
    )


class AttackGraphRequest(BaseModel):
    """Request model for attack graph visualization."""

    format: OutputFormat = Field(default=OutputFormat.PNG, description="Output image format")
    style: AttackGraphStyle = Field(default=AttackGraphStyle.DEFAULT, description="Style preset")

    model_config = ConfigDict(json_schema_extra={"example": {"format": "png", "style": "ag_default"}})


class TemplateMetadata(BaseModel):
    """Template metadata information."""

    name: str = Field(default="", description="Template name", max_length=256)
    description: str = Field(default="", description="Template description", max_length=2048)
    engineversion: str = Field(default="", description="USecVisLib engine version compatibility", max_length=32)
    version: str = Field(default="", description="Template file version", max_length=32)
    type: str = Field(default="", description="Template type (Attack Tree, Attack Graph, Threat Model)", max_length=64)
    date: str = Field(default="", description="Template creation date", max_length=32)
    last_modified: str = Field(default="", description="Last modification date", max_length=32)
    author: str = Field(default="", description="Author name", max_length=256)
    email: str = Field(default="", description="Author email", max_length=320)
    url: str = Field(default="", description="Author URL", max_length=2048)


class TreeStats(BaseModel):
    """Attack tree statistics response."""

    name: str
    root: str
    total_nodes: int
    total_edges: int
    leaf_nodes: int
    internal_nodes: int
    # CVSS statistics
    nodes_with_cvss: int = Field(default=0, description="Number of nodes with CVSS scores")
    average_cvss: float = Field(default=0.0, description="Average CVSS score across nodes")
    max_cvss: float = Field(default=0.0, description="Maximum CVSS score in tree")
    critical_nodes: int = Field(default=0, description="Number of critical severity nodes (CVSS >= 9.0)")
    high_risk_nodes: int = Field(default=0, description="Number of high risk nodes (CVSS >= 7.0)")
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class KillChainStats(BaseModel):
    """Kill chain / MITRE ATT&CK statistics response."""

    name: str
    framework: str
    total_techniques: int
    total_incidents: int
    detected_techniques: int
    mitigated_techniques: int
    inferred_techniques: int = Field(default=0, description="Techniques marked inferred (hypotheses)")
    detection_coverage: float = Field(description="Fraction of techniques with detection (0.0-1.0)")
    mitigation_coverage: float = Field(description="Fraction of techniques with mitigation (0.0-1.0)")
    active_phases: list[str] = Field(default_factory=list)
    techniques_per_phase: dict[str, int] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class TimelineStyle(str, Enum):
    """Available incident timeline styles (Matplotlib tl_* and SVG-engine sv_*)."""

    DEFAULT = "tl_default"
    LIGHT = "tl_light"
    DARK = "tl_dark"
    PRINT = "tl_print"
    MINIMAL = "tl_minimal"
    CORPORATE = "tl_corporate"
    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_PRINT = "sv_print"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class TimelineMode(str, Enum):
    """Incident timeline render modes."""

    SWIMLANE = "swimlane"
    GANTT = "gantt"
    VERTICAL = "vertical"
    COMPACT = "compact"


class TimelineAxis(str, Enum):
    """Incident timeline time axis: clock time, offsets from the first event, or one slot per event."""

    TIME = "time"
    RELATIVE = "relative"
    ORDINAL = "ordinal"


class TimelineTimeFormat(str, Enum):
    """Incident timeline time labels (a strftime pattern is set in the file instead)."""

    CLOCK = "clock"
    RELATIVE = "relative"
    NONE = "none"


class TimelineResponseMetrics(BaseModel):
    """Response-time deltas derived from IR phase boundaries."""

    time_to_detect: Optional[str] = Field(default=None, description="Incident start -> end of Detection phase")
    time_to_contain: Optional[str] = Field(default=None, description="Incident start -> end of Containment phase")
    time_to_resolve: Optional[str] = Field(default=None, description="Incident start -> end of Recovery phase")


class TimelineStats(BaseModel):
    """Incident timeline statistics response."""

    name: str
    total_events: int
    total_phases: int
    lanes: list[str] = Field(default_factory=list)
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    events_per_lane: dict[str, int] = Field(default_factory=dict)
    start_time: str = ""
    end_time: str = ""
    time_span: str = ""
    tagged_events: int = Field(default=0, description="Events carrying an ATT&CK technique tag")
    inferred_tags: int = Field(default=0, description="Technique tags marked inferred (hypotheses)")
    response_metrics: TimelineResponseMetrics = Field(default_factory=TimelineResponseMetrics)
    warnings: list[str] = Field(default_factory=list)
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class TrendStyle(str, Enum):
    """Available trend chart styles (Matplotlib tr_*)."""

    DEFAULT = "tr_default"
    LIGHT = "tr_light"
    DARK = "tr_dark"
    PRINT = "tr_print"
    MINIMAL = "tr_minimal"
    CORPORATE = "tr_corporate"


class TrendFormat(str, Enum):
    """Trend chart output formats."""

    PNG = "png"
    SVG = "svg"
    PDF = "pdf"


class TrendSeriesStats(BaseModel):
    """One series of a trend chart."""

    unit: str = ""
    panel: str = ""
    points: int = 0
    first: Optional[float] = None
    last: Optional[float] = None
    min: Optional[float] = None
    max: Optional[float] = None
    change: Optional[float] = Field(default=None, description="last - first")


class TrendStats(BaseModel):
    """Trend chart statistics response."""

    name: str
    total_series: int
    total_panels: int
    total_points: int
    start_time: str = ""
    end_time: str = ""
    series: dict[str, TrendSeriesStats] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class VulnTreeStyle(str, Enum):
    """Available vulnerability dependency tree styles (Graphviz vt_* and SVG-engine sv_*)."""

    DEFAULT = "vt_default"
    DARK = "vt_dark"
    SECURITY = "vt_security"
    CORPORATE = "vt_corporate"
    MINIMAL = "vt_minimal"
    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_SECURITY = "sv_security"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class VulnTreeMode(str, Enum):
    """Vulnerability dependency tree render modes."""

    TREE = "tree"
    VULNERABLE_ONLY = "vulnerable_only"
    CRITICAL_PATH = "critical_path"


class VulnTreeStats(BaseModel):
    """Vulnerability dependency tree statistics response."""

    name: str
    total_dependencies: int
    direct_dependencies: int
    transitive_dependencies: int
    vulnerable_dependencies: int
    total_vulnerabilities: int
    exploited_vulnerabilities: int
    severity_distribution: dict[str, int] = Field(default_factory=dict)
    max_cvss: float = Field(default=0.0, description="Highest CVSS score across all CVEs")
    root_packages: list[str] = Field(default_factory=list)
    impacted_roots: list[str] = Field(default_factory=list, description="Roots exposed to a transitive CVE")
    remediation_available: int = Field(default=0, description="CVEs with a known fixed version")
    warnings: list[str] = Field(default_factory=list)
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class ControlFlowStyle(str, Enum):
    """Available control flow graph styles (Graphviz cf_* and SVG-engine sv_*)."""

    DEFAULT = "cf_default"
    DARK = "cf_dark"
    PRINT = "cf_print"
    MINIMAL = "cf_minimal"
    IDA = "cf_ida"
    # SVG engine presets (require render_engine=svg)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_PRINT = "sv_print"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class ControlFlowView(str, Enum):
    """Control flow graph views."""

    FUNCTION = "function"
    CALLGRAPH = "callgraph"


class ControlFlowCode(str, Enum):
    """Instructions drawn in a block: auto (by the number of blocks), full, short (first/last), none."""

    AUTO = "auto"
    FULL = "full"
    SHORT = "short"
    NONE = "none"


class ControlFlowGroupBy(str, Enum):
    """Call graph grouping of the functions."""

    LIBRARY = "library"
    SECTION = "section"
    PREFIX = "prefix"


class ControlFlowStats(BaseModel):
    """Control flow graph statistics response."""

    name: str
    binary: str = ""
    arch: str = ""
    entry: Optional[str] = None
    total_functions: int
    internal_functions: int
    external_functions: int
    total_blocks: int
    total_edges: int
    total_instructions: int
    max_complexity: int = 0
    functions: dict[str, dict[str, Any]] = Field(
        default_factory=dict, description="Per function: blocks, edges, complexity, loops, sinks, sources, ..."
    )
    loops: list[dict[str, Any]] = Field(default_factory=list)
    sinks: list[dict[str, Any]] = Field(default_factory=list, description="Dangerous API calls (catalog matches)")
    sources: list[dict[str, Any]] = Field(default_factory=list, description="Input API calls")
    fortified: list[dict[str, Any]] = Field(default_factory=list, description="Fortified (_chk) calls not reported")
    call_graph: dict[str, Any] = Field(default_factory=dict)
    exposure: dict[str, list[str]] = Field(
        default_factory=dict, description="Functions reaching a source, a sink, or both through their callees"
    )
    paths: dict[str, Any] = Field(default_factory=dict)
    catalog_version: str = ""
    warnings: list[str] = Field(default_factory=list)
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class ControlFlowPaths(BaseModel):
    """Paths found by /control-flow/paths: block ids (function given) or function ids (call graph)."""

    paths: list[list[str]] = Field(default_factory=list)
    truncated: bool = Field(default=False, description="A bound (max_paths, max_length, timeout) was hit")
    kind: str = Field(description="What a path means: control-flow reachability, not data flow")
    source: str
    target: str
    avoid: list[str] = Field(default_factory=list)
    function: Optional[str] = Field(default=None, description="The function searched; absent for the call graph")


class ControlFlowImportTool(str, Enum):
    """Tools whose exports /control-flow/import reads (both parsed by the same importer)."""

    RADARE2 = "radare2"
    RIZIN = "rizin"


class ControlFlowImportFormat(str, Enum):
    """Config formats /control-flow/import writes."""

    JSON = "json"
    TOML = "toml"
    YAML = "yaml"


class ControlFlowImport(BaseModel):
    """/control-flow/import: the control flow config made from a tool's export."""

    content: str = Field(description="The config, ready for the control flow routes")
    format: str = Field(description="json, toml or yaml")
    filename: str = Field(description="Suggested filename for download")
    entry: Optional[str] = Field(default=None, description="The entry function")
    functions: int = Field(description="Functions with blocks")
    external: int = Field(description="Called functions without blocks (imports, or not exported)")


class MatrixStyle(str, Enum):
    """Matrix / scorecard styles (SVG engine only)."""

    DEFAULT = "sv_default"
    DARK = "sv_dark"
    PRINT = "sv_print"
    CORPORATE = "sv_corporate"
    MINIMAL = "sv_minimal"


class MatrixColumnCount(BaseModel):
    """A column and its count of cells in the worst state."""

    column: str
    count: int


class MatrixStats(BaseModel):
    """Matrix / scorecard statistics response."""

    name: str
    rows: int
    columns: int
    cells: int
    state_counts: dict[str, int] = Field(default_factory=dict, description="Cells per state (and 'empty')")
    per_column: dict[str, dict[str, int]] = Field(default_factory=dict)
    per_row: dict[str, dict[str, int]] = Field(default_factory=dict)
    worst_state: Optional[str] = Field(default=None, description="The state findings count")
    worst_cells: int = 0
    weakest_columns: list[MatrixColumnCount] = Field(
        default_factory=list, description="Columns by their count of worst-state cells"
    )
    warnings: list[str] = Field(default_factory=list)
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class SectionMapStyle(str, Enum):
    """Section map styles (SVG engine only)."""

    DEFAULT = "sv_default"
    DARK = "sv_dark"
    PRINT = "sv_print"
    CORPORATE = "sv_corporate"
    MINIMAL = "sv_minimal"


class SectionMapMaxEntropy(BaseModel):
    """The region with the highest entropy."""

    region: str
    entropy: float


class SectionMapStats(BaseModel):
    """Section map statistics response."""

    title: str
    verdict: str = ""
    regions: int
    sections: int
    segments: int
    per_band: dict[str, int] = Field(default_factory=dict, description="Regions per entropy band, in band order")
    small_sample: int = Field(default=0, description="Regions measured on a small sample")
    too_small: int = Field(default=0, description="Regions too small to measure (no entropy)")
    max_entropy: Optional[SectionMapMaxEntropy] = None
    top_band: str = ""
    top_band_regions: list[str] = Field(default_factory=list, description="Regions in the highest band")
    warnings: list[str] = Field(default_factory=list)
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class AttackGraphGroupStats(BaseModel):
    """Counts for one group of hosts in an attack graph."""

    hosts: int
    vulnerabilities: int
    max_cvss: Optional[float] = Field(default=None, description="Highest CVSS among the group's vulnerabilities")
    collapsed_in_file: Optional[bool] = Field(
        default=None,
        description="The file's own [groups.<id>] collapsed, which wins over the collapse option; null when not set",
    )


class GraphStats(BaseModel):
    """Attack graph statistics response."""

    name: str
    total_hosts: int
    total_vulnerabilities: int
    total_privileges: int
    total_services: int
    total_exploits: int
    network_edges: int
    exploit_edges: int
    total_nodes: int
    total_edges: int
    average_cvss: float
    critical_vulnerabilities: int
    groups: Optional[dict[str, AttackGraphGroupStats]] = Field(
        default=None, description="Per-group counts when hosts are grouped (group_by)"
    )
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class GradientInversion(BaseModel):
    """A privilege gradient inversion."""

    source: str = Field(alias="from", description="Source component ID")
    target: str = Field(alias="to", description="Target component ID")
    from_zone: str = Field(description="Source zone ID")
    to_zone: str = Field(description="Target zone ID")
    from_trust: int = Field(description="Source trust level")
    to_trust: int = Field(description="Target trust level")
    trust_gap: int = Field(description="Trust level difference")
    severity: str = Field(description="Severity: critical, high, medium")
    influence_type: str = Field(description="Influence type")

    model_config = ConfigDict(populate_by_name=True)


class GradientGroupStats(BaseModel):
    """Counts for one group of privilege-gradient components (group_by)."""

    label: str
    zone: str
    members: int
    inversions: int = Field(description="Inversions the group's members take part in")
    max_severity: Optional[str] = Field(default=None, description="Worst of those inversions: medium, high, critical")
    collapsed_in_file: Optional[bool] = Field(
        default=None,
        description="The file's own [groups.<id>] collapsed, which wins over the collapse option; null when not set",
    )


class GradientStats(BaseModel):
    """Privilege gradient graph statistics response."""

    name: str
    total_zones: int
    total_components: int
    total_influences: int
    total_inversions: int
    inversions: list[dict[str, Any]] = Field(default=[], max_length=1000)
    components_per_zone: dict[str, int] = Field(default={})
    max_trust_gap: int = Field(default=0)
    groups: Optional[dict[str, GradientGroupStats]] = Field(
        default=None, description="Per-group counts when components are grouped (group_by), by <zone>/<value>"
    )
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class ComponentDiagramStats(BaseModel):
    """Component diagram statistics response."""

    title: str
    total_layers: int
    total_components: int
    total_connections: int
    components_per_layer: dict[str, int] = Field(default={})
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class DependencyGraphStats(BaseModel):
    """Dependency graph statistics response."""

    title: str
    total_modules: int
    total_dependencies: int
    total_circular: int
    internal_count: int = Field(default=0)
    external_count: int = Field(default=0)
    groups: list[str] = Field(default=[])
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class InversionsResponse(BaseModel):
    """Response for privilege gradient inversion analysis."""

    total: int = Field(description="Total number of inversions detected")
    by_severity: dict[str, int] = Field(description="Counts by severity")
    inversions: list[dict[str, Any]] = Field(default=[], max_length=1000)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "total": 2,
                "by_severity": {"critical": 0, "high": 1, "medium": 1},
                "inversions": [{"from": "browser", "to": "cert_auth", "severity": "high", "trust_gap": 3}],
            }
        }
    )


class CriticalNode(BaseModel):
    """Critical node in attack graph."""

    id: str
    label: str
    type: str
    in_degree: int
    out_degree: int
    total_degree: int
    criticality_score: int


class AttackPath(BaseModel):
    """Attack path result."""

    path: list[str]
    length: int
    node_ids: list[str] = Field(
        default_factory=list, description="The path as drawn node ids (data-node-id / interactive model ids)"
    )


class AttackPathsResponse(BaseModel):
    """Response for attack path analysis."""

    source: str
    target: str
    paths: list[AttackPath]
    total_paths: int
    shortest_path_length: Optional[int] = None


class ModelStats(BaseModel):
    """Threat model statistics response."""

    total_processes: int
    total_datastores: int
    total_externals: int
    total_dataflows: int
    total_boundaries: int
    flows_crossing_boundaries: int
    total_elements: int
    # CVSS statistics
    total_threats: int = Field(default=0, description="Total number of identified threats")
    threats_with_cvss: int = Field(default=0, description="Number of threats with CVSS scores")
    average_cvss: float = Field(default=0.0, description="Average CVSS score across threats")
    max_cvss: float = Field(default=0.0, description="Maximum CVSS score")
    critical_threats: int = Field(default=0, description="Number of critical severity threats (CVSS >= 9.0)")
    high_threats: int = Field(default=0, description="Number of high severity threats (CVSS >= 7.0)")
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class FileStats(BaseModel):
    """Binary file statistics response."""

    file_size: int
    entropy: float
    unique_bytes: int
    null_percentage: float
    printable_percentage: float
    high_byte_percentage: float


class StrideCategory(BaseModel):
    """STRIDE threat category."""

    element: str
    threat: str
    mitigation: str
    cvss: Optional[float] = Field(default=None, description="CVSS score for this threat (0.0-10.0)", ge=0.0, le=10.0)
    severity: Optional[str] = Field(default=None, description="Severity label (Critical, High, Medium, Low, None)")


class StrideReport(BaseModel):
    """STRIDE analysis report."""

    model_name: str
    spoofing: list[StrideCategory]
    tampering: list[StrideCategory]
    repudiation: list[StrideCategory]
    information_disclosure: list[StrideCategory]
    denial_of_service: list[StrideCategory]
    elevation_of_privilege: list[StrideCategory]


class ErrorResponse(BaseModel):
    """Error response model."""

    detail: str
    error_type: str

    model_config = ConfigDict(
        json_schema_extra={"example": {"detail": "Invalid TOML file format", "error_type": "ValidationError"}}
    )


class AuthErrorResponse(BaseModel):
    """Authentication error response."""

    detail: str

    model_config = ConfigDict(
        json_schema_extra={"example": {"detail": "Missing API key. Include header: X-API-Key: <your-key>"}}
    )


class HealthResponse(BaseModel):
    """Health check response.

    SECURITY: Version and module details are optional to prevent information disclosure.
    Minimal response returns only status; detailed response requires explicit request.
    """

    status: str
    version: Optional[str] = Field(default=None, description="API version (requires ?details=true)")
    modules: Optional[dict[str, bool]] = Field(default=None, description="Module availability (requires ?details=true)")


class ConvertResponse(BaseModel):
    """Format conversion response."""

    content: str = Field(description="Converted file content")
    source_format: str = Field(description="Source format detected")
    target_format: str = Field(description="Target format converted to")
    filename: str = Field(description="Suggested filename for download")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "content": '[tree]\nname = "Example"\n',
                "source_format": "json",
                "target_format": "toml",
                "filename": "config.toml",
            }
        }
    )


class ReportFormat(str, Enum):
    """Supported report output formats."""

    MARKDOWN = "markdown"
    HTML = "html"


class ReportResponse(BaseModel):
    """Threat model report response."""

    content: str = Field(description="Report content")
    format: str = Field(description="Report format (markdown or html)")
    filename: str = Field(description="Suggested filename for download")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "content": "# Threat Model Report\n\n...",
                "format": "markdown",
                "filename": "threat_model_report.md",
            }
        }
    )


class ThreatLibraryItem(BaseModel):
    """Single threat from PyTM threat library."""

    id: str = Field(description="Threat identifier", max_length=256)
    description: str = Field(description="Threat description", max_length=4096)
    severity: str = Field(description="Threat severity level", max_length=64)
    target: list[str] = Field(default=[], description="Target element types", max_length=100)
    condition: str = Field(default="", description="Condition for threat applicability", max_length=2048)
    prerequisites: str = Field(default="", description="Prerequisites for threat", max_length=2048)
    mitigations: str = Field(default="", description="Recommended mitigations", max_length=4096)
    references: list[str] = Field(default=[], description="Reference links", max_length=50)


class ThreatLibraryResponse(BaseModel):
    """Threat library response."""

    total: int = Field(description="Total number of threats in library")
    threats: list[ThreatLibraryItem] = Field(description="List of threats", max_length=1000)
    pytm_available: bool = Field(description="Whether PyTM is installed")


# =============================================================================
# Batch Processing Schemas
# =============================================================================


class BatchItemResult(BaseModel):
    """Result for a single file in batch processing."""

    filename: str = Field(description="Input filename")
    success: bool = Field(description="Whether processing succeeded")
    output_file: Optional[str] = Field(default=None, description="Output filename if successful")
    error: Optional[str] = Field(default=None, description="Error message if failed")
    stats: Optional[dict[str, Any]] = Field(default=None, description="Statistics if collected")
    image_data: Optional[str] = Field(default=None, description="Base64-encoded image data for download")


class BatchResponse(BaseModel):
    """Batch processing response."""

    total: int = Field(description="Total files processed")
    success_count: int = Field(description="Number of successful files")
    failure_count: int = Field(description="Number of failed files")
    success_rate: float = Field(description="Success rate (0.0 to 1.0)")
    results: list[BatchItemResult] = Field(description="Individual file results", max_length=100)
    aggregate_stats: Optional[dict[str, Any]] = Field(default=None, description="Aggregate statistics")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "total": 3,
                "success_count": 2,
                "failure_count": 1,
                "success_rate": 0.67,
                "results": [
                    {"filename": "file1.toml", "success": True, "output_file": "file1.png"},
                    {"filename": "file2.toml", "success": True, "output_file": "file2.png"},
                    {"filename": "file3.toml", "success": False, "error": "Invalid format"},
                ],
            }
        }
    )


# =============================================================================
# Export Schemas
# =============================================================================


class ExportFormat(str, Enum):
    """Supported export formats."""

    JSON = "json"
    CSV = "csv"
    YAML = "yaml"
    MARKDOWN = "markdown"
    MERMAID = "mermaid"


class ExportResponse(BaseModel):
    """Export response."""

    content: str = Field(description="Exported content")
    format: str = Field(description="Export format used")
    filename: str = Field(description="Suggested filename")
    rows: Optional[int] = Field(default=None, description="Number of rows (for CSV)")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "content": '[{"id": "host1", "label": "Web Server"}]',
                "format": "json",
                "filename": "hosts.json",
                "rows": 5,
            }
        }
    )


# =============================================================================
# Diff/Comparison Schemas
# =============================================================================


class ChangeType(str, Enum):
    """Type of change detected."""

    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"


class ChangeItem(BaseModel):
    """A single change between two versions."""

    change_type: ChangeType = Field(description="Type of change")
    path: str = Field(description="Path to changed element")
    old_value: Optional[Any] = Field(default=None, description="Previous value")
    new_value: Optional[Any] = Field(default=None, description="New value")
    description: Optional[str] = Field(default=None, description="Human-readable description")


class DiffSummary(BaseModel):
    """Summary of changes."""

    added: int = Field(description="Number of additions")
    removed: int = Field(description="Number of removals")
    modified: int = Field(description="Number of modifications")
    total: int = Field(description="Total changes")


class DiffResponse(BaseModel):
    """Diff comparison response."""

    has_changes: bool = Field(description="Whether any changes were detected")
    summary: DiffSummary = Field(description="Summary of changes")
    old_source: Optional[str] = Field(default=None, description="Old file name")
    new_source: Optional[str] = Field(default=None, description="New file name")
    changes: list[ChangeItem] = Field(description="List of all changes")
    report: Optional[str] = Field(default=None, description="Markdown report if requested")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "has_changes": True,
                "summary": {"added": 2, "removed": 1, "modified": 3, "total": 6},
                "old_source": "network_v1.toml",
                "new_source": "network_v2.toml",
                "changes": [{"change_type": "added", "path": "hosts.newserver", "new_value": {"label": "New Server"}}],
            }
        }
    )


# =============================================================================
# Validation Result Schemas
# =============================================================================


class SeriesDiffResponse(BaseModel):
    """Comparison of an ordered series of versions."""

    mode: str = Field(description="Visualization mode of the series")
    sources: list[str] = Field(description="The uploaded files, in series order")
    has_changes: bool = Field(description="Whether any step changed anything (the net change may still be empty)")
    steps: list[DiffResponse] = Field(description="One comparison per consecutive pair: sources[i] -> sources[i + 1]")
    overall: DiffResponse = Field(description="The net change, first -> last")


class ValidationSeverity(str, Enum):
    """Validation issue severity."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


class ValidationIssue(BaseModel):
    """A single validation issue."""

    severity: ValidationSeverity = Field(description="Issue severity")
    message: str = Field(description="Issue message")
    location: Optional[str] = Field(default=None, description="Location in config")
    suggestion: Optional[str] = Field(default=None, description="Suggested fix")


class ValidationResponse(BaseModel):
    """Enhanced validation response."""

    valid: bool = Field(description="Whether config is valid (no errors)")
    error_count: int = Field(description="Number of errors")
    warning_count: int = Field(description="Number of warnings")
    issues: list[ValidationIssue] = Field(description="List of all issues")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "valid": False,
                "error_count": 1,
                "warning_count": 2,
                "issues": [
                    {"severity": "error", "message": "Missing required field 'root'", "location": "[tree]"},
                    {"severity": "warning", "message": "Orphan node detected", "location": "nodes.unused"},
                ],
            }
        }
    )


# =============================================================================
# Display Settings Schemas
# =============================================================================


class CVSSDisplaySettings(BaseModel):
    """CVSS display toggle settings for different visualization types."""

    enabled: bool = Field(default=True, description="Global toggle - if False, CVSS is hidden in all visualizations")
    attack_tree: bool = Field(default=True, description="Show CVSS scores and coloring in attack tree visualizations")
    attack_graph: bool = Field(default=True, description="Show CVSS scores and coloring in attack graph visualizations")
    threat_model: bool = Field(default=True, description="Show CVSS scores in threat model reports")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"enabled": True, "attack_tree": True, "attack_graph": True, "threat_model": False}
        }
    )


class DisplaySettingsRequest(BaseModel):
    """Request model for updating display settings."""

    cvss_display: Optional[CVSSDisplaySettings] = Field(default=None, description="CVSS display settings")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "cvss_display": {"enabled": True, "attack_tree": True, "attack_graph": False, "threat_model": True}
            }
        }
    )


class DisplaySettingsResponse(BaseModel):
    """Response model for display settings."""

    cvss_display: CVSSDisplaySettings = Field(description="Current CVSS display settings")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "cvss_display": {"enabled": True, "attack_tree": True, "attack_graph": True, "threat_model": True}
            }
        }
    )


# =============================================================================
# NetworkX Graph Analysis Schemas
# =============================================================================


class CentralityNode(BaseModel):
    """Node with centrality scores."""

    id: str = Field(description="Node identifier")
    label: str = Field(description="Node label")
    type: str = Field(description="Node type (host, vulnerability, etc.)")
    betweenness_centrality: Optional[float] = Field(default=None, description="Betweenness centrality score")
    closeness_centrality: Optional[float] = Field(default=None, description="Closeness centrality score")
    pagerank: Optional[float] = Field(default=None, description="PageRank score")


class CentralityResponse(BaseModel):
    """Response for centrality analysis."""

    nodes: list[CentralityNode] = Field(description="Nodes with centrality scores")
    algorithm: str = Field(description="Algorithm used (betweenness, closeness, pagerank, or all)")
    total_nodes: int = Field(description="Total nodes in graph")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "nodes": [{"id": "webserver", "label": "Web Server", "type": "host", "betweenness_centrality": 0.45}],
                "algorithm": "betweenness",
                "total_nodes": 15,
            }
        }
    )


class GraphMetricsResponse(BaseModel):
    """Response for graph metrics analysis."""

    num_nodes: int = Field(description="Total number of nodes")
    num_edges: int = Field(description="Total number of edges")
    density: float = Field(description="Graph density (0 to 1)")
    diameter: Optional[int] = Field(default=None, description="Graph diameter (longest shortest path)")
    num_strongly_connected_components: int = Field(description="Number of SCCs")
    largest_scc_size: int = Field(description="Size of largest SCC")
    num_cycles: int = Field(description="Number of simple cycles (at most 1000)")
    cycles_truncated: bool = Field(default=False, description="More cycles exist than num_cycles counts")
    is_dag: bool = Field(description="Whether graph is a DAG (no cycles)")
    node_types: dict[str, int] = Field(description="Count of nodes by type")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "num_nodes": 15,
                "num_edges": 22,
                "density": 0.098,
                "diameter": 5,
                "num_strongly_connected_components": 3,
                "largest_scc_size": 8,
                "num_cycles": 2,
                "cycles_truncated": False,
                "is_dag": False,
                "node_types": {"host": 4, "vulnerability": 6, "privilege": 3, "service": 2},
            }
        }
    )


class ChokepointNode(BaseModel):
    """Critical chokepoint node."""

    id: str = Field(description="Node identifier")
    label: str = Field(description="Node label")
    type: str = Field(description="Node type")
    betweenness_score: float = Field(description="Betweenness centrality score")
    in_degree: int = Field(description="Number of incoming edges")
    out_degree: int = Field(description="Number of outgoing edges")
    is_critical: bool = Field(description="Whether node exceeds critical threshold")


class ChokepointsResponse(BaseModel):
    """Response for chokepoint analysis."""

    chokepoints: list[ChokepointNode] = Field(description="Critical chokepoint nodes")
    total_analyzed: int = Field(description="Total nodes analyzed")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "chokepoints": [
                    {
                        "id": "firewall",
                        "label": "Firewall",
                        "type": "host",
                        "betweenness_score": 0.65,
                        "in_degree": 3,
                        "out_degree": 5,
                        "is_critical": True,
                    }
                ],
                "total_analyzed": 15,
            }
        }
    )


class AttackSurfaceNode(BaseModel):
    """Attack surface entry point node."""

    id: str = Field(description="Node identifier")
    label: str = Field(description="Node label")
    type: str = Field(description="Node type")
    out_degree: int = Field(description="Number of outgoing edges")
    reachable_nodes: int = Field(description="Number of nodes reachable from this entry point")


class AttackSurfaceResponse(BaseModel):
    """Response for attack surface analysis."""

    entry_points: list[AttackSurfaceNode] = Field(description="Attack surface entry points")
    total_attack_surface: int = Field(description="Total number of entry points")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "entry_points": [
                    {"id": "internet", "label": "Internet", "type": "external", "out_degree": 3, "reachable_nodes": 12}
                ],
                "total_attack_surface": 2,
            }
        }
    )


class VulnerabilityImpactResponse(BaseModel):
    """Response for vulnerability impact analysis."""

    id: str = Field(description="Vulnerability identifier")
    label: str = Field(description="Vulnerability label")
    cvss: float = Field(description="Base CVSS score")
    reachable_nodes: int = Field(description="Nodes reachable from this vulnerability")
    privilege_targets: int = Field(description="Privilege escalation targets reachable")
    attack_paths_through: int = Field(description="Number of paths through this vulnerability")
    impact_score: float = Field(description="Calculated impact score (0-10)")
    error: Optional[str] = Field(default=None, description="Error message if vulnerability not found")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "rce_vuln",
                "label": "Remote Code Execution",
                "cvss": 9.8,
                "reachable_nodes": 8,
                "privilege_targets": 3,
                "attack_paths_through": 5,
                "impact_score": 10.0,
            }
        }
    )


# =============================================================================
# Custom Diagrams Schemas
# =============================================================================


class CustomDiagramStyle(str, Enum):
    """Available custom diagram styles."""

    DEFAULT = "cd_default"
    DARK = "cd_dark"
    LIGHT = "cd_light"
    COLORFUL = "cd_colorful"
    BLUEPRINT = "cd_blueprint"
    SKETCH = "cd_sketch"
    CORPORATE = "cd_corporate"
    NEON = "cd_neon"
    PASTEL = "cd_pastel"
    MINIMAL = "cd_minimal"
    MONOCHROME = "cd_monochrome"
    SECURITY = "cd_security"
    NATURE = "cd_nature"
    OCEAN = "cd_ocean"


class CustomDiagramLayout(str, Enum):
    """Available layout engines for custom diagrams."""

    HIERARCHICAL = "hierarchical"
    RADIAL = "radial"
    FORCE = "force"
    CIRCULAR = "circular"
    GRID = "grid"
    SWIMLANE = "swimlane"


class CustomDiagramDirection(str, Enum):
    """Graph direction options."""

    TB = "TB"  # Top to Bottom
    BT = "BT"  # Bottom to Top
    LR = "LR"  # Left to Right
    RL = "RL"  # Right to Left


class ShapeInfo(BaseModel):
    """Shape information."""

    id: str = Field(description="Shape identifier")
    name: str = Field(description="Human-readable name")
    category: str = Field(description="Shape category")
    description: Optional[str] = Field(default=None, description="Shape description")
    shape: str = Field(default="box", description="Graphviz shape type (box, ellipse, diamond, etc.)")
    fillcolor: Optional[str] = Field(default=None, description="Shape fill color")
    bordercolor: Optional[str] = Field(default=None, description="Shape border color")
    fontcolor: Optional[str] = Field(default=None, description="Font color for labels")
    style: Optional[str] = Field(default=None, description="Graphviz style (filled, rounded, etc.)")
    tags: list[str] = Field(default=[], description="Shape tags")
    custom: bool = Field(default=False, description="Whether this is a custom shape")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "server",
                "name": "Server",
                "category": "security",
                "description": "Server or compute instance",
                "shape": "box3d",
                "fillcolor": "#4A90D9",
                "fontcolor": "white",
                "style": "filled",
                "tags": ["infrastructure", "compute"],
                "custom": False,
            }
        }
    )


class ShapeListResponse(BaseModel):
    """Response for listing shapes."""

    shapes: list[ShapeInfo] = Field(description="Available shapes")
    total: int = Field(description="Total number of shapes")
    categories: list[str] = Field(description="Available categories")


class TemplateInfo(BaseModel):
    """Template information."""

    id: str = Field(description="Template identifier (category/name)")
    name: str = Field(description="Human-readable name")
    category: str = Field(description="Template category")
    description: Optional[str] = Field(default="", description="Template description")
    filename: str = Field(description="Template filename")
    node_count: int = Field(default=0, description="Number of example nodes in template")
    edge_count: int = Field(default=0, description="Number of example edges in template")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "software/architecture",
                "name": "Architecture",
                "category": "software",
                "description": "Software architecture diagram template",
                "filename": "architecture.toml",
                "node_count": 5,
                "edge_count": 4,
            }
        }
    )


class TemplateListResponse(BaseModel):
    """Response for listing templates."""

    templates: list[TemplateInfo] = Field(description="Available templates")
    total: int = Field(description="Total number of templates")
    categories: list[str] = Field(description="Available categories")


class NodeSchema(BaseModel):
    """Node type schema definition.

    SECURITY: Dict fields have validators to limit size and prevent DoS attacks.
    """

    shape: str = Field(description="Shape identifier", max_length=64)
    required_fields: list[str] = Field(default=["name"], description="Required fields", max_length=50)
    optional_fields: list[str] = Field(default=[], description="Optional fields", max_length=50)
    style: dict[str, str] = Field(default={}, description="Default style attributes")
    label_template: str = Field(default="{name}", description="Label template", max_length=512)

    @field_validator("style")
    @classmethod
    def validate_style_size(cls, v: dict[str, str]) -> dict[str, str]:
        """SECURITY: Limit number of style properties."""
        if len(v) > MAX_STYLE_ENTRIES:
            raise ValueError(f"Too many style properties: {len(v)} (max: {MAX_STYLE_ENTRIES})")
        return v

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "shape": "server",
                "required_fields": ["name"],
                "optional_fields": ["ip", "os"],
                "style": {"fillcolor": "#3498DB", "fontcolor": "white"},
                "label_template": "{name}",
            }
        }
    )


class EdgeSchema(BaseModel):
    """Edge type schema definition."""

    style: str = Field(default="solid", description="Edge style (solid, dashed, dotted)")
    color: str = Field(default="#333333", description="Edge color")
    arrowhead: str = Field(default="vee", description="Arrow head style")
    label_field: Optional[str] = Field(default=None, description="Field to use for edge label")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"style": "solid", "color": "#333333", "arrowhead": "vee", "label_field": "protocol"}
        }
    )


class DiagramNode(BaseModel):
    """Node instance in a diagram."""

    id: str = Field(description="Unique node identifier", max_length=256)
    type: str = Field(description="Node type (must match schema)", max_length=64)
    name: str = Field(description="Node name/label", max_length=512)
    # Additional fields are allowed

    model_config = ConfigDict(
        extra="allow",
        json_schema_extra={"example": {"id": "web_server", "type": "server", "name": "Web Server", "ip": "10.0.1.10"}},
    )


class DiagramEdge(BaseModel):
    """Edge instance in a diagram."""

    from_node: str = Field(alias="from", description="Source node ID", max_length=256)
    to_node: str = Field(alias="to", description="Target node ID", max_length=256)
    type: str = Field(description="Edge type (must match schema)", max_length=64)
    label: Optional[str] = Field(default=None, description="Optional edge label", max_length=512)

    model_config = ConfigDict(
        populate_by_name=True,
        extra="allow",
        json_schema_extra={"example": {"from": "web_server", "to": "database", "type": "connection", "label": "SQL"}},
    )


class DiagramCluster(BaseModel):
    """Cluster/subgraph definition.

    SECURITY: Dict fields have validators to limit size and prevent DoS attacks.
    """

    id: str = Field(description="Cluster identifier", max_length=256)
    label: str = Field(description="Cluster label", max_length=512)
    nodes: list[str] = Field(description="Node IDs in this cluster", max_length=1000)
    style: dict[str, str] = Field(default={}, description="Cluster style")

    @field_validator("style")
    @classmethod
    def validate_style_size(cls, v: dict[str, str]) -> dict[str, str]:
        """SECURITY: Limit number of style properties."""
        if len(v) > MAX_STYLE_ENTRIES:
            raise ValueError(f"Too many style properties: {len(v)} (max: {MAX_STYLE_ENTRIES})")
        return v

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "backend",
                "label": "Backend Services",
                "nodes": ["api", "database", "cache"],
                "style": {"color": "#3498DB", "style": "dashed"},
            }
        }
    )


class DiagramSettings(BaseModel):
    """Diagram settings."""

    title: str = Field(default="Custom Diagram", description="Diagram title", max_length=256)
    description: Optional[str] = Field(default=None, description="Diagram description", max_length=2048)
    layout: CustomDiagramLayout = Field(default=CustomDiagramLayout.HIERARCHICAL, description="Layout engine")
    direction: CustomDiagramDirection = Field(default=CustomDiagramDirection.TB, description="Graph direction")
    style: CustomDiagramStyle = Field(default=CustomDiagramStyle.DEFAULT, description="Style preset")
    splines: str = Field(default="ortho", description="Edge routing (ortho, polyline, curved)", max_length=32)
    nodesep: float = Field(default=0.5, description="Node separation", ge=0.1, le=5.0)
    ranksep: float = Field(default=1.0, description="Rank separation", ge=0.1, le=5.0)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "title": "System Architecture",
                "description": "High-level system overview",
                "layout": "hierarchical",
                "direction": "TB",
                "style": "cd_default",
            }
        }
    )


class CustomDiagramSchema(BaseModel):
    """Schema definition for custom diagrams.

    SECURITY: Dict fields have validators to limit size and prevent DoS attacks.
    """

    nodes: dict[str, NodeSchema] = Field(description="Node type definitions")
    edges: dict[str, EdgeSchema] = Field(default={}, description="Edge type definitions")

    @field_validator("nodes")
    @classmethod
    def validate_nodes_size(cls, v: dict[str, NodeSchema]) -> dict[str, NodeSchema]:
        """SECURITY: Limit number of node type definitions."""
        if len(v) > MAX_SCHEMA_ENTRIES:
            raise ValueError(f"Too many node types: {len(v)} (max: {MAX_SCHEMA_ENTRIES})")
        return v

    @field_validator("edges")
    @classmethod
    def validate_edges_size(cls, v: dict[str, EdgeSchema]) -> dict[str, EdgeSchema]:
        """SECURITY: Limit number of edge type definitions."""
        if len(v) > MAX_SCHEMA_ENTRIES:
            raise ValueError(f"Too many edge types: {len(v)} (max: {MAX_SCHEMA_ENTRIES})")
        return v

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "nodes": {
                    "server": {"shape": "server", "required_fields": ["name"], "style": {"fillcolor": "#3498DB"}}
                },
                "edges": {"connection": {"style": "solid", "color": "#333333"}},
            }
        }
    )


class CustomDiagramRequest(BaseModel):
    """Request model for custom diagram visualization.

    SECURITY: List fields have max_length limits to prevent DoS attacks.
    """

    diagram: DiagramSettings = Field(default_factory=DiagramSettings, description="Diagram settings")
    schema_def: CustomDiagramSchema = Field(alias="schema", description="Schema definition")
    nodes: list[DiagramNode] = Field(description="Node instances", max_length=5000)
    edges: list[DiagramEdge] = Field(default=[], description="Edge instances", max_length=10000)
    clusters: list[DiagramCluster] = Field(default=[], description="Cluster definitions", max_length=500)
    format: OutputFormat = Field(default=OutputFormat.PNG, description="Output format")

    model_config = ConfigDict(
        populate_by_name=True,
        json_schema_extra={
            "example": {
                "diagram": {"title": "Simple Architecture", "layout": "hierarchical", "direction": "LR"},
                "schema": {
                    "nodes": {
                        "server": {"shape": "server", "required_fields": ["name"]},
                        "database": {"shape": "database", "required_fields": ["name"]},
                    },
                    "edges": {"connection": {"style": "solid", "color": "#333333"}},
                },
                "nodes": [
                    {"id": "web", "type": "server", "name": "Web Server"},
                    {"id": "db", "type": "database", "name": "Database"},
                ],
                "edges": [{"from": "web", "to": "db", "type": "connection"}],
                "format": "png",
            }
        },
    )


class CustomDiagramValidateRequest(BaseModel):
    """Request for validating a custom diagram configuration.

    SECURITY: List fields have max_length limits to prevent DoS attacks.
    """

    diagram: Optional[DiagramSettings] = Field(default=None, description="Diagram settings")
    schema_def: Optional[CustomDiagramSchema] = Field(alias="schema", default=None, description="Schema definition")
    nodes: list[DiagramNode] = Field(default=[], description="Node instances", max_length=5000)
    edges: list[DiagramEdge] = Field(default=[], description="Edge instances", max_length=10000)
    clusters: list[DiagramCluster] = Field(default=[], description="Cluster definitions", max_length=500)

    model_config = ConfigDict(populate_by_name=True)


class ValidationError(BaseModel):
    """Validation error detail."""

    field: str = Field(description="Field that failed validation")
    message: str = Field(description="Error message")
    severity: str = Field(default="error", description="Severity (error, warning)")


class CustomDiagramValidateResponse(BaseModel):
    """Response for diagram validation."""

    valid: bool = Field(description="Whether the diagram is valid")
    errors: list[str] = Field(default=[], description="Validation errors", max_length=1000)
    warnings: list[str] = Field(default=[], description="Validation warnings", max_length=1000)
    node_count: int = Field(default=0, description="Number of nodes in diagram")
    edge_count: int = Field(default=0, description="Number of edges in diagram")
    cluster_count: int = Field(default=0, description="Number of clusters in diagram")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "valid": True,
                "errors": [],
                "warnings": ["Node type 'custom' has no required_fields defined"],
                "node_count": 5,
                "edge_count": 4,
                "cluster_count": 1,
            }
        }
    )


class CustomDiagramStatsResponse(BaseModel):
    """Statistics about a custom diagram."""

    title: str = Field(default="Custom Diagram", description="Diagram title")
    total_nodes: int = Field(default=0, description="Number of nodes")
    total_edges: int = Field(default=0, description="Number of edges")
    total_clusters: int = Field(default=0, description="Number of clusters")
    node_types: dict[str, int] = Field(default={}, description="Count by node type")
    edge_types: dict[str, int] = Field(default={}, description="Count by edge type")
    layout: str = Field(default="hierarchical", description="Layout algorithm")
    direction: str = Field(default="TB", description="Graph direction")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "title": "System Architecture",
                "total_nodes": 5,
                "total_edges": 4,
                "total_clusters": 2,
                "node_types": {"server": 3, "database": 2},
                "edge_types": {"connection": 4},
                "layout": "hierarchical",
                "direction": "TB",
            }
        }
    )


class CustomDiagramFromTemplateRequest(BaseModel):
    """Request to create diagram from template."""

    template_id: str = Field(description="Template identifier (category/name)")
    format: OutputFormat = Field(default=OutputFormat.PNG, description="Output format")

    model_config = ConfigDict(json_schema_extra={"example": {"template_id": "software/architecture", "format": "png"}})


class CustomDiagramImportRequest(BaseModel):
    """Request to import from other visualization types."""

    source_type: str = Field(description="Source type: attack_tree, attack_graph, threat_model")
    format: OutputFormat = Field(default=OutputFormat.PNG, description="Output format")

    model_config = ConfigDict(json_schema_extra={"example": {"source_type": "attack_tree", "format": "png"}})


# =============================================================================
# Image Upload Schemas
# =============================================================================


class ImageUploadResponse(BaseModel):
    """Response from image upload endpoint."""

    image_id: str = Field(description="Unique identifier for the uploaded image")
    filename: str = Field(description="Original filename")
    size: int = Field(description="File size in bytes")
    content_type: str = Field(description="MIME content type")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "image_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "filename": "server_icon.png",
                "size": 4096,
                "content_type": "image/png",
            }
        }
    )


class ImageInfoResponse(BaseModel):
    """Response with image information."""

    image_id: str = Field(description="Image identifier")
    exists: bool = Field(description="Whether the image exists")
    size: int = Field(description="File size in bytes")
    content_type: str = Field(description="MIME content type")
    created_at: str = Field(description="Creation timestamp (ISO format)")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "image_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "exists": True,
                "size": 4096,
                "content_type": "image/png",
                "created_at": "2025-12-30T10:30:00Z",
            }
        }
    )


class ImageDeleteResponse(BaseModel):
    """Response from image delete endpoint."""

    deleted: bool = Field(description="Whether the image was successfully deleted")
    image_id: str = Field(description="Image identifier that was deleted")

    model_config = ConfigDict(
        json_schema_extra={"example": {"deleted": True, "image_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890"}}
    )


class ImageListResponse(BaseModel):
    """Response listing uploaded images."""

    images: list[ImageInfoResponse] = Field(description="List of uploaded images")
    total: int = Field(description="Total number of images")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "images": [
                    {
                        "image_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                        "exists": True,
                        "size": 4096,
                        "content_type": "image/png",
                        "created_at": "2025-12-30T10:30:00Z",
                    }
                ],
                "total": 1,
            }
        }
    )


# =============================================================================
# Bundled Icons Schemas
# =============================================================================


class BundledIconInfo(BaseModel):
    """Information about a bundled icon."""

    id: str = Field(description="Icon identifier (category/subcategory/name)")
    name: str = Field(description="Icon name without extension")
    category: str = Field(description="Icon category (azure, aws, bootstrap)")
    subcategory: Optional[str] = Field(default=None, description="Icon subcategory (e.g., Compute, Database)")
    filename: str = Field(description="Full filename with extension")
    format: str = Field(description="Image format (png, svg, etc.)")
    size: int = Field(description="File size in bytes")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "aws/Compute/EC2",
                "name": "EC2",
                "category": "aws",
                "subcategory": "Compute",
                "filename": "EC2.png",
                "format": "png",
                "size": 4096,
            }
        }
    )


class BundledIconsListResponse(BaseModel):
    """Response listing bundled icons with pagination."""

    icons: list[BundledIconInfo] = Field(description="List of bundled icons")
    categories: list[str] = Field(description="Available icon categories")
    subcategories: list[str] = Field(default=[], description="Available subcategories for filtered category")
    total: int = Field(description="Total number of icons matching filters")
    page: int = Field(default=1, description="Current page number")
    page_size: int = Field(default=50, description="Number of icons per page")
    total_pages: int = Field(default=1, description="Total number of pages")
    has_more: bool = Field(default=False, description="Whether more pages are available")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "icons": [
                    {
                        "id": "aws/Compute/EC2",
                        "name": "EC2",
                        "category": "aws",
                        "subcategory": "Compute",
                        "filename": "EC2.png",
                        "format": "png",
                        "size": 4096,
                    }
                ],
                "categories": ["azure", "aws", "bootstrap"],
                "subcategories": ["Compute", "Database", "Storage"],
                "total": 311,
                "page": 1,
                "page_size": 50,
                "total_pages": 7,
                "has_more": True,
            }
        }
    )


class BundledIconsCategoriesResponse(BaseModel):
    """Response listing bundled icon categories."""

    categories: list[str] = Field(description="Available icon categories")
    counts: dict[str, int] = Field(description="Number of icons per category")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "categories": ["infrastructure", "security", "threats", "network", "identity"],
                "counts": {"infrastructure": 10, "security": 8, "threats": 5, "network": 7, "identity": 4},
            }
        }
    )


# =============================================================================
# Mermaid Diagrams Schemas
# =============================================================================


class MermaidTheme(str, Enum):
    """Available Mermaid themes."""

    DEFAULT = "default"
    DARK = "dark"
    FOREST = "forest"
    NEUTRAL = "neutral"
    BASE = "base"


class MermaidDiagramType(str, Enum):
    """Supported Mermaid diagram types."""

    FLOWCHART = "flowchart"
    GRAPH = "graph"
    SEQUENCE = "sequenceDiagram"
    CLASS = "classDiagram"
    STATE = "stateDiagram-v2"
    ER = "erDiagram"
    GANTT = "gantt"
    PIE = "pie"
    QUADRANT = "quadrantChart"
    REQUIREMENT = "requirementDiagram"
    GITGRAPH = "gitGraph"
    MINDMAP = "mindmap"
    TIMELINE = "timeline"
    ZENUML = "zenuml"
    SANKEY = "sankey-beta"
    XY_CHART = "xychart-beta"
    BLOCK = "block-beta"
    PACKET = "packet-beta"
    KANBAN = "kanban"
    ARCHITECTURE = "architecture-beta"


class MermaidOutputFormat(str, Enum):
    """Mermaid output formats."""

    PNG = "png"
    SVG = "svg"
    PDF = "pdf"


class MermaidStats(BaseModel):
    """Statistics for a Mermaid diagram."""

    title: str = Field(description="Diagram title")
    diagram_type: str = Field(description="Detected diagram type")
    line_count: int = Field(description="Total lines in source")
    char_count: int = Field(description="Total characters")
    non_empty_lines: int = Field(description="Non-empty lines")
    loaded: bool = Field(description="Whether diagram is loaded")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "title": "Network Flow",
                "diagram_type": "flowchart",
                "line_count": 15,
                "char_count": 450,
                "non_empty_lines": 12,
                "loaded": True,
            }
        }
    )


class MermaidValidateResponse(BaseModel):
    """Response for Mermaid validation."""

    valid: bool = Field(description="Whether the diagram is valid")
    errors: list[str] = Field(default=[], description="List of validation errors")
    diagram_type: Optional[str] = Field(default=None, description="Detected diagram type")
    stats: Optional[MermaidStats] = Field(default=None, description="Diagram statistics")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "valid": True,
                "errors": [],
                "diagram_type": "flowchart",
                "stats": {
                    "title": "",
                    "diagram_type": "flowchart",
                    "line_count": 10,
                    "char_count": 200,
                    "non_empty_lines": 8,
                    "loaded": True,
                },
            }
        }
    )


class MermaidTemplateInfo(BaseModel):
    """Information about a Mermaid template."""

    name: str = Field(description="Template name")
    category: str = Field(description="Template category")
    path: str = Field(description="Relative path to template")
    diagram_type: Optional[str] = Field(default=None, description="Diagram type")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "basic-flow",
                "category": "flowcharts",
                "path": "flowcharts/basic-flow.toml",
                "diagram_type": "flowchart",
            }
        }
    )


class MermaidTemplateListResponse(BaseModel):
    """Response listing Mermaid templates."""

    templates: list[MermaidTemplateInfo] = Field(description="List of templates")
    categories: list[str] = Field(description="Available categories")
    total: int = Field(description="Total number of templates")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "templates": [
                    {
                        "name": "basic-flow",
                        "category": "flowcharts",
                        "path": "flowcharts/basic-flow.toml",
                        "diagram_type": "flowchart",
                    }
                ],
                "categories": ["flowcharts", "sequence", "security"],
                "total": 6,
            }
        }
    )


class MermaidTemplateContentResponse(BaseModel):
    """Response containing Mermaid template content."""

    id: str = Field(description="Template ID (category/name)")
    name: str = Field(description="Template name")
    category: str = Field(description="Template category")
    content: str = Field(description="Template content (Mermaid syntax or TOML)")
    diagram_type: Optional[str] = Field(default=None, description="Detected diagram type")
    filename: str = Field(description="Original filename")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "flowcharts/basic-flow",
                "name": "Basic Flow",
                "category": "flowcharts",
                "content": "flowchart TD\n    A[Start] --> B{Decision}\n    B -->|Yes| C[End]",
                "diagram_type": "flowchart",
                "filename": "basic-flow.mmd",
            }
        }
    )


# =============================================================================
# Cloud Diagrams Schemas
# =============================================================================


class CloudProvider(str, Enum):
    """Supported cloud providers."""

    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    K8S = "k8s"
    ONPREM = "onprem"
    ALIBABA = "alibabacloud"
    OCI = "oci"
    DIGITAL_OCEAN = "digitalocean"
    OPENSTACK = "openstack"
    FIREBASE = "firebase"
    OUTSCALE = "outscale"
    GENERIC = "generic"
    PROGRAMMING = "programming"
    SAAS = "saas"
    IBM = "ibm"
    ELASTIC = "elastic"
    C4 = "c4"
    CUSTOM = "custom"


class CloudOutputFormat(str, Enum):
    """Cloud diagram output formats."""

    PNG = "png"
    JPG = "jpg"
    SVG = "svg"
    PDF = "pdf"
    DOT = "dot"


class CloudDiagramDirection(str, Enum):
    """Cloud diagram layout directions."""

    TB = "TB"  # Top to Bottom
    BT = "BT"  # Bottom to Top
    LR = "LR"  # Left to Right
    RL = "RL"  # Right to Left


class CloudNodeInfo(BaseModel):
    """Information about a cloud diagram node."""

    id: str = Field(description="Node identifier")
    label: str = Field(description="Node label")
    provider: str = Field(description="Cloud provider")
    service: str = Field(description="Service type (e.g., compute.EC2)")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"id": "web_server", "label": "Web Server", "provider": "aws", "service": "compute.EC2"}
        }
    )


class CloudStats(BaseModel):
    """Statistics for a cloud diagram."""

    title: str = Field(description="Diagram title")
    node_count: int = Field(description="Number of nodes")
    edge_count: int = Field(description="Number of edges")
    cluster_count: int = Field(description="Number of clusters")
    providers_used: list[str] = Field(description="Cloud providers used")
    loaded: bool = Field(description="Whether diagram is loaded")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "title": "AWS Architecture",
                "node_count": 8,
                "edge_count": 10,
                "cluster_count": 2,
                "providers_used": ["aws"],
                "loaded": True,
            }
        }
    )


class CloudValidateResponse(BaseModel):
    """Response for cloud diagram validation."""

    valid: bool = Field(description="Whether the diagram is valid")
    errors: list[str] = Field(default=[], description="List of validation errors")
    stats: Optional[CloudStats] = Field(default=None, description="Diagram statistics")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "valid": True,
                "errors": [],
                "stats": {
                    "title": "AWS Architecture",
                    "node_count": 8,
                    "edge_count": 10,
                    "cluster_count": 2,
                    "providers_used": ["aws"],
                    "loaded": True,
                },
            }
        }
    )


class CloudIconInfo(BaseModel):
    """Information about a cloud diagram icon."""

    name: str = Field(description="Icon name")
    provider: str = Field(description="Cloud provider")
    category: str = Field(description="Icon category")
    full_path: str = Field(description="Full import path")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {"name": "EC2", "provider": "aws", "category": "compute", "full_path": "aws.compute.EC2"}
        }
    )


class CloudIconsListResponse(BaseModel):
    """Response listing cloud diagram icons."""

    icons: list[CloudIconInfo] = Field(description="List of icons")
    provider: str = Field(description="Provider filter applied")
    category: Optional[str] = Field(default=None, description="Category filter applied")
    total: int = Field(description="Total number of icons")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "icons": [{"name": "EC2", "provider": "aws", "category": "compute", "full_path": "aws.compute.EC2"}],
                "provider": "aws",
                "category": "compute",
                "total": 15,
            }
        }
    )


class CloudProvidersResponse(BaseModel):
    """Response listing cloud providers."""

    providers: list[dict[str, str]] = Field(description="List of providers with details")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "providers": [
                    {"name": "aws", "description": "Amazon Web Services"},
                    {"name": "azure", "description": "Microsoft Azure"},
                    {"name": "gcp", "description": "Google Cloud Platform"},
                ]
            }
        }
    )


class CloudTemplateInfo(BaseModel):
    """Information about a cloud diagram template."""

    name: str = Field(description="Template name")
    category: str = Field(description="Template category")
    path: str = Field(description="Relative path to template")
    providers: list[str] = Field(default=[], description="Providers used")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "web-application",
                "category": "aws",
                "path": "aws/web-application.toml",
                "providers": ["aws"],
            }
        }
    )


class CloudTemplateListResponse(BaseModel):
    """Response listing cloud diagram templates."""

    templates: list[CloudTemplateInfo] = Field(description="List of templates")
    categories: list[str] = Field(description="Available categories")
    total: int = Field(description="Total number of templates")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "templates": [
                    {
                        "name": "web-application",
                        "category": "aws",
                        "path": "aws/web-application.toml",
                        "providers": ["aws"],
                    }
                ],
                "categories": ["aws", "kubernetes", "security"],
                "total": 3,
            }
        }
    )


class CloudTemplateContentResponse(BaseModel):
    """Response containing cloud diagram template content."""

    id: str = Field(description="Template ID (category/name)")
    name: str = Field(description="Template name")
    category: str = Field(description="Template category")
    content: str = Field(description="Template content (TOML/YAML/JSON)")
    filename: str = Field(description="Original filename")
    providers: list[str] = Field(default=[], description="Providers used in template")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "id": "aws/web-application",
                "name": "Web Application",
                "category": "aws",
                "content": '[diagram]\ntitle = "AWS Web Application"\n...',
                "filename": "web-application.toml",
                "providers": ["aws"],
            }
        }
    )


class CloudPythonCodeResponse(BaseModel):
    """Response containing generated Python code."""

    code: str = Field(description="Generated Python code")
    filename: str = Field(description="Suggested filename")

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "code": "from diagrams import Diagram\\nfrom diagrams.aws.compute import EC2\\n...",
                "filename": "cloud_diagram.py",
            }
        }
    )


# =============================================================================
# MAESTRO Agentic Threat Model Schemas
# =============================================================================


class MaestroStyle(str, Enum):
    """Available MAESTRO threat model styles."""

    DEFAULT = "ma_default"
    DARK = "ma_dark"
    BLUEPRINT = "ma_blueprint"
    SEVERITY = "ma_severity"
    COMPACT = "ma_compact"

    # SVG engine presets (require render_engine=svg; graph view only)
    SVG_DEFAULT = "sv_default"
    SVG_DARK = "sv_dark"
    SVG_SECURITY = "sv_security"
    SVG_CORPORATE = "sv_corporate"
    SVG_MINIMAL = "sv_minimal"


class MaestroView(str, Enum):
    """MAESTRO render views."""

    LAYERED = "layered"
    GRAPH = "graph"
    HEATMAP = "heatmap"


class MaestroStats(BaseModel):
    """MAESTRO threat model statistics response."""

    name: str
    total_agents: int
    total_assets: int
    total_threats: int
    total_cross_layer_threats: int
    total_mitigations: int
    unmitigated_threats: int
    patterns: list[str] = Field(default=[])
    threats_by_layer: dict[str, int] = Field(default={})
    threats_by_severity: dict[str, int] = Field(default={})
    threats_by_status: dict[str, int] = Field(default={})
    warnings: list[str] = Field(default=[])
    metadata: Optional[TemplateMetadata] = Field(default=None, description="Template metadata")


class MaestroValidationResponse(BaseModel):
    """Response for MAESTRO config validation."""

    valid: bool
    errors: list[str] = Field(default=[])
    warnings: list[str] = Field(default=[])


class MaestroCatalogThreat(BaseModel):
    """A threat entry in the MAESTRO catalog."""

    id: str
    layer: str
    name: str
    description: str = ""
    default_severity: str
    default_likelihood: str
    stride_category: Optional[str] = None
    stride_mapping: str = "informational"
    mitre_attack: Optional[str] = None
    owasp_asi: Optional[str] = Field(default=None, description="OWASP Agentic Security Initiative tag (T1/T2/T3)")
    nist_ai_rmf: Optional[str] = Field(
        default=None, description="NIST AI RMF primary function (Govern/Map/Measure/Manage)"
    )
    default_mitigations: list[str] = Field(default=[])


class MaestroCatalogResponse(BaseModel):
    """Response for the MAESTRO catalog endpoint."""

    catalog_version: str
    framework_version: str
    framework_reference: str
    layers: dict[str, dict[str, Any]] = Field(default={})
    threats: list[MaestroCatalogThreat] = Field(default=[])
    cross_layer_threats: list[dict[str, Any]] = Field(default=[])
    pattern_threats: dict[str, list[str]] = Field(default={})
    mitigations: list[dict[str, Any]] = Field(default=[])


class MaestroLayerThreatsResponse(BaseModel):
    """Threats for a single MAESTRO layer."""

    layer: str
    layer_name: str
    threats: list[MaestroCatalogThreat] = Field(default=[])


class MaestroExportFormat(str, Enum):
    """Cross-reference export targets for MAESTRO models."""

    STRIDE = "stride"
    ATTACK_GRAPH = "attack-graph"
    PRIVILEGE_GRADIENT = "privilege-gradient"


class MaestroExportResponse(BaseModel):
    """Wrapper for an exported MAESTRO cross-reference payload."""

    target_framework: str = Field(description="Target framework key (stride|attack-graph|privilege-gradient)")
    catalog_version: str = Field(description="Catalog version used for the export")
    payload: dict[str, Any] = Field(description="Exported configuration (consumable by the target module)")


class MaestroThreatDetail(BaseModel):
    """A single threat after auto-population and overrides applied."""

    id: str
    layer: str
    name: str
    description: str = ""
    target_id: str = ""
    severity: str
    likelihood: str
    status: str
    mitigations: list[str] = Field(default=[])
    stride_category: Optional[str] = None
    stride_mapping: str = "informational"
    mitre_attack: Optional[str] = None
    owasp_asi: Optional[str] = None
    nist_ai_rmf: Optional[str] = None
    from_catalog: bool


class MaestroThreatsResponse(BaseModel):
    """Filterable per-threat detail response."""

    total: int
    threats: list[MaestroThreatDetail] = Field(default=[])
    layers: list[str] = Field(default=[])
    severities: list[str] = Field(default=[])
    statuses: list[str] = Field(default=[])
