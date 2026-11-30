#
# VULNEX -Universal Security Visualization Library-
#
# File: maestro.py
# Author: Simon Roses Femerling
# Created: 2026-05-11
# Last Modified: 2026-05-11
# Version: 0.4.1
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""MAESTRO Agentic AI Threat Modeling.

Implements the MAESTRO (Multi-Agent Environment, Security, Threat, Risk, & Outcome)
framework for threat modeling agentic AI systems. Renders a 7-layer architecture
view with agents, assets, threats, and cross-layer attack chains.

Framework reference:
    https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro

Supports TOML, JSON, and YAML input formats. Ships a built-in threat catalog
(``models/maestro_catalog.json``) that auto-populates threats based on the layers
each agent touches and the architecture patterns declared by the model.
"""

import itertools
import json
import os
import zlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from graphviz import Digraph

from . import utils
from .base import VisualizationBase


class MaestroError(utils.RenderError):
    """Exception raised for MAESTRO threat model generation errors."""

    pass


class MaestroLayer(Enum):
    FOUNDATION_MODELS = "foundation-models"
    DATA_OPERATIONS = "data-operations"
    AGENT_FRAMEWORKS = "agent-frameworks"
    INFRASTRUCTURE = "infrastructure"
    OBSERVABILITY = "observability"
    SECURITY = "security"
    AGENT_ECOSYSTEM = "agent-ecosystem"


# Display order for the layered render (top to bottom) and the heatmap
# columns: the MAESTRO stack, L7 down to L1. A custom order (user surface,
# then frameworks and models, security last) read as scrambled.
# L6 (Security) was originally intended as a vertical gutter cutting across
# all bands, but a true sidebar doesn't translate cleanly to Graphviz' TB
# layout. We render it as a regular band styled distinctly to flag its
# "cross-cutting" nature, and keep a small summary note alongside.
LAYER_DISPLAY_ORDER = [
    MaestroLayer.AGENT_ECOSYSTEM,  # L7
    MaestroLayer.SECURITY,  # L6
    MaestroLayer.OBSERVABILITY,  # L5
    MaestroLayer.INFRASTRUCTURE,  # L4
    MaestroLayer.AGENT_FRAMEWORKS,  # L3
    MaestroLayer.DATA_OPERATIONS,  # L2
    MaestroLayer.FOUNDATION_MODELS,  # L1
]


class AutonomyLevel(Enum):
    REACTIVE = "reactive"
    DELIBERATIVE = "deliberative"
    LEARNING = "learning"
    SELF_MODIFYING = "self-modifying"


class ArchitecturePattern(Enum):
    SINGLE_AGENT = "single-agent"
    MULTI_AGENT = "multi-agent"
    HIERARCHICAL = "hierarchical"
    DISTRIBUTED = "distributed"
    HUMAN_IN_THE_LOOP = "human-in-the-loop"
    SELF_LEARNING = "self-learning"
    UNCONSTRAINED_CONVERSATIONAL = "unconstrained-conversational"
    TASK_ORIENTED = "task-oriented"


class ThreatStatus(Enum):
    IDENTIFIED = "identified"
    MITIGATED = "mitigated"
    ACCEPTED = "accepted"
    IN_PROGRESS = "in-progress"
    NOT_APPLICABLE = "not-applicable"


class CatalogMode(Enum):
    AUTO = "auto"
    FULL = "full"
    MANUAL = "manual"


SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_COLORS = {
    "low": "#4caf50",
    "medium": "#ffb300",
    "high": "#fb8c00",
    "critical": "#e53935",
    "unknown": "#9e9e9e",
}

# Darker severity text for the graph-view count row on light node fills
# (the bright SEVERITY_COLORS read as near-invisible on pastel cards).
SEVERITY_TEXT_ON_LIGHT = {
    "low": "#1b5e20",
    "medium": "#7a5400",
    "high": "#b23c00",
    "critical": "#b71c1c",
}

# Graph-view layer palette: (cluster fill, agent fill) per primary layer.
GRAPH_LAYER_PALETTE = {
    MaestroLayer.AGENT_ECOSYSTEM.value: ("#e3f2fd", "#90caf9"),
    MaestroLayer.AGENT_FRAMEWORKS.value: ("#f3e5f5", "#ce93d8"),
    MaestroLayer.FOUNDATION_MODELS.value: ("#e8f5e9", "#a5d6a7"),
    MaestroLayer.DATA_OPERATIONS.value: ("#fff3e0", "#ffcc80"),
    MaestroLayer.INFRASTRUCTURE.value: ("#fce4ec", "#f48fb1"),
    MaestroLayer.OBSERVABILITY.value: ("#e0f7fa", "#80deea"),
    MaestroLayer.SECURITY.value: ("#fff8e1", "#ffe082"),
}


@dataclass
class Agent:
    id: str
    name: str
    type: str = "task-oriented"
    autonomy: str = "reactive"
    goals: list[str] = field(default_factory=list)
    capabilities: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    layers: list[str] = field(default_factory=list)


@dataclass
class Asset:
    id: str
    name: str
    layer: str
    sensitivity: str = "medium"
    owner_agent: Optional[str] = None


@dataclass
class Threat:
    id: str
    layer: str
    name: str
    description: str = ""
    target_id: str = ""
    severity: str = "medium"
    likelihood: str = "medium"
    status: str = "identified"
    mitigations: list[str] = field(default_factory=list)
    stride_category: Optional[str] = None
    stride_mapping: str = "informational"
    mitre_attack: Optional[str] = None
    owasp_asi: Optional[str] = None
    nist_ai_rmf: Optional[str] = None
    from_catalog: bool = False


@dataclass
class CrossLayerThreat:
    id: str
    name: str
    layers: list[str]
    description: str = ""
    attack_chain: list[str] = field(default_factory=list)
    severity: str = "high"
    likelihood: str = "medium"


@dataclass
class Mitigation:
    id: str
    layer: str
    name: str
    type: str = "preventive"
    implemented: bool = False


class MaestroThreatModel(VisualizationBase):
    """MAESTRO agentic AI threat model.

    Renders a layered architecture view of an agentic system with auto-populated
    threats from the built-in MAESTRO catalog. Supports TOML, JSON, and YAML
    configuration files.

    Attributes:
        agents: Parsed agents keyed by id.
        assets: Parsed assets keyed by id.
        threats: All threats attached to the model (catalog + user-defined).
        cross_layer_threats: User-defined and pattern-implied cross-layer chains.
        mitigations: Mitigations referenced by threats.
        patterns: Declared architecture patterns.
        warnings: Validation warnings surfaced during load/auto-populate.
    """

    STYLE_FILE = "config_maestro.tml"
    DEFAULT_STYLE_ID = "ma_default"
    ALLOWED_EXTENSIONS = [".toml", ".tml", ".json", ".yaml", ".yml"]
    MAX_INPUT_SIZE = 10 * 1024 * 1024  # 10 MB

    CLUSTER_THRESHOLD_DEFAULT = 8

    CATALOG_FILE = "maestro_catalog.json"

    SUPPORTED_VIEWS = ("layered", "graph", "heatmap")

    def __init__(
        self,
        inputfile: str,
        outputfile: str,
        format: str = "",
        styleid: str = "",
        validate_paths: bool = True,
        view: str = "layered",
        render_engine: str = "graphviz",
    ) -> None:
        if format == "":
            format = "png"
        if styleid == "":
            styleid = None

        super().__init__(
            inputfile=inputfile,
            outputfile=outputfile,
            format=format,
            styleid=styleid,
            validate_paths=validate_paths,
            render_engine=render_engine,
        )

        self.graph: Optional[Digraph] = None
        # Matplotlib figure for heatmap render. Held alongside `self.graph` so
        # _draw_impl can dispatch to whichever renderer was used.
        self._fig: Optional[Any] = None
        self.view: str = view if view in self.SUPPORTED_VIEWS else "layered"

        # Parsed entities
        self.agents: dict[str, Agent] = {}
        self.assets: dict[str, Asset] = {}
        self.threats: dict[str, Threat] = {}
        self.cross_layer_threats: dict[str, CrossLayerThreat] = {}
        self.mitigations: dict[str, Mitigation] = {}
        self.patterns: list[str] = []

        # Config
        self.catalog_mode: str = CatalogMode.AUTO.value
        self.cluster_threshold: int = self.CLUSTER_THRESHOLD_DEFAULT
        self.clustering_enabled: bool = True

        # Catalog (lazy-loaded)
        self._catalog: Optional[dict[str, Any]] = None

        # Warnings surfaced from auto-populate and validation
        self.warnings: list[str] = []

    # ------------------------------------------------------------------ catalog

    def _load_catalog(self) -> dict[str, Any]:
        """Load the built-in MAESTRO threat catalog."""
        if self._catalog is not None:
            return self._catalog

        catalog_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "models",
            self.CATALOG_FILE,
        )

        try:
            with open(catalog_path, encoding="utf-8") as f:
                self._catalog = json.load(f)
        except OSError as e:
            raise MaestroError(f"Failed to read MAESTRO catalog: {e}") from e
        except json.JSONDecodeError as e:
            raise MaestroError(f"Invalid MAESTRO catalog JSON: {e}") from e

        return self._catalog

    def get_catalog(self) -> dict[str, Any]:
        """Public accessor for the loaded catalog."""
        return self._load_catalog()

    # --------------------------------------------------------- VisualizationBase

    def _default_style(self) -> dict[str, Any]:
        return {
            "graph": {
                "rankdir": "TB",
                "bgcolor": "white",
                "fontname": "Arial",
                "splines": "polyline",
                "nodesep": "0.6",
                "ranksep": "0.8",
                "pad": "0.5",
                "compound": "true",
            },
            "layer": {
                "style": "filled,rounded",
                "fillcolor": "#f5f5f5",
                "color": "#cccccc",
                "fontname": "Arial Bold",
                "fontsize": "14",
                "fontcolor": "#333333",
                "penwidth": "1",
            },
            "agent": {
                "shape": "box",
                "style": "filled,rounded",
                "fontname": "Arial",
                "fontsize": "11",
                "fontcolor": "white",
                "fillcolor": "#4a90d9",
                "color": "#357abd",
                "penwidth": "1.5",
                "margin": "0.2,0.1",
            },
            "asset": {
                "shape": "cylinder",
                "style": "filled",
                "fontname": "Arial",
                "fontsize": "10",
                "fontcolor": "white",
                "fillcolor": "#7e57c2",
                "color": "#5e35b1",
                "penwidth": "1.2",
            },
            "security_gutter": {
                "style": "filled,rounded",
                "fillcolor": "#fff3e0",
                "color": "#fb8c00",
                "fontname": "Arial Bold",
                "fontsize": "13",
                "fontcolor": "#e65100",
                "penwidth": "1.5",
            },
            "cross_layer_edge": {
                "style": "dashed",
                "color": "#e53935",
                "fontname": "Arial",
                "fontsize": "9",
                "fontcolor": "#c62828",
                "penwidth": "1.5",
                "arrowhead": "open",
            },
        }

    def _get_metadata_root_key(self) -> str:
        return "meta"

    def _load_impl(self) -> dict[str, Any]:
        try:
            data = utils.ReadConfigFile(self.inputfile)
        except (utils.FileError, utils.ConfigError) as e:
            self.logger.error(f"Failed to load MAESTRO model from {self.inputfile}: {e}")
            raise MaestroError(f"Failed to load MAESTRO model: {e}") from e
        except FileNotFoundError as e:
            self.logger.error(f"Input file not found: {self.inputfile}")
            raise MaestroError(f"Input file not found: {e}") from e

        self.inputdata = data
        self._parse(data)
        self._apply_render_config(data)
        self.auto_populate_threats()
        self.logger.debug(
            f"Loaded MAESTRO model: {len(self.agents)} agents, "
            f"{len(self.assets)} assets, {len(self.threats)} threats, "
            f"{len(self.cross_layer_threats)} cross-layer threats"
        )
        return data

    def _parse(self, data: dict[str, Any]) -> None:
        """Parse raw config into typed entities."""
        # Reset state in case of re-load
        self.agents = {}
        self.assets = {}
        self.threats = {}
        self.cross_layer_threats = {}
        self.mitigations = {}
        self.patterns = []
        self.warnings = []

        valid_layers = {layer.value for layer in MaestroLayer}

        # Agents
        for raw in data.get("agents", []):
            if not isinstance(raw, dict):
                continue
            agent_id = raw.get("id")
            if not agent_id:
                self.warnings.append("Agent without 'id' skipped")
                continue
            layers = [layer for layer in raw.get("layers", []) if layer in valid_layers]
            if len(layers) != len(raw.get("layers", [])):
                bad = set(raw.get("layers", [])) - valid_layers
                if bad:
                    self.warnings.append(f"Agent '{agent_id}' references unknown layers: {sorted(bad)}")
            self.agents[agent_id] = Agent(
                id=agent_id,
                name=raw.get("name", agent_id),
                type=raw.get("type", "task-oriented"),
                autonomy=raw.get("autonomy", "reactive"),
                goals=list(raw.get("goals", [])),
                capabilities=list(raw.get("capabilities", [])),
                tools=list(raw.get("tools", [])),
                layers=layers,
            )

        # Assets
        for raw in data.get("assets", []):
            if not isinstance(raw, dict):
                continue
            asset_id = raw.get("id")
            if not asset_id:
                continue
            layer = raw.get("layer")
            if layer not in valid_layers:
                self.warnings.append(f"Asset '{asset_id}' uses unknown layer '{layer}'")
                continue
            self.assets[asset_id] = Asset(
                id=asset_id,
                name=raw.get("name", asset_id),
                layer=layer,
                sensitivity=raw.get("sensitivity", "medium"),
                owner_agent=raw.get("owner_agent"),
            )

        # Architecture patterns
        arch = data.get("architecture", {})
        if isinstance(arch, dict):
            valid_patterns = {p.value for p in ArchitecturePattern}
            for pat in arch.get("patterns", []):
                if pat in valid_patterns:
                    self.patterns.append(pat)
                else:
                    self.warnings.append(f"Unknown architecture pattern: {pat}")

        # Catalog mode
        catalog_cfg = data.get("catalog", {})
        if isinstance(catalog_cfg, dict):
            mode = catalog_cfg.get("mode", CatalogMode.AUTO.value)
            if mode in {m.value for m in CatalogMode}:
                self.catalog_mode = mode
            else:
                self.warnings.append(f"Unknown catalog mode '{mode}', using 'auto'")

        # Mitigations (user-defined override catalog)
        for raw in data.get("mitigations", []):
            if not isinstance(raw, dict):
                continue
            mit_id = raw.get("id")
            if not mit_id:
                continue
            self.mitigations[mit_id] = Mitigation(
                id=mit_id,
                layer=raw.get("layer", "security"),
                name=raw.get("name", mit_id),
                type=raw.get("type", "preventive"),
                implemented=bool(raw.get("implemented", False)),
            )

        # User-defined threat overrides — stored for later application after
        # auto-populate, so user values win.
        self._threat_overrides = [t for t in data.get("threats", []) if isinstance(t, dict)]

        # Cross-layer threats (user-defined)
        for raw in data.get("cross_layer_threats", []):
            if not isinstance(raw, dict):
                continue
            clt_id = raw.get("id")
            if not clt_id:
                continue
            layers = [layer for layer in raw.get("layers", []) if layer in valid_layers]
            self.cross_layer_threats[clt_id] = CrossLayerThreat(
                id=clt_id,
                name=raw.get("name", clt_id),
                description=raw.get("description", ""),
                layers=layers,
                attack_chain=list(raw.get("attack_chain", [])),
                severity=raw.get("severity", "high"),
                likelihood=raw.get("likelihood", "medium"),
            )

    def _apply_render_config(self, data: dict[str, Any]) -> None:
        """Apply render-time configuration (clustering, etc.)."""
        render_cfg = data.get("render", {})
        if not isinstance(render_cfg, dict):
            return

        clustering = render_cfg.get("clustering", "auto")
        self.clustering_enabled = clustering != "off"

        threshold = render_cfg.get("cluster_threshold")
        if isinstance(threshold, int) and threshold > 0:
            self.cluster_threshold = threshold

    # ---------------------------------------------------------- auto-populate

    def auto_populate_threats(self) -> None:
        """Attach catalog threats based on declared layers, agents, and patterns.

        Resolved decisions:
        - **Pattern x layer mismatch**: if a pattern implies threats on a layer
          that no agent touches, emit a warning and do NOT attach those threats.
        - **Catalog mode "manual"**: skip auto-population entirely.
        - **Catalog mode "full"**: attach every catalog threat to every agent
          touching the threat's layer.
        - **Catalog mode "auto"** (default): attach catalog threats only for
          layers actually declared by agents, plus pattern threats whose layer
          is covered.
        """
        if self.catalog_mode == CatalogMode.MANUAL.value:
            self._apply_threat_overrides()
            return

        catalog = self._load_catalog()
        catalog_threats: dict[str, dict[str, Any]] = {t["id"]: t for t in catalog.get("threats", [])}
        catalog_cross: dict[str, dict[str, Any]] = {t["id"]: t for t in catalog.get("cross_layer_threats", [])}
        pattern_map: dict[str, list[str]] = catalog.get("pattern_threats", {})

        # Compute layers actually declared across all agents
        declared_layers: set[str] = set()
        for agent in self.agents.values():
            declared_layers.update(agent.layers)

        # 1) Attach threats matching declared layers (one threat per agent that
        # touches the layer).
        for _threat_id, ct in catalog_threats.items():
            layer = ct["layer"]
            if self.catalog_mode == CatalogMode.AUTO.value and layer not in declared_layers:
                continue
            # Find agents whose layers include this layer
            targets = [a for a in self.agents.values() if layer in a.layers]
            for target in targets:
                self._attach_threat_for_agent(ct, target.id)

            # If FULL mode and no agent touches the layer, still attach one
            # untargeted instance to surface the layer's threats.
            if self.catalog_mode == CatalogMode.FULL.value and not targets:
                self._attach_threat_for_agent(ct, "")

        # 2) Pattern-specific threats — attach only when at least one agent
        # touches the relevant layer.
        for pattern in self.patterns:
            for threat_id in pattern_map.get(pattern, []):
                # Cross-layer-pattern threats
                if threat_id in catalog_cross:
                    clt = catalog_cross[threat_id]
                    covered = any(layer in declared_layers for layer in clt["layers"])
                    if not covered:
                        self.warnings.append(
                            f"Pattern '{pattern}' implies cross-layer threat "
                            f"'{threat_id}' but no agent covers its layers — skipping"
                        )
                        continue
                    if clt["id"] not in self.cross_layer_threats:
                        self.cross_layer_threats[clt["id"]] = CrossLayerThreat(
                            id=clt["id"],
                            name=clt["name"],
                            description=clt.get("description", ""),
                            layers=list(clt["layers"]),
                            attack_chain=[],
                            severity=clt.get("default_severity", "high"),
                            likelihood=clt.get("default_likelihood", "medium"),
                        )
                    continue

                ct = catalog_threats.get(threat_id)
                if not ct:
                    continue
                layer = ct["layer"]
                if layer not in declared_layers:
                    self.warnings.append(
                        f"Pattern '{pattern}' implies threat '{threat_id}' "
                        f"on layer '{layer}' but no agent touches that layer — skipping"
                    )
                    continue
                targets = [a for a in self.agents.values() if layer in a.layers]
                for target in targets:
                    self._attach_threat_for_agent(ct, target.id)

        # 3) Apply user overrides last so they win
        self._apply_threat_overrides()

    def _attach_threat_for_agent(self, catalog_threat: dict[str, Any], agent_id: str) -> None:
        """Attach a catalog threat to an agent (idempotent by composite id)."""
        composite_id = f"{catalog_threat['id']}@{agent_id}" if agent_id else catalog_threat["id"]
        if composite_id in self.threats:
            return
        self.threats[composite_id] = Threat(
            id=composite_id,
            layer=catalog_threat["layer"],
            name=catalog_threat["name"],
            description=catalog_threat.get("description", ""),
            target_id=agent_id,
            severity=catalog_threat.get("default_severity", "medium"),
            likelihood=catalog_threat.get("default_likelihood", "medium"),
            status=ThreatStatus.IDENTIFIED.value,
            mitigations=list(catalog_threat.get("default_mitigations", [])),
            stride_category=catalog_threat.get("stride_category"),
            stride_mapping=catalog_threat.get("stride_mapping", "informational"),
            mitre_attack=catalog_threat.get("mitre_attack"),
            owasp_asi=catalog_threat.get("owasp_asi"),
            nist_ai_rmf=catalog_threat.get("nist_ai_rmf"),
            from_catalog=True,
        )

    def _apply_threat_overrides(self) -> None:
        """Apply user-supplied threat overrides on top of auto-populated set."""
        for raw in getattr(self, "_threat_overrides", []):
            catalog_id = raw.get("id")
            if not catalog_id:
                continue
            target_id = raw.get("target", "")
            composite_id = f"{catalog_id}@{target_id}" if target_id else catalog_id

            existing = self.threats.get(composite_id)
            if existing is None:
                # User added a threat not auto-populated — create a fresh entry
                self.threats[composite_id] = Threat(
                    id=composite_id,
                    layer=raw.get("layer", "agent-ecosystem"),
                    name=raw.get("name", catalog_id),
                    description=raw.get("description", ""),
                    target_id=target_id,
                    severity=raw.get("severity", "medium"),
                    likelihood=raw.get("likelihood", "medium"),
                    status=raw.get("status", ThreatStatus.IDENTIFIED.value),
                    mitigations=list(raw.get("mitigations", [])),
                    stride_category=raw.get("stride_category"),
                    stride_mapping=raw.get("stride_mapping", "informational"),
                    mitre_attack=raw.get("mitre_attack"),
                    owasp_asi=raw.get("owasp_asi"),
                    nist_ai_rmf=raw.get("nist_ai_rmf"),
                    from_catalog=False,
                )
                continue

            # Override fields when provided
            for attr in ("severity", "likelihood", "status", "description"):
                if raw.get(attr):
                    setattr(existing, attr, raw[attr])
            if "mitigations" in raw and isinstance(raw["mitigations"], list):
                existing.mitigations = list(raw["mitigations"])
            for attr in ("mitre_attack", "owasp_asi", "nist_ai_rmf"):
                if raw.get(attr):
                    setattr(existing, attr, raw[attr])

    # ----------------------------------------------------------------- render

    def _render_impl(self) -> None:
        # Render config from the loaded file overrides the constructor-provided view
        render_cfg = self.inputdata.get("render", {}) if isinstance(self.inputdata, dict) else {}
        configured_view = render_cfg.get("view") if isinstance(render_cfg, dict) else None
        view = configured_view or self.view
        if view not in self.SUPPORTED_VIEWS:
            view = "layered"
        self.view = view

        if view == "heatmap":
            self._render_heatmap()
            return
        if view == "graph":
            self._render_graph()
            return
        self._render_layered()

    def _render_layered(self) -> None:
        title = self.inputdata.get("meta", {}).get("name", "MAESTRO Threat Model")

        graph_style = self.style.get("graph", self._default_style()["graph"])
        layer_style = self.style.get("layer", self._default_style()["layer"])
        agent_style = self.style.get("agent", self._default_style()["agent"])
        asset_style = self.style.get("asset", self._default_style()["asset"])
        cross_style = self.style.get("cross_layer_edge", self._default_style()["cross_layer_edge"])

        self.graph = Digraph(name=title, format=self.format)
        self.graph.attr(**utils.stringify_dict(graph_style))
        self.graph.attr(label=title, labelloc="t", fontsize="16")

        # Background colors per band
        layer_colors = {
            MaestroLayer.AGENT_ECOSYSTEM.value: "#e3f2fd",
            MaestroLayer.AGENT_FRAMEWORKS.value: "#f3e5f5",
            MaestroLayer.FOUNDATION_MODELS.value: "#e8f5e9",
            MaestroLayer.DATA_OPERATIONS.value: "#fff3e0",
            MaestroLayer.INFRASTRUCTURE.value: "#fce4ec",
            MaestroLayer.OBSERVABILITY.value: "#e0f7fa",
            MaestroLayer.SECURITY.value: "#fff8e1",
        }

        previous_layer_key: Optional[str] = None

        for layer in LAYER_DISPLAY_ORDER:
            layer_key = layer.value
            display_name = self._layer_display_name(layer_key)

            with self.graph.subgraph(name=f"cluster_{layer_key}") as sub:
                sub_attrs = utils.stringify_dict(layer_style.copy())
                fill = sub_attrs.pop("fillcolor", layer_colors.get(layer_key, "#f5f5f5"))
                border = sub_attrs.pop("color", "#cccccc")
                sub.attr(
                    label=display_name,
                    fillcolor=fill,
                    color=border,
                    **{k: v for k, v in sub_attrs.items() if k != "label"},
                )

                if layer == MaestroLayer.SECURITY:
                    # Inline summary inside the L6 band (cross-cutting layer).
                    sub.node(
                        utils.sanitize_node_id("security_summary"),
                        self._security_gutter_label(),
                        fontsize="10",
                        **self._note_style("security"),
                    )

                self._render_layer_contents(sub, layer_key, agent_style, asset_style)

            # Vertical ordering: prefer an agent that touches both adjacent
            # bands — an invisible edge between the agent's per-band copies
            # both forces the bands to stack AND aligns them horizontally on
            # that agent's column. Falls back to a per-cluster anchor pair
            # when no agent spans the boundary.
            if previous_layer_key is not None:
                spine_agent = next(
                    (a for a in self.agents.values() if previous_layer_key in a.layers and layer_key in a.layers),
                    None,
                )
                if spine_agent is not None:
                    self.graph.edge(
                        self._agent_node_id(spine_agent.id, previous_layer_key),
                        self._agent_node_id(spine_agent.id, layer_key),
                        style="invis",
                        weight="10",
                    )
                else:
                    # No shared agent; fall back to assets or per-band anchors.
                    self._add_fallback_band_order(previous_layer_key, layer_key)

            previous_layer_key = layer_key

        # Cross-layer threats — dashed edges between agents in their layers,
        # labelled by id; the names go in one note (full names on parallel
        # edges ran into each other).
        drawn = [clt for clt in self.cross_layer_threats.values() if self._render_cross_layer(clt, cross_style)]
        if drawn:
            rows = "".join(f"{utils.escape_dot_label(c.id)} — {utils.escape_dot_label(c.name)}\\l" for c in drawn)
            self.graph.node(
                utils.sanitize_node_id("cross_layer_legend"),
                f"Cross-layer threats\\l{rows}",
                fontsize="9",
                **self._note_style("cross_layer"),
            )

        self.logger.debug(
            f"Rendered MAESTRO model with {len(self.agents)} agents, "
            f"{len(self.threats)} threats, "
            f"{len(self.cross_layer_threats)} cross-layer threats"
        )

    # Note colors (fill, text) on light and on dark pages
    _NOTE_COLORS = {
        "security": (("#ffe0b2", "#bf360c"), ("#3e2c1c", "#ffcc80")),
        "cross_layer": (("#ffebee", "#b71c1c"), ("#3b1d24", "#ff8a80")),
    }

    def _note_style(self, kind: str) -> dict[str, str]:
        """Graphviz attributes for a summary note, following the preset.

        Dark presets get dark notes (light ones glared on the page) and every
        preset its own font (blueprint is monospace).
        """
        graph_style = self.style.get("graph", {}) if isinstance(self.style, dict) else {}
        dark = utils.is_dark_color(str(graph_style.get("bgcolor", "white")))
        fill, text = self._NOTE_COLORS[kind][1 if dark else 0]
        return {
            "shape": "note",
            "style": "filled",
            "fillcolor": fill,
            "fontcolor": text,
            "color": text,
            "fontname": str(graph_style.get("fontname", "Arial")),
        }

    def _layer_display_name(self, layer_key: str) -> str:
        catalog = self._load_catalog()
        layers = catalog.get("layers", {})
        entry = layers.get(layer_key, {})
        layer_id = entry.get("id", "?")
        name = entry.get("name", layer_key)
        return f"L{layer_id} — {name}"

    def _add_fallback_band_order(self, prev_layer: str, next_layer: str) -> None:
        """If no agent spans two adjacent bands, place a tiny invisible anchor
        in each and edge them so Graphviz still stacks the bands vertically.
        Picks an asset in each band when available to avoid adding pure-noise
        nodes; falls back to fresh anchor points otherwise.
        """

        def pick_node(layer_key: str) -> str:
            asset = next((a for a in self.assets.values() if a.layer == layer_key), None)
            if asset is not None:
                return utils.sanitize_node_id(f"asset_{asset.id}")
            anchor = utils.sanitize_node_id(f"anchor_{layer_key}")
            with self.graph.subgraph(name=f"cluster_{layer_key}") as sub:
                sub.node(anchor, "", shape="point", style="invis", width="0", height="0")
            return anchor

        self.graph.edge(
            pick_node(prev_layer),
            pick_node(next_layer),
            style="invis",
            weight="10",
        )

    def _agent_node_id(self, agent_id: str, layer_key: str) -> str:
        """Composite Graphviz node id for an agent within a specific layer band.

        Graphviz dedupes by node id, so rendering an agent in multiple layer
        clusters (which is the natural MAESTRO model — agents span layers)
        requires a distinct id per (agent, layer) pair.
        """
        return utils.sanitize_node_id(f"{agent_id}__{layer_key}")

    def _render_layer_contents(
        self,
        sub: Any,
        layer_key: str,
        agent_style: dict[str, Any],
        asset_style: dict[str, Any],
    ) -> None:
        """Render agents and assets within a single layer band.

        Agents declaring this layer get a layer-scoped node (`agent.id__layer`)
        so the same agent can appear in every layer it touches.
        """
        agents_in_layer = [a for a in self.agents.values() if layer_key in a.layers]
        assets_in_layer = [a for a in self.assets.values() if a.layer == layer_key]

        agent_attrs = utils.stringify_dict(agent_style)
        asset_attrs = utils.stringify_dict(asset_style)

        # Auto-clustering when count exceeds threshold
        if self.clustering_enabled and len(agents_in_layer) > self.cluster_threshold:
            self._render_clustered_agents(sub, layer_key, agents_in_layer, agent_attrs)
        else:
            for agent in agents_in_layer:
                node_id = self._agent_node_id(agent.id, layer_key)
                label = self._agent_label_for_layer(agent, layer_key)
                sub.node(node_id, label, **self._agent_node_attrs(agent, layer_key, agent_attrs))

        for asset in assets_in_layer:
            label = self._asset_label(asset)
            sub.node(utils.sanitize_node_id(f"asset_{asset.id}"), label, **asset_attrs)

    # Light severity tints for color_by="severity" (dark preset text stays readable)
    _SEVERITY_TINTS = {
        "critical": "#ffcdd2",
        "high": "#ffe0b2",
        "medium": "#fff9c4",
        "low": "#dcedc8",
        "unknown": "#eceff1",
    }

    def _agent_node_attrs(self, agent: Agent, layer_key: str, agent_attrs: dict[str, str]) -> dict[str, str]:
        """Per-agent node attributes; ``color_by = "severity"`` tints by worst open threat.

        ma_severity used one flat orange for every agent, so the preset
        named for severity did not encode it.
        """
        attrs = {k: v for k, v in agent_attrs.items() if k != "color_by"}
        if agent_attrs.get("color_by") == "severity":
            worst = self._max_severity_for_agent_in_layer(agent.id, layer_key)
            attrs["fillcolor"] = self._SEVERITY_TINTS.get(worst, self._SEVERITY_TINTS["unknown"])
            attrs["color"] = SEVERITY_COLORS.get(worst, "#9e9e9e")
        return attrs

    def _render_clustered_agents(
        self,
        sub: Any,
        layer_key: str,
        agents_in_layer: list[Agent],
        agent_attrs: dict[str, str],
    ) -> None:
        """Group agents by type into subclusters when a layer is crowded."""
        by_type: dict[str, list[Agent]] = {}
        for agent in agents_in_layer:
            by_type.setdefault(agent.type, []).append(agent)

        for agent_type, members in by_type.items():
            cluster_name = f"cluster_{layer_key}_{utils.sanitize_node_id(agent_type)}"
            severities = [self._max_severity_for_agent_in_layer(a.id, layer_key) for a in members]
            worst = max(
                severities,
                key=lambda s: SEVERITY_RANK.get(s, 0),
                default="unknown",
            )
            badge = f"{len(members)} agents | worst: {worst}"

            with sub.subgraph(name=cluster_name) as cluster:
                cluster.attr(
                    label=f"{agent_type}\\n{badge}",
                    style="dashed",
                    color=SEVERITY_COLORS.get(worst, "#9e9e9e"),
                    fontname="Arial",
                    fontsize="10",
                )
                for agent in members:
                    node_id = self._agent_node_id(agent.id, layer_key)
                    label = self._agent_label_for_layer(agent, layer_key)
                    cluster.node(node_id, label, **self._agent_node_attrs(agent, layer_key, agent_attrs))

    @staticmethod
    def _severity_badge(worst: str, count: int) -> str:
        """Open-threat line: a severity-colored marker, then plain text.

        Coloring the whole line read poorly on the preset agent fills (red /
        orange text on blue); the text now keeps the node's font color.
        """
        color = SEVERITY_COLORS.get(worst, "#9e9e9e")
        return f"<BR/><FONT POINT-SIZE='9'><FONT COLOR='{color}'>\u25cf</FONT> {count} open ({worst})</FONT>"

    def _agent_label(self, agent: Agent) -> str:
        """Aggregate label (all layers) — kept for callers that want the
        whole-agent view; the layered renderer uses _agent_label_for_layer."""
        worst = self._max_severity_for_agent(agent.id)
        threat_count = sum(
            1
            for t in self.threats.values()
            if t.target_id == agent.id
            and t.status
            not in (
                ThreatStatus.MITIGATED.value,
                ThreatStatus.NOT_APPLICABLE.value,
            )
        )
        severity_label = ""
        if threat_count > 0:
            severity_label = self._severity_badge(worst, threat_count)
        return (
            f"<<B>{utils.escape_html_label(agent.name)}</B>"
            f"<BR/><FONT POINT-SIZE='9'><I>{utils.escape_html_label(agent.type)} "
            f"| {utils.escape_html_label(agent.autonomy)}</I></FONT>"
            f"{severity_label}>"
        )

    def _agent_label_for_layer(self, agent: Agent, layer_key: str) -> str:
        """Layer-scoped agent label: badge shows threats targeting the agent
        ON THIS LAYER only, so each band's view of the agent reflects its own
        risk surface."""
        layer_threats = [
            t
            for t in self.threats.values()
            if t.target_id == agent.id
            and t.layer == layer_key
            and t.status
            not in (
                ThreatStatus.MITIGATED.value,
                ThreatStatus.NOT_APPLICABLE.value,
            )
        ]
        severity_label = ""
        if layer_threats:
            worst = max(
                (t.severity for t in layer_threats),
                key=lambda s: SEVERITY_RANK.get(s, 0),
            )
            severity_label = self._severity_badge(worst, len(layer_threats))
        return (
            f"<<B>{utils.escape_html_label(agent.name)}</B>"
            f"<BR/><FONT POINT-SIZE='9'><I>{utils.escape_html_label(agent.type)} "
            f"| {utils.escape_html_label(agent.autonomy)}</I></FONT>"
            f"{severity_label}>"
        )

    def _max_severity_for_agent_in_layer(self, agent_id: str, layer_key: str) -> str:
        layer_threats = [
            t
            for t in self.threats.values()
            if t.target_id == agent_id
            and t.layer == layer_key
            and t.status
            not in (
                ThreatStatus.MITIGATED.value,
                ThreatStatus.NOT_APPLICABLE.value,
            )
        ]
        if not layer_threats:
            return "unknown"
        return max(
            (t.severity for t in layer_threats),
            key=lambda s: SEVERITY_RANK.get(s, 0),
        )

    def _asset_label(self, asset: Asset) -> str:
        return (
            f"<<B>{utils.escape_html_label(asset.name)}</B>"
            f"<BR/><FONT POINT-SIZE='9'>sensitivity: "
            f"{utils.escape_html_label(asset.sensitivity)}</FONT>>"
        )

    def _max_severity_for_agent(self, agent_id: str) -> str:
        agent_threats = [
            t
            for t in self.threats.values()
            if t.target_id == agent_id
            and t.status
            not in (
                ThreatStatus.MITIGATED.value,
                ThreatStatus.NOT_APPLICABLE.value,
            )
        ]
        if not agent_threats:
            return "unknown"
        return max(
            (t.severity for t in agent_threats),
            key=lambda s: SEVERITY_RANK.get(s, 0),
        )

    def _security_gutter_label(self) -> str:
        detective_count = sum(1 for m in self.mitigations.values() if m.type == "detective" and m.implemented)
        preventive_count = sum(1 for m in self.mitigations.values() if m.type == "preventive" and m.implemented)
        return f"Security & Compliance\\n{preventive_count} preventive | {detective_count} detective"

    def _render_cross_layer(self, clt: CrossLayerThreat, cross_style: dict[str, Any]) -> bool:
        """Render a cross-layer threat as a dashed chain of edges between the
        layer-scoped agent nodes corresponding to each chain step."""
        edge_attrs = utils.stringify_dict(cross_style)

        # Resolve each attack_chain step to a (target_agent, layer) pair so we
        # can connect the agent's node IN THAT LAYER -- which is the visual
        # whole point of "cross-layer" threats.
        chain_node_ids: list[str] = []
        for threat_ref in clt.attack_chain:
            for tid, threat in self.threats.items():
                if (tid == threat_ref or threat.id.startswith(f"{threat_ref}@")) and threat.target_id:
                    chain_node_ids.append(self._agent_node_id(threat.target_id, threat.layer))
                    break

        # Fallback: pick one agent per layer the chain spans.
        if not chain_node_ids:
            for layer_value in clt.layers:
                agent = next(
                    (a for a in self.agents.values() if layer_value in a.layers),
                    None,
                )
                if agent:
                    chain_node_ids.append(self._agent_node_id(agent.id, layer_value))

        if len(chain_node_ids) < 2:
            return False

        label = f" {clt.id}"
        tooltip = f"{clt.id}: {clt.name}"
        for src, tgt in itertools.pairwise(chain_node_ids):
            self.graph.edge(src, tgt, label=label, tooltip=tooltip, **edge_attrs)
            label = ""  # Only label the first edge of the chain
        return True

    # Graph-view theme state, set per render by _render_graph.
    _graph_dark = False
    _graph_agent_fill = "#0f3460"

    # 8-color palette for chain edges. Hashing the chain id into this list
    # keeps colors stable across re-renders of the same model. Picked to be
    # legible against light AND dark style preset backgrounds.
    _CHAIN_PALETTE = (
        "#1976d2",  # blue
        "#d32f2f",  # red
        "#388e3c",  # green
        "#f57c00",  # orange
        "#7b1fa2",  # purple
        "#0097a7",  # teal
        "#c2185b",  # pink
        "#8d6e63",  # brown (#5d4037 vanished on dark presets)
    )

    def _chain_labels_mode(self) -> str:
        """``[render] chain_labels``: "first" (default, keeps dense models
        readable), "all", or "off". Shared by the Graphviz and SVG engines."""
        render_cfg = self.inputdata.get("render", {}) if isinstance(self.inputdata, dict) else {}
        requested = render_cfg.get("chain_labels", "first") if isinstance(render_cfg, dict) else "first"
        return requested if requested in ("all", "first", "off") else "first"

    def _security_counts(self) -> tuple[int, int]:
        """(preventive, detective) implemented mitigation counts for the L6 note."""
        preventive = sum(1 for m in self.mitigations.values() if m.type == "preventive" and m.implemented)
        detective = sum(1 for m in self.mitigations.values() if m.type == "detective" and m.implemented)
        return preventive, detective

    def _chain_color(self, chain_id: str) -> str:
        """Deterministic color for a cross-layer chain, hashed from its id.

        crc32, not ``hash()``: str hashing is randomized per process, so
        colors changed between runs.
        """
        idx = zlib.crc32(chain_id.encode("utf-8")) % len(self._CHAIN_PALETTE)
        return self._CHAIN_PALETTE[idx]

    def _primary_layer(self, agent: Agent) -> str:
        """The primary layer used to place an agent in graph-view clusters."""
        return agent.layers[0] if agent.layers else MaestroLayer.AGENT_FRAMEWORKS.value

    def _agent_graph_label(self, agent: Agent, fill: Optional[str] = None) -> str:
        """Graph-view node label: name + type/autonomy + severity counts row.

        Aggregates threats across all layers (the graph view collapses layer
        information into the cluster placement, so the badge sums everything
        targeting the agent).
        """
        counts = {"low": 0, "medium": 0, "high": 0, "critical": 0}
        for t in self.threats.values():
            if t.target_id != agent.id:
                continue
            if t.status in (
                ThreatStatus.MITIGATED.value,
                ThreatStatus.NOT_APPLICABLE.value,
            ):
                continue
            if t.severity in counts:
                counts[t.severity] += 1

        sev_row = ""
        if any(counts.values()):
            parts = []
            for sev, n in (
                ("critical", counts["critical"]),
                ("high", counts["high"]),
                ("medium", counts["medium"]),
                ("low", counts["low"]),
            ):
                if n > 0:
                    # By the node's own fill, not the page: blueprint puts
                    # pale nodes on a dark page (bright orange on pale blue)
                    light_fill = utils.readable_text_color(fill) == "#1f2937" if fill else not self._graph_dark
                    palette = SEVERITY_TEXT_ON_LIGHT if light_fill else SEVERITY_COLORS
                    color = palette.get(sev, "#9e9e9e")
                    parts.append(f"<FONT COLOR='{color}'>{sev[0].upper()}:{n}</FONT>")
            sev_row = f"<BR/><FONT POINT-SIZE='9'>{' '.join(parts)}</FONT>"

        return (
            f"<<B>{utils.escape_html_label(agent.name)}</B>"
            f"<BR/><FONT POINT-SIZE='9'><I>{utils.escape_html_label(agent.type)} "
            f"| {utils.escape_html_label(agent.autonomy)}</I></FONT>"
            f"{sev_row}>"
        )

    def _render_graph(self) -> None:
        """Render the agent-centric graph view.

        Agents become nodes, clustered into Graphviz subgraphs by their primary
        MAESTRO layer (`agent.layers[0]`). Cross-layer threats with a non-trivial
        attack chain materialise as directed edges between the targeted agents,
        colored deterministically per chain id; single-hop cross-layer threats
        render as dashed gray edges. L6 (Security) is a floating note rather
        than a peer cluster, mirroring V1's treatment of the cross-cutting layer.

        Distinct from `to_attack_graph()`: that exports a config dict consumed
        by the AttackGraphs module; this paints MAESTRO's own picture in
        MAESTRO terminology.
        """
        title = self.inputdata.get("meta", {}).get("name", "MAESTRO Threat Model")

        graph_style = self.style.get("graph", self._default_style()["graph"])
        layer_style = self.style.get("layer", self._default_style()["layer"])
        agent_style = self.style.get("agent", self._default_style()["agent"])
        cross_style = self.style.get("cross_layer_edge", self._default_style()["cross_layer_edge"])

        # Direction: LR by default (chains read left-to-right). Allow opt-in to TB.
        render_cfg = self.inputdata.get("render", {}) if isinstance(self.inputdata, dict) else {}
        direction = str(render_cfg.get("graph_direction", "LR")).upper() if isinstance(render_cfg, dict) else "LR"
        if direction not in ("LR", "TB"):
            self.warnings.append(f"Unknown graph_direction '{direction}', falling back to LR")
            direction = "LR"

        chain_labels_mode = self._chain_labels_mode()

        # Dark presets (ma_dark, ma_blueprint) keep their own dark cluster and
        # agent fills and carry the layer identity in the borders; light
        # presets use the pastel layer palette with dark text.
        self._graph_dark = utils.is_dark_color(str(graph_style.get("bgcolor", "white")))

        self.graph = Digraph(name=title, format=self.format)
        graph_attrs = utils.stringify_dict(graph_style.copy())
        # Override layout direction for this view regardless of preset's value.
        graph_attrs["rankdir"] = direction
        self.graph.attr(**graph_attrs)
        self.graph.attr(label=title, labelloc="t", fontsize="16")

        # Group agents by primary layer (only layers that actually have agents
        # get clusters — keeps the canvas compact unlike V1 which always shows
        # all 7 bands).
        by_primary_layer: dict[str, list[Agent]] = {}
        for agent in self.agents.values():
            key = self._primary_layer(agent)
            # Security (L6) is rendered as a floating note, not a cluster, to
            # respect its cross-cutting semantics.
            if key == MaestroLayer.SECURITY.value:
                continue
            by_primary_layer.setdefault(key, []).append(agent)

        agent_attrs = utils.stringify_dict(agent_style)
        # Light presets: the per-node fill is the agent's primary-layer color
        # (links agent to layer at a glance), so text must be dark. Dark
        # presets keep the preset's own fill and light text.
        # color_by = "severity" (ma_severity) tints agents by their worst
        # open threat in this view too (it used to be layered-only)
        self._graph_color_by = agent_attrs.pop("color_by", None)
        self._graph_agent_fill = agent_attrs.pop("fillcolor", "#0f3460")
        if not self._graph_dark:
            agent_attrs["fontcolor"] = "#1f2937"

        # Render one cluster per layer in canonical display order, but skip
        # empty layers.
        for layer in LAYER_DISPLAY_ORDER:
            layer_key = layer.value
            members = by_primary_layer.get(layer_key, [])
            if not members:
                continue

            display_name = self._layer_display_name(layer_key)
            pastel, accent = GRAPH_LAYER_PALETTE.get(layer_key, ("#f5f5f5", "#bdbdbd"))
            if self._graph_dark:
                cluster_fill = str(layer_style.get("fillcolor", "#16213e"))
                cluster_border = accent
            else:
                cluster_fill, cluster_border = pastel, "#bdbdbd"

            with self.graph.subgraph(name=f"cluster_graph_{layer_key}") as sub:
                sub_attrs = utils.stringify_dict(layer_style.copy())
                # Pop conflict keys then override.
                sub_attrs.pop("fillcolor", None)
                sub_attrs.pop("color", None)
                sub.attr(
                    label=display_name,
                    style="filled,rounded",
                    fillcolor=cluster_fill,
                    color=cluster_border,
                    **{k: v for k, v in sub_attrs.items() if k not in ("label", "style")},
                )

                # Auto-cluster crowded layers (re-use V1 threshold semantics).
                if self.clustering_enabled and len(members) > self.cluster_threshold:
                    self._render_graph_clustered_agents(sub, layer_key, members, agent_attrs)
                else:
                    for agent in members:
                        self._render_graph_agent_node(sub, agent, agent_attrs, layer_key)

        # L6 (Security): floating note summarising detective vs preventive
        # mitigation coverage. Placed outside any cluster.
        if self.mitigations:
            self.graph.node(
                utils.sanitize_node_id("security_summary_graph"),
                self._security_gutter_label(),
                fontsize="10",
                **self._note_style("security"),
            )

        # Cross-layer threats: chain edges (colored per chain) or single dashed.
        self._render_graph_chain_edges(cross_style, chain_labels_mode)

        self.logger.debug(
            f"Rendered MAESTRO graph view: {len(self.agents)} agents, "
            f"{sum(1 for cs in by_primary_layer.values())} clusters, "
            f"{len(self.cross_layer_threats)} chains"
        )

    def _render_graph_agent_node(
        self,
        sub: Any,
        agent: Agent,
        agent_attrs: dict[str, str],
        layer_key: str,
    ) -> None:
        """Place a single agent node inside its primary-layer cluster."""
        node_id = utils.sanitize_node_id(f"graph_agent_{agent.id}")
        # Light presets: per-agent fill from the primary layer (a darker
        # variant of the cluster fill). Dark presets: the preset's own fill,
        # with the layer color carried by the border.
        layer_accent = GRAPH_LAYER_PALETTE.get(layer_key, ("#f5f5f5", "#90caf9"))[1]
        node_fill = self._graph_agent_fill if self._graph_dark else layer_accent
        # Border severity-driven: red & thicker if agent owns any critical
        # unmitigated threat.
        worst = self._max_severity_for_agent(agent.id)
        default_border = layer_accent if self._graph_dark else "#616161"
        border_color = SEVERITY_COLORS.get(worst, "#616161") if worst == "critical" else default_border
        penwidth = "2" if worst == "critical" else "1.2"
        if getattr(self, "_graph_color_by", None) == "severity":
            node_fill = self._SEVERITY_TINTS.get(worst, self._SEVERITY_TINTS["unknown"])
            border_color = SEVERITY_COLORS.get(worst, "#9e9e9e")
        label = self._agent_graph_label(agent, node_fill)
        sub.node(
            node_id,
            label,
            fillcolor=node_fill,
            color=border_color,
            penwidth=penwidth,
            **{k: v for k, v in agent_attrs.items() if k not in ("fillcolor", "color", "penwidth")},
        )

    def _render_graph_clustered_agents(
        self,
        sub: Any,
        layer_key: str,
        members: list[Agent],
        agent_attrs: dict[str, str],
    ) -> None:
        """Group agents by type into subclusters when a primary layer is crowded."""
        by_type: dict[str, list[Agent]] = {}
        for agent in members:
            by_type.setdefault(agent.type, []).append(agent)

        for agent_type, type_members in by_type.items():
            cluster_name = f"cluster_graph_{layer_key}_{utils.sanitize_node_id(agent_type)}"
            severities = [self._max_severity_for_agent(a.id) for a in type_members]
            worst = max(
                severities,
                key=lambda s: SEVERITY_RANK.get(s, 0),
                default="unknown",
            )
            badge = f"{len(type_members)} agents | worst: {worst}"

            with sub.subgraph(name=cluster_name) as cluster:
                cluster.attr(
                    label=f"{agent_type}\\n{badge}",
                    style="dashed",
                    color=SEVERITY_COLORS.get(worst, "#9e9e9e"),
                    fontname="Arial",
                    fontsize="10",
                )
                for agent in type_members:
                    self._render_graph_agent_node(cluster, agent, agent_attrs, layer_key)

    def _render_graph_chain_edges(
        self,
        cross_style: dict[str, Any],
        chain_labels_mode: str,
    ) -> None:
        """Render cross-layer threats as directed edges between agent nodes.

        The chain backbone is `clt.layers` (the declared layer trajectory). For
        each layer in that sequence we pick the most representative agent:
        first an agent whose PRIMARY layer matches (so the chain visits the
        cluster the agent actually lives in), then any agent that touches the
        layer. Consecutive duplicate node ids collapse — chains running through
        a single agent that spans multiple layers render as a labeled
        self-loop rather than vanishing.
        """

        def pick_agent_for_layer(layer_value: str) -> Optional[Agent]:
            primary = next(
                (a for a in self.agents.values() if a.layers and a.layers[0] == layer_value),
                None,
            )
            if primary is not None:
                return primary
            return next(
                (a for a in self.agents.values() if layer_value in a.layers),
                None,
            )

        self_loops: dict[str, list] = {}
        for clt in self.cross_layer_threats.values():
            node_ids: list[str] = []
            for layer_value in clt.layers:
                agent = pick_agent_for_layer(layer_value)
                if agent is not None:
                    node_ids.append(utils.sanitize_node_id(f"graph_agent_{agent.id}"))

            # Dedupe consecutive duplicates — a single agent appearing twice
            # back-to-back doesn't add visual information.
            cleaned: list[str] = []
            for node_id in node_ids:
                if not cleaned or cleaned[-1] != node_id:
                    cleaned.append(node_id)

            if not cleaned:
                continue  # Chain didn't resolve to any agent — nothing to draw.

            color = self._chain_color(clt.id)
            chain_label = f" {clt.id}: {clt.name}"

            if len(cleaned) == 1:
                # Entire chain runs through a single agent that spans the
                # declared layers: a self-loop, so the chain still surfaces
                # rather than being dropped. Drawn after the loop, one per agent.
                self_loops.setdefault(cleaned[0], []).append((clt, color))
                continue

            # Multi-agent chain: solid colored edges per hop.
            for i, (src, tgt) in enumerate(itertools.pairwise(cleaned)):
                if chain_labels_mode == "off":
                    edge_label = ""
                elif chain_labels_mode == "first":
                    edge_label = chain_label if i == 0 else ""
                else:  # "all"
                    edge_label = chain_label if i == 0 else f" {clt.id}"
                self.graph.edge(
                    src,
                    tgt,
                    label=edge_label,
                    color=color,
                    fontcolor=color,
                    fontname="Arial",
                    fontsize="9",
                    penwidth="1.5",
                    arrowhead="vee",
                )

        # One loop per agent, labelled with each chain in its color: several
        # loops on the same side stacked their labels over each other
        for node_id, chains in self_loops.items():
            if len(chains) == 1:
                clt, color = chains[0]
                label: str = f" {clt.id} ({len(clt.layers)} layers)"
            else:
                color = str(cross_style.get("color", "#78909c"))
                rows = "".join(
                    f'<FONT COLOR="{c}">{utils.escape_html_label(t.id)} ({len(t.layers)} layers)</FONT><BR ALIGN="LEFT"/>'
                    for t, c in chains
                )
                label = f"<{rows}>"
            self.graph.edge(
                node_id,
                node_id,
                label=label,
                color=color,
                fontcolor=color,
                fontname="Arial",
                fontsize="9",
                penwidth="1.5",
                arrowhead="vee",
                style="dashed",
                # Loop on the west side: on top it ran through the cluster
                # title, underneath it hung onto the agent card below, and
                # east it crossed the left-to-right chain edges
                tailport="w",
                headport="w",
            )

    @utils.matplotlib_locked
    def _render_heatmap(self) -> None:
        """Render a Matplotlib heatmap: agents (rows) x layers (columns).

        Each cell is colored by the max-severity unmitigated threat targeting
        that agent on that layer, with a count badge. Designed for executive
        reporting where the layered topology matters less than the risk
        distribution.
        """
        # Local import — matplotlib is already a project dep (binvis) but we
        # keep the import inside the method so the cheap layered path doesn't
        # pay for the import.
        import matplotlib

        matplotlib.use("Agg")  # Non-interactive backend
        import matplotlib.pyplot as plt
        import numpy as np

        # Severity rank used to color cells (max severity wins).
        severity_to_rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        # 5-stop colormap aligned with rank: 0 = none, 1 = low, ..., 4 = critical
        colors = ["#eeeeee", "#4caf50", "#ffb300", "#fb8c00", "#e53935"]
        from matplotlib.colors import BoundaryNorm, ListedColormap

        cmap = ListedColormap(colors)
        norm = BoundaryNorm([-0.5, 0.5, 1.5, 2.5, 3.5, 4.5], cmap.N)

        agents = list(self.agents.values())
        layers = [layer.value for layer in LAYER_DISPLAY_ORDER]

        if not agents:
            # Empty model -- emit a placeholder figure so build() still produces
            # an output file rather than failing silently.
            fig, ax = plt.subplots(figsize=(8, 2))
            ax.text(0.5, 0.5, "No agents defined", ha="center", va="center", fontsize=14)
            ax.axis("off")
            self._fig = fig
            return

        # Build rank + count matrices: rows = agents, cols = layers
        rank_matrix = np.zeros((len(agents), len(layers)), dtype=int)
        count_matrix = np.zeros((len(agents), len(layers)), dtype=int)

        for i, agent in enumerate(agents):
            for j, layer in enumerate(layers):
                relevant = [
                    t
                    for t in self.threats.values()
                    if t.target_id == agent.id
                    and t.layer == layer
                    and t.status
                    not in (
                        ThreatStatus.MITIGATED.value,
                        ThreatStatus.NOT_APPLICABLE.value,
                    )
                ]
                if relevant:
                    count_matrix[i, j] = len(relevant)
                    rank_matrix[i, j] = max(severity_to_rank.get(t.severity, 0) for t in relevant)

        fig_width = max(8, 1.2 * len(layers) + 4)
        fig_height = max(3, 0.5 * len(agents) + 2)
        fig, ax = plt.subplots(figsize=(fig_width, fig_height))
        im = ax.imshow(rank_matrix, cmap=cmap, norm=norm, aspect="auto")

        # Axis labels
        ax.set_xticks(np.arange(len(layers)))
        ax.set_yticks(np.arange(len(agents)))
        catalog_layers = self._load_catalog().get("layers", {})
        layer_short = [
            f"L{catalog_layers.get(layer, {}).get('id', '?')}\n{catalog_layers.get(layer, {}).get('name', layer).split('and')[0].strip()}"
            for layer in layers
        ]
        ax.set_xticklabels(layer_short, rotation=30, ha="right", fontsize=9)
        # "\u00b7" not parentheses: "Portfolio Manager (Human) (reactive)" doubled them
        ax.set_yticklabels([f"{a.name} \u00b7 {a.autonomy}" for a in agents], fontsize=9)

        # Count badges
        for i in range(len(agents)):
            for j in range(len(layers)):
                count = count_matrix[i, j]
                if count > 0:
                    color = "white" if rank_matrix[i, j] >= 3 else "#212121"
                    ax.text(j, i, str(count), ha="center", va="center", color=color, fontsize=9, fontweight="bold")

        # Colorbar with severity ticks
        cbar = fig.colorbar(im, ax=ax, ticks=[0, 1, 2, 3, 4], shrink=0.8)
        cbar.ax.set_yticklabels(["none", "low", "medium", "high", "critical"], fontsize=9)
        cbar.set_label("Max unmitigated severity", fontsize=10)

        title = self.inputdata.get("meta", {}).get("name", "MAESTRO Threat Heatmap")
        ax.set_title(f"{title} \u2014 Threats by Agent \u00d7 Layer", fontsize=12, pad=12)
        ax.set_xlabel("MAESTRO Layer", fontsize=10)
        ax.set_ylabel("Agent", fontsize=10)
        fig.tight_layout()

        self._fig = fig
        self.logger.debug(f"Rendered heatmap: {len(agents)} agents x {len(layers)} layers")

    def _draw_impl(self, outputfile: str) -> None:
        if self.view == "heatmap":
            if self._fig is None:
                raise MaestroError("Heatmap not rendered. Call render() first.")
            output_path = f"{outputfile}.{self.format}"
            try:
                with utils.MATPLOTLIB_LOCK:
                    self._fig.savefig(output_path, format=self.format, dpi=150, bbox_inches="tight")
                    # Close to free memory; subsequent draws would re-render.
                    import matplotlib.pyplot as plt

                    plt.close(self._fig)
                self.logger.debug("Successfully wrote MAESTRO heatmap")
            except Exception as e:
                self.logger.error(f"Failed to write heatmap to {output_path}: {e}")
                raise MaestroError(f"Failed to write heatmap: {e}") from e
            return

        if self.graph is None:
            raise MaestroError("Graph not rendered. Call render() first.")
        try:
            utils.ortho_edge_xlabels(self.graph)
            utils.render_graph(self.graph, outputfile)
            self.logger.debug("Successfully wrote MAESTRO visualization")
        except Exception as e:
            self.logger.error(f"Failed to render graph to {outputfile}: {e}")
            raise MaestroError(f"Failed to render graph: {e}") from e

    # --------------------------------------------------------------- validate

    def _model_extras(self) -> list[tuple[Any, dict, frozenset]]:
        known = frozenset({"type", "autonomy", "layer", "owner_agent"})
        return [(i, e, known) for i, e in utils.section_items(self.inputdata.get("agents", {}))]

    def _node_ids(self) -> list[tuple[Any, str]]:
        ids: list[tuple[Any, str]] = [(agent_id, "agent") for agent_id in self.agents]
        if self.view == "graph" and self.mitigations:
            ids.append(("security_summary", "security summary note"))  # drawn by the graph view
        return ids

    def _chain_agent_ids(self, clt: CrossLayerThreat) -> list[str]:
        """Agents a cross-layer chain runs through in the graph view, consecutive repeats merged.

        Each layer maps to the first agent whose primary layer it is, else the
        first agent covering it (the SVG painter's ``_build_chain_edges``).
        """

        def pick(layer_value: str) -> Optional[str]:
            agents = self.agents.values()
            primary = next((a for a in agents if a.layers and a.layers[0] == layer_value), None)
            other = primary or next((a for a in agents if layer_value in a.layers), None)
            return other.id if other is not None else None

        path: list[str] = []
        for agent_id in (pick(layer) for layer in clt.layers):
            if agent_id and (not path or path[-1] != agent_id):
                path.append(agent_id)
        return path

    def _enrich_model(self, model: Any) -> None:
        for agent in self.agents.values():
            node = model.node(agent.id)
            if node is None:
                continue
            node.add_field("Type", agent.type)
            node.add_field("Autonomy", agent.autonomy)
            node.add_field("Layers", [self._layer_display_name(layer) for layer in agent.layers])
            node.add_list("Goals", agent.goals)
            node.add_list("Capabilities", agent.capabilities)
            node.add_list("Tools", agent.tools)
            node.add_list(
                "Assets", [f"{a.name} ({a.sensitivity})" for a in self.assets.values() if a.owner_agent == agent.id]
            )
            threats = sorted(
                (t for t in self.threats.values() if t.target_id == agent.id),
                key=lambda t: -SEVERITY_RANK.get(t.severity, 0),
            )
            node.add_list(
                "Threats", [f"{t.severity} · {t.name} ({t.status}, likelihood {t.likelihood})" for t in threats]
            )
            mitigations = dict.fromkeys(m for t in threats for m in t.mitigations)
            node.add_list(
                "Mitigations",
                [
                    f"{self.mitigations[m].name} ({'implemented' if self.mitigations[m].implemented else 'planned'})"
                    for m in mitigations
                    if m in self.mitigations
                ],
            )
            # The most specific drawn cluster: the per-type sub-cluster of a crowded layer, else the layer
            primary = self._primary_layer(agent)
            if model.group(f"{primary}_{agent.type or 'agent'}") is not None:
                model.assign(node, f"{primary}_{agent.type or 'agent'}")
            else:
                model.assign(node, primary)
            model.set_facet(node, "layer", primary)

        note = model.node("security_summary")
        if note is not None:
            preventive, detective = self._security_counts()
            note.set_description(f"{preventive} preventive and {detective} detective mitigations implemented")
            note.add_list(
                "Mitigations",
                [
                    f"{m.name} ({m.type}, {'implemented' if m.implemented else 'planned'})"
                    for m in self.mitigations.values()
                ],
            )

        chains = []
        for clt in self.cross_layer_threats.values():
            path = [
                node.id
                for agent_id in self._chain_agent_ids(clt)
                if (node := model.nodes.get(utils.sanitize_node_id(agent_id)))
            ]
            if not path:
                continue
            # Chains sharing two agents draw parallel edges: data-chain names each one's
            edges = [e for e in model.edges if e.kind == "chain" and e.attrs.get("chain") == clt.id]
            chains.append({"id": clt.id, "severity": clt.severity, "path": path, "edges": [e.id for e in edges]})
            for edge in edges:
                edge.severity = edge.severity or clt.severity
                edge.add_field("Cross-layer threat", f"{clt.id}: {clt.name}")
                edge.set_description(clt.description)
        if chains:
            model.views["chains"] = chains

    def _validate_impl(self) -> list[str]:
        errors: list[str] = []

        if not self.agents:
            errors.append("No agents defined")

        valid_layers = {layer.value for layer in MaestroLayer}
        for agent in self.agents.values():
            if not agent.layers:
                errors.append(f"Agent '{agent.id}' has no declared layers")
            for layer in agent.layers:
                if layer not in valid_layers:
                    errors.append(f"Agent '{agent.id}' references unknown layer '{layer}'")

        for asset in self.assets.values():
            if asset.layer not in valid_layers:
                errors.append(f"Asset '{asset.id}' references unknown layer '{asset.layer}'")
            if asset.owner_agent and asset.owner_agent not in self.agents:
                errors.append(f"Asset '{asset.id}' owner_agent '{asset.owner_agent}' does not exist")

        agent_ids = set(self.agents.keys())
        for threat in self.threats.values():
            if threat.target_id and threat.target_id not in agent_ids:
                errors.append(f"Threat '{threat.id}' targets unknown agent '{threat.target_id}'")

        for clt in self.cross_layer_threats.values():
            if len(clt.layers) < 2:
                errors.append(f"Cross-layer threat '{clt.id}' must span at least 2 layers")

        return errors

    # ---------------------------------------------------------------- stats

    def _get_stats_impl(self) -> dict[str, Any]:
        threats_by_layer: dict[str, int] = {}
        threats_by_severity: dict[str, int] = {}
        threats_by_status: dict[str, int] = {}
        for threat in self.threats.values():
            threats_by_layer[threat.layer] = threats_by_layer.get(threat.layer, 0) + 1
            threats_by_severity[threat.severity] = threats_by_severity.get(threat.severity, 0) + 1
            threats_by_status[threat.status] = threats_by_status.get(threat.status, 0) + 1

        unmitigated = sum(
            1
            for t in self.threats.values()
            if t.status
            not in (
                ThreatStatus.MITIGATED.value,
                ThreatStatus.NOT_APPLICABLE.value,
            )
        )

        return {
            "name": self.inputdata.get("meta", {}).get("name", "MAESTRO Threat Model"),
            "total_agents": len(self.agents),
            "total_assets": len(self.assets),
            "total_threats": len(self.threats),
            "total_cross_layer_threats": len(self.cross_layer_threats),
            "total_mitigations": len(self.mitigations),
            "patterns": list(self.patterns),
            "unmitigated_threats": unmitigated,
            "threats_by_layer": threats_by_layer,
            "threats_by_severity": threats_by_severity,
            "threats_by_status": threats_by_status,
            "warnings": list(self.warnings),
        }

    # ----------------------------------------------------------- cross-references

    # Mapping from MAESTRO layer to a STRIDE-friendly element kind.
    # L1/L3/L5/L6/L7 agents land in `processes`; L2/L4 assets land in `datastores`.
    _STRIDE_ELEMENT_KIND = {
        MaestroLayer.FOUNDATION_MODELS.value: "process",
        MaestroLayer.DATA_OPERATIONS.value: "datastore",
        MaestroLayer.AGENT_FRAMEWORKS.value: "process",
        MaestroLayer.INFRASTRUCTURE.value: "datastore",
        MaestroLayer.OBSERVABILITY.value: "process",
        MaestroLayer.SECURITY.value: "process",
        MaestroLayer.AGENT_ECOSYSTEM.value: "process",
    }

    def to_stride(self) -> dict[str, Any]:
        """Export the model in a STRIDE / threat-modeling-compatible shape.

        Each MAESTRO threat is emitted with an explicit ``mapping`` label
        (``exact`` / ``partial`` / ``informational``) so consumers can tell
        which entries are clean STRIDE matches and which carry over for
        completeness only.

        The returned dict matches the structure consumed by
        :class:`usecvislib.threatmodeling.ThreatModeling` (model / externals /
        processes / datastores / dataflows / threats), with an additional
        ``_meta`` block summarising mapping coverage.
        """
        if not self._loaded:
            self.load()

        meta = self.inputdata.get("meta", {}) if isinstance(self.inputdata, dict) else {}
        processes: dict[str, dict[str, Any]] = {}
        datastores: dict[str, dict[str, Any]] = {}

        for agent in self.agents.values():
            primary_layer = agent.layers[0] if agent.layers else MaestroLayer.AGENT_FRAMEWORKS.value
            kind = self._STRIDE_ELEMENT_KIND.get(primary_layer, "process")
            target_dict = processes if kind == "process" else datastores
            target_dict[utils.sanitize_node_id(agent.id)] = {
                "label": agent.name,
                "description": f"{agent.type} agent ({agent.autonomy}); layers: {', '.join(agent.layers)}",
                "isServer": True,
            }

        for asset in self.assets.values():
            datastores[utils.sanitize_node_id(f"asset_{asset.id}")] = {
                "label": asset.name,
                "description": f"Asset on layer {asset.layer}",
                "isEncrypted": False,
                "storesPII": asset.sensitivity in ("high", "critical"),
            }

        stride_threats: dict[str, dict[str, Any]] = {}
        counts = {"exact": 0, "partial": 0, "informational": 0}

        # User-defined cross_layer_threats and pattern-implied ones are
        # informational-only in STRIDE (no direct equivalent).
        for threat in self.threats.values():
            mapping = threat.stride_mapping or "informational"
            category = threat.stride_category or "Informational"
            counts[mapping] = counts.get(mapping, 0) + 1

            tid = utils.sanitize_node_id(threat.id)
            target = (
                utils.sanitize_node_id(threat.target_id) if threat.target_id else next(iter(processes.keys()), "system")
            )
            stride_threats[tid] = {
                "target": target,
                "category": category,
                "description": threat.description or threat.name,
                "likelihood": threat.likelihood,
                "impact": threat.severity,
                "mitigation": ", ".join(threat.mitigations) or "See MAESTRO catalog.",
                "mapping": mapping,
                "maestro_id": threat.id.split("@")[0],
            }

        total = sum(counts.values())
        return {
            "_meta": {
                "source_framework": "MAESTRO",
                "target_framework": "STRIDE",
                "total_threats": total,
                "mapping_counts": counts,
                "unmapped_pct": (counts.get("informational", 0) / total * 100) if total else 0.0,
                "note": (
                    "Threats tagged mapping='informational' have no clean STRIDE "
                    "equivalent (adversarial ML, prompt injection, autonomy-specific). "
                    "The STRIDE view is therefore lossy."
                ),
            },
            "model": {
                "name": meta.get("name", "MAESTRO -> STRIDE Export"),
                "description": meta.get("description", ""),
                "version": meta.get("version", "1.0"),
                "type": "Threat Model",
            },
            "externals": {
                "user": {
                    "label": "End User / External Caller",
                    "description": "Synthesized external entity for MAESTRO export.",
                    "isTrusted": False,
                }
            },
            "processes": processes,
            "datastores": datastores,
            "dataflows": {},
            "threats": stride_threats,
        }

    def to_attack_graph(self) -> dict[str, Any]:
        """Export declared cross-layer threats as an AttackGraph configuration.

        Each agent becomes a host (zone = primary MAESTRO layer). Each threat
        referenced by an attack chain becomes a vulnerability on the targeted
        agent. Chain steps materialise as exploit edges.

        The returned dict matches the structure consumed by
        :class:`usecvislib.attackgraphs.AttackGraphs`.
        """
        if not self._loaded:
            self.load()

        meta = self.inputdata.get("meta", {}) if isinstance(self.inputdata, dict) else {}

        hosts: list[dict[str, Any]] = []
        for agent in self.agents.values():
            zone = agent.layers[0] if agent.layers else "agent-frameworks"
            hosts.append(
                {
                    "id": utils.sanitize_node_id(agent.id),
                    "label": agent.name,
                    "description": f"{agent.type} / autonomy={agent.autonomy}",
                    "zone": zone,
                }
            )

        # Collect threats that appear in any chain (uniqued)
        chain_threat_ids: set[str] = set()
        for clt in self.cross_layer_threats.values():
            for step in clt.attack_chain:
                chain_threat_ids.add(step)

        vulnerabilities: list[dict[str, Any]] = []
        for raw_id in sorted(chain_threat_ids):
            # Find the first matching threat (either composite or bare id)
            match = None
            for threat in self.threats.values():
                if threat.id == raw_id or threat.id.startswith(f"{raw_id}@"):
                    match = threat
                    break
            if match is None:
                continue
            vulnerabilities.append(
                {
                    "id": utils.sanitize_node_id(f"vuln_{match.id}"),
                    "label": match.name,
                    "description": match.description or match.name,
                    "affected_host": utils.sanitize_node_id(match.target_id or "system"),
                    "severity": match.severity,
                }
            )

        edges: list[dict[str, Any]] = []
        for clt in self.cross_layer_threats.values():
            host_chain: list[str] = []
            for step in clt.attack_chain:
                for threat in self.threats.values():
                    if (threat.id == step or threat.id.startswith(f"{step}@")) and threat.target_id:
                        host_chain.append(utils.sanitize_node_id(threat.target_id))
                        break
            # Fall back to one agent per layer the chain spans
            if not host_chain:
                for layer in clt.layers:
                    agent = next((a for a in self.agents.values() if layer in a.layers), None)
                    if agent:
                        host_chain.append(utils.sanitize_node_id(agent.id))

            for src, tgt in itertools.pairwise(host_chain):
                edges.append(
                    {
                        "from": src,
                        "to": tgt,
                        "label": clt.name,
                        "chain_id": clt.id,
                    }
                )

        return {
            "_meta": {
                "source_framework": "MAESTRO",
                "target_framework": "AttackGraph",
                "chain_count": len(self.cross_layer_threats),
            },
            "graph": {
                "name": meta.get("name", "MAESTRO -> AttackGraph Export"),
                "description": meta.get("description", ""),
                "type": "Attack Graph",
            },
            "hosts": hosts,
            "vulnerabilities": vulnerabilities,
            "privileges": [],
            "edges": edges,
        }

    # Trust level per autonomy class. Higher autonomy = higher blast radius,
    # so it warrants higher protection — i.e., higher trust zone.
    _AUTONOMY_TRUST = {
        AutonomyLevel.REACTIVE.value: 1,
        AutonomyLevel.DELIBERATIVE.value: 2,
        AutonomyLevel.LEARNING.value: 3,
        AutonomyLevel.SELF_MODIFYING.value: 4,
    }

    def to_privilege_gradient(self) -> dict[str, Any]:
        """Export agents as a privilege-gradient configuration.

        Trust zones are derived from agent autonomy level (reactive/deliberative/
        learning/self-modifying maps to Z1..Z4). Cross-layer attack chains
        become influence edges; the existing privilege-gradient inversion
        detector will then flag low-trust -> high-trust hops automatically.
        """
        if not self._loaded:
            self.load()

        meta = self.inputdata.get("meta", {}) if isinstance(self.inputdata, dict) else {}

        zones = [
            {"id": "Z0", "label": "External / Untrusted", "trust_level": 0, "color": "#ffcccc"},
            {"id": "Z1", "label": "Reactive Agent", "trust_level": 1, "color": "#ffe0b2"},
            {"id": "Z2", "label": "Deliberative Agent", "trust_level": 2, "color": "#fff9c4"},
            {"id": "Z3", "label": "Learning Agent", "trust_level": 3, "color": "#c8e6c9"},
            {"id": "Z4", "label": "Self-Modifying / Core", "trust_level": 4, "color": "#bbdefb"},
        ]

        components: list[dict[str, Any]] = []
        for agent in self.agents.values():
            trust = self._AUTONOMY_TRUST.get(agent.autonomy, 1)
            components.append(
                {
                    "id": utils.sanitize_node_id(agent.id),
                    "label": agent.name,
                    "zone": f"Z{trust}",
                }
            )

        influence_types = [
            {"id": "data", "label": "Data Flow", "color": "#3498db", "style": "solid"},
            {"id": "control", "label": "Control", "color": "#8e44ad", "style": "bold"},
            {"id": "feedback", "label": "Feedback", "color": "#e67e22", "style": "dashed"},
        ]

        influences: list[dict[str, Any]] = []
        inf_idx = 0
        for clt in self.cross_layer_threats.values():
            chain_agents: list[str] = []
            for step in clt.attack_chain:
                for threat in self.threats.values():
                    if (threat.id == step or threat.id.startswith(f"{step}@")) and threat.target_id:
                        chain_agents.append(utils.sanitize_node_id(threat.target_id))
                        break
            if not chain_agents:
                for layer in clt.layers:
                    agent = next((a for a in self.agents.values() if layer in a.layers), None)
                    if agent:
                        chain_agents.append(utils.sanitize_node_id(agent.id))

            for src, tgt in itertools.pairwise(chain_agents):
                inf_idx += 1
                influences.append(
                    {
                        "id": f"inf_{inf_idx}",
                        "from": src,
                        "to": tgt,
                        "type": "control",
                        "label": clt.id,
                    }
                )

        return {
            "_meta": {
                "source_framework": "MAESTRO",
                "target_framework": "PrivilegeGradient",
                "zone_derivation": "autonomy",
            },
            "gradient": {
                "name": meta.get("name", "MAESTRO -> Privilege Gradient Export"),
                "description": meta.get("description", ""),
                "type": "Privilege Gradient Graph",
            },
            "zones": zones,
            "components": components,
            "influence_types": influence_types,
            "influences": influences,
        }
