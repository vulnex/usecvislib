#
# VULNEX -Universal Security Visualization Library-
#
# File: base.py
# Author: Simon Roses Femerling
# Created: 2025-12-25
# Last Modified: 2025-12-25
# Version: 0.3.1
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Base classes for USecVisLib visualization modules.

This module provides abstract base classes that define the common interface
and shared functionality for all visualization modules.
"""

import contextlib
import logging
import os
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any, Generic, Optional, TypeVar

from . import utils

if TYPE_CHECKING:
    from .results import TemplateMetadata

T = TypeVar("T")


class VisualizationBase(ABC, Generic[T]):
    """Abstract base class for all visualization modules.

    Provides common functionality for:
    - File loading and validation
    - Style management
    - Output rendering
    - Statistics collection

    Subclasses must implement:
    - _load_impl(): Load and parse input data
    - _render_impl(): Build the visualization graph
    - _draw_impl(): Save visualization to file
    - _validate_impl(): Validate input structure
    - _get_stats_impl(): Collect statistics
    - _default_style(): Return default style configuration

    Attributes:
        inputfile: Path to the input configuration file.
        outputfile: Path for the output visualization.
        format: Output format (png, pdf, svg, dot).
        styleid: Style identifier for visualization theming.
        inputdata: Parsed input data dictionary.
        style: Style configuration dictionary.
    """

    # Detail level of the interactive model in html output ("full" | "minimal");
    # set per instance (API) or as the class default (CLI --details).
    interactive_details: str = "full"
    # Report options for html output (svgengine.report.ReportOptions): title,
    # logo, classification banner, footer, findings, redacted fields
    report_options: Any = None

    # Override in subclasses
    STYLE_FILE: str = ""
    DEFAULT_STYLE_ID: str = ""
    SVG_DEFAULT_STYLE_ID: str = "sv_default"
    ALLOWED_EXTENSIONS: list[str] = [".toml", ".tml", ".json", ".yaml", ".yml"]
    MAX_INPUT_SIZE: int = 10 * 1024 * 1024  # 10 MB

    # Input file a builder wrote for this instance; removed with the instance
    _temp_input: Optional[str] = None

    def __init__(
        self,
        inputfile: str,
        outputfile: str,
        format: str = "png",
        styleid: Optional[str] = None,
        validate_paths: bool = True,
        render_engine: str = "graphviz",
    ) -> None:
        """Initialize visualization module.

        Args:
            inputfile: Path to input configuration file.
            outputfile: Path for output visualization (without extension).
            format: Output format (png, pdf, svg, dot).
            styleid: Style identifier. Use "0" to disable styling.
            validate_paths: Whether to validate paths on initialization.
                Set to False for deferred validation (e.g., API usage).
            render_engine: Rendering engine, "graphviz" (default) or "svg".
                The SVG engine requires a module painter and an sv_* style
                preset; see devnotes/SVG_ENGINE_DESIGN.md.

        Raises:
            SecurityError: If path validation fails (when validate_paths=True).
            FileNotFoundError: If input file doesn't exist (when validate_paths=True).
            EngineNotSupportedError: If render_engine="svg" and this module
                has no painter, or the format is unsupported by the engine.
        """
        self.logger = logging.getLogger(self.__class__.__name__)

        # Engine selection (fail fast on unsupported combinations)
        if render_engine not in ("graphviz", "svg"):
            raise utils.ConfigError(f"Invalid render_engine: {render_engine!r}. Must be 'graphviz' or 'svg'.")
        self.render_engine = render_engine
        if render_engine == "svg":
            from . import svgengine

            if not svgengine.is_supported(self.__class__.__name__):
                raise svgengine.EngineNotSupportedError(
                    f"render_engine='svg' does not support {self.__class__.__name__} yet. "
                    f"Supported: {', '.join(svgengine.supported_modules())}"
                )
            if (format or "png") not in ("svg", "png", "pdf", "html"):
                raise svgengine.EngineNotSupportedError(
                    f"Format '{format}' is not supported by render_engine='svg'. Use svg, png, pdf, or html."
                )
        elif format == "html":
            raise utils.ConfigError(
                "Format 'html' is the interactive page of an SVG-engine picture: use render_engine='svg'."
            )

        # Validate and store paths
        if validate_paths:
            self._inputfile = utils.validate_input_path(
                inputfile, allowed_extensions=self.ALLOWED_EXTENSIONS, max_size_bytes=self.MAX_INPUT_SIZE
            )
            self._outputfile = utils.validate_output_path(outputfile)
            self.inputfile = str(self._inputfile)
            self.outputfile = str(self._outputfile)
        else:
            self._inputfile = None
            self._outputfile = None
            self.inputfile = inputfile
            self.outputfile = outputfile

        # Format and style
        self.format = format or "png"
        default_styleid = self.SVG_DEFAULT_STYLE_ID if self.render_engine == "svg" else self.DEFAULT_STYLE_ID
        self.styleid = styleid or default_styleid

        # State
        self.inputdata: dict[str, Any] = {}
        self.style: dict[str, Any] = {}
        self._loaded = False
        self._rendered = False

        self.logger.debug(f"Initialized {self.__class__.__name__} with input={inputfile}")

        # Load style if not disabled
        if self.styleid != "0":
            self._load_style()

    def __del__(self) -> None:
        """SECURITY: Remove a builder's temp input file with the instance."""
        if self._temp_input:
            with contextlib.suppress(OSError):
                os.remove(self._temp_input)

    def _load_style(self) -> None:
        """Load style configuration from file."""
        if not self.STYLE_FILE:
            self.style = self._default_style()
            return

        try:
            config = utils.ConfigModel(self.STYLE_FILE)
            self.style = config.get(self.styleid)
            self.logger.debug(f"Loaded style: {self.styleid}")
        except KeyError:
            # Unknown id: fall back to this engine's default preset (the generic
            # default is a Graphviz style, which then failed the SVG check below
            # with a misleading "not an SVG-engine preset" error).
            fallback = self.SVG_DEFAULT_STYLE_ID if self.render_engine == "svg" else self.DEFAULT_STYLE_ID
            self.logger.warning(f"Style '{self.styleid}' not found; using '{fallback or 'built-in default'}'")
            try:
                self.style = config.get(fallback) if fallback else self._default_style()
            except KeyError:
                self.style = self._default_style()
        except utils.FileError as e:
            self.logger.warning(f"Style file unavailable ({e}); using built-in defaults")
            self.style = self._default_style()

        # Preset/engine mismatch is a config error, not silently broken output:
        # Graphviz and SVG presets share key names with incompatible sub-keys.
        marker = self.style.get("meta", {}).get("engine") if isinstance(self.style, dict) else None
        if self.render_engine == "svg" and marker != "svg":
            from .svgengine import StyleEngineMismatchError

            raise StyleEngineMismatchError(
                f"Style '{self.styleid}' is not an SVG-engine preset. "
                f"Use an sv_* preset with render_engine='svg' (e.g. sv_default)."
            )
        if self.render_engine != "svg" and marker == "svg":
            from .svgengine import StyleEngineMismatchError

            raise StyleEngineMismatchError(
                f"Style '{self.styleid}' is an SVG-engine preset and cannot be used with "
                f"render_engine='graphviz'. Use a Graphviz preset or render_engine='svg'."
            )

    @abstractmethod
    def _default_style(self) -> dict[str, Any]:
        """Return default style configuration.

        Returns:
            Dictionary containing default style settings.
        """
        pass

    @abstractmethod
    def _load_impl(self) -> dict[str, Any]:
        """Implementation of data loading.

        Returns:
            Parsed input data dictionary.

        Raises:
            ConfigError: If parsing fails.
            FileError: If file cannot be read.
        """
        pass

    @abstractmethod
    def _render_impl(self) -> None:
        """Implementation of rendering.

        Raises:
            RenderError: If rendering fails.
        """
        pass

    @abstractmethod
    def _draw_impl(self, outputfile: str) -> None:
        """Implementation of drawing.

        Args:
            outputfile: Path for output file.

        Raises:
            RenderError: If drawing fails.
        """
        pass

    @abstractmethod
    def _validate_impl(self) -> list[str]:
        """Implementation of validation.

        Returns:
            List of validation error messages (empty if valid).
        """
        pass

    def interactive_model(self, svg: Optional[str] = None, details: str = "full") -> dict[str, Any]:
        """The interactive model (JSON sidecar) of this visualization's SVG-engine picture.

        Nodes, edges and groups exactly as drawn, plus the module's details
        for each (fields, lists, group membership, overlay views). See
        ``svgengine.model`` and ``models/interactive_model.schema.json``.

        Args:
            svg: The picture's SVG text when already rendered (the API and
                HTML export pass it, so the picture is painted once). When
                omitted, the picture is painted in memory.
            details: "full" or "minimal" (labels, kinds, severity and
                structure only).

        Raises:
            ValueError: If painting is needed and ``render_engine`` isn't "svg",
                or ``details`` is unknown.
            EngineNotSupportedError: If the module has no SVG painter.
        """
        from .svgengine import model

        if not self._loaded:
            self.load()
        if svg is None and self.render_engine != "svg":
            raise ValueError(
                "interactive_model() paints with the SVG engine: create the object with render_engine='svg'"
            )
        return model.build(self, svg, details)

    def _enrich_model(self, model: Any) -> None:
        """Add this module's details to the model skeleton (``svgengine.model.InteractiveModel``).

        Look drawn elements up by their original ids (``model.node(id)``,
        ``model.edges_between(a, b)``, ``model.group(id)``) and add
        descriptions, fields, lists, group membership, facets and views.
        The default adds nothing.
        """

    def _model_extras(self) -> list[tuple[Any, dict, frozenset]]:
        """``(id, config entry, keys the module reads)`` per element drawn as a node.

        The interactive model shows the entry's other scalar keys (users' own
        fields such as an owner or a ticket) as details. Default: none.
        """
        return []

    def _node_ids(self) -> list[tuple[Any, str]]:
        """``(id, kind)`` for every element the module draws as a node.

        ``validate()`` checks these for ids that collide once sanitized
        (``utils.find_id_collisions``). Modules drawing nodes override it;
        the default (no nodes) skips the check.
        """
        return []

    @abstractmethod
    def _get_stats_impl(self) -> dict[str, Any]:
        """Implementation of statistics collection.

        Returns:
            Dictionary of statistics.
        """
        pass

    # Public API with fluent interface

    def load(self, inputfile: Optional[str] = None) -> "VisualizationBase":
        """Load input data from configuration file.

        Args:
            inputfile: Optional override for input file path.

        Returns:
            Self for method chaining.

        Raises:
            SecurityError: If path validation fails.
            FileError: If file cannot be read.
            ConfigError: If parsing fails.
        """
        if inputfile:
            self._inputfile = utils.validate_input_path(
                inputfile, allowed_extensions=self.ALLOWED_EXTENSIONS, max_size_bytes=self.MAX_INPUT_SIZE
            )
            self.inputfile = str(self._inputfile)

        self.logger.info(f"Loading from {self.inputfile}")
        self.inputdata = self._load_impl()
        self._loaded = True
        self._rendered = False
        return self

    def render(self) -> "VisualizationBase":
        """Build the visualization graph from loaded data.

        Returns:
            Self for method chaining.

        Raises:
            RuntimeError: If data not loaded.
            RenderError: If rendering fails.
        """
        if not self._loaded:
            self.load()

        if self.render_engine == "svg":
            # The SVG engine paints from inputdata at draw() time; there is
            # no intermediate Graphviz graph to build.
            self._rendered = True
            return self

        self.logger.info("Rendering visualization")
        self._render_impl()
        self._rendered = True
        return self

    def draw(self, outputfile: Optional[str] = None) -> "VisualizationBase":
        """Save visualization to file.

        Args:
            outputfile: Optional override for output file path.

        Returns:
            Self for method chaining.

        Raises:
            RuntimeError: If not rendered.
            SecurityError: If output path validation fails.
        """
        if not self._rendered:
            self.render()

        if outputfile:
            validated_path = utils.validate_output_path(outputfile)
            output = str(validated_path)
        else:
            output = self.outputfile

        self.logger.info(f"Drawing to {output}.{self.format}")
        if self.render_engine == "svg":
            from . import svgengine

            svgengine.paint(self, output)
        else:
            self._draw_impl(output)
        return self

    def validate(self) -> list[str]:
        """Validate input data structure.

        Returns:
            List of validation error messages (empty if valid).
        """
        if not self._loaded:
            self.load()

        return self._validate_impl() + utils.find_id_collisions(self._node_ids())

    def get_stats(self) -> dict[str, Any]:
        """Get statistical summary.

        Returns:
            Dictionary of statistics.
        """
        if not self._loaded:
            self.load()

        return self._get_stats_impl()

    def get_metadata(self) -> "TemplateMetadata":
        """Get template metadata.

        Extracts metadata fields from the loaded template data including
        version, author, dates, and type information.

        Returns:
            TemplateMetadata instance with extracted metadata.
        """
        # Import here to avoid circular imports
        from .results import TemplateMetadata

        if not self._loaded:
            self.load()

        # Determine root key based on class type
        root_key = self._get_metadata_root_key()
        return TemplateMetadata.from_dict(self.inputdata, root_key)

    def _get_metadata_root_key(self) -> str:
        """Get the root key for metadata extraction.

        Override in subclasses if needed.

        Returns:
            Root key name (tree, graph, model, etc.)
        """
        # Default behavior: auto-detect
        return ""

    def build(self) -> "VisualizationBase":
        """Complete build workflow: load, render, draw.

        Returns:
            Self for method chaining.
        """
        return self.load().render().draw()

    # Context manager support

    def __enter__(self) -> "VisualizationBase":
        """Enter context manager."""
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        """Exit context manager."""
        # Cleanup if needed
        pass

    # Properties

    @property
    def is_loaded(self) -> bool:
        """Check if data has been loaded."""
        return self._loaded

    @property
    def is_rendered(self) -> bool:
        """Check if visualization has been rendered."""
        return self._rendered

    # Backward compatibility aliases

    def Render(self) -> None:
        """Deprecated: Use render() instead."""
        self.render()

    def loadstyle(self) -> None:
        """Deprecated: Style is loaded automatically in __init__."""
        self._load_style()
