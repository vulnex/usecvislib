#
# VULNEX -Universal Security Visualization Library-
#
# File: utils.py
# Author: Simon Roses Femerling
# Created: 2025-01-01
# Last Modified: 2025-12-31
# Version: 0.4.1
# License: Apache-2.0
# Copyright (c) 2025 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""Utility functions for USecVisLib.

This module provides common utility functions for file handling,
configuration management, dictionary operations, and security utilities.

Supports multiple configuration formats: TOML, JSON, and YAML.
"""

import functools
import hashlib
import json
import logging
import os
import re
import sys
import threading
from collections.abc import Callable, Iterable
from itertools import pairwise
from pathlib import Path
from typing import Any, Literal, Optional, TypeVar, Union

try:
    import tomllib  # Python 3.11+ standard library
except ImportError:
    import tomli as tomllib  # Python 3.10: spec-compliant backport (the legacy `toml` package mis-parses arrays of tables)
import contextlib
import tempfile

import toml  # Fallback for older parsing
import yaml

# Optional PIL for image resizing
try:
    from PIL import Image

    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False


# Configure module logger
logger = logging.getLogger(__name__)


# Supported configuration formats
ConfigFormat = Literal["toml", "json", "yaml", "mermaid"]
SUPPORTED_EXTENSIONS = {
    ".toml": "toml",
    ".tml": "toml",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".mmd": "mermaid",
}


T = TypeVar("T")


# Matplotlib's pyplot keeps global state (the current figure, rcParams), so
# figures from two threads (batch workers, API worker threads) can mix. Every
# module that draws with Matplotlib holds this lock while it builds or saves
# a figure. Reentrant: a chart method may call another one.
MATPLOTLIB_LOCK = threading.RLock()


def matplotlib_locked(func: Callable[..., T]) -> Callable[..., T]:
    """Run ``func`` holding MATPLOTLIB_LOCK."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> T:
        with MATPLOTLIB_LOCK:
            return func(*args, **kwargs)

    return wrapper


# =============================================================================
# Custom Exception Hierarchy
# =============================================================================


class USecVisLibError(Exception):
    """Base exception for all USecVisLib errors.

    Provides consistent error formatting with optional context.

    Attributes:
        message: The error message.
        context: Optional dictionary of additional context information.
    """

    def __init__(self, message: str, **context):
        self.message = message
        self.context = context
        super().__init__(self._format_message())

    def _format_message(self) -> str:
        """Format error message with context."""
        msg = self.message
        if self.context:
            details = ", ".join(f"{k}={v}" for k, v in self.context.items())
            msg += f" ({details})"
        return msg


class ConfigError(USecVisLibError):
    """Exception raised for configuration parsing errors."""

    pass


class FileError(USecVisLibError):
    """Exception raised for file operation errors."""

    pass


class SecurityError(USecVisLibError):
    """Exception raised when a security violation is detected.

    This includes path traversal attempts, injection attempts,
    and other security-related issues.
    """

    pass


class ValidationError(USecVisLibError):
    """Exception raised when input validation fails."""

    pass


class RenderError(USecVisLibError):
    """Exception raised when visualization rendering fails."""

    pass


class AnalysisError(USecVisLibError):
    """Exception raised when analysis operations fail."""

    pass


# =============================================================================
# Path Validation Utilities
# =============================================================================

# Sensitive system paths that should not be written to
# SECURITY: Comprehensive list of paths that should never be written to
# NOTE: /var/tmp, /tmp, and /private/var/folders are excluded as they are temp dirs
SENSITIVE_PATHS = [
    # Core system directories
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/root",
    "/boot",
    "/lib",
    # Linux kernel/process filesystems
    "/proc",
    "/sys",
    "/dev",
    # Library directories
    "/lib64",
    "/lib32",
    # Optional/third-party software
    "/opt",
    # macOS-specific system paths (but not /private/var/folders which is temp)
    "/private/etc",
    "/System",
    "/Library",
    # Snap/Flatpak paths
    "/snap",
    # Specific /var subdirectories (not /var itself to allow /var/tmp)
    "/var/log",
    "/var/run",
    "/var/lib",
    "/var/spool",
    "/var/cache",
    # Specific /private/var subdirectories (not /private/var/folders which is temp)
    "/private/var/log",
    "/private/var/run",
    "/private/var/db",
    "/private/var/root",
]

# Default allowed configuration file extensions
CONFIG_EXTENSIONS = [".toml", ".tml", ".json", ".yaml", ".yml"]


def validate_input_path(
    path: str, allowed_extensions: Optional[list[str]] = None, max_size_bytes: Optional[int] = None
) -> Path:
    """Validate an input file path for security.

    Performs the following checks:
    - Path is not empty
    - No null bytes in path (path injection)
    - File exists and is a regular file
    - Extension is in allowed list (if specified)
    - File size is within limit (if specified)

    Args:
        path: The file path to validate.
        allowed_extensions: List of allowed file extensions (e.g., ['.toml', '.json']).
            If None, all extensions are allowed.
        max_size_bytes: Maximum allowed file size in bytes. If None, no limit.

    Returns:
        Resolved Path object.

    Raises:
        SecurityError: If path validation fails due to security concerns.
        FileNotFoundError: If file doesn't exist.
        FileError: If path is not a file.
    """
    if not path:
        raise SecurityError("Empty path provided")

    # Check for null bytes (path injection)
    if "\x00" in path:
        logger.warning(f"Null byte detected in path: {path!r}")
        raise SecurityError("Null byte detected in path")

    # Check for symlinks before resolving (prevents symlink-based traversal)
    raw_path = Path(path)
    if raw_path.is_symlink():
        logger.warning(f"Symlink detected in input path: {path}")
        raise SecurityError("Symlink detected in path — use the real path instead", path=path)

    # Resolve to absolute path
    try:
        resolved = Path(path).resolve()
    except (OSError, ValueError) as e:
        raise SecurityError(f"Invalid path: {e}", path=path) from e

    # Check for null bytes in resolved path
    if "\x00" in str(resolved):
        raise SecurityError("Null byte detected in resolved path")

    # Check path exists
    if not resolved.exists():
        raise FileNotFoundError(f"Input file not found: {path}")

    if not resolved.is_file():
        raise FileError(f"Path is not a file: {path}")

    # Check extension
    if allowed_extensions and resolved.suffix.lower() not in [ext.lower() for ext in allowed_extensions]:
        raise SecurityError(f"File extension '{resolved.suffix}' not allowed", allowed=allowed_extensions)

    # Check file size
    if max_size_bytes is not None:
        try:
            size = resolved.stat().st_size
            if size > max_size_bytes:
                raise SecurityError(
                    f"File size ({size} bytes) exceeds maximum ({max_size_bytes} bytes)",
                    file_size=size,
                    max_size=max_size_bytes,
                )
        except OSError as e:
            raise FileError(f"Cannot check file size: {e}", path=path) from e

    logger.debug(f"Validated input path: {resolved}")
    return resolved


def validate_output_path(
    path: str, allowed_directory: Optional[Union[str, Path]] = None, create_parents: bool = True
) -> Path:
    """Validate an output file path for security.

    Performs the following checks:
    - Path is not empty
    - No null bytes in path
    - Not writing to sensitive system directories
    - Within allowed directory (if specified)
    - Parent directory can be created

    Args:
        path: The output file path to validate.
        allowed_directory: If set, output must be within this directory.
        create_parents: Whether to create parent directories if they don't exist.

    Returns:
        Resolved Path object.

    Raises:
        SecurityError: If path validation fails due to security concerns.
    """
    if not path:
        raise SecurityError("Empty output path provided")

    # Check for null bytes
    if "\x00" in path:
        logger.warning(f"Null byte detected in output path: {path!r}")
        raise SecurityError("Null byte detected in path")

    # Resolve to absolute path
    try:
        resolved = Path(path).resolve()
    except (OSError, ValueError) as e:
        raise SecurityError(f"Invalid path: {e}", path=path) from e

    # Check for null bytes in resolved path
    if "\x00" in str(resolved):
        raise SecurityError("Null byte detected in resolved path")

    # Check within allowed directory
    if allowed_directory:
        allowed = Path(allowed_directory).resolve()
        try:
            resolved.relative_to(allowed)
        except ValueError:
            raise SecurityError(
                f"Output path must be within {allowed_directory}",
                output_path=str(resolved),
                allowed_directory=str(allowed),
            ) from None

    # Prevent writing to sensitive system locations.
    # Check BOTH the symlink-resolved path and the lexical absolute path: on Linux
    # some sensitive dirs are symlinks (e.g. /var/run -> /run), so resolving alone
    # would let a sensitive *name* slip past the prefix check.
    resolved_str = str(resolved)
    lexical_str = os.path.normpath(os.path.abspath(path))
    for sensitive in SENSITIVE_PATHS:
        for candidate in (resolved_str, lexical_str):
            if candidate == sensitive or candidate.startswith(sensitive + "/"):
                raise SecurityError(f"Cannot write to sensitive location: {sensitive}", path=candidate)

    # Create parent directories if needed
    if create_parents:
        try:
            resolved.parent.mkdir(parents=True, exist_ok=True)
        except (OSError, PermissionError) as e:
            raise FileError(f"Cannot create output directory: {e}", path=str(resolved.parent)) from e

    logger.debug(f"Validated output path: {resolved}")
    return resolved


# =============================================================================
# Image Path Validation and Resolution
# =============================================================================

# Supported image extensions for Graphviz
IMAGE_EXTENSIONS = [".png", ".jpg", ".jpeg", ".gif", ".bmp", ".svg"]

# Default max image size (5 MB)
IMAGE_MAX_SIZE = 5 * 1024 * 1024

# Image reference prefixes
IMAGE_PREFIX_BUNDLED = "bundled:"
IMAGE_PREFIX_UPLOADED = "uploaded:"


def _get_bundled_icons_dir() -> Optional[Path]:
    """Get the path to bundled icons directory.

    Searches in order:
    1. BUNDLED_ICONS_DIR environment variable
    2. assets/icons relative to src/usecvislib/
    3. /app/assets/icons (Docker)

    Returns:
        Path to bundled icons directory, or None if not found.
    """
    import os

    # Check environment variable first
    env_path = os.getenv("BUNDLED_ICONS_DIR")
    if env_path and os.path.isdir(env_path):
        return Path(env_path)

    # Try relative to this file (src/usecvislib/utils.py -> assets/icons)
    utils_dir = Path(__file__).parent
    project_root = utils_dir.parent.parent  # src/usecvislib -> src -> project_root
    assets_path = project_root / "assets" / "icons"
    if assets_path.is_dir():
        return assets_path

    # Try /app/assets/icons (Docker)
    docker_path = Path("/app/assets/icons")
    if docker_path.is_dir():
        return docker_path

    return None


def _get_uploaded_images_dir() -> Optional[Path]:
    """Get the path to uploaded images directory.

    Searches in order:
    1. IMAGE_UPLOAD_DIR environment variable
    2. Default temp directory location

    Returns:
        Path to uploaded images directory, or None if not found.
    """
    import os
    import tempfile

    # Check environment variable first
    env_path = os.getenv("IMAGE_UPLOAD_DIR")
    if env_path and os.path.isdir(env_path):
        return Path(env_path)

    # Default temp directory location
    default_path = Path(tempfile.gettempdir()) / "usecvislib" / "images"
    if default_path.is_dir():
        return default_path

    return None


def _validate_path_within_directory(path: Path, base_dir: Path) -> bool:
    """Securely validate that a path is within a base directory.

    SECURITY: This function prevents symlink escapes and path traversal attacks.

    Args:
        path: The path to validate (may be a symlink).
        base_dir: The directory the path must be within.

    Returns:
        True if path is safely within base_dir, False otherwise.
    """
    try:
        # Reject symlinks entirely to prevent symlink attacks
        if path.is_symlink():
            logger.warning(f"Security: Rejected symlink: {path}")
            return False

        # Resolve both paths to absolute
        resolved_path = path.resolve()
        resolved_base = base_dir.resolve()

        # Use relative_to() which raises ValueError if path is outside base
        try:
            resolved_path.relative_to(resolved_base)
            return True
        except ValueError:
            logger.warning(f"Security: Path escapes base directory: {path} not in {base_dir}")
            return False

    except (OSError, ValueError) as e:
        logger.warning(f"Security: Path validation failed for {path}: {e}")
        return False


def _icon_cache_dir() -> Optional[Path]:
    """The shared cache directory for converted and resized icons, or None if unsafe.

    SECURITY: TOCTOU-resistant: the directory is opened with O_NOFOLLOW, so a
    symlink planted at the cache path is refused.
    """
    cache_dir = Path(tempfile.gettempdir()) / "usecvislib_icon_cache"
    try:
        cache_dir.mkdir(exist_ok=True)
    except OSError as e:
        logger.error(f"Security: Cannot create cache directory: {cache_dir}: {e}")
        return None
    try:
        fd = os.open(str(cache_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        os.close(fd)
    except OSError as e:
        logger.error(f"Security: Cache path is not a safe directory (symlink or not a dir): {cache_dir}: {e}")
        return None
    return cache_dir


def _cached_thumbnail(image_path: Path, size: int = 48) -> Optional[Path]:
    """A thumbnail of an image (fitting size x size), cached by the image's path, size and mtime.

    Replaces a fresh temp file per render, which a long-running process (the
    API) only removed at exit. The cache grows with the number of distinct
    icons, not with renders; an edited icon gets a new entry. Written to a
    temp file in the cache directory and renamed into place, so concurrent
    renders never read a half-written thumbnail.

    Returns:
        The thumbnail path, or None if it could not be made (caller keeps the original).
    """
    import hashlib

    cache_dir = _icon_cache_dir()
    if cache_dir is None:
        return None
    try:
        stat = image_path.stat()
        key = f"{image_path.resolve()}|{stat.st_size}|{stat.st_mtime_ns}|{size}"
        digest = hashlib.sha256(key.encode()).hexdigest()[:16]
        thumb = cache_dir / f"{digest}_thumb{size}{image_path.suffix or '.png'}"
        if thumb.exists():
            return thumb
        with Image.open(image_path) as img:
            img.thumbnail((size, size), Image.Resampling.LANCZOS)
            fd, partial = tempfile.mkstemp(dir=cache_dir, suffix=thumb.suffix)
            try:
                with os.fdopen(fd, "wb") as f:
                    img.save(f, format=img.format or None)
                os.replace(partial, thumb)
            except BaseException:
                with contextlib.suppress(OSError):
                    os.unlink(partial)
                raise
        return thumb
    except Exception as e:
        logger.debug(f"Could not make a thumbnail of {image_path}: {e}")
        return None


def _convert_svg_to_png(svg_path: Path, size: int = 48) -> Optional[Path]:
    """Convert SVG to PNG for Graphviz compatibility.

    Graphviz has limited SVG support, so we convert to PNG.
    Converted files are cached in a temp directory.

    Args:
        svg_path: Path to the SVG file.
        size: Output size in pixels (square).

    Returns:
        Path to the converted PNG file, or None on failure.
    """
    try:
        import hashlib

        import cairosvg

        cache_dir = _icon_cache_dir()
        if cache_dir is None:
            return None

        # Generate cache filename based on SVG path hash
        path_hash = hashlib.md5(str(svg_path).encode(), usedforsecurity=False).hexdigest()[:12]
        png_path = cache_dir / f"{path_hash}_{size}.png"

        # Return cached version if exists
        if png_path.exists():
            return png_path

        # Convert SVG to PNG
        cairosvg.svg2png(url=str(svg_path), write_to=str(png_path), output_width=size, output_height=size)
        logger.debug(f"Converted SVG to PNG: {svg_path} -> {png_path}")
        return png_path

    except ImportError:
        logger.warning("cairosvg not available, SVG icons will not render in Graphviz")
        return None
    except Exception as e:
        logger.warning(f"Failed to convert SVG to PNG: {svg_path} - {e}")
        return None


def resolve_bundled_icon(icon_id: str) -> Optional[Path]:
    """Resolve a bundled icon ID to its file path.

    Icon IDs can be in formats:
    - "category/name" (e.g., "azure/virtual-machine")
    - "category/subcategory/name" (e.g., "azure/Compute/virtual-machine")

    SVG icons are automatically converted to PNG for Graphviz compatibility.

    Args:
        icon_id: The bundled icon identifier.

    Returns:
        Path to the icon file (PNG preferred), or None if not found.

    Example:
        >>> path = resolve_bundled_icon("azure/Compute/10021-icon-service-Virtual-Machine")
        >>> # Returns path to the PNG file
    """
    icons_dir = _get_bundled_icons_dir()
    if not icons_dir:
        logger.warning("Bundled icons directory not found")
        return None

    # Security: Validate icon_id has no path traversal
    if ".." in icon_id or icon_id.startswith("/") or icon_id.startswith("\\"):
        logger.warning(f"Invalid bundled icon ID (path traversal attempt): {icon_id}")
        return None

    # Security: Reject URL-encoded path traversal attempts
    if "%2e" in icon_id.lower() or "%2f" in icon_id.lower() or "%5c" in icon_id.lower():
        logger.warning(f"Invalid bundled icon ID (encoded path traversal attempt): {icon_id}")
        return None

    # Priority order: PNG first (native Graphviz support), then SVG (needs conversion)
    png_extensions = [".png", ".PNG"]
    svg_extensions = [".svg", ".SVG"]
    other_extensions = [ext for ext in IMAGE_EXTENSIONS if ext.lower() not in [".png", ".svg"]]

    # Try PNG first (best Graphviz support)
    for ext in png_extensions:
        icon_path = icons_dir / f"{icon_id}{ext}"
        if icon_path.exists() and _validate_path_within_directory(icon_path, icons_dir):
            return icon_path.resolve()

    # Try SVG and convert to PNG
    for ext in svg_extensions:
        icon_path = icons_dir / f"{icon_id}{ext}"
        if icon_path.exists() and _validate_path_within_directory(icon_path, icons_dir):
            resolved = icon_path.resolve()
            # Convert SVG to PNG for Graphviz
            png_path = _convert_svg_to_png(resolved)
            if png_path:
                return png_path
            # Fall back to SVG if conversion fails
            return resolved

    # Try other formats
    for ext in other_extensions:
        icon_path = icons_dir / f"{icon_id}{ext}"
        if icon_path.exists() and _validate_path_within_directory(icon_path, icons_dir):
            return icon_path.resolve()

    # Also try without extension if icon_id already has one
    for ext in IMAGE_EXTENSIONS:
        if icon_id.lower().endswith(ext):
            icon_path = icons_dir / icon_id
            if icon_path.exists() and _validate_path_within_directory(icon_path, icons_dir):
                resolved = icon_path.resolve()
                # Convert SVG if needed
                if ext.lower() == ".svg":
                    png_path = _convert_svg_to_png(resolved)
                    if png_path:
                        return png_path
                return resolved
            break

    logger.warning(f"Bundled icon not found: {icon_id}")
    return None


def resolve_uploaded_image(image_id: str) -> Optional[Path]:
    """Resolve an uploaded image UUID to its file path.

    Args:
        image_id: The uploaded image UUID.

    Returns:
        Path to the image file, or None if not found.

    Example:
        >>> path = resolve_uploaded_image("abc12345-6789-def0-1234-567890abcdef")
        >>> # Returns path to the uploaded image file
    """
    images_dir = _get_uploaded_images_dir()
    if not images_dir:
        logger.warning("Uploaded images directory not found")
        return None

    # Validate UUID format (basic check)
    import re

    uuid_pattern = r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$"
    if not re.match(uuid_pattern, image_id.lower()):
        logger.warning(f"Invalid uploaded image ID format: {image_id}")
        return None

    # Find the image file (stored as uuid.ext)
    for ext in IMAGE_EXTENSIONS:
        image_path = images_dir / f"{image_id}{ext}"
        # SECURITY: Use secure path validation (prevents symlink attacks)
        if image_path.exists() and _validate_path_within_directory(image_path, images_dir):
            return image_path.resolve()

    logger.warning(f"Uploaded image not found: {image_id}")
    return None


def resolve_image_reference(image_ref: str) -> Optional[Path]:
    """Resolve an image reference to its file path.

    Supports three reference formats:
    1. "bundled:category/name" - Bundled icon from assets/icons
    2. "uploaded:uuid" - Uploaded image from temp storage
    3. "path/to/image.png" - Local file path (existing behavior)

    Args:
        image_ref: Image reference string.

    Returns:
        Resolved Path to the image file, or None if not found/invalid.

    Example:
        >>> resolve_image_reference("bundled:azure/Compute/virtual-machine")
        >>> resolve_image_reference("uploaded:abc12345-...")
        >>> resolve_image_reference("icons/custom.png")
    """
    if not image_ref:
        return None

    image_ref = str(image_ref).strip()

    # Handle bundled icon reference
    if image_ref.startswith(IMAGE_PREFIX_BUNDLED):
        icon_id = image_ref[len(IMAGE_PREFIX_BUNDLED) :]
        return resolve_bundled_icon(icon_id)

    # Handle uploaded image reference
    if image_ref.startswith(IMAGE_PREFIX_UPLOADED):
        image_id = image_ref[len(IMAGE_PREFIX_UPLOADED) :]
        return resolve_uploaded_image(image_id)

    # Handle local file path (existing behavior)
    try:
        return validate_image_path(image_ref)
    except (SecurityError, FileNotFoundError, Exception):
        return None


def validate_image_path(
    image_path: str, allowed_extensions: Optional[list[str]] = None, max_size_bytes: Optional[int] = None
) -> Path:
    """Validate an image path for security and existence.

    Performs the following checks:
    - Path is not empty
    - No null bytes in path (path injection)
    - File exists and is a regular file
    - Extension is in allowed list (image formats by default)
    - File size is within limit (5 MB default)

    This function is used to validate image paths in node attributes
    before passing them to Graphviz for rendering.

    Args:
        image_path: Path to the image file.
        allowed_extensions: List of allowed file extensions.
            Defaults to IMAGE_EXTENSIONS (.png, .jpg, .jpeg, .gif, .bmp, .svg).
        max_size_bytes: Maximum allowed file size in bytes.
            Defaults to IMAGE_MAX_SIZE (5 MB).

    Returns:
        Resolved Path object to the validated image.

    Raises:
        SecurityError: If path validation fails due to security concerns.
        FileNotFoundError: If image file doesn't exist.

    Example:
        >>> path = validate_image_path("icons/server.png")
        >>> node_attrs["image"] = str(path)
    """
    if allowed_extensions is None:
        allowed_extensions = IMAGE_EXTENSIONS

    if max_size_bytes is None:
        max_size_bytes = IMAGE_MAX_SIZE

    # Use existing validation infrastructure
    return validate_input_path(image_path, allowed_extensions=allowed_extensions, max_size_bytes=max_size_bytes)


def _escape_html(text: str) -> str:
    """Escape special HTML characters in text for Graphviz HTML labels.

    Args:
        text: The text to escape.

    Returns:
        HTML-escaped text safe for use in Graphviz HTML labels.
    """
    if not text:
        return ""
    # Escape HTML special characters
    text = str(text)
    text = text.replace("&", "&amp;")
    text = text.replace("<", "&lt;")
    text = text.replace(">", "&gt;")
    text = text.replace('"', "&quot;")
    # Convert newlines to HTML line breaks
    text = text.replace("\\n", "<BR/>")
    text = text.replace("\n", "<BR/>")
    return text


def process_node_image(
    node_attrs: dict[str, Any],
    node_id: str,
    logger_instance: Optional[logging.Logger] = None,
    preserve_shape: bool = False,
) -> dict[str, Any]:
    """Process and validate image attribute in node attributes.

    If the node has an 'image' attribute, resolves and validates the path.
    Also sets proper Graphviz attributes for clean icon rendering:
    - shape="none" - No box/rectangle around icon (unless preserve_shape=True)
    - label="" - Empty internal label
    - xlabel - External label below the icon

    Supports three image reference formats:
    - "bundled:category/name" - Use bundled icon from assets/icons
    - "uploaded:uuid" - Use uploaded image from temp storage
    - "path/to/image.png" - Local file path

    Invalid images are removed with a warning.

    Args:
        node_attrs: Dictionary of node attributes (modified in place).
        node_id: Node identifier for logging purposes.
        logger_instance: Logger to use for warnings. Defaults to module logger.
        preserve_shape: If True, keep existing shape/style/fillcolor attributes.
            Use this when user explicitly set a shape in their config file.

    Returns:
        The node_attrs dictionary (same reference, potentially modified).

    Example:
        >>> attrs = {"label": "Server", "image": "bundled:azure/Compute/virtual-machine"}
        >>> process_node_image(attrs, "server_node")
        >>> # attrs now has xlabel="Server", label="", shape="none"

        >>> attrs = {"label": "Server", "image": "bundled:aws/ec2", "shape": "box"}
        >>> process_node_image(attrs, "server_node", preserve_shape=True)
        >>> # attrs keeps shape="box" with icon inside
    """
    log = logger_instance or logger

    if "image" not in node_attrs:
        return node_attrs

    image_ref = node_attrs.get("image")

    # Skip if image is empty or None
    if not image_ref:
        del node_attrs["image"]
        return node_attrs

    # Use the unified image resolution function
    resolved_path = resolve_image_reference(str(image_ref))

    if resolved_path:
        log.debug(f"Resolved image for node '{node_id}': {image_ref} -> {resolved_path}")

        # Get the label text (existing label or node_id)
        label_text = node_attrs.get("label", "") or node_id

        # Set Graphviz attributes for icon rendering
        # SECURITY: Escape the path to prevent DOT injection via special characters
        _escape_html(str(resolved_path))

        # Always render icons cleanly without background boxes
        # Clear ALL existing attributes to ensure clean rendering, keeping
        # the typeface (clearing it dropped icon labels to Times serif)
        kept_font = {k: node_attrs[k] for k in ("fontname", "fontsize") if node_attrs.get(k)}
        node_attrs.clear()
        node_attrs.update(kept_font)

        # Escape label text for HTML
        safe_label = _escape_html(str(label_text))

        # Resize large images to thumbnails for better display
        display_path = str(resolved_path)
        if PIL_AVAILABLE:
            try:
                with Image.open(resolved_path) as img:
                    large = img.width > 64 or img.height > 64
                # Large images: a cached 48 px thumbnail (reused across renders)
                if large and (thumb := _cached_thumbnail(Path(resolved_path))) is not None:
                    display_path = str(thumb)
                    log.debug(f"Thumbnail for large icon: {resolved_path} -> {thumb}")
            except Exception as e:
                log.debug(f"Could not resize image {resolved_path}: {e}")

        # Use HTML TABLE for consistent icon + text layout
        # Image on top, text below - this ensures consistent positioning
        # Use html.escape for paths (not _escape_html which converts \n to <BR/>)
        import html as _html

        escaped_display = _html.escape(str(display_path), quote=True)
        # The icon's port cell is fixed to the image size inside a nested
        # table: a plain cell stretched to the (wider) label row, so edges
        # attached to port "icon" still stopped in empty space beside it.
        icon_cell = f'<TD PORT="icon"><IMG SRC="{escaped_display}"/></TD>'
        if PIL_AVAILABLE:
            try:
                with Image.open(display_path) as img:
                    w_pt, h_pt = img.width * 72 // 96 or 1, img.height * 72 // 96 or 1
                icon_cell = (
                    f'<TD PORT="icon" FIXEDSIZE="TRUE" WIDTH="{w_pt}" HEIGHT="{h_pt}">'
                    f'<IMG SRC="{escaped_display}" SCALE="TRUE"/></TD>'
                )
            except Exception as e:
                log.debug(f"Could not size image {display_path}: {e}")
        html_label = f"""<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="2">
<TR><TD><TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="0"><TR>{icon_cell}</TR></TABLE></TD></TR>
<TR><TD>{safe_label}</TD></TR>
</TABLE>>"""

        node_attrs["label"] = html_label
        node_attrs["shape"] = "none"  # No shape = no background
        node_attrs["style"] = ""  # No style

    else:
        log.warning(f"Could not resolve image for node '{node_id}': {image_ref}")
        del node_attrs["image"]

    return node_attrs


# =============================================================================
# DOT Injection Prevention
# =============================================================================


def escape_html_label(value: Any, max_length: int = 1000) -> str:
    """Escape a value for use inside a Graphviz HTML-like label (``<...>``).

    ``escape_dot_label`` is for quoted labels: its ``\\<`` is not valid inside
    an HTML-like label, where ``<``, ``>`` and ``&`` must be entities, or
    Graphviz rejects the label and the picture is not drawn.

    Args:
        value: The value to escape (will be converted to string).
        max_length: Maximum allowed length (truncated if exceeded).

    Returns:
        Text safe inside an HTML-like label.
    """
    if value is None:
        return ""
    s = str(value)
    if len(s) > max_length:
        s = s[: max_length - 3] + "..."
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)
    s = " ".join(s.split())  # a line break or tab would need <BR/>: one space instead
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def escape_dot_label(value: Any, max_length: int = 1000) -> str:
    """Escape a value for safe use in Graphviz DOT labels.

    Prevents DOT injection by escaping special characters and
    enforcing length limits.

    Args:
        value: The value to escape (will be converted to string).
        max_length: Maximum allowed length (truncated if exceeded).

    Returns:
        Escaped string safe for DOT labels.
    """
    if value is None:
        return ""

    s = str(value)

    # Truncate if too long
    if len(s) > max_length:
        s = s[: max_length - 3] + "..."
        logger.debug(f"Truncated DOT label to {max_length} characters")

    # Remove null bytes and other control characters
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)

    # Escape backslashes first
    s = s.replace("\\", "\\\\")

    # Escape quotes
    s = s.replace('"', '\\"')

    # Escape newlines and tabs
    s = s.replace("\n", "\\n")
    s = s.replace("\r", "\\r")
    s = s.replace("\t", "\\t")

    # Escape HTML-like characters for label safety
    s = s.replace("<", "\\<")
    s = s.replace(">", "\\>")
    s = s.replace("{", "\\{")
    s = s.replace("}", "\\}")
    s = s.replace("|", "\\|")

    return s


def sanitize_node_id(node_id: Any) -> str:
    """Sanitize a node ID for safe use in DOT graphs.

    Only allows alphanumeric characters, underscores, and hyphens.
    Ensures the ID is valid for Graphviz DOT format.

    Args:
        node_id: The node ID to sanitize.

    Returns:
        Sanitized node ID safe for DOT graphs.
    """
    if node_id is None:
        return "unnamed"

    s = str(node_id)

    # Only allow safe characters: alphanumeric, underscore, hyphen
    sanitized = re.sub(r"[^a-zA-Z0-9_-]", "_", s)

    # Ensure doesn't start with a number (DOT requirement)
    if sanitized and sanitized[0].isdigit():
        sanitized = "n_" + sanitized

    # Ensure not empty
    if not sanitized:
        return "unnamed"

    return sanitized


def section_items(section: Any) -> list[tuple[str, dict]]:
    """``(id, entry)`` pairs of a config section given as a dict (keyed by id) or a list of tables with ``id``.

    List items without an ``id`` get ``item_<n>``, as the painters name them;
    non-table entries of a dict section come back as an empty dict.
    """
    if isinstance(section, dict):
        return [(str(k), v if isinstance(v, dict) else {}) for k, v in section.items()]
    if isinstance(section, list):
        return [(str(item.get("id", f"item_{i}")), item) for i, item in enumerate(section) if isinstance(item, dict)]
    return []


def section_ids(section: Any) -> list[str]:
    """Ids of a config section (see :func:`section_items`)."""
    return [item_id for item_id, _ in section_items(section)]


def find_id_collisions(items: Iterable[tuple[Any, str]]) -> list[str]:
    """Find node ids that become the same id once sanitized.

    Diagrams name nodes by ``sanitize_node_id(id)``, so ``web.01`` and
    ``web_01`` (or one id used in two sections) end up as one node: Graphviz
    merges them and the SVG engine draws two nodes with the same id.

    Args:
        items: ``(id, kind)`` pairs, one per element drawn as a node; kind
            names its section (e.g. "host", "vulnerability").

    Returns:
        One validation error per colliding id, in first-seen order.
    """
    by_safe: dict[str, list[tuple[str, str]]] = {}
    for raw, kind in dict.fromkeys((str(raw), kind) for raw, kind in items):  # same element listed twice is fine
        by_safe.setdefault(sanitize_node_id(raw), []).append((raw, kind))

    errors = []
    for safe, members in by_safe.items():
        if len(members) < 2:
            continue
        raws = list(dict.fromkeys(raw for raw, _ in members))
        if len(raws) == 1:
            kinds = ", ".join(dict.fromkeys(kind for _, kind in members))
            errors.append(
                f"ID '{raws[0]}' is used by {len(members)} elements ({kinds}); they would be drawn as one node"
            )
        else:
            names = ", ".join(f"'{raw}'" for raw in raws)
            both, fix = ("both", "rename one") if len(raws) == 2 else ("all", "rename all but one")
            errors.append(f"IDs {names} {both} become '{safe}' in the diagram and would be drawn as one node; {fix}")
    return errors


# =============================================================================
# Graph Complexity Limits
# =============================================================================

# Maximum number of nodes/edges allowed in a single graph to prevent DoS
MAX_GRAPH_NODES = 10000
MAX_GRAPH_EDGES = 50000


def check_graph_complexity(
    nodes_count: int, edges_count: int, max_nodes: int = MAX_GRAPH_NODES, max_edges: int = MAX_GRAPH_EDGES
) -> None:
    """Check that graph complexity is within safe limits.

    Args:
        nodes_count: Number of nodes in the graph.
        edges_count: Number of edges in the graph.
        max_nodes: Maximum allowed nodes.
        max_edges: Maximum allowed edges.

    Raises:
        ValueError: If complexity exceeds limits.
    """
    if nodes_count > max_nodes:
        raise ValueError(
            f"Graph complexity limit exceeded: {nodes_count} nodes (maximum {max_nodes}). Reduce the input size."
        )
    if edges_count > max_edges:
        raise ValueError(
            f"Graph complexity limit exceeded: {edges_count} edges (maximum {max_edges}). Reduce the input size."
        )


# =============================================================================
# Logging Configuration
# =============================================================================


def configure_logging(
    level: int = logging.INFO, format_string: Optional[str] = None, log_file: Optional[str] = None
) -> None:
    """Configure logging for USecVisLib.

    Args:
        level: Logging level (e.g., logging.DEBUG, logging.INFO).
        format_string: Custom format string for log messages.
        log_file: Optional file path to write logs to.
    """
    if format_string is None:
        format_string = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"

    handlers: list[logging.Handler] = [logging.StreamHandler()]

    if log_file:
        try:
            file_handler = logging.FileHandler(log_file)
            handlers.append(file_handler)
        except (OSError, PermissionError) as e:
            logger.warning(f"Cannot create log file {log_file}: {e}")

    logging.basicConfig(level=level, format=format_string, handlers=handlers)


def get_logger(name: str) -> logging.Logger:
    """Get a logger for a specific module.

    Args:
        name: The name of the module (typically __name__).

    Returns:
        Configured logger instance.
    """
    return logging.getLogger(name)


def ReadTomlFile(ifile: str) -> dict[str, Any]:
    """Read and parse a TOML file.

    Args:
        ifile: Path to the TOML file.

    Returns:
        Parsed TOML data as a dictionary.

    Raises:
        FileError: If the file does not exist or cannot be read.
        ConfigError: If the file is not valid TOML.

    Note:
        This function is kept for backwards compatibility.
        Consider using ReadConfigFile() for multi-format support.
    """
    if not os.path.isfile(ifile):
        raise FileError(f"Input file not found: {ifile}")

    try:
        return toml.load(ifile)
    except toml.TomlDecodeError as e:
        raise ConfigError(f"Invalid TOML file {ifile}: {e}") from e


def detect_format(filepath: str) -> ConfigFormat:
    """Detect configuration file format from extension.

    Args:
        filepath: Path to the configuration file.

    Returns:
        Detected format: 'toml', 'json', or 'yaml'.

    Raises:
        ConfigError: If the file extension is not supported.
    """
    _, ext = os.path.splitext(filepath.lower())

    if ext in SUPPORTED_EXTENSIONS:
        return SUPPORTED_EXTENSIONS[ext]

    raise ConfigError(
        f"Unsupported file extension: {ext}. Supported extensions: {', '.join(SUPPORTED_EXTENSIONS.keys())}"
    )


def detect_format_from_content(content: str) -> ConfigFormat:
    """Detect configuration format from content.

    Attempts to parse content as JSON, then YAML, then TOML.

    Args:
        content: Configuration file content as string.

    Returns:
        Detected format: 'toml', 'json', or 'yaml'.

    Raises:
        ConfigError: If the content format cannot be detected.
    """
    # Try JSON first (strict syntax)
    try:
        json.loads(content)
        return "json"
    except json.JSONDecodeError:
        pass

    # Try TOML (has distinct syntax with [sections])
    try:
        toml.loads(content)
        # Check if it looks like TOML (has sections or key = value)
        if "[" in content or "=" in content:
            return "toml"
    except toml.TomlDecodeError:
        pass

    # Try YAML (most permissive)
    try:
        yaml.safe_load(content)
        return "yaml"
    except yaml.YAMLError:
        pass

    raise ConfigError("Unable to detect configuration format from content")


def parse_toml(content: str) -> dict[str, Any]:
    """Parse TOML content string.

    Uses tomllib (Python 3.11+ standard library) as primary parser,
    with fallback to toml library for compatibility.

    Args:
        content: TOML content as string.

    Returns:
        Parsed data as dictionary.

    Raises:
        ConfigError: If content is not valid TOML.
    """
    # Try tomllib first (Python 3.11+) - more compliant parser
    if tomllib is not None:
        try:
            return tomllib.loads(content)
        except tomllib.TOMLDecodeError as e:
            raise ConfigError(f"Invalid TOML content: {e}") from e

    # Fallback to toml library
    try:
        return toml.loads(content)
    except toml.TomlDecodeError as e:
        raise ConfigError(f"Invalid TOML content: {e}") from e


def parse_json(content: str) -> dict[str, Any]:
    """Parse JSON content string.

    Args:
        content: JSON content as string.

    Returns:
        Parsed data as dictionary.

    Raises:
        ConfigError: If content is not valid JSON or exceeds depth limits.
    """
    old_limit = sys.getrecursionlimit()
    try:
        # Temporarily set a lower recursion limit to prevent stack exhaustion
        # from deeply nested JSON (normal configs rarely exceed 50 levels)
        sys.setrecursionlimit(min(old_limit, 200))
        return json.loads(content)
    except json.JSONDecodeError as e:
        raise ConfigError(f"Invalid JSON content: {e}") from e
    except RecursionError:
        raise ConfigError(
            "JSON content exceeds maximum nesting depth. This may indicate a malformed or malicious configuration."
        ) from None
    finally:
        sys.setrecursionlimit(old_limit)


def parse_yaml(content: str) -> dict[str, Any]:
    """Parse YAML content string.

    Args:
        content: YAML content as string.

    Returns:
        Parsed data as dictionary.

    Raises:
        ConfigError: If content is not valid YAML or exceeds size limits.
    """
    if len(content) > MAX_CONFIG_SIZE:
        raise ConfigError(f"YAML content size ({len(content)} bytes) exceeds maximum ({MAX_CONFIG_SIZE} bytes)")
    try:
        result = yaml.safe_load(content)
        if result is None:
            return {}
        if not isinstance(result, dict):
            raise ConfigError("YAML content must be a mapping/dictionary at the root level")
        return result
    except yaml.YAMLError as e:
        raise ConfigError(f"Invalid YAML content: {e}") from e


MAX_CONFIG_SIZE = 10 * 1024 * 1024  # 10 MB
MAX_NESTING_DEPTH = 50


def _check_nesting_depth(data: Any, max_depth: int = MAX_NESTING_DEPTH, _current: int = 0) -> None:
    """Check that parsed config data doesn't exceed maximum nesting depth.

    Args:
        data: Parsed configuration data.
        max_depth: Maximum allowed nesting depth.

    Raises:
        ConfigError: If nesting depth exceeds the limit.
    """
    if _current > max_depth:
        raise ConfigError(
            f"Configuration nesting depth exceeds maximum ({max_depth}). "
            f"This may indicate a malformed or malicious configuration."
        )
    if isinstance(data, dict):
        for v in data.values():
            _check_nesting_depth(v, max_depth, _current + 1)
    elif isinstance(data, list):
        for item in data:
            _check_nesting_depth(item, max_depth, _current + 1)


def parse_content(content: str, format: ConfigFormat) -> dict[str, Any]:
    """Parse configuration content in the specified format.

    Args:
        content: Configuration content as string.
        format: Format to parse as ('toml', 'json', or 'yaml').

    Returns:
        Parsed data as dictionary.

    Raises:
        ConfigError: If content is invalid, too large, too deeply nested, or format is unsupported.
    """
    if len(content) > MAX_CONFIG_SIZE:
        raise ConfigError(f"Configuration size ({len(content)} bytes) exceeds maximum ({MAX_CONFIG_SIZE} bytes)")

    parsers = {
        "toml": parse_toml,
        "json": parse_json,
        "yaml": parse_yaml,
    }

    if format not in parsers:
        raise ConfigError(f"Unsupported format: {format}")

    result = parsers[format](content)
    _check_nesting_depth(result)
    return result


def ReadConfigFile(filepath: str, format: Optional[ConfigFormat] = None) -> dict[str, Any]:
    """Read and parse a configuration file (TOML, JSON, or YAML).

    Args:
        filepath: Path to the configuration file.
        format: Optional format override. If not provided, detected from extension.

    Returns:
        Parsed configuration data as dictionary.

    Raises:
        FileError: If the file does not exist or cannot be read.
        ConfigError: If the file format is unsupported or content is invalid.
    """
    if not os.path.isfile(filepath):
        raise FileError(f"Configuration file not found: {filepath}")

    # Detect format from extension if not provided
    if format is None:
        format = detect_format(filepath)

    try:
        with open(filepath, encoding="utf-8") as f:
            content = f.read()
    except OSError as e:
        raise FileError(f"Failed to read file {filepath}: {e}") from e

    return parse_content(content, format)


def serialize_to_toml(data: dict[str, Any]) -> str:
    """Serialize dictionary to TOML string.

    Args:
        data: Dictionary to serialize.

    Returns:
        TOML formatted string.
    """
    return toml.dumps(data)


def serialize_to_json(data: dict[str, Any], pretty: bool = True) -> str:
    """Serialize dictionary to JSON string.

    Args:
        data: Dictionary to serialize.
        pretty: If True, format with indentation.

    Returns:
        JSON formatted string.
    """
    if pretty:
        return json.dumps(data, indent=2, default=str)
    return json.dumps(data, default=str)


def serialize_to_yaml(data: dict[str, Any]) -> str:
    """Serialize dictionary to YAML string.

    Args:
        data: Dictionary to serialize.

    Returns:
        YAML formatted string.
    """
    # SECURITY: Use SafeDumper to prevent serialization of arbitrary Python objects
    return yaml.dump(data, default_flow_style=False, allow_unicode=True, sort_keys=False, Dumper=yaml.SafeDumper)


def serialize_to_mermaid(data: dict[str, Any]) -> str:
    """Serialize dictionary to Mermaid diagram syntax.

    Auto-detects the visualization type from the data structure
    and generates appropriate Mermaid diagram syntax.

    Args:
        data: Dictionary to serialize (configuration data).

    Returns:
        Mermaid diagram syntax string.

    Note:
        This is a one-way conversion. Mermaid syntax cannot be
        converted back to TOML/JSON/YAML.
    """
    from .mermaid import serialize_to_mermaid as mermaid_serialize

    return mermaid_serialize(data)


def serialize_content(data: dict[str, Any], format: ConfigFormat) -> str:
    """Serialize dictionary to the specified format.

    Args:
        data: Dictionary to serialize.
        format: Target format ('toml', 'json', 'yaml', or 'mermaid').

    Returns:
        Formatted string in the specified format.

    Raises:
        ConfigError: If format is unsupported.
    """
    serializers = {
        "toml": serialize_to_toml,
        "json": serialize_to_json,
        "yaml": serialize_to_yaml,
        "mermaid": serialize_to_mermaid,
    }

    if format not in serializers:
        raise ConfigError(f"Unsupported format: {format}")

    return serializers[format](data)


def convert_format(content: str, from_format: ConfigFormat, to_format: ConfigFormat) -> str:
    """Convert configuration content from one format to another.

    Args:
        content: Configuration content as string.
        from_format: Source format ('toml', 'json', or 'yaml').
        to_format: Target format ('toml', 'json', 'yaml', or 'mermaid').

    Returns:
        Content converted to the target format.

    Raises:
        ConfigError: If parsing or serialization fails.

    Note:
        Converting to 'mermaid' is one-way. Mermaid syntax cannot be
        parsed back into structured data.
    """
    # Mermaid cannot be a source format
    if from_format == "mermaid":
        raise ConfigError("Cannot convert from Mermaid format. Mermaid is output-only.")

    data = parse_content(content, from_format)
    return serialize_content(data, to_format)


def GetCurrentDirectory() -> str:
    """Get the current working directory.

    Returns:
        Absolute path to the current working directory.
    """
    return os.getcwd()


def GetPackageDirectory() -> str:
    """Get the package installation directory.

    Returns:
        Absolute path to the package directory.
    """
    return os.path.dirname(os.path.abspath(__file__))


def _validate_path_component(component: str) -> None:
    """Validate a path component for security.

    SECURITY: Prevents path traversal and absolute path injection attacks.

    Args:
        component: Path component to validate.

    Raises:
        SecurityError: If the component contains dangerous patterns.
    """
    if not component:
        return

    # Check for path traversal
    if ".." in component:
        raise SecurityError(f"Path traversal detected in path component: {component}")

    # Check for absolute paths (would reset os.path.join)
    if component.startswith("/") or component.startswith("\\"):
        raise SecurityError(f"Absolute path not allowed in path component: {component}")

    # Check for Windows drive letters
    if len(component) >= 2 and component[1] == ":":
        raise SecurityError(f"Drive letter not allowed in path component: {component}")

    # Check for null bytes
    if "\x00" in component:
        raise SecurityError("Null byte detected in path component")


def JoinDirFile(directory: str, filename: str) -> str:
    """Join a directory and filename into a path.

    SECURITY: Validates filename to prevent path traversal attacks.

    Args:
        directory: Directory path.
        filename: Filename to append.

    Returns:
        Combined path.

    Raises:
        SecurityError: If filename contains path traversal patterns.
    """
    _validate_path_component(filename)
    return os.path.join(directory, filename)


def JoinDirFileList(directory: str, *args: str) -> str:
    """Join a directory with multiple path components.

    SECURITY: Validates all components to prevent path traversal attacks.

    Args:
        directory: Base directory path.
        *args: Additional path components.

    Returns:
        Combined path.

    Raises:
        SecurityError: If any component contains path traversal patterns.
    """
    for component in args:
        _validate_path_component(component)
    return os.path.join(directory, *args)


def merge_dicts(dict1: dict[str, Any], dict2: dict[str, Any]) -> dict[str, Any]:
    """Merge two dictionaries, with dict2 values taking precedence.

    Args:
        dict1: Base dictionary.
        dict2: Dictionary with override values.

    Returns:
        New dictionary with merged values.
    """
    merged = dict1.copy()
    merged.update(dict2)
    return merged


def deep_merge_dicts(dict1: dict[str, Any], dict2: dict[str, Any]) -> dict[str, Any]:
    """Deep merge two dictionaries recursively.

    Args:
        dict1: Base dictionary.
        dict2: Dictionary with override values.

    Returns:
        New dictionary with recursively merged values.
    """
    result = dict1.copy()

    for key, value in dict2.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = deep_merge_dicts(result[key], value)
        else:
            result[key] = value

    return result


_GRAPHVIZ_COLOR_ATTRS = frozenset({"color", "fillcolor", "fontcolor", "bgcolor", "pencolor", "labelfontcolor"})
_SHORT_HEX = re.compile(r"#([0-9a-fA-F])([0-9a-fA-F])([0-9a-fA-F])(?![0-9a-fA-F])")


def expand_short_hex(value: str) -> str:
    """Expand CSS-style ``#rgb`` colors to ``#rrggbb``.

    Graphviz rejects 3-digit hex and silently falls back to black, so a
    ``fontcolor = "#eee"`` meant for a dark theme renders invisible text.
    Handles color lists (``#abc:#def``) as well as single colors.
    """
    return _SHORT_HEX.sub(lambda m: "#" + "".join(c * 2 for c in m.groups()), value)


def is_dark_color(color: str) -> bool:
    """True if a ``#rgb`` / ``#rrggbb`` color (or "black") is dark.

    Uses WCAG relative luminance; unknown names count as light, matching the
    white default most presets fall back to.
    """
    value = expand_short_hex(str(color).strip().lower())
    if value == "black":
        return True
    if not re.fullmatch(r"#[0-9a-f]{6}", value):
        return False
    channels = [int(value[i : i + 2], 16) / 255 for i in (1, 3, 5)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2] < 0.18


_ORTHO_SPLINES = re.compile(r"""splines\s*=\s*["']?ortho\b""")
_EDGE_LABEL = re.compile(r"([\[\s,])label=")


def ortho_edge_xlabels(graph: Any) -> None:
    """Turn edge ``label`` into ``xlabel`` when a graph routes with ``splines=ortho``.

    Graphviz's orthogonal router does not support edge labels ("Orthogonal
    edges do not currently handle edge labels. Try using xlabels."): labels
    end up far from their edges and stretch the layout with empty bands.
    ``xlabel`` is placed after routing, next to the edge. Mutates the DOT
    body of a ``graphviz.Digraph``/``Graph`` in place; no-op otherwise.
    """
    body = getattr(graph, "body", None)
    if body is None or not _ORTHO_SPLINES.search(graph.source):
        return
    for i, line in enumerate(body):
        if " -> " in line or " -- " in line:
            body[i] = _EDGE_LABEL.sub(r"\1xlabel=", line)


_SVG_IMAGE_HREF = re.compile(r"""(<image\b[^>]*?\b(?:xlink:)?href=)(["'])(.*?)\2""", re.DOTALL)
_IMAGE_MIME = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".gif": "image/gif",
    ".svg": "image/svg+xml",
}


def embed_svg_images(svg_path: Union[str, Path]) -> int:
    """Inline the local images an SVG links to as ``data:`` URIs, in place.

    Graphviz writes node icons as ``<image xlink:href="/abs/path/icon.png">``.
    Such an SVG shows no icons on any other machine (the thumbnails are temp
    files deleted at exit) and discloses local paths, often including the
    user's home directory. Remote (``http``), ``data:`` and fragment references
    are kept; a missing local file is replaced by an empty href so no path is
    written out.

    Returns:
        Number of images embedded.
    """
    import base64
    import html as _html

    path = Path(svg_path)
    text = path.read_text(encoding="utf-8")
    embedded = 0

    def inline(match: "re.Match[str]") -> str:
        nonlocal embedded
        prefix, quote, href = match.groups()
        ref = _html.unescape(href)
        if ref.startswith(("data:", "#", "http://", "https://")):
            return match.group(0)
        local = Path(ref[7:] if ref.startswith("file://") else ref)
        mime = _IMAGE_MIME.get(local.suffix.lower())
        if mime and local.is_file():
            embedded += 1
            return f"{prefix}{quote}data:{mime};base64,{base64.b64encode(local.read_bytes()).decode('ascii')}{quote}"
        logger.warning(f"SVG image not embedded (missing or unsupported): {local.name}")
        return f"{prefix}{quote}{quote}"

    new_text = _SVG_IMAGE_HREF.sub(inline, text)
    if new_text != text:
        path.write_text(new_text, encoding="utf-8")
    return embedded


def _xdot_points(ops: Any) -> list[tuple[float, float]]:
    """Points along the lines an xdot draw-op list paints (beziers sampled)."""
    points: list[tuple[float, float]] = []
    for op in ops or []:
        pts = [(float(p[0]), float(p[1])) for p in op.get("points", [])]
        if not pts:
            continue
        if op.get("op") in ("b", "B") and (len(pts) - 1) % 3 == 0:
            for i in range(0, len(pts) - 1, 3):
                p0, c1, c2, p1 = pts[i : i + 4]
                for k in range(11):
                    t = k / 10
                    u = 1 - t
                    points.append(
                        (
                            u**3 * p0[0] + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t**3 * p1[0],
                            u**3 * p0[1] + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t**3 * p1[1],
                        )
                    )
        else:
            closed = pts + pts[:1] if op.get("op") in ("P", "p") else pts
            for a, b in pairwise(closed):
                steps = max(1, int(max(abs(b[0] - a[0]), abs(b[1] - a[1])) / 3))
                points.extend(
                    (a[0] + (b[0] - a[0]) * k / steps, a[1] + (b[1] - a[1]) * k / steps) for k in range(steps)
                )
            points.append(closed[-1])
    return points


def _xdot_text_boxes(ops: Any) -> list[tuple[float, float, float, float]]:
    """Boxes (x0, y0, x1, y1) of the text an xdot draw-op list paints."""
    boxes = []
    size = 14.0
    for op in ops or []:
        if op.get("op") == "F":
            size = float(op.get("size", size))
        elif op.get("op") == "T":
            x, y = (float(v) for v in op["pt"])
            width = float(op.get("width", 0))
            x0 = {"l": x, "r": x - width}.get(op.get("align"), x - width / 2)
            boxes.append((x0, y - size * 0.3, x0 + width, y + size * 0.9))
    return boxes


def cluster_label_positions(layout: dict) -> dict[str, str]:
    """Clusters whose title an edge or edge label crosses, and a clearer side.

    ``layout`` is Graphviz ``-Tjson`` output. Each labelled cluster's title is
    tried at its current place, then left, center and right of the cluster's
    top band; the one with the fewest crossings wins, the current place on a
    tie. Returns ``{cluster name: "l" | "c" | "r"}`` for the titles to move.
    Moving a title does not move nodes or edges (Graphviz reserves the band
    for the title's width, wherever it sits).
    """
    edges = layout.get("edges", [])
    lines: list[tuple[float, float]] = []
    labels: list[tuple[float, float, float, float]] = []
    for edge in edges:
        for key in ("_draw_", "_hdraw_", "_tdraw_"):
            lines.extend(_xdot_points(edge.get(key)))
        for key, ops in edge.items():
            if key.endswith("ldraw_"):
                labels.extend(_xdot_text_boxes(ops))

    def crossings(box: tuple[float, float, float, float]) -> int:
        x0, y0, x1, y1 = box
        hit = sum(1 for px, py in lines if x0 - 2 <= px <= x1 + 2 and y0 - 2 <= py <= y1 + 2)
        return hit + 50 * sum(1 for b in labels if b[0] < x1 and x0 < b[2] and b[1] < y1 and y0 < b[3])

    moves: dict[str, str] = {}
    for obj in layout.get("objects", []):
        name = str(obj.get("name", ""))
        if not name.startswith("cluster") or not obj.get("label") or not obj.get("lp") or not obj.get("bb"):
            continue
        try:
            bx0, _, bx1, _ = (float(v) for v in obj["bb"].split(","))
            lx, ly = (float(v) for v in obj["lp"].split(","))
            width, height = float(obj.get("lwidth", 0)) * 72, float(obj.get("lheight", 0)) * 72
        except (ValueError, TypeError):
            continue
        if width <= 0 or bx1 - bx0 < width + 24:
            continue  # the title fills the band: nowhere else to go
        candidates = {"l": bx0 + 8 + width / 2, "c": (bx0 + bx1) / 2, "r": bx1 - 8 - width / 2}
        current = min(candidates, key=lambda k: abs(candidates[k] - lx))

        top, bottom = ly - height / 2, ly + height / 2
        scores = {k: crossings((cx - width / 2, top, cx + width / 2, bottom)) for k, cx in candidates.items()}
        if scores[current] == 0:
            continue
        best = min(scores, key=lambda k: (scores[k], k != current))
        if best != current:
            moves[name] = best
    return moves


def place_cluster_labels(graph: Any) -> Any:
    """``graph``, with cluster titles moved off the edges that cross them.

    Lays the graph out once (``-Tjson``), asks :func:`cluster_label_positions`
    which titles to move and sets ``labeljust`` on those clusters. Returns the
    graph unchanged when it has no clusters, nothing to move, or the layout
    fails (the render then reports the error).
    """
    source = getattr(graph, "source", "")
    if "subgraph" not in source or "cluster" not in source:
        return graph
    try:
        import graphviz

        layout = json.loads(graph.pipe(format="json").decode("utf-8"))
    except Exception:  # the real render reports layout errors
        return graph
    moves = cluster_label_positions(layout)
    if not moves:
        return graph
    lines = source.split("\n")
    for name, just in moves.items():
        opening = re.compile(r'^\s*subgraph\s+("?)' + re.escape(name) + r"\1\s*\{\s*$")
        for i, line in enumerate(lines):
            if opening.match(line):
                # After the cluster's own attribute line ("graph [...]" or
                # "key=value ..."), so it wins over a labeljust set there
                own_attrs = i + 1 < len(lines) and re.match(r"\s*(graph\s*\[|\w+\s*=)", lines[i + 1])
                at = i + 2 if own_attrs else i + 1
                lines.insert(at, f"\t\tlabeljust={just}")
                break
    return graphviz.Source(
        "\n".join(lines), engine=getattr(graph, "engine", "dot"), format=getattr(graph, "format", "svg")
    )


# Graphviz draws bitmaps at 96 dpi by default: soft next to the SVG engine's
# PNGs. Vector output is unaffected (and must be: dpi rescales SVG coordinates).
RASTER_DPI = 192
_RASTER_FORMATS = frozenset({"png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp"})


def with_raster_dpi(graph: Any, dpi: int = RASTER_DPI) -> Any:
    """``graph`` set to render bitmaps at ``dpi``, unless it sets a dpi itself."""
    fmt = str(getattr(graph, "format", "") or "").lower()
    source = getattr(graph, "source", "")
    if fmt not in _RASTER_FORMATS or not source or re.search(r"\b(dpi|resolution)\s*=", source):
        return graph
    import graphviz

    first, brace, rest = source.partition("{")
    if not brace:
        return graph
    return graphviz.Source(f"{first}{{\n\tdpi={int(dpi)}{rest}", engine=getattr(graph, "engine", "dot"), format=fmt)


def render_graph(graph: Any, outputfile: str, **kwargs: Any) -> str:
    """Render a ``graphviz`` graph to ``outputfile`` and make SVG output self-contained.

    Same as ``graph.render(outputfile, cleanup=True)``, after
    :func:`place_cluster_labels` and :func:`with_raster_dpi`, plus
    :func:`embed_svg_images` when the output is SVG.
    """
    graph = with_raster_dpi(place_cluster_labels(graph))
    rendered = graph.render(outputfile, cleanup=True, **kwargs)
    if str(rendered).lower().endswith(".svg"):
        embed_svg_images(rendered)
    return rendered


# confidence values that mark an element as inferred rather than observed
_INFERRED_CONFIDENCE = {"hypothesis", "inferred"}


def inferred_state(element: Any, prefix: str = "") -> tuple[bool, Optional[str]]:
    """Whether an element is inferred (a hypothesis) rather than observed, and its confidence.

    An element is inferred when ``<prefix>inferred`` is true, or when
    ``<prefix>confidence`` is "hypothesis" or "inferred". ``prefix`` selects a
    tagged field, e.g. ``technique_`` for a timeline event's technique tag.

    Returns:
        (inferred, confidence): confidence is the declared value, or None.
    """
    if not isinstance(element, dict):
        return False, None
    flag = element.get(f"{prefix}inferred")
    if isinstance(flag, str):
        flag = flag.strip().lower() in ("true", "yes", "1")
    confidence = element.get(f"{prefix}confidence")
    confidence = str(confidence).strip() if confidence not in (None, "") else None
    return bool(flag) or (confidence is not None and confidence.lower() in _INFERRED_CONFIDENCE), confidence


# A node reported by at least this many sources gets a "confirmed by N" marker
MIN_SOURCES_FOR_BADGE = 2


def element_sources(element: Any) -> tuple[int, list[str]]:
    """How many distinct sources reported an element, and their names.

    Reads ``sources`` (a list of names, or a comma-separated string) and/or
    ``source_count`` (a number, for when only the count is known). The count
    is the larger of the two, so a list of names may stand for more tools.

    Returns:
        (count, names); (0, []) when the element declares neither.
    """
    if not isinstance(element, dict):
        return 0, []
    raw = element.get("sources")
    if isinstance(raw, str):
        raw = raw.split(",")
    names = list(dict.fromkeys(str(n).strip() for n in raw or [] if str(n).strip())) if isinstance(raw, list) else []
    try:
        declared = int(element.get("source_count") or 0)
    except (TypeError, ValueError):
        declared = 0
    return max(len(names), declared), names


def blend_color(fill: Any, background: Any, opacity: float) -> Optional[str]:
    """The ``#rrggbb`` a ``fill`` drawn at ``opacity`` shows over ``background``.

    Returns None unless both are plain ``#rrggbb`` / ``#rgb`` colors (or
    white / black; a transparent background counts as white).
    """
    names = {"white": "#ffffff", "black": "#000000", "transparent": "#ffffff", "none": "#ffffff"}

    def rgb(color: Any) -> Optional[list[int]]:
        value = str(color or "").strip()
        value = names.get(value.lower(), value)
        if not re.fullmatch(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})", value):
            return None
        hexval = value[1:] if len(value) == 7 else "".join(c * 2 for c in value[1:])
        return [int(hexval[i : i + 2], 16) for i in (0, 2, 4)]

    fg, bg = rgb(fill), rgb(background)
    if fg is None or bg is None:
        return None
    mixed = (round(f * opacity + b * (1 - opacity)) for f, b in zip(fg, bg, strict=True))
    return "#" + "".join(f"{v:02x}" for v in mixed)


def readable_text_color(fill: Any, light: str = "#ffffff", dark: str = "#1f2937") -> Optional[str]:
    """Pick the label color (light or dark) with the better contrast on ``fill``.

    Uses WCAG relative luminance. Returns None when ``fill`` is not a plain
    ``#rrggbb`` / ``#rgb`` color (named colors, gradients), so callers can keep
    their default.
    """

    def luminance(color: Any) -> Optional[float]:
        value = str(color or "").strip()
        if not re.fullmatch(r"#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})", value):
            return None
        hexval = value[1:] if len(value) == 7 else "".join(c * 2 for c in value[1:])
        rgb = [int(hexval[i : i + 2], 16) / 255 for i in (0, 2, 4)]
        r, g, b = (v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in rgb)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    lum = luminance(fill)
    if lum is None:
        return None
    lum_light, lum_dark = luminance(light) or 1.0, luminance(dark) or 0.0
    on_light = (lum_light + 0.05) / (lum + 0.05)
    on_dark = (lum + 0.05) / (lum_dark + 0.05)
    return light if on_light >= on_dark else dark


def stringify_dict(d: dict[str, Any]) -> dict[str, str]:
    """Convert all dictionary values to strings.

    Color attributes also get ``#rgb`` expanded to ``#rrggbb`` (see
    :func:`expand_short_hex`).

    Args:
        d: Dictionary with any value types.

    Returns:
        New dictionary with all values converted to strings.
    """
    return {k: expand_short_hex(str(v)) if k in _GRAPHVIZ_COLOR_ATTRS else str(v) for k, v in d.items()}


def convert_dict_to_string(d: Any) -> Any:
    """Recursively convert all values in a nested structure to strings.

    Args:
        d: Dictionary, list, or value to convert.

    Returns:
        Structure with all leaf values converted to strings.
    """
    if isinstance(d, dict):
        return {k: convert_dict_to_string(v) for k, v in d.items()}
    elif isinstance(d, list):
        return [convert_dict_to_string(v) for v in d]
    else:
        return str(d)


class ConfigModel:
    """Configuration file manager.

    Handles reading, writing, and accessing TOML configuration files.

    Attributes:
        config_file: Path to the configuration file.
        config: Parsed configuration data.
    """

    def __init__(self, config_file: str) -> None:
        """Initialize ConfigModel with a configuration file.

        Args:
            config_file: Path to the TOML configuration file.
                Can be relative to the models directory or absolute.

        Raises:
            FileError: If the configuration file cannot be found.
            ConfigError: If the file is not valid TOML.
        """
        self.config_file = config_file

        # Try multiple locations for the config file
        # If config_file is absolute, only check that path (don't join with other dirs)
        if os.path.isabs(config_file):
            possible_paths = [config_file]
        else:
            possible_paths = [
                config_file,  # Relative to cwd
                JoinDirFileList(GetCurrentDirectory(), "models", config_file),
                JoinDirFileList(GetPackageDirectory(), "models", config_file),
            ]

        config_path = None
        for path in possible_paths:
            if os.path.isfile(path):
                config_path = path
                break

        if config_path is None:
            raise FileError(f"Configuration file not found: {config_file}. Searched in: {', '.join(possible_paths)}")

        try:
            self.config = toml.load(config_path)
        except toml.TomlDecodeError as e:
            raise ConfigError(f"Invalid TOML in {config_path}: {e}") from e

    def get(self, key: str, default: Optional[T] = None) -> Any:
        """Get a configuration value by key.

        Args:
            key: Configuration key to retrieve.
            default: Default value if key is not found.

        Returns:
            Configuration value or default.

        Raises:
            KeyError: If key is not found and no default provided.
        """
        if default is not None:
            return self.config.get(key, default)
        return self.config[key]

    def set(self, key: str, value: Any) -> None:
        """Set a configuration value.

        Args:
            key: Configuration key to set.
            value: Value to assign.
        """
        self.config[key] = value

    def getallvalues(self, key: str) -> list[Any]:
        """Get all values from a configuration section.

        Args:
            key: Configuration section key.

        Returns:
            List of all values in the section.

        Raises:
            KeyError: If the section does not exist.
        """
        return list(self.config[key].values())

    def has(self, key: str) -> bool:
        """Check if a configuration key exists.

        Args:
            key: Configuration key to check.

        Returns:
            True if the key exists, False otherwise.
        """
        return key in self.config

    def keys(self) -> list[str]:
        """Get all top-level configuration keys.

        Returns:
            List of configuration keys.
        """
        return list(self.config.keys())

    def save(self, filepath: Optional[str] = None) -> None:
        """Save the configuration to a file.

        Args:
            filepath: Path to save to. Uses original file if not specified.
        """
        save_path = filepath or self.config_file
        with open(save_path, "w") as f:
            toml.dump(self.config, f)


# =============================================================================
# Caching Utilities
# =============================================================================


def cached_result(key_func: Optional[Callable] = None):
    """Decorator for caching method results.

    Caches the result of a method call based on its arguments.
    Results are stored per-instance in a cache attribute.

    Args:
        key_func: Optional function to generate cache key from arguments.
                  If None, uses a tuple of (args, kwargs) as the key.

    Returns:
        Decorated method with caching.

    Example:
        >>> class MyClass:
        ...     @cached_result()
        ...     def expensive_computation(self, x, y):
        ...         return x ** y
        ...
        >>> obj = MyClass()
        >>> obj.expensive_computation(2, 10)  # Computed
        >>> obj.expensive_computation(2, 10)  # Cached
        >>> obj.expensive_computation.clear_cache(obj)  # Clear cache
    """

    def decorator(method: Callable) -> Callable:
        cache_attr = f"_cache_{method.__name__}"

        @functools.wraps(method)
        def wrapper(self, *args, **kwargs):
            # Get or create cache
            if not hasattr(self, cache_attr):
                setattr(self, cache_attr, {})
            cache = getattr(self, cache_attr)

            # Generate cache key
            if key_func:
                key = key_func(*args, **kwargs)
            else:
                # Create hashable key from args and kwargs
                try:
                    key = (args, tuple(sorted(kwargs.items())))
                except TypeError:
                    # If args contain unhashable types, use string representation
                    key = (str(args), str(sorted(kwargs.items())))

            # Check cache
            if key not in cache:
                cache[key] = method(self, *args, **kwargs)
                logger.debug(f"Cache miss for {method.__name__}, computed result")
            else:
                logger.debug(f"Cache hit for {method.__name__}")

            return cache[key]

        # Add cache clear method
        def clear_cache(self) -> None:
            """Clear the cache for this method."""
            if hasattr(self, cache_attr):
                getattr(self, cache_attr).clear()
                logger.debug(f"Cleared cache for {method.__name__}")

        wrapper.clear_cache = clear_cache
        return wrapper

    return decorator


def content_hash(content: Union[str, bytes], algorithm: str = "md5") -> str:
    """Generate hash of content for cache keys.

    Useful for creating cache keys based on file or data content.

    Args:
        content: String or bytes content to hash.
        algorithm: Hash algorithm to use ('md5', 'sha1', 'sha256').

    Returns:
        Hexadecimal hash string.

    Example:
        >>> content_hash("Hello, World!")
        '65a8e27d8879283831b664bd8b7f0ad4'
    """
    if isinstance(content, str):
        content = content.encode("utf-8")

    if algorithm == "md5":
        return hashlib.md5(content, usedforsecurity=False).hexdigest()
    elif algorithm == "sha1":
        return hashlib.sha1(content, usedforsecurity=False).hexdigest()
    elif algorithm == "sha256":
        return hashlib.sha256(content).hexdigest()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")


def file_hash(filepath: str, algorithm: str = "md5", chunk_size: int = 8192) -> str:
    """Generate hash of a file's contents.

    Processes the file in chunks for memory efficiency with large files.

    Args:
        filepath: Path to the file to hash.
        algorithm: Hash algorithm to use ('md5', 'sha1', 'sha256').
        chunk_size: Size of chunks to read.

    Returns:
        Hexadecimal hash string.

    Example:
        >>> file_hash("myfile.txt")
        '65a8e27d8879283831b664bd8b7f0ad4'
    """
    if algorithm == "md5":
        hasher = hashlib.md5(usedforsecurity=False)
    elif algorithm == "sha1":
        hasher = hashlib.sha1(usedforsecurity=False)
    elif algorithm == "sha256":
        hasher = hashlib.sha256()
    else:
        raise ValueError(f"Unsupported hash algorithm: {algorithm}")

    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)

    return hasher.hexdigest()


class StyleManager:
    """Manages style loading and caching.

    Provides centralized style management with caching to avoid
    repeated file I/O for commonly used styles.

    Example:
        >>> style = StyleManager.load("config_attacktrees.tml", "at_default")
        >>> StyleManager.clear_cache()  # Clear when styles are updated
    """

    _cache: dict[str, dict[str, Any]] = {}

    @classmethod
    def load(cls, style_file: str, style_id: str) -> dict[str, Any]:
        """Load style configuration with caching.

        Args:
            style_file: Path to the style configuration file.
            style_id: Style identifier within the file.

        Returns:
            Style configuration dictionary.

        Raises:
            KeyError: If style_id is not found in the file.
            FileError: If the style file cannot be read.
        """
        cache_key = f"{style_file}:{style_id}"

        if cache_key not in cls._cache:
            config = ConfigModel(style_file)
            cls._cache[cache_key] = config.get(style_id)
            logger.debug(f"Loaded and cached style: {cache_key}")

        # Return a copy to prevent modification of cached values
        return cls._cache[cache_key].copy()

    @classmethod
    def clear_cache(cls) -> None:
        """Clear the style cache.

        Call this if style files have been modified and need reloading.
        """
        cls._cache.clear()
        logger.debug("Cleared style cache")

    @classmethod
    def get_cached_styles(cls) -> list[str]:
        """Get list of currently cached style keys.

        Returns:
            List of "style_file:style_id" keys currently in cache.
        """
        return list(cls._cache.keys())
