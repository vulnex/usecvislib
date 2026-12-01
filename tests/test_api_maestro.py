#
# VULNEX -Universal Security Visualization Library-
#
# File: test_api_maestro.py
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
#

"""Tests for the MAESTRO Agentic Threat Model API router.

Covers: POST /visualize/maestro, /analyze/maestro, /validate/maestro,
GET /maestro/catalog, /maestro/catalog/{layer}.
"""

import io
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
os.environ["USECVISLIB_AUTH_ENABLED"] = "false"

from fastapi.testclient import TestClient

from api.main import app

client = TestClient(app)


VALID_MAESTRO_TOML = b"""
[meta]
name = "API Test Single Agent"

[architecture]
patterns = ["single-agent", "task-oriented"]

[[agents]]
id = "support"
name = "Support Agent"
type = "task-oriented"
autonomy = "reactive"
layers = ["foundation-models", "data-operations", "agent-frameworks", "agent-ecosystem"]

[[assets]]
id = "kb"
name = "Knowledge Base"
layer = "data-operations"
sensitivity = "medium"

[catalog]
mode = "auto"
"""

PATTERN_MISMATCH_TOML = b"""
[meta]
name = "Pattern Mismatch"

[architecture]
patterns = ["multi-agent"]

[[agents]]
id = "internal"
layers = ["foundation-models", "agent-frameworks"]

[catalog]
mode = "auto"
"""

INVALID_TOML = b"not valid toml [[["


def _upload(content, filename="m.toml"):
    return ("file", (filename, io.BytesIO(content), "application/octet-stream"))


# =============================================================================
# Visualize
# =============================================================================


class TestVisualizeMaestro:
    def test_visualize_png(self):
        response = client.post(
            "/visualize/maestro?format=png",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        # 400 if graphviz not installed
        assert response.status_code in (200, 400, 500)

    def test_visualize_svg(self):
        response = client.post(
            "/visualize/maestro?format=svg",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code in (200, 400, 500)

    def test_visualize_with_style(self):
        response = client.post(
            "/visualize/maestro?format=png&style=ma_default",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code in (200, 400, 500)

    def test_visualize_malformed(self):
        response = client.post(
            "/visualize/maestro",
            files=[_upload(INVALID_TOML)],
        )
        assert response.status_code in (400, 500)

    def test_visualize_rejects_unsupported_extension(self):
        response = client.post(
            "/visualize/maestro",
            files=[_upload(VALID_MAESTRO_TOML, filename="model.exe")],
        )
        assert response.status_code in (400, 422)


# =============================================================================
# Analyze
# =============================================================================


class TestAnalyzeMaestro:
    def test_analyze_returns_stats(self):
        response = client.post(
            "/analyze/maestro",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        for key in (
            "total_agents",
            "total_assets",
            "total_threats",
            "total_cross_layer_threats",
            "total_mitigations",
            "unmitigated_threats",
            "patterns",
            "threats_by_layer",
            "threats_by_severity",
            "threats_by_status",
            "warnings",
        ):
            assert key in data
        assert data["total_agents"] == 1
        assert data["total_threats"] > 0

    def test_analyze_pattern_mismatch_surfaces_warnings(self):
        response = client.post(
            "/analyze/maestro",
            files=[_upload(PATTERN_MISMATCH_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        # multi-agent without L7 agents must produce skip-warnings
        assert any("multi-agent" in w and "skipping" in w for w in data["warnings"])

    def test_analyze_malformed(self):
        response = client.post(
            "/analyze/maestro",
            files=[_upload(INVALID_TOML)],
        )
        assert response.status_code in (400, 500)


# =============================================================================
# Validate
# =============================================================================


class TestValidateMaestro:
    def test_validate_valid(self):
        response = client.post(
            "/validate/maestro",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        assert "valid" in data
        assert "errors" in data
        assert "warnings" in data
        assert data["valid"] is True
        assert data["errors"] == []

    def test_validate_returns_warnings_for_pattern_mismatch(self):
        response = client.post(
            "/validate/maestro",
            files=[_upload(PATTERN_MISMATCH_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        # valid config (no errors), but warnings surface the mismatch
        assert data["valid"] is True
        assert any("multi-agent" in w for w in data["warnings"])

    def test_validate_malformed(self):
        response = client.post(
            "/validate/maestro",
            files=[_upload(INVALID_TOML)],
        )
        assert response.status_code in (400, 500)


# =============================================================================
# Catalog
# =============================================================================


class TestMaestroCatalog:
    def test_catalog_full(self):
        response = client.get("/maestro/catalog")
        assert response.status_code == 200
        data = response.json()
        assert data["catalog_version"].startswith("2026.")
        assert len(data["threats"]) >= 50
        assert len(data["cross_layer_threats"]) >= 5
        assert len(data["mitigations"]) >= 80
        # All 7 layers represented in metadata
        assert len(data["layers"]) == 7

    def test_catalog_for_layer(self):
        response = client.get("/maestro/catalog/foundation-models")
        assert response.status_code == 200
        data = response.json()
        assert data["layer"] == "foundation-models"
        assert all(t["layer"] == "foundation-models" for t in data["threats"])
        assert len(data["threats"]) > 0

    def test_catalog_for_each_known_layer(self):
        layers = [
            "foundation-models",
            "data-operations",
            "agent-frameworks",
            "infrastructure",
            "observability",
            "security",
            "agent-ecosystem",
        ]
        for layer in layers:
            response = client.get(f"/maestro/catalog/{layer}")
            assert response.status_code == 200, f"layer {layer} failed: {response.text}"

    def test_catalog_for_unknown_layer(self):
        response = client.get("/maestro/catalog/nonexistent-layer")
        assert response.status_code == 400


# =============================================================================
# Cross-Reference Exports (Phase 3)
# =============================================================================

EXPORT_CONFIG_TOML = b"""
[meta]
name = "API Export Test"

[architecture]
patterns = ["multi-agent"]

[[agents]]
id = "router"
type = "task-oriented"
autonomy = "reactive"
layers = ["foundation-models", "agent-frameworks", "agent-ecosystem"]

[[agents]]
id = "billing"
type = "task-oriented"
autonomy = "deliberative"
layers = ["foundation-models", "data-operations", "agent-ecosystem"]

[[cross_layer_threats]]
id = "CL-api-test"
name = "Test chain"
layers = ["agent-ecosystem", "data-operations"]
attack_chain = ["T-L7-005", "T-L2-002"]
"""


class TestMaestroExport:
    def test_export_stride(self):
        response = client.post(
            "/maestro/export/stride",
            files=[_upload(EXPORT_CONFIG_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        assert data["target_framework"] == "stride"
        assert "catalog_version" in data
        payload = data["payload"]
        assert payload["_meta"]["target_framework"] == "STRIDE"
        for key in ("model", "externals", "processes", "datastores", "threats"):
            assert key in payload

    def test_export_attack_graph(self):
        response = client.post(
            "/maestro/export/attack-graph",
            files=[_upload(EXPORT_CONFIG_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        assert data["target_framework"] == "attack-graph"
        payload = data["payload"]
        assert "hosts" in payload and len(payload["hosts"]) == 2
        assert "edges" in payload and len(payload["edges"]) >= 1

    def test_export_privilege_gradient(self):
        response = client.post(
            "/maestro/export/privilege-gradient",
            files=[_upload(EXPORT_CONFIG_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        assert data["target_framework"] == "privilege-gradient"
        payload = data["payload"]
        assert len(payload["zones"]) == 5
        assert len(payload["components"]) == 2

    def test_export_unknown_target(self):
        response = client.post(
            "/maestro/export/nonexistent",
            files=[_upload(EXPORT_CONFIG_TOML)],
        )
        # FastAPI rejects unknown enum value at parse time
        assert response.status_code == 422

    def test_export_malformed_config(self):
        response = client.post(
            "/maestro/export/stride",
            files=[_upload(INVALID_TOML)],
        )
        assert response.status_code in (400, 500)


# =============================================================================
# Threat List (filterable detail) - Phase 4
# =============================================================================


class TestMaestroThreatsList:
    def test_threats_returns_filter_metadata(self):
        response = client.post(
            "/analyze/maestro/threats",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        # Required fields
        assert "total" in data
        assert "threats" in data
        assert "layers" in data
        assert "severities" in data
        assert "statuses" in data
        # Filter buckets are non-empty (model has threats)
        assert data["total"] > 0
        assert len(data["layers"]) > 0
        assert len(data["severities"]) > 0

    def test_threats_filter_by_layer(self):
        response = client.post(
            "/analyze/maestro/threats?layer=foundation-models",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        for t in data["threats"]:
            assert t["layer"] == "foundation-models"

    def test_threats_filter_by_severity(self):
        response = client.post(
            "/analyze/maestro/threats?severity=critical",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        for t in data["threats"]:
            assert t["severity"] == "critical"

    def test_threats_combined_filters(self):
        response = client.post(
            "/analyze/maestro/threats?layer=data-operations&severity=high",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        for t in data["threats"]:
            assert t["layer"] == "data-operations"
            assert t["severity"] == "high"

    def test_threats_payload_surfaces_cross_framework_fields(self):
        response = client.post(
            "/analyze/maestro/threats",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code == 200
        data = response.json()
        # Schema-level: every returned threat carries the new fields
        # (value may be null but the keys must be present).
        for t in data["threats"]:
            assert "owasp_asi" in t
            assert "nist_ai_rmf" in t
        # At least one threat in the response carries an ASI tag (data-poisoning
        # threats are auto-attached when L2 is declared, and they are ASI T1).
        asi_tagged = [t for t in data["threats"] if t.get("owasp_asi")]
        assert len(asi_tagged) > 0


# =============================================================================
# Heatmap view via API (Phase 4)
# =============================================================================


class TestMaestroHeatmapView:
    def test_visualize_view_heatmap(self):
        response = client.post(
            "/visualize/maestro?view=heatmap&format=png",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        # 200 if matplotlib is installed; matplotlib is a project dep so this
        # should reliably succeed.
        assert response.status_code == 200
        assert len(response.content) > 1000

    def test_visualize_view_layered_default(self):
        # Without view query: should default to layered (which needs graphviz).
        response = client.post(
            "/visualize/maestro?format=png",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        # Layered uses Graphviz which may not be installed in this env.
        assert response.status_code in (200, 400, 500)

    def test_visualize_unknown_view(self):
        response = client.post(
            "/visualize/maestro?view=nonexistent",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        # FastAPI 422 on unknown enum value
        assert response.status_code == 422

    def test_visualize_view_graph_accepted(self):
        # Graph view uses Graphviz; succeeds with 200 when `dot` is available,
        # otherwise fails on the render call with 400/500. The point of the
        # test is that the schema accepts "graph" (no 422).
        response = client.post(
            "/visualize/maestro?view=graph&format=png",
            files=[_upload(VALID_MAESTRO_TOML)],
        )
        assert response.status_code in (200, 400, 500)
        # If we got 200, the body should be non-empty image bytes.
        if response.status_code == 200:
            assert len(response.content) > 1000
