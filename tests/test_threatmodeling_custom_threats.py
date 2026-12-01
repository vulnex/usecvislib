#
# VULNEX -Universal Security Visualization Library-
#
# File: test_threatmodeling_custom_threats.py
# Author: Simon Roses Femerling
# Created: 2026-11-26
# Last Modified: 2026-11-26
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""STRIDE analysis: user-defined threats and data stores.

The template guide documents ``target`` / ``description`` as aliases of
``element`` / ``threat`` and ``category`` as required, but the analysis read
only ``element`` / ``threat`` and filed a missing category under Tampering
without a word; ``validate()`` never looked at threats. Data stores got a
threat only when unencrypted, although STRIDE-per-element gives them T, R,
I and D.
"""

from pathlib import Path

import pytest

from usecvislib.threatmodeling import ThreatModeling, stride_category

TEMPLATES = Path(__file__).resolve().parent.parent / "templates" / "threat-models"

BASE = """
[model]
name = "Shop"
[externals.customer]
label = "Customer"
isTrusted = false
[processes.web]
label = "Web App"
sanitizesInput = true
hasAccessControl = true
handlesResourceConsumption = true
[datastores.orders]
label = "Order DB"
isEncrypted = true
hasAccessControl = true
isAuditLogged = true
hasBackup = true
[dataflows.browse]
from = "customer"
to = "web"
label = "HTTPS"
isEncrypted = true
"""


def _model(tmp_path, extra=""):
    path = tmp_path / "model.tml"
    path.write_text(BASE + extra, encoding="utf-8")
    return ThreatModeling(str(path), str(tmp_path / "out"))


def _custom(threats):
    return {cat: [t for t in items if t.get("user_defined")] for cat, items in threats.items()}


class TestCategories:
    @pytest.mark.parametrize(
        "value,expected",
        [
            ("Spoofing", "Spoofing"),
            ("information disclosure", "Information Disclosure"),
            ("Information_Disclosure", "Information Disclosure"),
            ("I", "Information Disclosure"),
            ("DoS", "Denial of Service"),
            ("Denial-of-Service", "Denial of Service"),
            ("EoP", "Elevation of Privilege"),
            ("privilege escalation", "Elevation of Privilege"),
            ("Phishing", None),
            ("", None),
            (None, None),
        ],
    )
    def test_spellings(self, value, expected):
        assert stride_category(value) == expected


class TestCustomThreats:
    def test_target_and_description_aliases(self, tmp_path):
        tm = _model(
            tmp_path,
            """
[threats.takeover]
category = "spoofing"
target = "web"
description = "Session hijacking"
""",
        )
        (threat,) = _custom(tm.analyze_stride())["Spoofing"]
        assert threat["element"] == "Web App"  # the id resolves to the label the built-in threats use
        assert threat["threat"] == "Session hijacking"
        assert tm.validate() == []

    def test_element_and_flow_targets_resolve_to_labels(self, tmp_path):
        tm = _model(
            tmp_path,
            """
[threats.leak]
category = "I"
element = "browse"
threat = "Downgrade"
""",
        )
        (threat,) = _custom(tm.analyze_stride())["Information Disclosure"]
        assert threat["element"] == "HTTPS"

    def test_validate_reports_category_and_target_problems(self, tmp_path):
        tm = _model(
            tmp_path,
            """
[threats.no_category]
element = "web"
threat = "x"
[threats.bad_category]
category = "Phishing"
element = "web"
[threats.stale_target]
category = "Tampering"
element = "shopping_cart"
[threats.label_target]
category = "Tampering"
element = "Order DB"
""",
        )
        errors = tm.validate()
        assert any("'no_category' has no category" in e for e in errors)
        assert any("'bad_category' has an unknown category 'Phishing'" in e for e in errors)
        assert any("'stale_target' targets undefined element 'shopping_cart'" in e for e in errors)
        assert not any("label_target" in e for e in errors)  # a label is a valid target
        # The analysis still runs: an unknown / missing category is counted as Tampering
        assert len(_custom(tm.analyze_stride())["Tampering"]) == 4


class TestDatastores:
    def test_hardened_store_only_has_no_threats(self, tmp_path):
        threats = _model(tmp_path).analyze_stride()
        assert not any(t["element"] == "Order DB" for items in threats.values() for t in items)

    def test_missing_controls_become_threats(self, tmp_path):
        tm = _model(
            tmp_path,
            """
[datastores.cache]
label = "Session Cache"
isEncrypted = true
""",
        )
        threats = tm.analyze_stride()
        on_cache = {cat for cat, items in threats.items() for t in items if t["element"] == "Session Cache"}
        assert on_cache == {"Tampering", "Repudiation", "Denial of Service"}


@pytest.mark.parametrize("template", sorted(TEMPLATES.iterdir()), ids=lambda p: p.name)
def test_bundled_templates_validate(template):
    """Every custom threat in the bundled templates has a category and a target that exists."""
    assert ThreatModeling(str(template), "unused").validate() == []
