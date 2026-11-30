#
# VULNEX -Universal Security Visualization Library-
#
# File: test_cvss4.py
# Author: Simon Roses Femerling
# Created: 2026-11-30
# Last Modified: 2026-11-30
# Version: 0.7.0
# License: Apache-2.0
# Copyright (c) 2026 VULNEX. All rights reserved.
# https://www.vulnex.com
#

"""CVSS 4.0: scores as the FIRST specification computes them, parsing and validation.

tests/golden/cvss4_scores.json holds reference scores from an independent
implementation of the FIRST calculator (scripts/make_cvss4_fixture.py).
"""

import json
from pathlib import Path

import pytest

from usecvislib.cvss4 import (
    MACROVECTOR_LOOKUP,
    CVSSVector4,
    calculate_cvss4_from_vector,
    parse_cvss4_vector,
    validate_cvss4_vector,
)
from usecvislib.cvss_unified import detect_cvss_version, get_cvss_score_unified

REFERENCE = json.loads((Path(__file__).parent / "golden" / "cvss4_scores.json").read_text(encoding="utf-8"))
BASE = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"


def _score(vector: str) -> float:
    ok, score, error = calculate_cvss4_from_vector(vector)
    assert ok, error
    return score


class TestScores:
    def test_reference_scores(self):
        """Base, threat and environmental vectors score exactly as the reference calculator."""
        wrong = [(e["vector"], _score(e["vector"]), e["score"]) for e in REFERENCE if _score(e["vector"]) != e["score"]]
        assert len(REFERENCE) > 1000
        assert wrong == [], f"{len(wrong)} of {len(REFERENCE)} differ, e.g. {wrong[:3]}"

    @pytest.mark.parametrize(
        "vector,score",
        [
            (BASE, 9.3),
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
            ("CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 8.5),
            # A physical attack is EQ1 level 2 whatever PR and UI are (scored 5.5 before)
            ("CVSS:4.0/AV:P/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:H/SA:N", 1.8),
        ],
    )
    def test_known_scores(self, vector, score):
        assert _score(vector) == score

    def test_no_impact_scores_zero(self):
        assert _score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N") == 0.0
        # ...unless a modified subsequent-system safety impact adds one
        assert _score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/MSI:S") > 0.0

    def test_threat_and_environment_change_the_score(self):
        assert _score(BASE + "/E:U") < _score(BASE + "/E:P") < _score(BASE)
        assert _score(BASE + "/E:A") == _score(BASE)  # E:X counts as Attacked
        assert _score(BASE + "/CR:L/IR:L/AR:L") < _score(BASE)
        assert _score(BASE + "/MAV:P") < _score(BASE)

    def test_macrovector(self):
        ok, vector, _ = parse_cvss4_vector(BASE)
        assert ok and vector.derive_macrovector() == "000200"
        ok, physical, _ = parse_cvss4_vector("CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
        assert physical.derive_macrovector()[0] == "2"

    def test_lookup_covers_every_macrovector(self):
        assert len(MACROVECTOR_LOOKUP) == 270
        assert MACROVECTOR_LOOKUP["112211"] == 1.3  # was 1.6


class TestParsing:
    @pytest.mark.parametrize(
        "vector,message",
        [
            ("", "Empty vector string"),
            ("CVSS:4.0/AV:N", "Invalid CVSS 4.0 vector format"),
            ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Invalid CVSS 4.0 vector format"),
            ("CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "Invalid CVSS 4.0 vector format"),
            # Safety (S) only exists for the modified subsequent-system metrics
            ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:S/SA:N", "Invalid CVSS 4.0 vector format"),
        ],
    )
    def test_invalid_vectors(self, vector, message):
        valid, error = validate_cvss4_vector(vector)
        assert not valid and message in error
        assert calculate_cvss4_from_vector(vector)[0] is False

    def test_case_insensitive(self):
        assert _score(BASE.lower()) == 9.3

    def test_round_trip(self):
        vector = BASE + "/E:P/CR:M/MSI:S"
        ok, parsed, _ = parse_cvss4_vector(vector)
        assert ok and isinstance(parsed, CVSSVector4)
        assert parsed.to_vector_string() == vector
        assert parsed.to_dict()["base_score"] == _score(vector)


class TestUnified:
    def test_version_and_score(self):
        assert detect_cvss_version(BASE) == "4.0"
        assert get_cvss_score_unified(None, BASE) == (9.3, None)
        # A vector wins over a numeric score given with it
        assert get_cvss_score_unified(5.0, BASE) == (9.3, None)

    def test_invalid_vector_is_an_error(self):
        score, error = get_cvss_score_unified(None, "CVSS:4.0/AV:N")
        assert score is None and error
